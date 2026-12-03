//! The power-loss drill harness and the latency measurement of Task 1.9 Steps 5 and 5b. An example, never a product
//! binary: it reaches the engine through the dev-dependency edges that enable `testing`. It is built on a lab VM and
//! copied to the disposable drill VM; `drills/power-loss/` holds the orchestration that drives it.
//!
//! Modes (`drill <mode> --dir <store dir> ...`):
//!
//! * `init`: creates the store (all 64 groups) and its state file (`drill.state`: the base time of the workload).
//! * `load`: opens the store (recovery included) and appends the design §13 single-host load until it is killed
//!   (`echo b > /proc/sysrq-trigger`) or `--secs` pass. Every ACKed receipt is sent to the recorder (`--recorder
//!   host:port`), a process on ANOTHER host that writes it to its own disk and syncs before it reads the next line.
//! * `verify`: after the reboot. Checks both slots of every frontier file raw (before any open), opens the store, then
//!   reads back EVERY ACKed record the recorder holds: by receipt (the receipt equals the ACKed one) and by scan (every
//!   record of the batch is a row with the generated time and value or body), and checks the frontier files again.
//! * `bench`: the append-to-ACK latency at the same load on a fresh (or `--reuse`d) store, the syncs per ACK
//!   (`--probe`, and the block device's flush counter), and with `--scan-threads` the latency of scans started under
//!   that load (ruling R-30).
//!
//! The workload is deterministic: batch number `no = cycle << 24 | seq` generates its batch (org, project, slot, records)
//! from a fixed seed, so a verifier regenerates what was written and needs only the ACKed batch numbers and receipts.
//! Shape (design §13, single host): 10 orgs x 10 projects, 1,000 metric series per project (100k series), 50 batches
//! per second of 40 records (30 metric samples of one series family and 10 log lines of 80 to 400 bytes) = 2,000
//! records per second, each batch routed to one of the 64 groups by the fixed routing.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the drill harness runs on Linux only");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn main() {
    drill::main();
}

#[cfg(target_os = "linux")]
mod drill {
    use std::collections::HashMap;
    use std::fmt::Write as _;
    use std::io::{BufReader, Read, Write};
    use std::net::TcpStream;
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use sp_auth::testing::issue_scope;
    use sp_auth::{Permission, PolicyEpoch, Scope};
    use sp_durablefs::{DurableDisk, LinuxDisk};
    use sp_model::{
        BatchHash, Ctx, Cursor, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Receipt,
        Record, RouteSlot, SIGNALS, Signal, Value, hash_canonical,
    };
    use sp_storage::engine::{Engine, EngineConfig, Limits, SystemClock};
    use sp_storage::receipt::ReceiptRequest;
    use sp_storage::scan::{ColumnValues, ReadFence, ReadLimits, ScanRequest};
    use sp_storage::sim_suite::{Probe, ProbeState};
    use sp_storage::store::SharedCrash;
    use sp_storage::wal::{REGION, decode_frontier_header, decode_slot, slot_offset};

    const ORGS: usize = 10;
    const PROJECTS_PER_ORG: usize = 10;
    const SERIES_PER_PROJECT: usize = 1000;
    const STREAMS_PER_SLOT: usize = 4;
    const SLOTS: usize = 64;
    const METRICS: usize = 30;
    const LOGS: usize = 10;
    /// The synthetic time between two batches of one cycle (50 batches per second), and the synthetic span of a cycle.
    const SEQ_STEP_NS: u64 = 20_000_000;
    const CYCLE_SPAN_NS: u64 = 1_000_000_000_000;
    const SEED: u64 = 0x5EED_D41D_0000_0001;
    const DAY_NS: u64 = 24 * 3600 * 1_000_000_000;
    const TOKEN: &str = "t19drill";

    type Args = HashMap<String, String>;

    fn args() -> (String, Args) {
        let mut it = std::env::args().skip(1);
        let mode = it
            .next()
            .unwrap_or_else(|| die("usage: drill <mode> --dir D ..."));
        let mut out = Args::new();
        while let Some(key) = it.next() {
            let key = key
                .strip_prefix("--")
                .unwrap_or_else(|| die(&format!("unexpected argument {key}")))
                .to_owned();
            let is_flag = matches!(key.as_str(), "probe" | "reuse");
            if is_flag {
                out.insert(key, "1".to_owned());
            } else {
                let value = it
                    .next()
                    .unwrap_or_else(|| die(&format!("--{key} needs a value")));
                out.insert(key, value);
            }
        }
        (mode, out)
    }

    fn die(message: &str) -> ! {
        eprintln!("drill: {message}");
        std::process::exit(2);
    }

    fn get<'a>(args: &'a Args, key: &str) -> &'a str {
        args.get(key)
            .unwrap_or_else(|| die(&format!("--{key} is required")))
    }

    fn num<T: std::str::FromStr>(args: &Args, key: &str, default: T) -> T {
        match args.get(key) {
            None => default,
            Some(text) => text
                .parse()
                .unwrap_or_else(|_| die(&format!("--{key} {text} is not a number"))),
        }
    }

    pub fn main() {
        let (mode, args) = args();
        match mode.as_str() {
            "init" => init(&args),
            "load" => load(&args),
            "verify" => verify(&args),
            "bench" => bench(&args),
            other => die(&format!("unknown mode {other}")),
        }
    }

    fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now_ns() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
    }

    // ---- the deterministic workload -------------------------------------------------------------------------------

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % n as u64).unwrap_or(0)
        }
    }

    fn id_of(tag: u8, a: usize, b: usize) -> Id {
        let mut bytes = [0u8; 16];
        bytes[0] = tag;
        bytes[1] = a as u8 + 1;
        bytes[2] = b as u8 + 1;
        Id::from_bytes(bytes).expect("a nonzero id")
    }

    fn batch_id(no: u64) -> Id {
        let mut bytes = [0u8; 16];
        bytes[8..].copy_from_slice(&(no + 1).to_be_bytes());
        Id::from_bytes(bytes).expect("a nonzero id")
    }

    struct Project {
        id: Id,
        /// Metric series keys per route slot.
        series: Vec<Vec<Vec<u8>>>,
        /// Log stream keys per route slot.
        streams: Vec<Vec<Vec<u8>>>,
    }

    struct Org {
        id: Id,
        source: Id,
        producer: Id,
        scope: Scope,
        projects: Vec<Project>,
    }

    struct Model {
        base_ns: u64,
        orgs: Vec<Org>,
    }

    impl Model {
        fn new(base_ns: u64) -> Model {
            let mut orgs = Vec::new();
            for o in 0..ORGS {
                let org = id_of(0xA0, o, 0);
                let source = id_of(0xC0, o, 0);
                let producer = id_of(0xD0, o, 0);
                let mut projects = Vec::new();
                for p in 0..PROJECTS_PER_ORG {
                    let project = id_of(0xB0, o, p);
                    let mut series = vec![Vec::new(); SLOTS];
                    for n in 0..SERIES_PER_PROJECT {
                        let key = format!("m{o}.{p}.s{n}").into_bytes();
                        let slot = RouteSlot::owner(&org, &project, Signal::Metric, &key);
                        series[usize::from(slot.get())].push(key);
                    }
                    let mut streams = vec![Vec::new(); SLOTS];
                    let mut i = 0u64;
                    while streams.iter().any(|s| s.len() < STREAMS_PER_SLOT) {
                        let key = format!("l{o}.{p}.s{i}").into_bytes();
                        i += 1;
                        let slot =
                            usize::from(RouteSlot::owner(&org, &project, Signal::Log, &key).get());
                        if streams[slot].len() < STREAMS_PER_SLOT {
                            streams[slot].push(key);
                        }
                    }
                    projects.push(Project {
                        id: project,
                        series,
                        streams,
                    });
                }
                let mut grants = Vec::new();
                for project in &projects {
                    grants.push((project.id, Permission::TelemetryIngest));
                    grants.push((project.id, Permission::TelemetryRead));
                }
                let scope = issue_scope(org, source, PolicyEpoch::new(5), &grants, &[]);
                orgs.push(Org {
                    id: org,
                    source,
                    producer,
                    scope,
                    projects,
                });
            }
            Model { base_ns, orgs }
        }

        /// The batch number `no`: its org index, project index and the batch itself.
        fn make(&self, no: u64) -> (usize, usize, NormalizedBatch) {
            let mut rng = Rng(SEED ^ no.wrapping_mul(0xD1B5_4A32_D192_ED03));
            let pick = rng.below(ORGS * PROJECTS_PER_ORG);
            let (o, p) = (pick / PROJECTS_PER_ORG, pick % PROJECTS_PER_ORG);
            let org = &self.orgs[o];
            let project = &org.projects[p];
            let mut s = rng.below(SLOTS);
            while project.series[s].is_empty() || project.streams[s].is_empty() {
                s = (s + 1) % SLOTS;
            }
            let slot = RouteSlot::new(s as u16).expect("a slot below 64");
            let cycle = no >> 24;
            let seq = no & 0x00FF_FFFF;
            let at = self.base_ns + cycle * CYCLE_SPAN_NS + seq * SEQ_STEP_NS;
            let admitted = self.base_ns;
            let mut records = Vec::with_capacity(METRICS + LOGS);
            for i in 0..METRICS {
                let keys = &project.series[s];
                records.push(Record {
                    kind: Signal::Metric,
                    owner_key: keys[rng.below(keys.len())].clone(),
                    time_ns: (at + i as u64) as i64,
                    admitted_ns: admitted,
                    retain_until_ns: admitted + 30 * DAY_NS,
                    payload: Payload::Sample(Value::Count(no * 64 + i as u64)),
                });
            }
            for i in 0..LOGS {
                let keys = &project.streams[s];
                let len = 80 + rng.below(320);
                let mut body = format!("{no:016x}{i:02x}").into_bytes();
                while body.len() < len {
                    body.push(b'a' + (body.len() % 26) as u8);
                }
                records.push(Record {
                    kind: Signal::Log,
                    owner_key: keys[i % keys.len()].clone(),
                    time_ns: (at + METRICS as u64 + i as u64) as i64,
                    admitted_ns: admitted,
                    retain_until_ns: admitted + 7 * DAY_NS,
                    payload: Payload::Body(body),
                });
            }
            let text = format!("{{\"batch\":{no}}}");
            let consumption = QuotaConsumption::for_records(
                Id::from_bytes([0x42; 16]).expect("nonzero reservation id"),
                &records,
            );
            let batch = NormalizedBatch {
                org: org.id,
                project: project.id,
                source: org.source,
                producer: org.producer,
                slot,
                batch: batch_id(no),
                hash: hash_canonical(text.as_bytes()).expect("a strict document"),
                policy_epoch: 5,
                policy_hash: [0x77; 32],
                source_class: 2,
                consumption,
                admitted_ns: admitted,
                dedup_until_ns: admitted + 7 * DAY_NS,
                records,
            };
            (o, p, batch)
        }
    }

    // ---- the ACK record: one line per receipt -----------------------------------------------------------------------

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    fn unhex(text: &str) -> Option<Vec<u8>> {
        if !text.len().is_multiple_of(2) {
            return None;
        }
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok())
            .collect()
    }

    /// `A <no> <group hex> <index> <retain> <d0,...,d9> <dedup>`
    fn ack_line(no: u64, receipt: &Receipt) -> String {
        let deadlines: Vec<String> = receipt
            .signal_deadlines
            .iter()
            .map(ToString::to_string)
            .collect();
        format!(
            "A {no} {} {} {} {} {}\n",
            hex(receipt.cursor.group.as_bytes()),
            receipt.cursor.index,
            receipt.retain_until_ns,
            deadlines.join(","),
            receipt.dedup_until_ns
        )
    }

    struct Ack {
        no: u64,
        receipt: Receipt,
    }

    fn parse_ack(line: &str) -> Option<Ack> {
        let mut parts = line.split(' ');
        if parts.next()? != "A" {
            return None;
        }
        let no: u64 = parts.next()?.parse().ok()?;
        let group = Id::from_bytes(unhex(parts.next()?)?.try_into().ok()?).ok()?;
        let index: u64 = parts.next()?.parse().ok()?;
        let retain: u64 = parts.next()?.parse().ok()?;
        let mut deadlines = [0u64; SIGNALS];
        let list: Vec<&str> = parts.next()?.split(',').collect();
        if list.len() != SIGNALS {
            return None;
        }
        for (slot, text) in deadlines.iter_mut().zip(list) {
            *slot = text.parse().ok()?;
        }
        let dedup: u64 = parts.next()?.trim_end().parse().ok()?;
        // the hash and the version are those of the generated batch and of this build
        Some(Ack {
            no,
            receipt: Receipt {
                version: sp_model::RECEIPT_VERSION,
                batch_id: batch_id(no),
                hash: BatchHash::from_stored([0; 32]),
                cursor: Cursor { group, index },
                retain_until_ns: retain,
                signal_deadlines: deadlines,
                dedup_until_ns: dedup,
            },
        })
    }

    // ---- the recorder connection -----------------------------------------------------------------------------------

    struct Sink {
        stream: Mutex<TcpStream>,
        failed: AtomicBool,
        sent: AtomicU64,
    }

    impl Sink {
        fn connect(addr: &str, run: &str, cycle: u64) -> Sink {
            let mut stream = TcpStream::connect(addr)
                .unwrap_or_else(|e| die(&format!("cannot reach the recorder {addr}: {e}")));
            stream.set_nodelay(true).ok();
            stream
                .write_all(format!("HELLO {TOKEN} {run} {cycle}\n").as_bytes())
                .unwrap_or_else(|e| die(&format!("recorder handshake: {e}")));
            Sink {
                stream: Mutex::new(stream),
                failed: AtomicBool::new(false),
                sent: AtomicU64::new(0),
            }
        }

        fn send(&self, line: &str) {
            let mut stream = lock(&self.stream);
            if stream.write_all(line.as_bytes()).is_err() {
                self.failed.store(true, Ordering::SeqCst);
            } else {
                self.sent.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    fn fetch_acks(addr: &str, run: &str) -> Vec<Ack> {
        let mut stream = TcpStream::connect(addr)
            .unwrap_or_else(|e| die(&format!("cannot reach the recorder {addr}: {e}")));
        stream
            .write_all(format!("GET {TOKEN} {run}\n").as_bytes())
            .unwrap_or_else(|e| die(&format!("recorder request: {e}")));
        let mut text = String::new();
        BufReader::new(stream)
            .read_to_string(&mut text)
            .unwrap_or_else(|e| die(&format!("recorder reply: {e}")));
        let mut acks = Vec::new();
        for line in text.lines() {
            // a final line the recorder did not finish is not an ACK it recorded
            if let Some(ack) = parse_ack(&format!("{line}\n"))
                && line.split(' ').count() == 7
            {
                acks.push(ack);
            }
        }
        acks
    }

    // ---- engine ---------------------------------------------------------------------------------------------------

    fn limits(args: &Args) -> Limits {
        Limits {
            cut_commands: num(args, "cut-commands", Limits::default().cut_commands),
            ..Limits::default()
        }
    }

    fn config<X>(
        root: &Path,
        make_disk: impl Fn(&Path) -> X + Send + 'static,
        args: &Args,
        incarnation: u64,
        reads: ReadLimits,
    ) -> EngineConfig<X>
    where
        X: DurableDisk + Send + 'static,
        X::File: Send + Sync + 'static,
    {
        let root = root.to_path_buf();
        EngineConfig {
            dir: "data".to_owned(),
            disks: Box::new(move |_| make_disk(&root)),
            clock: Arc::new(SystemClock),
            slots: (0..SLOTS as u16)
                .map(|s| RouteSlot::new(s).expect("a slot below 64"))
                .collect(),
            limits: limits(args),
            incarnation,
            crash: SharedCrash::none(),
            reads,
            erase_guard: Arc::new(sp_storage::erase_guard::NoGuard),
            on_reply: None,
        }
    }

    fn linux_disk(root: &Path) -> LinuxDisk {
        LinuxDisk::new(root).unwrap_or_else(|e| die(&format!("disk at {}: {e}", root.display())))
    }

    fn wide_reads() -> ReadLimits {
        ReadLimits {
            pin_max_age: Duration::from_secs(3600),
            pin_max_bytes: 1 << 40,
            ..ReadLimits::default()
        }
    }

    fn state_path(dir: &Path) -> PathBuf {
        dir.join("drill.state")
    }

    fn read_base(dir: &Path) -> u64 {
        std::fs::read_to_string(state_path(dir))
            .unwrap_or_else(|e| die(&format!("no drill.state in {}: {e}", dir.display())))
            .trim()
            .parse()
            .unwrap_or_else(|_| die("drill.state is not a number"))
    }

    fn init(args: &Args) {
        let dir = PathBuf::from(get(args, "dir"));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| die(&format!("create dir: {e}")));
        if state_path(&dir).exists() {
            die("the store exists already");
        }
        let started = Instant::now();
        let engine = Engine::open(config(&dir, linux_disk, args, 1, ReadLimits::default()))
            .unwrap_or_else(|e| die(&format!("open: {e}")));
        engine
            .close()
            .unwrap_or_else(|e| die(&format!("close: {e}")));
        let base = now_ns();
        std::fs::write(state_path(&dir), format!("{base}\n"))
            .unwrap_or_else(|e| die(&format!("state: {e}")));
        // the state file and the directory entry are durable before the first batch is sent
        std::fs::File::open(state_path(&dir))
            .and_then(|f| f.sync_all())
            .and_then(|()| std::fs::File::open(&dir).and_then(|d| d.sync_all()))
            .unwrap_or_else(|e| die(&format!("sync: {e}")));
        println!(
            "INIT dir={} base_ns={base} create_ms={}",
            dir.display(),
            started.elapsed().as_millis()
        );
    }

    // ---- the open-loop load -------------------------------------------------------------------------------------------

    #[derive(Default)]
    struct Counters {
        sent: AtomicU64,
        acked: AtomicU64,
        refused: AtomicU64,
        shed: AtomicU64,
        in_flight: AtomicUsize,
    }

    struct LoadOut {
        /// `(seconds since the start of the load, append-to-ACK latency)` of every ACK.
        lat: Vec<(f64, Duration)>,
        late: Vec<Duration>,
        elapsed: Duration,
    }

    const MAX_IN_FLIGHT: usize = 2048;

    /// What a load sends: batches `cycle<<24 | 0, 1, 2, ...` at `rate` per second (open loop: a slow ACK does not slow
    /// the offered load) for `secs` seconds (`0`: until the process dies); `keep` keeps every latency.
    struct Plan {
        cycle: u64,
        rate: u64,
        secs: u64,
        keep: bool,
    }

    /// Runs `plan`. Each ACKed receipt goes to `sink`.
    fn run_load<X>(
        engine: &Arc<Engine<X>>,
        model: &Arc<Model>,
        plan: &Plan,
        sink: Option<&Arc<Sink>>,
        counters: &Arc<Counters>,
    ) -> LoadOut
    where
        X: DurableDisk + Send + 'static,
        X::File: Send + Sync + 'static,
    {
        let Plan {
            cycle,
            rate,
            secs,
            keep,
        } = *plan;
        let lat = Arc::new(Mutex::new(Vec::new()));
        let late = Arc::new(Mutex::new(Vec::new()));
        let tick = Duration::from_nanos(1_000_000_000 / rate.max(1));
        let start = Instant::now();
        let mut report = start;
        let mut n = 0u64;
        loop {
            let due = start + tick * u32::try_from(n).unwrap_or(u32::MAX);
            if secs != 0 && due.duration_since(start) >= Duration::from_secs(secs) {
                break;
            }
            if let Some(wait) = due.checked_duration_since(Instant::now()) {
                thread::sleep(wait);
            }
            if let Some(sink) = sink
                && sink.failed.load(Ordering::SeqCst)
            {
                eprintln!("drill: the recorder connection failed; stopping");
                std::process::exit(3);
            }
            if report.elapsed() >= Duration::from_secs(1) {
                report = Instant::now();
                println!(
                    "T secs={:.0} sent={} acked={} refused={} shed={}",
                    start.elapsed().as_secs_f64(),
                    counters.sent.load(Ordering::SeqCst),
                    counters.acked.load(Ordering::SeqCst),
                    counters.refused.load(Ordering::SeqCst),
                    counters.shed.load(Ordering::SeqCst)
                );
            }
            let no = (cycle << 24) | n;
            n += 1;
            if counters.in_flight.load(Ordering::SeqCst) >= MAX_IN_FLIGHT {
                counters.shed.fetch_add(1, Ordering::SeqCst);
                continue;
            }
            counters.in_flight.fetch_add(1, Ordering::SeqCst);
            counters.sent.fetch_add(1, Ordering::SeqCst);
            let (engine, model, counters, sink) = (
                engine.clone(),
                model.clone(),
                counters.clone(),
                sink.cloned(),
            );
            let (lat, late) = (lat.clone(), late.clone());
            thread::spawn(move || {
                let began = Instant::now();
                let lateness = began.saturating_duration_since(due);
                let (o, _, batch) = model.make(no);
                let scope = model.orgs[o].scope.clone();
                let at = Instant::now();
                let outcome = engine.append(&Ctx::background(), &scope, &batch);
                let took = at.elapsed();
                match outcome {
                    Outcome::Applied(receipt) => {
                        if let Some(sink) = &sink {
                            sink.send(&ack_line(no, &receipt));
                        }
                        counters.acked.fetch_add(1, Ordering::SeqCst);
                        if keep {
                            lock(&lat).push((start.elapsed().as_secs_f64(), took));
                            lock(&late).push(lateness);
                        }
                    }
                    other => {
                        if counters.refused.fetch_add(1, Ordering::SeqCst) < 5 {
                            eprintln!("drill: batch {no} was not applied: {other:?}");
                        }
                    }
                }
                counters.in_flight.fetch_sub(1, Ordering::SeqCst);
            });
        }
        // let the batches in flight finish
        let deadline = Instant::now() + Duration::from_secs(120);
        while counters.in_flight.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let elapsed = start.elapsed();
        let lat = std::mem::take(&mut *lock(&lat));
        let late = std::mem::take(&mut *lock(&late));
        LoadOut { lat, late, elapsed }
    }

    fn load(args: &Args) {
        let dir = PathBuf::from(get(args, "dir"));
        let cycle: u64 = num(args, "cycle", 0);
        let model = Arc::new(Model::new(read_base(&dir)));
        let began = Instant::now();
        let engine = Engine::open(config(
            &dir,
            linux_disk,
            args,
            cycle * 2 + 1,
            ReadLimits::default(),
        ))
        .unwrap_or_else(|e| die(&format!("open: {e}")));
        let open_ms = began.elapsed().as_millis();
        let sink = Arc::new(Sink::connect(
            get(args, "recorder"),
            get(args, "run"),
            cycle,
        ));
        println!("READY cycle={cycle} open_ms={open_ms}");
        let counters = Arc::new(Counters::default());
        let plan = Plan {
            cycle,
            rate: num(args, "rate", 50),
            secs: num(args, "secs", 0),
            keep: false,
        };
        let out = run_load(&engine, &model, &plan, Some(&sink), &counters);
        println!(
            "DONE cycle={cycle} secs={:.1} acked={} refused={} shed={}",
            out.elapsed.as_secs_f64(),
            counters.acked.load(Ordering::SeqCst),
            counters.refused.load(Ordering::SeqCst),
            counters.shed.load(Ordering::SeqCst)
        );
        engine
            .close()
            .unwrap_or_else(|e| die(&format!("close: {e}")));
    }

    // ---- verify ---------------------------------------------------------------------------------------------------

    /// Every file named `frontier` below `dir`.
    fn frontier_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                frontier_files(&path, out);
            } else if path.file_name().is_some_and(|n| n == "frontier") {
                out.push(path);
            }
        }
    }

    /// Reads the header and both slots of every frontier file raw and decodes each by itself. Returns `(files, failed
    /// headers, failed slots)`; a failed slot is a failed cycle, never a rollback to the other slot.
    fn check_frontiers(dir: &Path) -> (usize, usize, usize, Vec<String>) {
        let mut files = Vec::new();
        frontier_files(&dir.join("data"), &mut files);
        files.sort();
        let (mut bad_headers, mut bad_slots) = (0, 0);
        let mut notes = Vec::new();
        for path in &files {
            let file = std::fs::File::open(path)
                .unwrap_or_else(|e| die(&format!("open {}: {e}", path.display())));
            let mut region = vec![0u8; REGION as usize];
            if file.read_exact_at(&mut region, 0).is_err()
                || decode_frontier_header(&region).is_err()
            {
                bad_headers += 1;
                notes.push(format!("{}: header", path.display()));
            }
            for n in 0..2u8 {
                let ok = file.read_exact_at(&mut region, slot_offset(n)).is_ok()
                    && decode_slot(&region, n).is_ok();
                if !ok {
                    bad_slots += 1;
                    notes.push(format!("{}: slot {n}", path.display()));
                }
            }
        }
        (files.len(), bad_headers, bad_slots, notes)
    }

    fn fnv(bytes: &[u8]) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in bytes {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    type RowKey = ([u8; 16], u64, u16);

    /// Every row of a signal of an org's projects: `(group, index, ordinal) -> (time, value or body hash)`.
    fn scan_org<X>(
        engine: &Engine<X>,
        org: &Org,
        signal: Signal,
        rows: &mut HashMap<RowKey, (i64, u64)>,
    ) -> Result<(), String>
    where
        X: DurableDisk + Send + 'static,
        X::File: Send + Sync + 'static,
    {
        let request = ScanRequest {
            projects: org.projects.iter().map(|p| p.id).collect(),
            signal,
            start_ns: i64::MIN,
            end_ns: i64::MAX,
            selectors: Vec::new(),
            fence: ReadFence::default(),
        };
        let ctx = Ctx::background();
        let mut scan = engine
            .scan(&ctx, &org.scope, request)
            .map_err(|e| format!("scan start: {e}"))?;
        while let Some(page) = scan
            .next_page(&ctx)
            .map_err(|e| format!("scan page: {e}"))?
        {
            if page.loss().expired_rows != 0 {
                return Err(format!("{} rows expired", page.loss().expired_rows));
            }
            for (i, (id, time)) in page.row_ids().iter().zip(page.times()).enumerate() {
                let value = match page.values() {
                    ColumnValues::Samples(values) => match &values[i] {
                        Value::Count(n) => *n,
                        Value::Float { bits } => *bits,
                        Value::Histogram(h) => h.sum_bits,
                    },
                    ColumnValues::Bodies(bodies) => fnv(bodies.get(i).unwrap_or_default()),
                };
                rows.insert(
                    (*id.cursor.group.as_bytes(), id.cursor.index, id.ordinal),
                    (*time, value),
                );
            }
        }
        Ok(())
    }

    fn verify(args: &Args) {
        let dir = PathBuf::from(get(args, "dir"));
        let cycle: u64 = num(args, "cycle", 0);
        let model = Arc::new(Model::new(read_base(&dir)));
        let (files, bad_headers, bad_slots, notes) = check_frontiers(&dir);
        println!(
            "FRONTIER before_open files={files} failed_headers={bad_headers} failed_slots={bad_slots}"
        );
        for note in &notes {
            println!("FAIL frontier {note}");
        }
        let began = Instant::now();
        let engine = Engine::open(config(&dir, linux_disk, args, cycle * 2 + 2, wide_reads()))
            .unwrap_or_else(|e| {
                println!("FAIL open: {e}");
                println!("RESULT cycle={cycle} open=failed");
                std::process::exit(1);
            });
        let open_ms = began.elapsed().as_millis();
        let acks = fetch_acks(get(args, "recorder"), get(args, "run"));
        let mut per_cycle: HashMap<u64, usize> = HashMap::new();
        for ack in &acks {
            *per_cycle.entry(ack.no >> 24).or_default() += 1;
        }
        let mut cycles: Vec<_> = per_cycle.into_iter().collect();
        cycles.sort_unstable();
        println!("ACKS total={} per_cycle={cycles:?}", acks.len());

        // 1. by receipt
        let began = Instant::now();
        let bad_receipts = AtomicUsize::new(0);
        let missing = AtomicUsize::new(0);
        let notes = Mutex::new(Vec::<String>::new());
        let workers = 8;
        thread::scope(|scope| {
            for w in 0..workers {
                let (engine, model, acks) = (&engine, &model, &acks);
                let (bad_receipts, missing, notes) = (&bad_receipts, &missing, &notes);
                scope.spawn(move || {
                    for ack in acks.iter().skip(w).step_by(workers) {
                        let (o, _, batch) = model.make(ack.no);
                        let org = &model.orgs[o];
                        let request = ReceiptRequest {
                            project: batch.project,
                            source: batch.source,
                            producer: batch.producer,
                            slot: batch.slot,
                            batch: batch.batch,
                            original_hash: batch.hash,
                        };
                        let mut expected = ack.receipt;
                        expected.hash = batch.hash;
                        match engine.lookup_receipt(&Ctx::background(), &org.scope, &request) {
                            Ok(found) if found == expected => {}
                            Ok(found) => {
                                bad_receipts.fetch_add(1, Ordering::SeqCst);
                                let mut notes = lock(notes);
                                if notes.len() < 20 {
                                    notes.push(format!(
                                        "receipt of batch {} differs: acked {expected:?}, found {found:?}",
                                        ack.no
                                    ));
                                }
                            }
                            Err(fault) => {
                                missing.fetch_add(1, Ordering::SeqCst);
                                let mut notes = lock(notes);
                                if notes.len() < 20 {
                                    notes.push(format!(
                                        "receipt of batch {} not found: {fault}",
                                        ack.no
                                    ));
                                }
                            }
                        }
                    }
                });
            }
        });
        let receipt_ms = began.elapsed().as_millis();

        // 2. by scan: every record of every ACKed batch is a row with the generated time and value or body
        let began = Instant::now();
        let mut rows: HashMap<RowKey, (i64, u64)> = HashMap::new();
        let mut scan_errors = Vec::new();
        for org in &model.orgs {
            for signal in [Signal::Metric, Signal::Log] {
                if let Err(e) = scan_org(&engine, org, signal, &mut rows) {
                    scan_errors.push(format!("org scan {signal:?}: {e}"));
                }
            }
        }
        let scan_ms = began.elapsed().as_millis();
        let (mut missing_rows, mut wrong_rows, mut expected_rows) = (0usize, 0usize, 0usize);
        let mut row_notes = Vec::new();
        for ack in &acks {
            let (_, _, batch) = model.make(ack.no);
            for (ordinal, record) in batch.records.iter().enumerate() {
                expected_rows += 1;
                let key = (
                    *ack.receipt.cursor.group.as_bytes(),
                    ack.receipt.cursor.index,
                    ordinal as u16,
                );
                let want = match &record.payload {
                    Payload::Sample(Value::Count(n)) => *n,
                    Payload::Sample(Value::Float { bits }) => *bits,
                    Payload::Sample(Value::Histogram(h)) => h.sum_bits,
                    Payload::Body(body) => fnv(body),
                };
                match rows.get(&key) {
                    None => {
                        missing_rows += 1;
                        if row_notes.len() < 20 {
                            row_notes.push(format!(
                                "batch {} record {ordinal} is not in the scan",
                                ack.no
                            ));
                        }
                    }
                    Some((time, value)) if *time == record.time_ns && *value == want => {}
                    Some(_) => {
                        wrong_rows += 1;
                        if row_notes.len() < 20 {
                            row_notes.push(format!(
                                "batch {} record {ordinal} differs in the scan",
                                ack.no
                            ));
                        }
                    }
                }
            }
        }
        for note in lock(&notes).iter().chain(&row_notes).chain(&scan_errors) {
            println!("FAIL {note}");
        }
        let extra_rows = rows
            .len()
            .saturating_sub(expected_rows - missing_rows - wrong_rows);
        engine
            .close()
            .unwrap_or_else(|e| die(&format!("close: {e}")));
        let (files_after, headers_after, slots_after, notes_after) = check_frontiers(&dir);
        for note in &notes_after {
            println!("FAIL frontier after close {note}");
        }
        let failed = bad_headers
            + bad_slots
            + headers_after
            + slots_after
            + bad_receipts.load(Ordering::SeqCst)
            + missing.load(Ordering::SeqCst)
            + missing_rows
            + wrong_rows
            + scan_errors.len();
        println!(
            "RESULT cycle={cycle} acked={} receipts_missing={} receipts_different={} rows_expected={expected_rows} \
             rows_missing={missing_rows} rows_wrong={wrong_rows} rows_in_store={} rows_beyond_acks={extra_rows} \
             frontier_files={files} failed_slots={} failed_headers={} frontier_files_after={files_after} \
             failed_slots_after={slots_after} open_ms={open_ms} receipt_ms={receipt_ms} scan_ms={scan_ms} \
             verdict={}",
            acks.len(),
            missing.load(Ordering::SeqCst),
            bad_receipts.load(Ordering::SeqCst),
            rows.len(),
            bad_slots,
            bad_headers,
            if failed == 0 { "PASS" } else { "FAIL" }
        );
        std::process::exit(i32::from(failed != 0));
    }

    // ---- bench ----------------------------------------------------------------------------------------------------

    fn percentile(sorted: &[Duration], p: f64) -> Duration {
        if sorted.is_empty() {
            return Duration::ZERO;
        }
        let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
        sorted[at]
    }

    fn ms(d: Duration) -> String {
        format!("{:.2}", d.as_secs_f64() * 1000.0)
    }

    fn stats_line(label: &str, mut v: Vec<Duration>) -> String {
        v.sort_unstable();
        format!(
            "{label}: n={} p50={}ms p95={}ms p99={}ms max={}ms",
            v.len(),
            ms(percentile(&v, 0.50)),
            ms(percentile(&v, 0.95)),
            ms(percentile(&v, 0.99)),
            ms(v.last().copied().unwrap_or_default())
        )
    }

    /// The block device's `(write I/Os, flush I/Os)` counters.
    fn blockdev(name: &str) -> (u64, u64) {
        let text = std::fs::read_to_string(format!("/sys/block/{name}/stat")).unwrap_or_default();
        let fields: Vec<u64> = text
            .split_whitespace()
            .filter_map(|f| f.parse().ok())
            .collect();
        (
            fields.get(4).copied().unwrap_or(0),
            fields.get(15).copied().unwrap_or(0),
        )
    }

    fn status_kib(key: &str) -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|l| l.trim().trim_end_matches("kB").trim().parse().ok())
            .unwrap_or(0)
    }

    struct ScanSample {
        cold: bool,
        start: Duration,
        first_page: Duration,
        total: Duration,
        rows: usize,
    }

    /// Starts scans of a whole org (every row it holds) one after another until `stop`, and times each: the call, the
    /// first page (the first open of the files the rows are in) and the rest.
    fn scan_probe<X>(
        engine: &Engine<X>,
        model: &Model,
        stop: &AtomicBool,
        pause: Duration,
        seed: u64,
    ) -> Vec<ScanSample>
    where
        X: DurableDisk + Send + 'static,
        X::File: Send + Sync + 'static,
    {
        let mut rng = Rng(seed);
        let mut out = Vec::new();
        let mut n = 0usize;
        while !stop.load(Ordering::SeqCst) {
            let cold = n < ORGS * 2;
            let (o, signal) = if cold {
                (
                    n / 2,
                    if n.is_multiple_of(2) {
                        Signal::Metric
                    } else {
                        Signal::Log
                    },
                )
            } else {
                (
                    rng.below(ORGS),
                    if rng.below(2) == 0 {
                        Signal::Metric
                    } else {
                        Signal::Log
                    },
                )
            };
            n += 1;
            let org = &model.orgs[o];
            let request = ScanRequest {
                projects: org.projects.iter().map(|p| p.id).collect(),
                signal,
                start_ns: i64::MIN,
                end_ns: i64::MAX,
                selectors: Vec::new(),
                fence: ReadFence::default(),
            };
            let ctx = Ctx::background();
            let began = Instant::now();
            let Ok(mut scan) = engine.scan(&ctx, &org.scope, request) else {
                eprintln!("drill: a scan was refused");
                thread::sleep(pause);
                continue;
            };
            let start = began.elapsed();
            let (mut first_page, mut rows) = (Duration::ZERO, 0usize);
            let mut first = true;
            loop {
                match scan.next_page(&ctx) {
                    Ok(Some(page)) => {
                        if first {
                            first_page = began.elapsed();
                            first = false;
                        }
                        rows += page.len();
                    }
                    Ok(None) => break,
                    Err(fault) => {
                        eprintln!("drill: a scan failed: {fault}");
                        break;
                    }
                }
            }
            out.push(ScanSample {
                cold,
                start,
                first_page,
                total: began.elapsed(),
                rows,
            });
            thread::sleep(pause);
        }
        out
    }

    fn bench(args: &Args) {
        let dir = PathBuf::from(get(args, "dir"));
        if !args.contains_key("reuse") {
            let _ = std::fs::remove_dir_all(&dir);
            init(args);
        }
        let probe = args.contains_key("probe");
        if probe {
            let state = ProbeState::new();
            let disk_state = state.clone();
            let engine = Engine::open(config(
                &dir,
                move |root| Probe::new(linux_disk(root), disk_state.clone()),
                args,
                1,
                ReadLimits::default(),
            ))
            .unwrap_or_else(|e| die(&format!("open: {e}")));
            bench_run(args, &dir, &engine, Some(&state));
            engine
                .close()
                .unwrap_or_else(|e| die(&format!("close: {e}")));
        } else {
            let engine = Engine::open(config(&dir, linux_disk, args, 1, ReadLimits::default()))
                .unwrap_or_else(|e| die(&format!("open: {e}")));
            bench_run(args, &dir, &engine, None);
            engine
                .close()
                .unwrap_or_else(|e| die(&format!("close: {e}")));
        }
    }

    fn bench_run<X>(
        args: &Args,
        dir: &Path,
        engine: &Arc<Engine<X>>,
        state: Option<&Arc<ProbeState>>,
    ) where
        X: DurableDisk + Send + 'static,
        X::File: Send + Sync + 'static,
    {
        let model = Arc::new(Model::new(read_base(dir)));
        let label = args.get("label").cloned().unwrap_or_default();
        let secs: u64 = num(args, "secs", 180);
        let rate: u64 = num(args, "rate", 50);
        let warm: f64 = num(args, "warm-secs", 10.0);
        let cycle: u64 = num(args, "cycle", 0);
        let scan_threads: usize = num(args, "scan-threads", 0);
        let scan_start: u64 = num(args, "scan-start-secs", 20);
        let device = args
            .get("blockdev")
            .cloned()
            .unwrap_or_else(|| "sda".to_owned());
        if let Some(state) = state {
            state.reset();
        }
        let before = blockdev(&device);
        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(Counters::default());
        let mut probes = Vec::new();
        for t in 0..scan_threads {
            let (engine, model, stop) = (engine.clone(), model.clone(), stop.clone());
            probes.push(thread::spawn(move || {
                thread::sleep(Duration::from_secs(scan_start));
                scan_probe(
                    &engine,
                    &model,
                    &stop,
                    Duration::from_millis(200),
                    77 + t as u64,
                )
            }));
        }
        let out = if rate == 0 {
            thread::sleep(Duration::from_secs(secs));
            LoadOut {
                lat: Vec::new(),
                late: Vec::new(),
                elapsed: Duration::from_secs(secs),
            }
        } else {
            let plan = Plan {
                cycle,
                rate,
                secs,
                keep: true,
            };
            run_load(engine, &model, &plan, None, &counters)
        };
        stop.store(true, Ordering::SeqCst);
        let after = blockdev(&device);
        let acked = counters.acked.load(Ordering::SeqCst);
        let steady: Vec<Duration> = out
            .lat
            .iter()
            .filter(|(at, _)| *at >= warm)
            .map(|(_, d)| *d)
            .collect();
        println!(
            "BENCH label={label} secs={:.1} rate_batches={rate} records_per_s={:.0} acked={acked} refused={} shed={}",
            out.elapsed.as_secs_f64(),
            acked as f64 * (METRICS + LOGS) as f64 / out.elapsed.as_secs_f64(),
            counters.refused.load(Ordering::SeqCst),
            counters.shed.load(Ordering::SeqCst)
        );
        if rate != 0 {
            println!(
                "{}",
                stats_line(
                    &format!("ACK latency (all, label={label})"),
                    out.lat.iter().map(|(_, d)| *d).collect()
                )
            );
            println!(
                "{}",
                stats_line(
                    &format!("ACK latency (after {warm}s warm-up, label={label})"),
                    steady
                )
            );
            println!("{}", stats_line("dispatch lateness", out.late));
            let (writes, flushes) = (after.0 - before.0, after.1 - before.1);
            println!(
                "BLOCKDEV {device}: write_ios={writes} flush_ios={flushes} flush_per_ack={:.3} write_ios_per_ack={:.3}",
                flushes as f64 / acked.max(1) as f64,
                writes as f64 / acked.max(1) as f64
            );
        }
        if let Some(state) = state {
            let all = state.syncs();
            let frontier = state.syncs_of("frontier");
            let meta = state.syncs_of("meta.redb");
            let acks = acked.max(1) as f64;
            println!(
                "SYNCS acked={acked} sync_data_total={all} frontier={frontier} meta={meta} other={} dir_syncs={} \
                 per_ack_total={:.3} per_ack_frontier={:.3} per_ack_meta={:.3} per_ack_other={:.3}",
                all - frontier - meta,
                state.dir_syncs(),
                all as f64 / acks,
                frontier as f64 / acks,
                meta as f64 / acks,
                (all - frontier - meta) as f64 / acks
            );
        }
        let mut samples = Vec::new();
        for probe in probes {
            samples.extend(probe.join().unwrap_or_default());
        }
        for (name, cold) in [
            ("cold (first scan of each org and signal)", true),
            ("warm", false),
        ] {
            let chosen: Vec<&ScanSample> = samples.iter().filter(|s| s.cold == cold).collect();
            if chosen.is_empty() {
                continue;
            }
            println!(
                "{}",
                stats_line(
                    &format!("SCAN {name} call"),
                    chosen.iter().map(|s| s.start).collect()
                )
            );
            println!(
                "{}",
                stats_line(
                    &format!("SCAN {name} first page"),
                    chosen.iter().map(|s| s.first_page).collect()
                )
            );
            println!(
                "{}",
                stats_line(
                    &format!("SCAN {name} complete"),
                    chosen.iter().map(|s| s.total).collect()
                )
            );
            println!(
                "SCAN {name}: scans={} rows_total={}",
                chosen.len(),
                chosen.iter().map(|s| s.rows).sum::<usize>()
            );
        }
        println!(
            "PROC vm_hwm_kib={} vm_rss_kib={} open_fds={}",
            status_kib("VmHWM:"),
            status_kib("VmRSS:"),
            std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
        );
    }
}
