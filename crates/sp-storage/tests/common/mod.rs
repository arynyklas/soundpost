//! Helpers shared by the WAL tests: a disk wrapper that counts, stops, fails and logs operations, seeded scenarios,
//! the inline runner, the checks of a recovery, a minimal JSON reader for the TLC schedules and their replay.
#![allow(dead_code)] // each test uses a different part

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use sp_durablefs::{CrashPoints, DurableDisk, NoCrash, Owner};
use sp_sim::{CrashPolicy, Disk, DiskConfig, DiskError, DiskResult, Event, Rng, SimDisk, World};
use sp_storage::wal::{
    Action, Actions, CertifiedFrame, CoreConfig, CreateParams, HardState, Input, IoResult, Kind,
    OpenError, Proven, Recovered, WalCore, WalDriver, WalEvent, WalPaths, create, open, read_frame,
};

pub const GROUP: u64 = 7;
pub const GENERATION: u64 = 3;

pub fn paths() -> WalPaths {
    WalPaths::new("w/wal-3")
}

// ---------------------------------------------------------------------------------------------------------------
// A disk that counts, stops, fails and logs the state-changing operations that pass through it.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Create,
    SetLen,
    Write,
    SyncData,
    SyncDir,
    Rename,
    Remove,
}

struct CtlState {
    counter: Cell<usize>,
    limit: Cell<usize>,
    fail: Cell<Option<usize>>,
    log: RefCell<Vec<String>>,
    unit: Cell<Option<Option<u32>>>,
    max_read: Cell<usize>,
}

/// The control of a [`Gate`], shared with the test that drives it.
///
/// Counts the state-changing operations (`create`, `set_len`, `write_all_at`, `sync_data`, `sync_dir`, `rename`,
/// `remove`). `begin(k)` restarts the count and refuses operation `k` and every later one with `DiskLost`, without
/// effect (the process died at that boundary); `begin_failing(k)` makes operation `k` alone fail without effect.
#[derive(Clone)]
pub struct Ctl(Rc<CtlState>);

impl Default for Ctl {
    fn default() -> Ctl {
        Ctl(Rc::new(CtlState {
            counter: Cell::new(0),
            limit: Cell::new(usize::MAX),
            fail: Cell::new(None),
            log: RefCell::new(Vec::new()),
            unit: Cell::new(None),
            max_read: Cell::new(0),
        }))
    }
}

impl Ctl {
    pub fn new() -> Ctl {
        Ctl::default()
    }

    pub fn begin(&self, limit: usize) {
        self.0.counter.set(0);
        self.0.limit.set(limit);
        self.0.fail.set(None);
        self.0.log.borrow_mut().clear();
    }

    pub fn begin_failing(&self, fail: usize) {
        self.0.counter.set(0);
        self.0.limit.set(usize::MAX);
        self.0.fail.set(Some(fail));
        self.0.log.borrow_mut().clear();
    }

    pub fn count(&self) -> usize {
        self.0.counter.get()
    }

    /// The operations that ran (or failed) since the last `begin`, one line each.
    pub fn log(&self) -> Vec<String> {
        self.0.log.borrow().clone()
    }

    /// Makes the disk report this logical block size instead of its own (`None` restores its own answer).
    pub fn report_unit(&self, unit: Option<u32>) {
        self.0.unit.set(unit.map(Some));
    }

    /// Makes the disk report that it cannot determine its logical block size.
    pub fn report_unknown(&self) {
        self.0.unit.set(Some(None));
    }

    /// The largest buffer a read asked for since the last call.
    pub fn take_max_read(&self) -> usize {
        self.0.max_read.replace(0)
    }

    fn gate(&self, op: Op, what: String) -> DiskResult<()> {
        let index = self.0.counter.get();
        self.0.counter.set(index + 1);
        if index >= self.0.limit.get() {
            return Err(DiskError::DiskLost);
        }
        if self.0.fail.get() == Some(index) {
            self.0.log.borrow_mut().push(format!("failed {what}"));
            return Err(match op {
                Op::SyncData | Op::SyncDir => DiskError::SyncFailed,
                Op::Write => DiskError::ShortWrite { written: 0 },
                Op::Create | Op::SetLen | Op::Rename | Op::Remove => DiskError::DiskLost,
            });
        }
        self.0.log.borrow_mut().push(what);
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct GateFile<F> {
    inner: F,
    id: usize,
}

pub struct Gate<D: Disk> {
    inner: D,
    ctl: Ctl,
    names: Vec<String>,
}

impl<D: Disk> Gate<D> {
    pub fn new(inner: D, ctl: &Ctl) -> Gate<D> {
        Gate {
            inner,
            ctl: ctl.clone(),
            names: Vec::new(),
        }
    }

    pub fn into_inner(self) -> D {
        self.inner
    }

    pub fn inner(&mut self) -> &mut D {
        &mut self.inner
    }

    fn register(&mut self, file: D::File, path: &Path) -> GateFile<D::File> {
        self.names.push(path.display().to_string());
        GateFile {
            inner: file,
            id: self.names.len() - 1,
        }
    }

    fn name(&self, file: GateFile<D::File>) -> &str {
        &self.names[file.id]
    }
}

impl<D: Disk> Disk for Gate<D> {
    type File = GateFile<D::File>;

    fn create(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.ctl
            .gate(Op::Create, format!("create {}", path.display()))?;
        let file = self.inner.create(path)?;
        Ok(self.register(file, path))
    }
    fn open(&mut self, path: &Path) -> DiskResult<Self::File> {
        let file = self.inner.open(path)?;
        Ok(self.register(file, path))
    }
    fn len(&self, file: Self::File) -> DiskResult<u64> {
        self.inner.len(file.inner)
    }
    fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()> {
        let what = format!("set_len {} {len}", self.name(file));
        self.ctl.gate(Op::SetLen, what)?;
        self.inner.set_len(file.inner, len)
    }
    fn read_exact_at(&mut self, file: Self::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        let seen = self.ctl.0.max_read.get().max(buf.len());
        self.ctl.0.max_read.set(seen);
        self.inner.read_exact_at(file.inner, offset, buf)
    }
    fn write_all_at(&mut self, file: Self::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        let what = format!("write {} @{offset}+{}", self.name(file), data.len());
        self.ctl.gate(Op::Write, what)?;
        self.inner.write_all_at(file.inner, offset, data)
    }
    fn sync_data(&mut self, file: Self::File) -> DiskResult<()> {
        let what = format!("sync_data {}", self.name(file));
        self.ctl.gate(Op::SyncData, what)?;
        self.inner.sync_data(file.inner)
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.ctl
            .gate(Op::SyncDir, format!("sync_dir {}", dir.display()))?;
        self.inner.sync_dir(dir)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.ctl.gate(
            Op::Rename,
            format!("rename {} {}", from.display(), to.display()),
        )?;
        self.inner.rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.ctl
            .gate(Op::Remove, format!("remove {}", path.display()))?;
        self.inner.remove(path)
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list(dir)
    }
    fn bytes_submitted(&self) -> u64 {
        self.inner.bytes_submitted()
    }
}

impl<D: DurableDisk> DurableDisk for Gate<D> {
    fn close(&mut self, file: Self::File) {
        self.inner.close(file.inner);
    }

    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.inner.lock_owner(path)
    }

    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list_other(dir)
    }

    fn domain_key(&self, dir: &Path) -> Option<String> {
        self.inner.domain_key(dir)
    }

    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        match self.ctl.0.unit.get() {
            Some(reported) => Ok(reported),
            None => self.inner.logical_block_size(dir),
        }
    }
}

/// A crash-point hook that records the names of the points hit, with the operation count at each.
pub struct Recorder {
    ctl: Ctl,
    hits: RefCell<Vec<(&'static str, usize)>>,
}

impl Recorder {
    pub fn new(ctl: &Ctl) -> Recorder {
        Recorder {
            ctl: ctl.clone(),
            hits: RefCell::new(Vec::new()),
        }
    }

    pub fn hits(&self) -> Vec<(&'static str, usize)> {
        self.hits.borrow().clone()
    }
}

impl CrashPoints for Recorder {
    fn hit(&self, point: &'static str) {
        self.hits.borrow_mut().push((point, self.ctl.count()));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Scenarios

/// `len` bytes from `rng`.
pub fn bytes(rng: &mut impl Rng, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    rng.fill_bytes(&mut out);
    out
}

/// One frame of the log a scenario writes, as the WAL must hold it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flat {
    pub kind: Kind,
    pub index: u64,
    pub term: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Scenario {
    pub sector: usize,
    pub tear: bool,
    pub segment_bytes: u64,
    pub base_index: u64,
    pub base_term: u64,
    pub seed_hs: HardState,
    pub batches: Vec<Vec<Input>>,
}

impl Scenario {
    pub fn config(&self) -> DiskConfig {
        DiskConfig {
            sector_size: self.sector,
            tear_within_sector: self.tear,
            ..DiskConfig::default()
        }
    }

    pub fn params(&self) -> CreateParams {
        CreateParams {
            group: GROUP,
            generation: GENERATION,
            base_index: self.base_index,
            base_term: self.base_term,
            hard_state: self.seed_hs,
        }
    }

    /// Every frame of the log in order.
    pub fn flat(&self) -> Vec<Flat> {
        let mut out = Vec::new();
        let (mut index, mut term) = (self.base_index, self.base_term);
        for input in self.batches.iter().flatten() {
            match input {
                Input::Entry {
                    index: i,
                    term: t,
                    payload,
                } => {
                    index = *i;
                    term = *t;
                    out.push(Flat {
                        kind: Kind::Entry,
                        index,
                        term,
                        payload: payload.clone(),
                    });
                }
                Input::HardState(hs) => out.push(Flat {
                    kind: Kind::HardState,
                    index,
                    term,
                    payload: hs.encode().to_vec(),
                }),
            }
        }
        out
    }

    /// `cum()[j]` is the number of frames of the first `j` batches.
    pub fn cum(&self) -> Vec<u64> {
        let mut out = vec![0u64];
        for batch in &self.batches {
            let last = *out.last().expect("never empty");
            out.push(last + batch.len() as u64);
        }
        out
    }

    /// The hard state after the first `j` batches.
    pub fn hard_state_after(&self, j: usize) -> HardState {
        let mut hs = self.seed_hs;
        for input in self.batches.iter().take(j).flatten() {
            if let Input::HardState(h) = input {
                hs = *h;
            }
        }
        hs
    }

    /// The last entry (index, term) after the first `j` batches.
    pub fn last_after(&self, j: usize) -> (u64, u64) {
        let mut last = (self.base_index, self.base_term);
        for input in self.batches.iter().take(j).flatten() {
            if let Input::Entry { index, term, .. } = input {
                last = (*index, *term);
            }
        }
        last
    }
}

/// A seeded scenario: sector size, segment size, a base, and a few batches of entries and hard states whose frames
/// span zero to a sector and a half.
pub fn scenario(rng: &mut impl Rng, sector: usize, tear: bool) -> Scenario {
    let segment_bytes = sector as u64 * rng.between(1, 4);
    let base_index = rng.below(20);
    let base_term = if base_index == 0 { 0 } else { 1 + rng.below(3) };
    let seed_hs = HardState {
        term: base_term,
        vote: rng.below(4),
        commit: base_index,
    };
    let (mut index, mut term) = (base_index, base_term.max(1));
    let mut batches = Vec::new();
    for _ in 0..rng.between(3, 6) {
        let mut inputs = Vec::new();
        for _ in 0..rng.between(1, 3) {
            if rng.below(4) == 0 {
                inputs.push(Input::HardState(HardState {
                    term,
                    vote: rng.below(5),
                    commit: index,
                }));
            } else {
                index += 1;
                if rng.below(5) == 0 {
                    term += 1;
                }
                let len = rng.between(0, (sector * 3 / 2) as u64) as usize;
                inputs.push(Input::Entry {
                    index,
                    term,
                    payload: bytes(rng, len),
                });
            }
        }
        batches.push(inputs);
    }
    Scenario {
        sector,
        tear,
        segment_bytes,
        base_index,
        base_term,
        seed_hs,
        batches,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Running a core on a disk

pub struct Outcome {
    pub certified_batches: usize,
    pub certified: Vec<CertifiedFrame>,
    pub latched: bool,
}

/// Appends batches `first..` of the scenario one at a time, each driven to its certification, until all are
/// certified or the core latches.
pub fn run_batches<D: DurableDisk>(
    disk: &mut D,
    sc: &Scenario,
    proven: &Proven,
    incarnation: u64,
    first: usize,
) -> Outcome {
    let mut core = WalCore::new(
        CoreConfig {
            incarnation,
            segment_bytes: sc.segment_bytes,
        },
        proven,
    );
    let mut driver = WalDriver::new(paths(), NoCrash);
    let mut out = Outcome {
        certified_batches: 0,
        certified: Vec::new(),
        latched: false,
    };
    for batch in sc.batches.iter().skip(first) {
        match core.append(batch.clone()) {
            Ok((_, actions)) => {
                for event in driver.drain(disk, &mut core, actions) {
                    match event {
                        WalEvent::Certified { frames, .. } => {
                            out.certified.extend(frames);
                            out.certified_batches += 1;
                        }
                        WalEvent::Latched(_) => out.latched = true,
                        WalEvent::Refused => panic!("a batch was refused"),
                    }
                }
            }
            Err(_) => out.latched = true,
        }
        if out.latched {
            break;
        }
    }
    driver.close(disk);
    out
}

/// Executes the actions the core hands out, one at a time and in order, until `stop` accepts the next one (which is
/// returned unexecuted) or nothing is left.
pub fn drive_until<D: DurableDisk, C: CrashPoints>(
    driver: &mut WalDriver<D, C>,
    disk: &mut D,
    core: &mut WalCore,
    first: Actions,
    stop: &dyn Fn(&Action) -> bool,
) -> (Vec<WalEvent>, Option<Action>) {
    let mut events = first.events;
    let mut pending: VecDeque<Action> = first.actions.into();
    while let Some(action) = pending.pop_front() {
        if stop(&action) {
            return (events, Some(action));
        }
        let completion = driver.execute(disk, &action);
        let next = core.on_completion(completion);
        events.extend(next.events);
        pending.extend(next.actions);
    }
    (events, None)
}

pub fn file_len<D: DurableDisk>(disk: &mut D, path: &Path) -> Option<u64> {
    match disk.open(path) {
        Ok(file) => {
            let len = disk.len(file).expect("len");
            disk.close(file);
            Some(len)
        }
        Err(DiskError::NotFound) => None,
        Err(e) => panic!("open {}: {e}", path.display()),
    }
}

pub fn read_whole<D: DurableDisk>(disk: &mut D, path: &Path) -> Option<Vec<u8>> {
    let len = file_len(disk, path)?;
    let file = disk.open(path).expect("open");
    let mut buf = vec![0u8; len as usize];
    disk.read_exact_at(file, 0, &mut buf).expect("read");
    disk.close(file);
    Some(buf)
}

/// Every file of the WAL directory `p` by name, as bytes.
pub fn snapshot_at<D: DurableDisk>(disk: &mut D, p: &WalPaths) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for name in disk.list(p.dir()).expect("list") {
        let bytes = read_whole(disk, &p.dir().join(&name)).expect("listed file exists");
        out.insert(name, bytes);
    }
    out
}

/// Every file of the standard WAL directory by name, as bytes.
pub fn snapshot<D: DurableDisk>(disk: &mut D) -> BTreeMap<String, Vec<u8>> {
    snapshot_at(disk, &paths())
}

/// Overwrites bytes of a file (without syncing).
pub fn poke<D: DurableDisk>(disk: &mut D, path: &Path, offset: u64, data: &[u8]) {
    let file = disk.open(path).expect("open");
    disk.write_all_at(file, offset, data).expect("write");
    disk.close(file);
}

/// Reads `len` bytes of a file.
pub fn peek<D: DurableDisk>(disk: &mut D, path: &Path, offset: u64, len: usize) -> Vec<u8> {
    let file = disk.open(path).expect("open");
    let mut buf = vec![0u8; len];
    disk.read_exact_at(file, offset, &mut buf).expect("read");
    disk.close(file);
    buf
}

/// Reads each frame by its locator and compares it with the frame the scenario put there.
pub fn verify_frames<D: DurableDisk>(
    disk: &mut D,
    unit: u32,
    flat: &[Flat],
    frames: &[CertifiedFrame],
) -> Result<(), String> {
    if frames.len() > flat.len() {
        return Err(format!(
            "{} certified frames, the scenario has {}",
            frames.len(),
            flat.len()
        ));
    }
    for (i, certified) in frames.iter().enumerate() {
        let want = &flat[i];
        let at = format!("frame {i} at {:?}", certified.locator);
        if certified.kind != want.kind
            || certified.locator.index != want.index
            || certified.locator.term != want.term
        {
            return Err(format!(
                "{at}: the locator names {certified:?}, expected {want:?}"
            ));
        }
        let got = read_frame(disk, &paths(), unit, &certified.locator)
            .map_err(|e| format!("{at}: read failed: {e}"))?;
        if got.kind != want.kind
            || got.index != want.index
            || got.term != want.term
            || got.payload != want.payload
        {
            return Err(format!("{at}: read back another frame ({:?})", got.kind));
        }
    }
    Ok(())
}

/// What a recovery must show after a crash of a run that certified `certified` (the first `certified_frames` frames
/// of batch `first_batch..`): returns the number of whole batches in the proven prefix.
pub fn check_recovered<D: DurableDisk>(
    disk: &mut D,
    sc: &Scenario,
    rec: &Recovered,
    lo: usize,
    hi: usize,
    certified: &[CertifiedFrame],
) -> Result<usize, String> {
    let cum = sc.cum();
    let frames = rec.proven.frames;
    let j = cum.iter().position(|c| *c == frames).ok_or_else(|| {
        format!("the proven prefix holds {frames} frames, not a whole number of batches ({cum:?})")
    })?;
    if j < lo || j > hi {
        return Err(format!(
            "the proven prefix holds {j} batches, expected {lo}..={hi} (certified {lo})"
        ));
    }
    let hs = sc.hard_state_after(j);
    if rec.proven.hard_state != hs {
        return Err(format!(
            "hard state {:?} recovered, expected {hs:?} (after {j} batches)",
            rec.proven.hard_state
        ));
    }
    let (index, term) = sc.last_after(j);
    if (rec.proven.last_index, rec.proven.last_term) != (index, term) {
        return Err(format!(
            "last entry ({}, {}) recovered, expected ({index}, {term})",
            rec.proven.last_index, rec.proven.last_term
        ));
    }
    verify_frames(disk, rec.proven.unit, &sc.flat(), certified)?;
    // The files hold the proven prefix and nothing else.
    let p = paths();
    let tail = file_len(disk, &p.segment(rec.proven.tail_segment));
    if tail != Some(rec.proven.tail_offset) {
        return Err(format!(
            "tail segment {} is {tail:?} bytes, the proven prefix ends at {}",
            rec.proven.tail_segment, rec.proven.tail_offset
        ));
    }
    for name in disk.list(p.dir()).map_err(|e| e.to_string())? {
        if let Some(n) = sp_storage::wal::parse_segment_name(&name)
            && n > rec.proven.tail_segment
        {
            return Err(format!("segment {n} survived beyond the proven prefix"));
        }
    }
    Ok(j)
}

/// Creates the WAL of the scenario on `disk`.
pub fn create_wal<D: DurableDisk>(disk: &mut D, sc: &Scenario) -> Result<Proven, String> {
    create(disk, &paths(), &sc.params()).map_err(|e| format!("create: {e}"))
}

pub fn open_wal<D: DurableDisk>(disk: &mut D) -> Result<Recovered, OpenError> {
    open(disk, &paths(), GROUP, GENERATION)
}

/// A fresh scratch directory for a process-kill test, on the file system that holds the Cargo target directory.
pub fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("wal-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the scratch directory");
    dir
}

/// One process-kill test at a time: they share the machine's disk and the process table.
pub fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------------------------------------------
// A minimal JSON reader: the schedules of `models/schedules` hold objects, arrays, strings, integers and booleans.

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(map) => map.get(key),
            _ => None,
        }
    }

    pub fn str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn int(&self) -> Option<i64> {
        match self {
            Json::Num(n) => Some(*n),
            _ => None,
        }
    }

    pub fn boolean(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn array(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }
}

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn ws(&mut self) {
        while self.at < self.text.len() && self.text[self.at].is_ascii_whitespace() {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Result<(), String> {
        self.ws();
        if self.text.get(self.at) == Some(&byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(format!("expected {:?} at byte {}", byte as char, self.at))
        }
    }

    fn word(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.text[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            Err(format!("bad literal at byte {}", self.at))
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.eat(b'"')?;
        let mut out = Vec::new();
        loop {
            let byte = *self.text.get(self.at).ok_or("unterminated string")?;
            self.at += 1;
            match byte {
                b'"' => return String::from_utf8(out).map_err(|e| e.to_string()),
                b'\\' => {
                    let escaped = *self.text.get(self.at).ok_or("unterminated escape")?;
                    self.at += 1;
                    out.push(match escaped {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        other => other,
                    });
                }
                other => out.push(other),
            }
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.ws();
        match self.text.get(self.at).copied() {
            Some(b'{') => {
                self.at += 1;
                let mut map = BTreeMap::new();
                self.ws();
                if self.text.get(self.at) == Some(&b'}') {
                    self.at += 1;
                    return Ok(Json::Obj(map));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.eat(b':')?;
                    map.insert(key, self.value()?);
                    self.ws();
                    match self.text.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b'}') => {
                            self.at += 1;
                            return Ok(Json::Obj(map));
                        }
                        _ => return Err(format!("bad object at byte {}", self.at)),
                    }
                }
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                self.ws();
                if self.text.get(self.at) == Some(&b']') {
                    self.at += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value()?);
                    self.ws();
                    match self.text.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err(format!("bad array at byte {}", self.at)),
                    }
                }
            }
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.word("true", Json::Bool(true)),
            Some(b'f') => self.word("false", Json::Bool(false)),
            Some(b'n') => self.word("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => {
                let start = self.at;
                self.at += 1;
                while self.text.get(self.at).is_some_and(u8::is_ascii_digit) {
                    self.at += 1;
                }
                std::str::from_utf8(&self.text[start..self.at])
                    .map_err(|e| e.to_string())?
                    .parse::<i64>()
                    .map(Json::Num)
                    .map_err(|e| e.to_string())
            }
            other => Err(format!("unexpected {other:?} at byte {}", self.at)),
        }
    }
}

pub fn parse_json(text: &str) -> Result<Json, String> {
    let mut reader = Reader {
        text: text.as_bytes(),
        at: 0,
    };
    let value = reader.value()?;
    reader.ws();
    if reader.at != text.len() {
        return Err(format!("trailing bytes at {}", reader.at));
    }
    Ok(value)
}

/// A schedule of `models/schedules`, read from the repository.
pub fn schedule(name: &str) -> Json {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../models/schedules")
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    parse_json(&text).unwrap_or_else(|e| panic!("{name}.json: {e}"))
}

// ---------------------------------------------------------------------------------------------------------------
// Replaying a TLC schedule against the real core, through the simulator's executor

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    Entry,
    HardState,
}

pub struct ReplayReport {
    /// Events whose operation the core had not issued, or that name a file this core does not have.
    pub skipped: Vec<String>,
    /// How many events of each kind were applied.
    pub applied: BTreeMap<String, usize>,
    /// How many `Certified` events the core emitted.
    pub certified: usize,
    /// The recovery after the last `reopen`.
    pub reopened: Option<Result<Recovered, OpenError>>,
    /// The sizes of the files of the WAL just before the `reopen` and just after it.
    pub before: BTreeMap<String, u64>,
    pub after: BTreeMap<String, u64>,
}

fn sizes(disk: &mut SimDisk, p: &WalPaths) -> BTreeMap<String, u64> {
    snapshot_at(disk, p)
        .into_iter()
        .map(|(name, bytes)| (name, bytes.len() as u64))
        .collect()
}

/// Replays `schedule` against a fresh WAL on the world's disk: `propose` appends a batch of one frame of the given
/// kind, the completion events (`wal_write`, `wal_sync`, `segment_*`, `frontier_*`) execute the action the core has
/// issued and deliver its completion through the executor, `crash` applies the simulated power loss, `damage` flips
/// a bit of the named frame (the n-th frame proposed) or slot, `reopen` recovers. The caller asserts the boundary
/// the fixture is about from the report.
pub fn replay(
    world: &mut World<IoResult>,
    schedule: &Json,
    kind: FrameKind,
    p: &WalPaths,
) -> Result<ReplayReport, String> {
    let unit = world.disk.sector_size() as u32;
    let seg_size = schedule
        .get("constants")
        .and_then(|c| c.get("SegSize"))
        .and_then(Json::int)
        .ok_or("the schedule has no SegSize")? as u64;
    let segment_bytes = seg_size * u64::from(unit);
    let proven = create(
        &mut world.disk,
        p,
        &CreateParams {
            group: GROUP,
            generation: GENERATION,
            base_index: 0,
            base_term: 0,
            hard_state: HardState::default(),
        },
    )
    .map_err(|e| format!("create: {e}"))?;

    let mut core = Some(WalCore::new(
        CoreConfig {
            incarnation: world.incarnation(),
            segment_bytes,
        },
        &proven,
    ));
    let mut driver: Option<WalDriver<SimDisk, NoCrash>> = Some(WalDriver::new(p.clone(), NoCrash));
    let mut pending: VecDeque<Action> = VecDeque::new();
    let mut report = ReplayReport {
        skipped: Vec::new(),
        applied: BTreeMap::new(),
        certified: 0,
        reopened: None,
        before: BTreeMap::new(),
        after: BTreeMap::new(),
    };
    let mut proposed = 0u64;
    let mut last_frontier: Option<(u8, u64)> = None;
    let mut next_index = 1u64;
    let mut positions: Vec<(u64, u64)> = Vec::new();
    let events = schedule
        .get("events")
        .and_then(Json::array)
        .ok_or("the schedule has no events")?;

    for (n, event) in events.iter().enumerate() {
        let name = event
            .get("ev")
            .and_then(Json::str)
            .ok_or("an event has no name")?
            .to_owned();
        let at = format!("event {n} ({name})");
        let ok = event.get("ok").and_then(Json::boolean).unwrap_or(true);
        if !ok {
            return Err(format!(
                "{at}: a failing operation is not replayed (its surviving bytes are not modelled here)"
            ));
        }
        if event.get("gen").and_then(Json::int).is_some_and(|g| g != 0) {
            return Err(format!("{at}: only generation 0 is replayed"));
        }
        let skip = |report: &mut ReplayReport, why: &str| {
            report.skipped.push(format!("{at}: {why}"));
        };

        // Delivers the completion of `action` (executed, or failed without effect) through the executor.
        macro_rules! complete {
            ($action:expr, $ok:expr) => {{
                let action: Action = $action;
                let completion = if $ok {
                    driver
                        .as_mut()
                        .ok_or("no driver")?
                        .execute(&mut world.disk, &action)
                } else {
                    sp_sim::Completion {
                        id: action.id(),
                        result: Err(match action {
                            Action::Write { .. } | Action::WriteFrontier { .. } => {
                                DiskError::ShortWrite { written: 0 }
                            }
                            _ => DiskError::SyncFailed,
                        }),
                    }
                };
                world.submit(completion.id, completion.result);
                let delivered = loop {
                    match world.next_event() {
                        Some(Event::Completion(c)) => break c,
                        Some(_) => continue,
                        None => return Err(format!("{at}: the completion never arrived")),
                    }
                };
                let next = core.as_mut().ok_or("no core")?.on_completion(delivered);
                for ev in &next.events {
                    if matches!(ev, WalEvent::Certified { .. }) {
                        report.certified += 1;
                    }
                }
                pending.extend(next.actions);
            }};
        }

        match name.as_str() {
            "propose" => {
                let Some(core) = core.as_mut() else {
                    skip(&mut report, "no core after a crash");
                    continue;
                };
                proposed += 1;
                let input = match kind {
                    FrameKind::Entry => {
                        let input = Input::Entry {
                            index: next_index,
                            term: 1,
                            payload: format!("batch-{proposed}").into_bytes(),
                        };
                        next_index += 1;
                        input
                    }
                    FrameKind::HardState => Input::HardState(HardState {
                        term: 1,
                        vote: 1,
                        commit: proposed,
                    }),
                };
                let (_, actions) = core.append(vec![input]).map_err(|e| format!("{at}: {e}"))?;
                pending.extend(actions.actions);
            }
            "wal_write" => match pending.front() {
                Some(Action::Write { .. }) => {
                    let action = pending.pop_front().expect("front");
                    if let Action::Write {
                        segment, offset, ..
                    } = &action
                    {
                        if event.get("index").and_then(Json::int) != Some(proposed as i64) {
                            return Err(format!(
                                "{at}: the schedule writes an index the core did not propose"
                            ));
                        }
                        positions.push((*segment, *offset));
                    }
                    complete!(action, ok);
                }
                _ => skip(&mut report, "no Write issued"),
            },
            "wal_sync" => match pending.front() {
                Some(Action::Sync { .. }) => {
                    let action = pending.pop_front().expect("front");
                    complete!(action, ok);
                }
                _ => skip(&mut report, "no Sync issued"),
            },
            "segment_create" => match pending.front() {
                Some(Action::Rotate { .. }) => {
                    let action = pending.pop_front().expect("front");
                    complete!(action, ok);
                }
                _ => skip(&mut report, "no Rotate issued"),
            },
            // The directory sync is the last step of the one `Rotate` action the event before it executed.
            "segment_dir_sync" => {
                return Err(format!(
                    "{at}: the core performs the directory sync inside its rotation; a trace that separates it is not replayed"
                ));
            }
            "frontier_write" => match pending.front() {
                Some(Action::WriteFrontier { slot, bytes, .. }) => {
                    let want_slot = event.get("slot").and_then(Json::int);
                    let want_seq = event.get("seq").and_then(Json::int);
                    let mut region = bytes.clone();
                    region.resize(sp_storage::wal::REGION as usize, 0);
                    let decoded = sp_storage::wal::decode_slot(&region, *slot)
                        .map_err(|e| format!("{at}: the core's slot does not decode: {e}"))?;
                    if want_slot != Some(i64::from(*slot)) || want_seq != Some(decoded.seq as i64) {
                        return Err(format!(
                            "{at}: the schedule writes slot {want_slot:?} seq {want_seq:?}, the core wrote slot {slot} seq {}",
                            decoded.seq
                        ));
                    }
                    last_frontier = Some((*slot, decoded.seq));
                    let action = pending.pop_front().expect("front");
                    complete!(action, ok);
                }
                _ => skip(&mut report, "no WriteFrontier issued"),
            },
            "frontier_sync" => match pending.front() {
                Some(Action::SyncFrontier { .. }) => {
                    let action = pending.pop_front().expect("front");
                    complete!(action, ok);
                }
                _ => skip(&mut report, "no SyncFrontier issued"),
            },
            "crash" => {
                // The supported subset: the survivors are exactly the unsynced frontier write the schedule made last
                // (slot and sequence checked against it, not bad), or none. The simulator's `Keep` keeps every unsynced
                // sector, which for these traces (one pending change) is the same survivor set; a trace with more
                // than one pending change is refused rather than reinterpreted.
                let survive = event
                    .get("survive")
                    .and_then(Json::array)
                    .ok_or("a crash has no survive list")?;
                if survive.len() > 1 {
                    return Err(format!(
                        "{at}: a crash with {} survivors is not replayed",
                        survive.len()
                    ));
                }
                for s in survive {
                    let sector = s.get("sector").ok_or("a survivor has no sector")?;
                    let version = s.get("version").ok_or("a survivor has no version")?;
                    let ok_shape = s.get("kept").and_then(Json::str) == Some("unsynced")
                        && sector.get("file").and_then(Json::str) == Some("frontier")
                        && sector.get("n").and_then(Json::int)
                            == last_frontier.map(|(slot, _)| i64::from(slot))
                        && version.get("seq").and_then(Json::int)
                            == last_frontier.map(|(_, seq)| seq as i64)
                        && version.get("bad").and_then(Json::boolean) == Some(false);
                    if !ok_shape {
                        return Err(format!(
                            "{at}: the survivor {s:?} is not the unsynced frontier write {last_frontier:?}"
                        ));
                    }
                }
                let policy = if survive.is_empty() {
                    CrashPolicy::Lose
                } else {
                    CrashPolicy::Keep
                };
                let _ = world.crash(policy);
                core = None;
                driver = None;
                pending.clear();
            }
            "damage" => {
                let file = event.get("file").and_then(Json::str).unwrap_or("");
                let target = event.get("n").and_then(Json::int).unwrap_or(0);
                match file {
                    "wal" if target >= 1 && (target as usize) <= positions.len() => {
                        let (segment, offset) = positions[target as usize - 1];
                        world
                            .disk
                            .flip_bit(&p.segment(segment), offset + 64, 3)
                            .map_err(|e| format!("{at}: {e}"))?;
                    }
                    "frontier" => {
                        let slot = u8::try_from(target).map_err(|e| e.to_string())?;
                        world
                            .disk
                            .flip_bit(&p.frontier(), sp_storage::wal::slot_offset(slot) + 16, 1)
                            .map_err(|e| format!("{at}: {e}"))?;
                    }
                    _ => skip(&mut report, "a file this core does not have"),
                }
            }
            "reopen" => {
                report.before = sizes(&mut world.disk, p);
                let reopened = open(&mut world.disk, p, GROUP, GENERATION);
                report.after = sizes(&mut world.disk, p);
                if let Ok(rec) = &reopened {
                    core = Some(WalCore::new(
                        CoreConfig {
                            incarnation: world.incarnation(),
                            segment_bytes,
                        },
                        &rec.proven,
                    ));
                    driver = Some(WalDriver::new(p.clone(), NoCrash));
                }
                report.reopened = Some(reopened);
            }
            other => skip(&mut report, &format!("{other} is not an event of the WAL")),
        }
        if report.skipped.last().is_none_or(|s| !s.starts_with(&at)) {
            *report.applied.entry(name).or_insert(0) += 1;
        }
    }
    Ok(report)
}
