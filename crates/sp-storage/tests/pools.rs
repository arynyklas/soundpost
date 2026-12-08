//! The bounded worker pools of the production driver and the one-database-per-domain rule (Task 1.6, row `I-meta-12`).

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sp_durablefs::Domain;
use sp_sim::{DiskConfig, Seed, SimDisk};
use sp_storage::meta::{MetaError, MetaStore};
use sp_storage::pool::{OrderedPool, Pool, Refused};

const WAIT: Duration = Duration::from_secs(10);

// obligation: I-meta-12
#[test]
fn the_metadata_pool_runs_one_domain_in_order_and_other_domains_alongside() {
    let pool = OrderedPool::new("meta", 2, 64, 1 << 20);
    let order = Arc::new(Mutex::new(Vec::new()));
    // domain 1's first job waits for domain 2's job: if the pool ran everything on one thread, or one domain at a time,
    // it would wait for ever and the answer would not come
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let first = order.clone();
    pool.submit(
        1,
        8,
        Box::new(move || {
            first.lock().expect("order").push(0u32);
            go_tx.send(()).expect("go");
            done_rx
                .recv_timeout(WAIT)
                .expect("domain 2 ran alongside domain 1");
        }),
    )
    .expect("accepted");
    for i in 1..20u32 {
        let order = order.clone();
        pool.submit(1, 8, Box::new(move || order.lock().expect("order").push(i)))
            .expect("accepted");
    }
    go_rx.recv_timeout(WAIT).expect("domain 1 started");
    pool.submit(2, 8, Box::new(move || done_tx.send(()).expect("done")))
        .expect("accepted");
    pool.close();
    // one ordered logical worker per domain: the jobs of domain 1 ran one at a time, in the order they were submitted
    assert_eq!(*order.lock().expect("order"), (0..20).collect::<Vec<u32>>());
}

// obligation: I-meta-12
#[test]
fn the_pools_are_bounded_by_count_and_bytes_and_refuse_at_once() {
    // by count: one worker held, two jobs queued, the third is refused without waiting
    let pool = Pool::new("wal", 1, 2, 1000);
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (started_tx, started_rx) = mpsc::channel::<()>();
    pool.submit(
        1,
        Box::new(move || {
            started_tx.send(()).expect("started");
            release_rx.recv_timeout(WAIT).expect("released");
        }),
    )
    .expect("accepted");
    started_rx
        .recv_timeout(WAIT)
        .expect("the worker took the first job");
    pool.submit(1, Box::new(|| {})).expect("queued");
    pool.submit(1, Box::new(|| {})).expect("queued");
    assert_eq!(pool.submit(1, Box::new(|| {})), Err(Refused));
    assert_eq!(pool.queued().0, 2);
    release_tx.send(()).expect("release");
    pool.close();

    // by bytes
    let pool = Pool::new("read", 1, 100, 100);
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (started_tx, started_rx) = mpsc::channel::<()>();
    pool.submit(
        10,
        Box::new(move || {
            started_tx.send(()).expect("started");
            release_rx.recv_timeout(WAIT).expect("released");
        }),
    )
    .expect("accepted");
    started_rx.recv_timeout(WAIT).expect("started");
    pool.submit(60, Box::new(|| {})).expect("60 of 100 bytes");
    assert_eq!(
        pool.submit(60, Box::new(|| {})),
        Err(Refused),
        "120 bytes exceed the bound of 100"
    );
    assert_eq!(pool.queued(), (1, 60));
    pool.submit(40, Box::new(|| {})).expect("exactly the bound");
    release_tx.send(()).expect("release");
    pool.close();
}

fn domain() -> Domain<SimDisk> {
    Domain::open(SimDisk::standalone(DiskConfig::default(), Seed(1)), "w").expect("a domain")
}

// obligation: I-meta-12
#[test]
fn a_second_metadata_database_in_one_write_domain_is_refused() {
    let domain = domain();
    let first = MetaStore::open(domain.disk(), "meta").expect("the first database");
    // two children of one domain cannot each create a database
    match MetaStore::open(domain.disk(), "meta2") {
        Err(MetaError::Owned) => {}
        Err(other) => panic!("refused with {other}"),
        Ok(_) => panic!("a second metadata database was created in one write domain"),
    }
    drop(first);
    MetaStore::open(domain.disk(), "meta2").expect("the domain's database is free again");
}
