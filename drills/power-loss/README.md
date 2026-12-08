# Power-loss drill and ACK-latency measurement (Task 1.9 Steps 5 and 5b)

The harness is `crates/sp-storage/examples/drill.rs`: an example of `sp-storage`, never a product binary (it reaches the
engine through the dev-dependency edges that enable `testing`). `recorder.py` and `orchestrate.py` run the drill from other
hosts. Nothing here builds or runs on a workstation: the harness is built on a lab VM (`cargo build --locked --offline
--release --example drill -p sp-storage`) and copied to the disposable drill VM.

## Roles

| Host | Runs |
|---|---|
| a lab host other than the drill VM | `recorder.py --dir D --bind IP --port P --token T`: writes every ACKed receipt the harness sends to its own disk and syncs before it reads the next chunk |
| the drill VM (disposable; sysrq `b` enabled) | `drill load` (the append load) and `drill verify` (the read-back) |
| the machine with the ssh keys | `orchestrate.py`: starts the load, waits a random time inside it, `echo b > /proc/sysrq-trigger`, waits for the new boot, runs `drill verify` |

## Preconditions

* **Descriptors.** The engine keeps up to 16 sealed-segment and 16 WAL read handles open per group (64 groups) besides
  the files of the write domains. With the usual soft limit of 1024 descriptors a store that holds sealed files cannot be
  scanned: the failing open is reported as `corrupt` (`DiskError::DiskLost`, `LeaseError::Open`), not as a retryable
  refusal. Reproduced on a store closed cleanly (no power loss involved). The scripts raise the limit (`ulimit -n`); a
  deployment must do the same (see the Step 5 report).
* **What `echo b > /proc/sysrq-trigger` loses.** The guest's page cache and everything the guest had not yet handed to its
  virtual disk. It does not drop what the hypervisor or the physical device cache holds: that is the hypervisor hard-stop
  drill, which needs the owner's permission and is not part of these scripts.

## One cycle

1. `drill load`: opens the store (recovery included), connects to the recorder, appends the design §13 single-host load
   (50 batches per second of 30 metric samples and 10 log lines, 2,000 records per second, 10 orgs x 10 projects x 1,000
   series, each batch routed to one of the 64 groups) until it is killed. Each ACKed receipt is one line sent to the recorder.
2. `echo b > /proc/sysrq-trigger` on the drill VM: an immediate reboot, no sync, no unmount.
3. `drill verify`: decodes the header and BOTH slots of every frontier file raw (before any open; a failing slot is a
   failed cycle, never a rollback), opens the store, fetches the ACKs from the recorder and reads back EVERY ACKed record: by
   receipt (`lookup_receipt` equals the ACKed receipt) and by scan (every record of every ACKed batch is a row with the generated
   time and value or body); checks the frontier files again after the close. Exit status 0 only when nothing is missing,
   different or failed.

The workload is deterministic: batch number `cycle << 24 | seq` regenerates its batch from a fixed seed, so the verifier
needs only the ACKed batch numbers and receipts.

## Measurement (`drill bench`)

`drill bench --dir D --secs S --probe` appends the same load on a fresh store and prints the append-to-ACK percentiles, the
block device's flush counter per ACK and, with `--probe`, the `sync_data` calls per ACK by file kind. `--scan-threads N`
starts scans of whole orgs under the load and prints the latency of the call, of the first page and of the whole scan
(ruling R-30). A build with `--features measure-no-frontier-sync` leaves out the frontier sync: it measures what that sync
costs and never certifies anything; it is not used for a drill.

Hypervisor hard-stop cycles are a platform action that needs the owner's permission and are not part of these scripts.
