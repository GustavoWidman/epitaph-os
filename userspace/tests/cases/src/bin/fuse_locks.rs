//! Programs wait for locks that a server of FUSE keeps itself, of each kind.
//! One has the lock at a time, lets go of it by itself or closes the file, and
//! no wait fails. With `--rests` all programs come to rest meanwhile, over and
//! over, for which the server gives up whoever waits. Then the lock of a
//! program that was killed as it waited goes to nobody.

use std::fs::{File, OpenOptions};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::sleep;
use std::time::Duration;

use cases::identity::expect;
use cases::kept_locks::{self, Kind};
use cases::namespaces::{inside, must, umount};
use cases::raw::EAGAIN;
use cases::served::S_IFREG;
use cases::supervise::{end_with_parent, put_down, shared, until};
use cases::sys;
use fuse::proto::Opcode;

const HERE: &str = "/tmp/fuse_locks";
const PROGRAMS: u64 = 3;
const ROUNDS: u64 = 40;
/// How long one has a lock, so that others wait for it.
const HELD: Duration = Duration::from_millis(1);

fn open(kind: Kind) -> File {
    let path = format!("{HERE}/{kind:?}");
    must(OpenOptions::new().read(true).write(true).open(&path), &path)
}

/// Counts under the lock, in steps of which others would undo some.
fn contend(kind: Kind, count: &AtomicU64) {
    let mut file = open(kind);
    for round in 0..ROUNDS {
        expect(kind.take(&file, true), 0, "a wait for a lock");
        let before = count.load(Ordering::Relaxed);
        sleep(HELD);
        count.store(before + 1, Ordering::Relaxed);
        // A server hears of no end of a lock that goes with an open file but
        // for one of `flock`.
        if round % 2 == 0 && kind != Kind::File {
            file = open(kind);
        } else {
            expect(kind.let_go(&file), 0, "the end of a lock");
        }
    }
}

/// Has a program wait for a lock and kills it.
fn killed(kind: Kind, waits: &AtomicU64) {
    let file = open(kind);
    expect(kind.take(&file, true), 0, "a lock");
    let before = waits.load(Ordering::Relaxed);
    let waiter = sys::spawn(|| {
        end_with_parent();
        kind.take(&open(kind), true)
    });
    until("a program that waits", || {
        waits.load(Ordering::Relaxed) > before
    });
    put_down(waiter);
    expect(kind.let_go(&file), 0, "the end of a lock");
    // The server may hear of the killed one a little later.
    let other = open(kind);
    until("a lock that nobody has", || {
        match kind.take(&other, false) {
            0 => true,
            why => {
                expect(why, EAGAIN, "a lock that somebody may have");
                false
            }
        }
    });
}

fn main() {
    inside(0, || {
        let counts = shared::<64>();
        let waits = &counts[Kind::ALL.len()];
        let server = kept_locks::spawn(
            HERE,
            |tree| {
                for kind in Kind::ALL {
                    tree.put(&format!("{kind:?}"), S_IFREG | 0o644, b"");
                }
            },
            |call| {
                if call.is(Opcode::Setlkw) {
                    waits.fetch_add(1, Ordering::Relaxed);
                }
            },
        );
        let mut programs = Vec::new();
        for (kind, count) in Kind::ALL.into_iter().zip(counts) {
            for _ in 0..PROGRAMS {
                programs.push(sys::spawn(|| {
                    end_with_parent();
                    contend(kind, count);
                    0
                }));
            }
        }
        for program in programs {
            expect(sys::exit_code(sys::wait(program)), Some(0), "a program");
        }
        for (kind, count) in Kind::ALL.into_iter().zip(counts) {
            let all = count.load(Ordering::Relaxed);
            expect(all, PROGRAMS * ROUNDS, &format!("the count under {kind:?}"));
            killed(kind, waits);
        }
        must(umount(HERE, 0), "umount");
        expect(sys::exit_code(sys::wait(server)), Some(0), "the server");
    });
}
