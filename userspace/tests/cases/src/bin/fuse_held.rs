//! What waits for a server that never answers takes no more memory than the
//! group of those who wait may have.

use std::fs::OpenOptions;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::groups::{spawn_in, Group};
use cases::memory::kib_in;
use cases::namespaces::{inside, must, umount};
use cases::served::{spawn, Answer, Hook, Setup, Tree, S_IFREG};
use cases::supervise::{put_down, shared, until};
use fuse::proto::Opcode;

const HERE: &str = "/tmp/fuse_held";
const O_DIRECT: i32 = if cfg!(target_arch = "x86_64") {
    0o40000
} else {
    0o200000
};
const M: usize = 1 << 20;
const LIMIT: usize = 32 * M;
/// What else may come and go meanwhile, in KiB.
const SLACK: u64 = 48 << 10;
const WRITERS: usize = 160;

/// Waits until the server has got requests, and then none for a while.
fn until_calm(asked: &AtomicU64) {
    until("a write", || asked.load(Ordering::Relaxed) > 0);
    let mut before = 0;
    loop {
        let now = asked.load(Ordering::Relaxed);
        if now == before {
            return;
        }
        before = now;
        thread::sleep(Duration::from_millis(300));
    }
}

fn main() {
    inside(0, || {
        let asked = &shared::<1>()[0];
        let hook: Hook = Box::new(|call, _| {
            call.is(Opcode::Write).then(|| {
                asked.fetch_add(1, Ordering::Relaxed);
                Answer::None
            })
        });
        let setup = Setup {
            max_write: M as u32,
            ..Setup::default()
        };
        // A file for each, as the writes to one go one after the other.
        let fill = |tree: &mut Tree| {
            for i in 0..WRITERS {
                tree.put(&format!("file{i}"), S_IFREG | 0o644, b"");
            }
        };
        let server = spawn(HERE, setup, fill, hook);
        let group = Group::new("fuse_held", "+memory");
        group.set("memory.max", LIMIT);
        let free = || kib_in("/proc/meminfo", "MemFree");
        let before = free();
        let writers = spawn_in(&group, || {
            // One buffer for all, so that only the kernel's memory counts.
            let block = vec![1u8; M];
            thread::scope(|scope| {
                for i in 0..WRITERS {
                    let block = &block;
                    let write = move || {
                        let mut options = OpenOptions::new();
                        options.write(true).custom_flags(O_DIRECT);
                        let file = must(options.open(format!("{HERE}/file{i}")), "open");
                        drop(file.write_at(block, 0));
                    };
                    let writer = thread::Builder::new().stack_size(64 << 10);
                    must(writer.spawn_scoped(scope, write), "a thread");
                }
            });
            0
        });
        until_calm(asked);
        let taken = before.saturating_sub(free());
        let count = asked.load(Ordering::Relaxed);
        if taken > (LIMIT as u64 >> 10) + SLACK {
            fail(format!("{count} writes that wait take {taken} KiB"));
        }
        // Linux lets nobody go before the server is gone.
        put_down(server);
        put_down(writers);
        must(umount(HERE, 0), "umount");
        must(std::fs::remove_dir(HERE), "rmdir");
    });
}
