//! A server that is slow to take what was written keeps no group from its
//! limit: a process of another group that needs more than that has ends.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use cases::groups::{spawn_in, touch, Group};
use cases::identity::expect;
use cases::memory::PAGE;
use cases::namespaces::{inside, must, umount, MNT_DETACH};
use cases::served::{spawn, Hook, Setup, S_IFREG};
use cases::supervise::{alive, put_down, shared, until};
use cases::{fail, sys};
use fuse::proto::{flags, Opcode};

const HERE: &str = "/tmp/fuse_oom";
const LIMIT: u64 = 8 << 20;
const PATIENCE: Duration = Duration::from_secs(5);

fn main() {
    inside(0, || {
        let writes = shared::<1>();
        let slow: Hook = Box::new(|call, _| {
            if call.is(Opcode::Write) {
                writes[0].fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(200));
            }
            None
        });
        let setup = Setup {
            flags: Setup::default().flags | flags::WRITEBACK_CACHE,
            max_write: PAGE as u32,
            ..Setup::default()
        };
        let server = spawn(
            HERE,
            setup,
            |tree| _ = tree.put("file", S_IFREG | 0o644, b""),
            slow,
        );
        let writer = sys::spawn(|| {
            let open = OpenOptions::new().write(true).open(format!("{HERE}/file"));
            let mut file: File = must(open, "open");
            must(file.write_all(&vec![1; 200 * PAGE]), "a write");
            i32::from(file.sync_all().is_err())
        });
        until("a write", || writes[0].load(Ordering::Relaxed) > 0);

        let group = Group::new("fuse_oom", "+memory");
        group.set("memory.max", LIMIT);
        let _ = group.write("memory.swap.max", 0);
        let start = Instant::now();
        let greedy = spawn_in(&group, || {
            touch(4 * LIMIT);
            0
        });
        while alive(greedy) {
            if start.elapsed() > PATIENCE {
                fail(format!(
                    "past its limit for {PATIENCE:?}: {:?}",
                    group.read("memory.events")
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        expect(
            sys::term_signal(sys::wait(greedy)),
            Some(sys::SIGKILL),
            "its end",
        );
        put_down(server);
        sys::wait(writer);
        must(umount(HERE, MNT_DETACH), "umount");
    });
}
