//! A server that stopped holds up who uses the names of its files, and not who
//! uses those of others.

use std::fs;
use std::time::{Duration, Instant};

use crate::fail;
use crate::identity::expect;
use crate::namespaces::{inside, must, umount, MNT_DETACH};
use crate::raw::{call, Sys};
use crate::served::{spawn, Answer, Hook, Setup, Tree, S_IFDIR, S_IFREG};
use crate::supervise::{alive, put_down, shared, until};
use crate::sys;
use fuse::proto::Opcode;
use std::sync::atomic::Ordering;

const HERE: &str = "/tmp/fuse_stopped";
/// More than names in memory or on a disk of the machine take.
const PATIENCE: Duration = Duration::from_secs(1);
const SIGSTOP: u64 = 19;

/// Makes, links, renames and removes names in `base`.
fn change(base: &str) {
    let dir = format!("{base}/fuse_stopped_beside");
    must(fs::create_dir_all(&dir), "mkdir");
    for i in 0..20 {
        let (one, two) = (format!("{dir}/{i}"), format!("{dir}/{i}.moved"));
        must(fs::create_dir(&one), "mkdir");
        must(fs::rename(&one, &two), "rename");
        must(fs::write(&one, "x"), "a file");
        must(fs::hard_link(&one, format!("{two}/link")), "link");
        must(
            fs::rename(&one, format!("{two}/file")),
            "a rename to another directory",
        );
        must(fs::remove_file(format!("{two}/link")), "unlink");
    }
    must(fs::remove_dir_all(&dir), "rm");
}

/// Waits for `child`, which has to end on time.
fn ends(child: sys::Pid, what: &str) -> i32 {
    let start = Instant::now();
    while alive(child) {
        if start.elapsed() > PATIENCE {
            fail(format!("{what}: not within {PATIENCE:?}"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    sys::wait(child)
}

/// Checks that names in the directories `bases` change while another process
/// waits for a server that stopped, and that a kill ends who comes to wait
/// behind it.
pub fn check(bases: &[&str]) {
    inside(0, || {
        let asked = shared::<1>();
        let hook: Hook = Box::new(|call, _| {
            call.is(Opcode::Unlink).then(|| {
                asked[0].fetch_add(1, Ordering::Relaxed);
                Answer::None
            })
        });
        let fill = |tree: &mut Tree| {
            tree.put("one", S_IFREG | 0o644, b"");
            tree.put("dir", S_IFDIR | 0o755, b"");
            tree.put("dir/two", S_IFREG | 0o644, b"");
        };
        // The kernel knows the names by the time the server stops.
        let setup = Setup {
            entry_valid: 600,
            attr_valid: 600,
            ..Setup::default()
        };
        let server = spawn(HERE, setup, fill, hook);
        let (one, two) = (format!("{HERE}/one"), format!("{HERE}/dir/two"));
        must(fs::metadata(&two), "stat");
        let first = sys::spawn(|| fs::remove_file(&one).is_ok().into());
        until("an unlink", || asked[0].load(Ordering::Relaxed) == 1);
        must(call(Sys::kill, [server as u64, SIGSTOP]), "SIGSTOP");
        for base in bases {
            let beside = sys::spawn(|| {
                change(base);
                0
            });
            let status = ends(beside, &format!("names in {base}/"));
            expect(sys::exit_code(status), Some(0), "who changes them");
        }
        // In another directory, as Linux has a lock for each that no signal
        // ends the wait for.
        let second = sys::spawn(|| fs::remove_file(&two).is_ok().into());
        std::thread::sleep(Duration::from_millis(50));
        expect(alive(second), true, "a second unlink waits");
        must(call(Sys::kill, [second as u64, 9]), "SIGKILL");
        let status = ends(second, "a killed unlink");
        expect(sys::term_signal(status), Some(sys::SIGKILL), "its end");
        expect(alive(first), true, "the first unlink waits");
        put_down(server);
        ends(first, "an unlink without a server");
        must(umount(HERE, MNT_DETACH), "umount");
    });
}
