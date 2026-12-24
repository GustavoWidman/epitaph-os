//! A process that has the only mount of a filesystem is killed, as those of a
//! container that is stopped. The server outside still gets what it wrote,
//! and its end, also if it has no memory for some of it.

use std::fs;
use std::os::unix::fs::FileExt;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use cases::memory::{check, ENOMEM, PAGE};
use cases::namespaces::{inside, must, unshare, CLONE_NEWNS};
use cases::served::{mount, open_device, Answer, Hook, Server, Setup, S_IFREG};
use cases::supervise::{end_with_parent, pause, put_down, shared, until};
use cases::sys;
use fuse::proto::{flags, Opcode, WriteIn};

const HERE: &str = "/tmp/fuse_left";
const NAMES: [&str; 2] = ["one", "two"];
const PAGES: usize = 64;
/// The page that a server refuses in one of the files.
const REFUSED: usize = 10;

const MOUNTED: u64 = 1;
const SERVED: u64 = 2;
const WRITTEN: u64 = 3;

fn block(index: usize) -> Vec<u8> {
    let bytes = (0..PAGES * PAGE).map(|at| (at / PAGE + index) as u8);
    bytes.collect()
}

fn main() {
    is_left(false);
    is_left(true);
}

/// How many pages of `data` are as they were written to file `index`.
fn whole_pages(data: &[u8], index: usize) -> usize {
    let block = block(index);
    let pairs = data.chunks(PAGE).zip(block.chunks(PAGE));
    pairs.filter(|(there, written)| there == written).count()
}

fn is_left(mut refuses: bool) {
    let lost = usize::from(refuses);
    inside(0, || {
        let [stage] = shared::<1>();
        let wait_for = |value| {
            until(&format!("stage {value}"), || {
                stage.load(Ordering::SeqCst) >= value
            });
        };
        let setup = || Setup {
            flags: Setup::default().flags | flags::WRITEBACK_CACHE,
            max_write: PAGE as u32,
            // Linux waits for the writes, and not for the `RELEASE` after
            // them, which the server may be about to read then.
            may_be_cut_off: true,
            ..Setup::default()
        };
        // The end comes long before the server is done.
        let slow: Hook = Box::new(move |call, _| {
            if !call.is(Opcode::Write) {
                return None;
            }
            thread::sleep(Duration::from_millis(5));
            let is_it = call.head::<WriteIn>().offset == (REFUSED * PAGE) as u64;
            (is_it && core::mem::take(&mut refuses)).then_some(Answer::Fail(ENOMEM))
        });
        must(fs::create_dir_all(HERE), HERE);
        let device = open_device();
        let writer = sys::spawn(|| {
            end_with_parent();
            must(unshare(CLONE_NEWNS), "unshare");
            must(mount(&device, HERE, &setup()), "a mount");
            stage.store(MOUNTED, Ordering::SeqCst);
            wait_for(SERVED);
            let files = NAMES.map(|name| {
                let open = fs::OpenOptions::new()
                    .write(true)
                    .open(format!("{HERE}/{name}"));
                must(open, name)
            });
            for (index, file) in files.iter().enumerate() {
                must(file.write_all_at(&block(index), 0), "a write");
            }
            stage.store(WRITTEN, Ordering::SeqCst);
            pause()
        });
        wait_for(MOUNTED);
        let mut server = Server::serve(device, HERE, setup(), slow);
        for name in NAMES {
            server.tree().put(name, S_IFREG | 0o644, b"");
        }
        stage.store(SERVED, Ordering::SeqCst);
        wait_for(WRITTEN);
        let seen = must(fs::read_dir(HERE), HERE).count();
        check("names outside of the mount", seen, 0);
        check("writes so far", server.count(Opcode::Write), 0);
        put_down(writer);

        // It ends by itself, once it has everything.
        server.join();
        let mut whole = 0;
        for (index, name) in NAMES.iter().enumerate() {
            let id = server.tree().find(name);
            whole += whole_pages(&server.tree().node(id).data, index);
        }
        check(
            "pages that the server has",
            whole,
            NAMES.len() * PAGES - lost,
        );
    });
}
