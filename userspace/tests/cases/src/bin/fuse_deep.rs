//! A server whose every directory has another one in it: to look a name up
//! takes as long at the bottom as at the top.

use std::env::set_current_dir;
use std::fs;
use std::time::{Duration, Instant};

use cases::fail;
use cases::namespaces::{inside, must};
use cases::served::{done, Hook, Server, Setup, S_IFDIR};
use fuse::proto::{Attr, EntryOut, Opcode};

const HERE: &str = "/tmp/fuse_deep";
const DEPTH: usize = 20_000;
const LOOKS: usize = 200;

/// How long some lookups of a new directory take.
fn looks() -> Duration {
    let start = Instant::now();
    for _ in 0..LOOKS {
        must(fs::metadata("d"), "stat");
    }
    start.elapsed()
}

fn main() {
    inside(0, || {
        // Far from the numbers of the server's own files.
        let mut last = 1 << 40;
        let hook: Hook = Box::new(move |call, _| {
            call.is(Opcode::Lookup).then(|| {
                last += 1;
                done(&EntryOut {
                    nodeid: last,
                    generation: 1,
                    attr_valid: 600,
                    attr: Attr {
                        ino: last,
                        mode: S_IFDIR | 0o755,
                        nlink: 2,
                        blksize: 4096,
                        ..Attr::default()
                    },
                    ..EntryOut::default()
                })
            })
        });
        let server = Server::start(HERE, Setup::default(), hook);
        must(set_current_dir(HERE), "chdir");
        looks();
        let above = looks();
        for _ in 0..DEPTH {
            must(set_current_dir("d"), "chdir");
        }
        let below = looks();
        // Caches alone make it ten times as long.
        if below > 50 * above {
            fail(format!(
                "{LOOKS} lookups took {above:?}, and {below:?} {DEPTH} below"
            ));
        }
        must(set_current_dir("/"), "chdir");
        server.end();
    });
}
