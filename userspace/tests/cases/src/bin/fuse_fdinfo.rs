//! Whoever looks at the open files of a process in `/proc` does not wait for
//! the server that the process waits for.

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use cases::identity::expect;
use cases::namespaces::{inside, must};
use cases::served::{honest, Answer, Server, Setup, S_IFREG};
use cases::supervise::alive;
use cases::{fail, sys};
use fuse::proto::Opcode;

const PATIENCE: Duration = Duration::from_secs(2);

fn main() {
    inside(0, || {
        let server = Server::start("/tmp/fuse_fdinfo", Setup::default(), honest());
        server.tree().put("file", S_IFREG | 0o644, b"text");
        let mut file = must(File::open(server.at("file")), "open");
        let fd = file.as_raw_fd();
        server.set_hook(Box::new(|call, _| {
            call.is(Opcode::Read).then_some(Answer::None)
        }));
        let client = sys::spawn(|| i32::from(file.read(&mut [0; 4]).ok() != Some(4)));
        let request = server.wait_for(Opcode::Read, 1);
        let looks = sys::spawn(|| {
            let text = fs::read_to_string(format!("/proc/{client}/fdinfo/{fd}"));
            i32::from(!must(text, "fdinfo").starts_with("pos:\t0\n"))
        });
        let start = Instant::now();
        while alive(looks) {
            if start.elapsed() > PATIENCE {
                fail(format!("fdinfo: not within {PATIENCE:?}"));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        expect(sys::exit_code(sys::wait(looks)), Some(0), "fdinfo");
        must(server.reply_after_all(&request), "an answer");
        expect(sys::exit_code(sys::wait(client)), Some(0), "the read");
        drop(file);
        server.end();
    });
}
