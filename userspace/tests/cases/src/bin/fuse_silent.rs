//! A read that a server does not answer: who only looks at the open file does
//! not wait for it, and the server hears that the reader was killed.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::expect;
use cases::namespaces::{inside, must};
use cases::raw::*;
use cases::served::{honest, Answer, Hook, Server, Setup, S_IFREG};
use cases::supervise::{alive, put_down};
use cases::sys;
use fuse::proto::{fopen, InterruptIn, Opcode};

const HERE: &str = "/tmp/fuse_silent";
const PATIENCE: Duration = Duration::from_secs(2);

/// Runs `work` in a process of its own, which has to end with 0 on time.
fn on_time(what: &str, work: impl FnOnce()) {
    let child = sys::spawn(|| {
        work();
        0
    });
    let start = Instant::now();
    while alive(child) {
        if start.elapsed() > PATIENCE {
            put_down(child);
            fail(format!("{what}: not within {PATIENCE:?}"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    expect(sys::exit_code(sys::wait(child)), Some(0), what);
}

fn main() {
    inside(0, || {
        let silent: Hook = Box::new(|call, _| call.is(Opcode::Read).then_some(Answer::None));
        // Who reads past the pages is the one who asks the server.
        let setup = Setup {
            open_flags: fopen::DIRECT_IO,
            ..Setup::default()
        };
        let server = Server::start(HERE, setup, silent);
        server.tree().put("file", S_IFREG | 0o644, b"text");
        let file = must(File::open(server.at("file")), "open");
        let fd = file.as_raw_fd();
        let reader = sys::spawn(|| {
            let mut byte = 0u8;
            let args = [fd as u64, &raw mut byte as u64, 1];
            i32::from(call(Sys::read, args).is_err())
        });
        let asked = server.wait_for(Opcode::Read, 1);
        on_time("fdinfo", || {
            let info = fs::read_to_string(format!("/proc/{reader}/fdinfo/{fd}"));
            let is_at_start = must(info, "fdinfo").starts_with("pos:\t0\n");
            expect(is_at_start, true, "the offset");
        });

        must(call(Sys::kill, [reader as u64, 9]), "kill");
        let told: InterruptIn = server.wait_for(Opcode::Interrupt, 1).head();
        expect(told.unique, asked.header.unique, "what nobody waits for");
        // Linux waits for the answer all the same.
        let _ = server.reply(&asked, &Answer::Fail(EINTR));
        let status = sys::wait(reader);
        expect(sys::term_signal(status), Some(sys::SIGKILL), "the reader");
        server.set_hook(honest());
        expect(
            must(fs::read(server.at("file")), "a read"),
            b"text".to_vec(),
            "the file",
        );
        drop(file);
        server.end();
    });
}
