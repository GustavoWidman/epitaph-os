//! A server hears that the program it works for was killed, as it does of any
//! other signal, and so can give the work up.

use cases::identity::expect;
use cases::namespaces::{inside, must};
use cases::raw::*;
use cases::served::{Answer, Server, Setup};
use cases::sys;
use fuse::proto::{InterruptIn, Opcode};

fn main() {
    inside(0, || {
        let silent =
            |call: &cases::served::Call, _: &mut _| call.is(Opcode::Statfs).then_some(Answer::None);
        let server = Server::start("/tmp/fuse_kill_told", Setup::default(), Box::new(silent));
        let client = sys::spawn(|| {
            let (path, mut stats) = (text(&server.on), [0u64; 15]);
            let _ = call(Sys::statfs, [at(&path), stats.as_mut_ptr() as u64]);
            0
        });
        let request = server.wait_for(Opcode::Statfs, 1);
        must(call(Sys::kill, [client as u64, 9]), "kill");
        let interrupt = server.wait_for(Opcode::Interrupt, 1);
        let unique = interrupt.head::<InterruptIn>().unique;
        expect(unique, request.header.unique, "the request to interrupt");
        let _ = server.reply(&request, &Answer::Fail(EINTR));
        expect(
            sys::term_signal(sys::wait(client)),
            Some(sys::SIGKILL),
            "its end",
        );
        server.end();
    });
}
