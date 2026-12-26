//! UNIX sockets with a path that stay under one kernel after another. Others
//! find them by their files, whatever those are called by then.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::path::Path;

use cases::identity::{expect, must};

use crate::{make, KERNELS};

/// Has listeners and datagram sockets at `place`. One lost its path to another
/// one and still has clients to accept, one for each kernel.
pub fn at_paths(place: &str) -> impl FnMut() {
    let place = format!("{place}/bound");
    make(&place);
    let at = move |name: &str| format!("{place}/{name}");
    let listen = |name: &str| must(UnixListener::bind(at(name)), "bind");

    let server = listen("server");
    let moved = listen("before");
    must(fs::rename(at("before"), at("after")), "renaming a socket");
    let first = listen("again");
    let clients = (0..=KERNELS).map(|_| connect(&at("again")));
    let mut clients: Vec<UnixStream> = clients.collect();
    must(fs::remove_file(at("again")), "removing a socket");
    let second = listen("again");

    let mail = must(UnixDatagram::bind(at("mail")), "bind");
    let sender = must(UnixDatagram::bind(at("sender")), "bind");
    must(sender.connect(at("mail")), "connect");
    let send = move |round: u32| {
        let text = round.to_string();
        must(sender.send(text.as_bytes()), "a datagram");
    };
    send(0);
    let names = ["server", "after", "again", "mail", "sender"].map(&at);
    let look = move || {
        let files = names.iter().map(|path| must(fs::metadata(path), path));
        let files = files.map(|file| (file.dev(), file.ino(), file.mode()));
        files.collect::<Vec<_>>()
    };
    let files = look();
    let mut round = 0;
    move || {
        expect(&look(), &files, "the files of sockets");
        ask(&server, &at("server"), &at("server"));
        ask(&moved, &at("after"), &at("before"));
        ask(&second, &at("again"), &at("again"));
        let refused = UnixStream::connect(at("before")).map(drop);
        let refused = refused.map_err(|error| error.kind());
        expect(refused, Err(ErrorKind::NotFound), "a name that is gone");
        let taken = UnixListener::bind(at("server")).map(drop);
        let taken = taken.map_err(|error| error.kind());
        expect(taken, Err(ErrorKind::AddrInUse), "a path that is taken");

        let mut text = [0; 16];
        let (count, from) = must(mail.recv_from(&mut text), "a datagram");
        expect(&text[..count], round.to_string().as_bytes(), "a datagram");
        is_from(&from, &at("sender"));
        round += 1;
        send(round);

        let name = must(first.local_addr(), "the name of one without a file");
        is_from(&name, &at("again"));
        let (mut server, _) = must(first.accept(), "accept");
        must(server.write_all(b"at last"), "an answer");
        drop(server);
        let mut answer = String::new();
        let read = clients.remove(0).read_to_string(&mut answer);
        must(read, "an answer");
        expect(answer.as_str(), "at last", "what the first client gets");
    }
}

fn connect(path: &str) -> UnixStream {
    must(UnixStream::connect(path), path)
}

fn is_from(address: &SocketAddr, path: &str) {
    expect(address.as_pathname(), Some(Path::new(path)), "an address");
}

/// Has a client find `listener` at `path`, whose own name is `name`.
fn ask(listener: &UnixListener, path: &str, name: &str) {
    let mut client = connect(path);
    is_from(&must(client.peer_addr(), "the other's name"), name);
    must(client.write_all(path.as_bytes()), "a question");
    drop(client);
    let (mut server, _) = must(listener.accept(), "accept");
    let mut asked = String::new();
    must(server.read_to_string(&mut asked), "a question");
    expect(asked.as_str(), path, "a question");
}
