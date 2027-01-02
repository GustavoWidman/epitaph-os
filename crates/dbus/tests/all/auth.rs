use dbus::auth::{Client, External, Server, Status};
use dbus::Error;

#[test]
fn uid_and_negotiation() {
    for external in [External::Initial(1000), External::Peer, External::Probe] {
        for request in [false, true] {
            for allow in [false, true] {
                let mut client = Client::new(external, request);
                let mut server = Server::new(1000, [0xab; 16], allow);
                let mut step = client.feed(&[]).unwrap();
                for _ in 0..6 {
                    let reply = server.feed(&step.send).unwrap();
                    assert_eq!(reply.consumed, step.send.len());
                    if step.status != Status::Pending {
                        assert_eq!(reply.status, step.status);
                        break;
                    }
                    step = client.feed(&reply.send).unwrap();
                }
                assert_eq!(
                    step.status,
                    Status::Ready {
                        unix_fd: request && allow
                    }
                );
                assert_eq!(client.guid(), Some("abababababababababababababababab"));
            }
        }
    }
}

#[test]
fn only_the_socket_identity_is_accepted() {
    for id in [
        "30",
        "31303031",
        "2b31303030",
        "3031303030",
        "3130303",
        "zz",
        "31303030 extra",
    ] {
        for prefix in ["\0AUTH EXTERNAL ", "\0AUTH EXTERNAL\r\nDATA "] {
            let mut server = Server::new(1000, [0; 16], true);
            let step = server.feed(format!("{prefix}{id}\r\n").as_bytes()).unwrap();
            assert!(step.send.ends_with(b"REJECTED EXTERNAL\r\n"));
            assert_eq!(server.feed(b"BEGIN\r\n"), Err(Error::AuthProtocol));
        }
    }
    let mut server = Server::new(1000, [0; 16], true);
    let step = server
        .feed(b"\0AUTH EXTERNAL\r\nDATA 31303030\r\nBEGIN\r\n")
        .unwrap();
    assert_eq!(step.status, Status::Ready { unix_fd: false });
}

#[test]
fn cancel_resets_descriptor_negotiation() {
    let mut server = Server::new(0, [0; 16], true);
    let reply = server
        .feed(b"\0AUTH ANONYMOUS\r\nNEGOTIATE_UNIX_FD\r\n")
        .unwrap();
    assert_eq!(reply.send, b"REJECTED EXTERNAL\r\nERROR\r\n");
    server
        .feed(b"AUTH EXTERNAL 30\r\nNEGOTIATE_UNIX_FD\r\n")
        .unwrap();
    assert_eq!(
        server.feed(b"CANCEL\r\n").unwrap().send,
        b"REJECTED EXTERNAL\r\n"
    );
    let step = server
        .feed(b"AUTH EXTERNAL 30\r\nBEGIN\r\nl\x01\x00\x01")
        .unwrap();
    assert_eq!(step.status, Status::Ready { unix_fd: false });
    assert_eq!(step.consumed, b"AUTH EXTERNAL 30\r\nBEGIN\r\n".len());
}

#[test]
fn bad_handshakes() {
    for input in [
        &b"AUTH"[..],
        b"\0BEGIN\r\n",
        b"\0AUTH\n",
        b"\0A\rB",
        b"\0\0",
    ] {
        assert_eq!(
            Server::new(0, [0; 16], true).feed(input),
            Err(Error::AuthProtocol)
        );
    }
    let mut server = Server::new(0, [0; 16], false);
    server.feed(&[0]).unwrap();
    assert_eq!(server.feed(&vec![b'A'; 65537]), Err(Error::AuthLength));
    let mut client = Client::new(External::Probe, false);
    assert_eq!(
        client.feed(b"REJECTED NOTEXTERNAL\r\n"),
        Err(Error::AuthRejected)
    );
    let mut client = Client::new(External::Initial(1000), false);
    assert_eq!(
        client.feed(b"REJECTED EXTERNAL\r\n"),
        Err(Error::AuthRejected)
    );
    for reply in [
        &b"OK short\r\n"[..],
        b"OK 1234567890123456789012345678901z\r\n",
        b"AGREE_UNIX_FD\r\n",
    ] {
        assert_eq!(
            Client::new(External::Initial(0), true).feed(reply),
            Err(Error::AuthProtocol)
        );
    }
}
