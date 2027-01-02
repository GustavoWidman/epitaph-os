use dbus::{field::MEMBER, Kind, Limits, Message, Value};

#[test]
fn nixos_system_bus() {
    let cases: &[(&[u8], Kind, &str, &str)] = &[
        (
            include_bytes!("fixtures/hello.bin"),
            Kind::MethodCall,
            "Hello",
            "",
        ),
        (
            include_bytes!("fixtures/start-unit.bin"),
            Kind::MethodCall,
            "StartUnit",
            "ss",
        ),
        (
            include_bytes!("fixtures/start-unit-reply.bin"),
            Kind::MethodReturn,
            "",
            "o",
        ),
        (
            include_bytes!("fixtures/start-transient-unit.bin"),
            Kind::MethodCall,
            "StartTransientUnit",
            "ssa(sv)a(sa(sv))",
        ),
        (
            include_bytes!("fixtures/job-removed.bin"),
            Kind::Signal,
            "JobRemoved",
            "uoss",
        ),
        (
            include_bytes!("fixtures/get-all-reply.bin"),
            Kind::MethodReturn,
            "",
            "a{sv}",
        ),
    ];
    for &(bytes, kind, member, signature) in cases {
        let message = Message::parse(bytes, Limits::default()).unwrap();
        let header = &message.header;
        assert_eq!(header.kind, kind);
        if !member.is_empty() {
            assert_eq!(header.field(MEMBER), Some(&Value::String(member.into())));
        }
        assert_eq!(
            header.signature().map(|s| s.as_str()).unwrap_or(""),
            signature
        );
        assert_eq!(message.encode(Limits::default()).unwrap(), bytes);
    }
}

#[test]
fn external_transcripts() {
    use dbus::auth::{Client, External, Server, Status};
    let cases: &[(External, &[u8], &[u8])] = &[
        (
            External::Initial(0),
            include_bytes!("fixtures/libdbus-client.bin"),
            include_bytes!("fixtures/libdbus-server.bin"),
        ),
        (
            External::Peer,
            include_bytes!("fixtures/sd-bus-client.bin"),
            include_bytes!("fixtures/sd-bus-server.bin"),
        ),
        (
            External::Probe,
            include_bytes!("fixtures/godbus-client.bin"),
            include_bytes!("fixtures/godbus-server.bin"),
        ),
    ];
    let guid = 0xef4aa3ce4d40a3ea7086a62fe3842a42u128.to_be_bytes();
    for &(mode, request, reply) in cases {
        // Replay the same streams both pipelined and split inside CRLF.
        for size in [1, 7, 128] {
            let mut server = Server::new(0, guid, true);
            let mut client = Client::new(mode, true);
            let mut from_client = client.feed(&[]).unwrap();
            let mut from_server = server.feed(&[]).unwrap();
            let mut sent = from_client.send;
            let mut received = Vec::new();
            for chunk in request.chunks(size) {
                from_server = server.feed(chunk).unwrap();
                assert_eq!(from_server.consumed, chunk.len());
                received.extend_from_slice(&from_server.send);
            }
            for chunk in reply.chunks(size) {
                from_client = client.feed(chunk).unwrap();
                assert_eq!(from_client.consumed, chunk.len());
                sent.extend_from_slice(&from_client.send);
            }
            assert_eq!(sent, request);
            assert_eq!(received, reply);
            assert_eq!(from_client.status, Status::Ready { unix_fd: true });
            assert_eq!(from_server.status, from_client.status);
        }
    }
}
