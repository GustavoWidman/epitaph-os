use dbus::{
    field::*, ByteOrder, Error, Header, Kind, Limits, Message, Value, MAX_ARRAY, MAX_MESSAGE,
};

const LIMITS: Limits = Limits {
    max_message: usize::MAX,
    max_fds: 2,
};

#[test]
fn builders_and_framing() {
    for order in [ByteOrder::Big, ByteOrder::Little] {
        for mut message in [
            Message::method_call(7, "/", "Run")
                .interface("org.example.Test")
                .destination("org.example.Service"),
            Message::method_return(8, 7).destination(":1.20"),
            Message::error(9, 7, "org.example.Failed"),
            Message::signal(10, "/x", "org.example.Test", "Done"),
        ] {
            message.header.order = order;
            message
                .header
                .fields
                .push((SENDER, Value::String(":1.2".into())));
            message.body.push(Value::String("OK".into()));
            let bytes = message.encode(LIMITS).unwrap();
            let (offset, len) = Header::lengths(&bytes[..16], LIMITS).unwrap();
            assert_eq!(len, bytes.len());
            assert_eq!(offset % 8, 0);
            let header = Header::parse(&bytes[..offset], LIMITS).unwrap();
            assert_eq!(header.kind, message.header.kind);
            assert_eq!(header.serial, message.header.serial);
            assert_eq!(header.signature().unwrap().as_str(), "s");
            let parsed = Message::parse(&bytes, LIMITS).unwrap();
            assert_eq!(parsed.header, header);
            assert_eq!(parsed.body, message.body);
            assert_eq!(parsed.encode(LIMITS).unwrap(), bytes);
            for n in 0..len {
                assert_eq!(Message::parse(&bytes[..n], LIMITS), Err(Error::Truncated));
            }
        }
    }
}

#[test]
fn header_fields() {
    for message in [
        Message::method_call(0, "/", "Get"),
        Message::method_call(1, "/", "1Get"),
        Message::method_call(1, "/", "Get").interface("org..bad"),
        Message::method_call(1, "/", "Get").destination("org.1bad"),
        Message::method_return(1, 0),
        Message::error(1, 3, "Oops"),
        Message::signal(1, "/", "org.freedesktop.DBus.Local", "Get"),
    ] {
        assert!(message.encode(LIMITS).is_err());
    }
    let mut message = Message::method_return(1, 2);
    let mut bytes = message.encode(LIMITS).unwrap();
    for (i, b) in [(0, 0), (1, 0), (3, 2), (8, 0), (16, 0), (18, b'i'), (20, 0)] {
        let mut bad = bytes.clone();
        bad[i] = b;
        assert!(Header::parse(&bad, LIMITS).is_err());
    }
    bytes[16] = UNIX_FDS;
    assert_eq!(
        Header::parse(&bytes, LIMITS),
        Err(Error::MissingField(REPLY_SERIAL))
    );
    message.header.fields.push((REPLY_SERIAL, Value::U32(3)));
    assert_eq!(
        message.encode(LIMITS),
        Err(Error::DuplicateField(REPLY_SERIAL))
    );
    message.header.fields.pop();
    message.header.kind = Kind::Other(42);
    message.header.flags = 0x80;
    for code in [10, 11, 12, 12] {
        message.header.fields.push((code, Value::U64(0)));
    }
    let bytes = message.encode(LIMITS).unwrap();
    assert_eq!(
        Message::parse(&bytes, LIMITS)
            .unwrap()
            .encode(LIMITS)
            .unwrap(),
        bytes
    );
}

#[test]
fn padding_and_body_signature() {
    let mut bytes = Message::method_call(1, "/", "X").encode(LIMITS).unwrap();
    *bytes.last_mut().unwrap() = 1;
    assert_eq!(Header::parse(&bytes, LIMITS), Err(Error::Padding));
    let mut bytes = Message::method_return(1, 2).encode(LIMITS).unwrap();
    bytes[4] = 1;
    assert_eq!(Header::parse(&bytes, LIMITS), Err(Error::Signature));
}

#[test]
fn message_size() {
    let mut bytes = Message::method_return(1, 2).encode(LIMITS).unwrap();
    let max_body = MAX_MESSAGE as u32 - bytes.len() as u32;
    bytes[4..8].copy_from_slice(&max_body.to_le_bytes());
    assert_eq!(Header::lengths(&bytes, LIMITS).unwrap().1, MAX_MESSAGE);
    bytes[4..8].copy_from_slice(&(max_body + 1).to_le_bytes());
    assert_eq!(Header::lengths(&bytes, LIMITS), Err(Error::MessageLength));
}

#[test]
fn header_array_size() {
    let mut bytes = Message::method_return(1, 2).encode(LIMITS).unwrap();
    bytes[12..16].copy_from_slice(&(MAX_ARRAY as u32 + 1).to_le_bytes());
    assert_eq!(Header::lengths(&bytes, LIMITS), Err(Error::ArrayLength));
}

#[test]
fn smaller_message_limit() {
    let message = Message::method_return(1, 2).body(vec![Value::Byte(1)]);
    let bytes = message.encode(LIMITS).unwrap();
    for max_message in 0..bytes.len() {
        let limits = Limits {
            max_message,
            ..LIMITS
        };
        assert_eq!(message.encode(limits), Err(Error::MessageLength));
        assert_eq!(Header::lengths(&bytes, limits), Err(Error::MessageLength));
    }
}

#[test]
fn fd_count() {
    let message = Message::method_return(1, 2).unix_fds(2);
    let bytes = message.encode(LIMITS).unwrap();
    assert_eq!(Header::parse(&bytes, LIMITS).unwrap().unix_fds(), 2);
    assert_eq!(
        Header::parse(&bytes, Limits::default()),
        Err(Error::FdCount)
    );
    assert_eq!(message.encode(Limits::default()), Err(Error::FdCount));
}

#[test]
fn fd_indices() {
    let mut message = Message::method_return(1, 2)
        .unix_fds(2)
        .body(vec![Value::Variant(Box::new(Value::UnixFd(1)))]);
    let mut bytes = message.encode(LIMITS).unwrap();
    assert_eq!(Message::parse(&bytes, LIMITS).unwrap().body, message.body);
    let last = bytes.len() - 4;
    bytes[last] = 2;
    assert_eq!(Message::parse(&bytes, LIMITS), Err(Error::FdIndex));
    message.header.fields.retain(|(c, _)| *c != UNIX_FDS);
    assert_eq!(message.encode(LIMITS), Err(Error::FdIndex));
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut seed = 91u32;
    let mut next = || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        (seed >> 24) as u8
    };
    let message = Message::method_call(42, "/org/example", "Call")
        .body(vec![Value::Variant(Box::new(Value::Bytes(vec![1, 2, 3])))]);
    let frame = message.encode(LIMITS).unwrap();
    for _ in 0..10000 {
        let mut bytes = frame.clone();
        for _ in 0..=next() % 7 {
            let pos = next() as usize % frame.len();
            bytes[pos] = next();
        }
        let _ = Message::parse(&bytes, LIMITS);
        let bytes: Vec<_> = (0..next()).map(|_| next()).collect();
        let _ = Message::parse(&bytes, LIMITS);
        let _ = dbus::Signature::new(&String::from_utf8_lossy(&bytes));
        for ty in ["a{sv}", "v", "(yxt)", "s", "g"] {
            let _ =
                dbus::Reader::new(ByteOrder::Big, &bytes).read(&dbus::Signature::new(ty).unwrap());
        }
    }
}
