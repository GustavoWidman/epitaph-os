use dbus::ByteOrder::{Big, Little};
use dbus::{Error, Reader, Result, Signature, Value, Writer, MAX_ARRAY};
use Value::*;

fn read(ty: &str, bytes: &[u8]) -> Result<Vec<Value>> {
    Reader::new(Little, bytes).read(&Signature::new(ty)?)
}

#[test]
fn all_types() {
    let values = [
        Byte(17),
        Bool(true),
        I16(-9),
        U16(64000),
        I32(-100000),
        U32(0x12345678),
        I64(i64::MIN),
        U64(u64::MAX),
        Double(-12.25),
        UnixFd(2),
        String("Café".into()),
        ObjectPath("/a/0_B".into()),
        Value::Signature(Signature::new("aa{sv}").unwrap()),
        Bytes(vec![0, 255]),
        Array(
            "(uy)".into(),
            vec![Struct(vec![U32(1), Byte(2)]), Struct(vec![U32(3), Byte(4)])],
        ),
        Array(
            "{sv}".into(),
            vec![DictEntry(Box::new((
                String("x".into()),
                Variant(Box::new(Bool(false))),
            )))],
        ),
        Variant(Box::new(Struct(vec![
            ObjectPath("/".into()),
            Array("v".into(), vec![]),
        ]))),
    ];
    let sig = Signature::of(&values).unwrap();
    assert_eq!(sig.as_str(), "ybnqiuxtdhsogaya(uy)a{sv}v");
    for order in [Little, Big] {
        let bytes = Writer::new(order).with_fds(3).write(&values).unwrap();
        assert_eq!(
            Reader::new(order, &bytes).with_fds(3).read(&sig).unwrap(),
            values
        );
        for n in 0..bytes.len() {
            assert!(Reader::new(order, &bytes[..n])
                .with_fds(3)
                .read(&sig)
                .is_err());
        }
    }
}

#[test]
fn padding_and_array_lengths() {
    let values = [
        Byte(1),
        U16(0x203),
        U32(0x4050607),
        Array("t".into(), vec![]),
        Byte(8),
    ];
    let bytes = Writer::new(Big).write(&values).unwrap();
    assert_eq!(bytes, [1, 0, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0, 0, 0, 0, 0, 8]);
    for i in [1, 12, 13, 14, 15] {
        let mut bad = bytes.clone();
        bad[i] = 1;
        assert_eq!(
            Reader::new(Big, &bad).read(&Signature::of(&values).unwrap()),
            Err(Error::Padding)
        );
    }
    let bytes = Writer::new(Little)
        .write(&[Array(
            "(y)".into(),
            vec![Struct(vec![Byte(1)]), Struct(vec![Byte(2)])],
        )])
        .unwrap();
    assert_eq!(bytes, [9, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2]);
    assert_eq!(
        read("auy", &[3, 0, 0, 0, 1, 2, 3, 4]),
        Err(Error::Truncated)
    );
    assert_eq!(read("y", &[0, 1]), Err(Error::TrailingBytes));
}

#[test]
fn malformed_values() {
    assert_eq!(read("b", &[2, 0, 0, 0]), Err(Error::Boolean));
    assert_eq!(read("s", &[1, 0, 0, 0, 255, 0]), Err(Error::Utf8));
    assert_eq!(read("s", &[1, 0, 0, 0, 0, 0]), Err(Error::Nul));
    assert_eq!(read("s", &[0, 0, 0, 0, 9]), Err(Error::Nul));
    assert_eq!(read("g", b"\x01z\0"), Err(Error::Signature));
    for bytes in [&b"\0\0"[..], b"\x02yy\0\0\0", b"\x04{sy}\0"] {
        assert_eq!(read("v", bytes), Err(Error::Signature));
    }
    for path in ["", "a", "//", "/a/", "/a//b", "/a-b", "/é"] {
        let bytes = Writer::new(Little).write(&[String(path.into())]).unwrap();
        assert_eq!(read("o", &bytes), Err(Error::ObjectPath));
        assert_eq!(
            Writer::new(Big).write(&[ObjectPath(path.into())]),
            Err(Error::ObjectPath)
        );
    }
    assert_eq!(
        Writer::new(Big).write(&[String("a\0".into())]),
        Err(Error::Nul)
    );
    assert_eq!(
        Writer::new(Big).write(&[Array("u".into(), vec![I32(1)])]),
        Err(Error::TypeMismatch)
    );
    for value in [
        Struct(vec![]),
        Array("".into(), vec![]),
        Array("yy".into(), vec![]),
        DictEntry(Box::new((Byte(0), Byte(1)))),
    ] {
        assert_eq!(Writer::new(Big).write(&[value]), Err(Error::Signature));
    }
}

#[test]
fn invalid_signatures() {
    for ty in [
        "a", "a()", "(u", ")", "(())", "{ss}", "a{vs}", "a{(s)s}", "a{s}", "a{sss}", "a{ss",
        "a{ss}}", "a{sa}", "r", "e", "*", "aé", "\0",
    ] {
        assert_eq!(Signature::new(ty), Err(Error::Signature), "{ty}");
    }
}

#[test]
fn signature_length() {
    assert!(Signature::new(&"y".repeat(255)).is_ok());
    assert_eq!(
        Signature::new(&"y".repeat(256)),
        Err(Error::SignatureLength)
    );
    assert_eq!(
        Signature::of(&vec![Byte(1); 256]),
        Err(Error::SignatureLength)
    );
}

#[test]
fn array_depth() {
    let ty = "a".repeat(32) + "u";
    assert!(Signature::new(&ty).is_ok());
    assert_eq!(Signature::new(&format!("a{ty}")), Err(Error::Depth));
}

#[test]
fn struct_depth() {
    let ty = "(".repeat(32) + "u" + &")".repeat(32);
    assert!(Signature::new(&ty).is_ok());
    assert_eq!(Signature::new(&format!("({ty})")), Err(Error::Depth));
    assert_eq!(Signature::new(&format!("a{{s{ty}}}")), Err(Error::Depth));
}

#[test]
fn total_depth_including_variants() {
    let mut value = Byte(7);
    for _ in 0..64 {
        value = Variant(Box::new(value));
    }
    let bytes = Writer::new(Little)
        .write(std::slice::from_ref(&value))
        .unwrap();
    assert_eq!(read("v", &bytes).unwrap(), [value.clone()]);
    assert_eq!(
        read("v", &[&b"\x01v\0"[..], &bytes].concat()),
        Err(Error::Depth)
    );
    assert_eq!(
        Writer::new(Little).write(&[Struct(vec![value])]),
        Err(Error::Depth)
    );
}

#[test]
fn array_size() {
    assert_eq!(
        read("ay", &(MAX_ARRAY as u32).to_le_bytes()),
        Err(Error::Truncated)
    );
    assert_eq!(
        read("ay", &(MAX_ARRAY as u32 + 1).to_le_bytes()),
        Err(Error::ArrayLength)
    );
    assert_eq!(
        Writer::new(Big).write(&[Bytes(vec![0; MAX_ARRAY + 1])]),
        Err(Error::ArrayLength)
    );
}
