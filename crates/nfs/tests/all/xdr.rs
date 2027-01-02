use crate::common;

use buffer::Bytes;
use common::{hex, pieces, Noise};
use nfs::{
    xdr::{padding, Reader, Writer},
    Error,
};

/// The file of the example in section 7 of RFC 4506.
const FILE: &str = "00000009 73696c6c 7970726f 67000000 00000002 00000004 6c697370
    00000004 6a6f686e 00000006 28717569 74290000";

#[test]
fn the_example_of_the_rfc_reads_the_same_in_any_pieces() {
    let mut noise = Noise::new(1);
    for most in [1, 2, 3, 5, 7, 48] {
        let pieces = pieces(&mut noise, &hex(FILE), most);
        let mut reader = Reader::new(&pieces);
        let mut text = |most| reader.opaque(most).unwrap().to_vec().unwrap();
        assert_eq!(text(255), b"sillyprog");
        assert_eq!(reader.u32(), Ok(2));
        let mut text = |most| reader.opaque(most).unwrap().to_vec().unwrap();
        assert_eq!(text(4), b"lisp");
        assert_eq!(text(4), b"john");
        assert_eq!(text(65535), b"(quit)");
        assert_eq!(reader.finish(), Ok(()));
    }
}

#[test]
fn the_example_of_the_rfc_is_written() {
    let mut writer = Writer::new();
    writer.opaque(b"sillyprog");
    writer.u32(2);
    writer.opaque(b"lisp");
    writer.opaque(b"john");
    writer.opaque(b"(quit)");
    let written = writer.finish().unwrap();
    assert_eq!(written.bytes, hex(FILE));
    assert_eq!(written.data, None);
}

#[test]
fn numbers_go_in_network_order() {
    let mut writer = Writer::new();
    writer.u32(0x0102_0304);
    writer.u64(0x0506_0708_090a_0b0c);
    writer.i64(-2);
    writer.bool(true);
    writer.fixed(&[0xaa; 5]);
    let bytes = writer.finish().unwrap().bytes;
    let wanted = "01020304 05060708090a0b0c fffffffffffffffe 00000001 aaaaaaaaaa000000";
    assert_eq!(bytes, hex(wanted));

    let pieces = [Bytes::from_vec(bytes)];
    let mut reader = Reader::new(&pieces);
    assert_eq!(reader.u32(), Ok(0x0102_0304));
    assert_eq!(reader.u64(), Ok(0x0506_0708_090a_0b0c));
    assert_eq!(reader.i64(), Ok(-2));
    assert_eq!(reader.bool(), Ok(true));
    assert_eq!(reader.fixed(), Ok([0xaa; 5]));
    assert_eq!(reader.finish(), Ok(()));
}

fn refused(bytes: &str, read: impl Fn(&mut Reader) -> nfs::Result<()>) {
    let pieces = [Bytes::from_vec(hex(bytes))];
    let result = read(&mut Reader::new(&pieces));
    assert!(result == Err(Error::Garbled), "{bytes}");
}

#[test]
fn what_does_not_fit_is_refused() {
    refused("000000", |reader| reader.u32().map(drop));
    refused("00000000 000000", |reader| reader.u64().map(drop));
    refused("00000002", |reader| reader.bool().map(drop));
    // More than is there, than is allowed, and without its zeros.
    refused("00000005 61626364", |reader| reader.opaque(64).map(drop));
    refused("ffffffff 61626364", |reader| {
        reader.opaque(usize::MAX).map(drop)
    });
    refused("00000004 61626364", |reader| reader.opaque(3).map(drop));
    refused("00000003 616263", |reader| reader.opaque(64).map(drop));
    refused("aabbcc", |reader| reader.fixed::<3>().map(drop));
    refused("00000000", |reader| reader.clone().finish());
}

#[test]
fn a_list_is_no_longer_than_what_is_left() {
    let read = |bytes, least| {
        let pieces = [Bytes::from_vec(hex(bytes))];
        Reader::new(&pieces).count(least)
    };
    assert_eq!(read("00000002 00000000 00000000", 4), Ok(2));
    assert_eq!(read("00000003 00000000 00000000", 4), Err(Error::Garbled));
    assert_eq!(read("00000002 00000000 00000000", 5), Err(Error::Garbled));
    assert_eq!(read("ffffffff 00000000", usize::MAX), Err(Error::Garbled));
}

/// The words of a message are read where they are if one piece has them.
#[test]
fn bytes_in_one_piece_stay_there() {
    let pieces = [Bytes::from_vec(hex("00000004 61626364 00000000"))];
    let view = Reader::new(&pieces).opaque(4).unwrap();
    let slices: Vec<&[u8]> = view.slices().collect();
    assert_eq!(slices.len(), 1);
    assert_eq!(slices[0].as_ptr(), pieces[0][4..].as_ptr());
}

#[test]
fn data_that_is_elsewhere_counts_and_has_its_zeros() {
    let mut writer = Writer::new();
    writer.u32(7);
    writer.data(5);
    writer.u32(8);
    assert_eq!(writer.len(), 20);
    let written = writer.finish().unwrap();
    assert_eq!(written.len(), 20);
    let (before, after) = written.around();
    assert_eq!(before, hex("00000007 00000005"));
    assert_eq!(after, hex("000000 00000008"));
}

#[test]
fn zeros_fill_the_last_unit() {
    assert_eq!([0, 1, 2, 3, 4, 5].map(padding), [0, 3, 2, 1, 0, 3]);
}

/// Whatever the bytes are and however they are cut, every way to read them
/// ends, says the same and never takes more than there is.
#[test]
fn noise_reads_the_same_in_any_pieces() {
    let mut noise = Noise::new(2);
    let (mut texts, mut lists) = (0, 0);
    for _ in 0..20_000 {
        let bytes = noise.bytes(400);
        let whole = [Bytes::copy_from(&bytes)];
        let cut = pieces(&mut noise, &bytes, 9);
        let (mut one, mut other) = (Reader::new(&whole), Reader::new(&cut));
        for _ in 0..40 {
            assert_eq!(one.left(), other.left());
            match noise.below(6) {
                0 => assert_eq!(one.u32(), other.u32()),
                1 => assert_eq!(one.u64(), other.u64()),
                2 => assert_eq!(one.bool(), other.bool()),
                3 => assert_eq!(one.fixed::<6>(), other.fixed::<6>()),
                4 => {
                    let count = one.count(12);
                    assert_eq!(count, other.count(12));
                    lists += usize::from(count.is_ok_and(|count| count > 0));
                }
                _ => {
                    let most = noise.below(64);
                    let read =
                        |reader: &mut Reader| reader.opaque(most).and_then(|bytes| bytes.to_vec());
                    let text = read(&mut one);
                    assert_eq!(text, read(&mut other));
                    texts += usize::from(text.is_ok_and(|text| !text.is_empty()));
                }
            }
        }
    }
    // Enough of it made sense.
    assert!(texts > 5_000 && lists > 1_000, "{texts} {lists}");
}

#[test]
fn what_was_written_can_be_taken_back() {
    let mut writer = Writer::new();
    writer.u32(1);
    let len = writer.len();
    writer.opaque(b"john");
    writer.truncate(len);
    writer.u32(2);
    assert_eq!(writer.written(), hex("00000001 00000002"));
    assert_eq!(writer.finish().unwrap().bytes, hex("00000001 00000002"));
}
