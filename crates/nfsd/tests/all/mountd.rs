//! The lines that go to `rpc.mountd` and come from it, and what is kept of
//! them.

use crate::common;

use common::{address, Noise, SECOND};
use nfs::handle::Handle;
use nfsd::{
    address::Address,
    cache::{Cache, Found, Now},
    export::{self, flag, FsidKey, PathKey},
    handle::{compose, parse, File, Fsid},
    line::{Line, Words},
    Status,
};

fn words(line: &[u8]) -> Vec<Vec<u8>> {
    let mut words = Words::new(line).unwrap();
    core::iter::from_fn(|| words.word().unwrap()).collect()
}

#[test]
fn words_are_read_as_they_were_written() {
    let all: [&[u8]; 5] = [
        b"plain",
        b"with space",
        b"back\\slash",
        b"a\tb\nc",
        b"\\x41",
    ];
    let mut line = Line::new();
    all.iter().for_each(|word| line.word(word));
    line.hex(&[0, 0xff]);
    let line = line.finish().unwrap();
    let text = "plain with\\040space back\\134slash a\\011b\\012c \\134x41 \\x00ff\n";
    assert_eq!(line, text.as_bytes());
    let read = words(&line);
    assert_eq!(read[..5], all.map(<[u8]>::to_vec));
    assert_eq!(read[5], [0, 0xff]);
    assert_eq!(words(b"  a   b  \n"), [b"a", b"b"]);
    // Not an escape.
    assert_eq!(words(b"\\9 \\400 \\12\n"), [&b"\\9"[..], b"\\400", b"\\12"]);
    for bad in [&b"no end"[..], b"two\nlines\n", b"zero\0\n", b""] {
        assert!(Words::new(bad).is_none(), "{bad:?}");
    }
    let mut odd = Words::new(b"\\x123\n").unwrap();
    assert_eq!(odd.word(), Err(Status::INVAL));
}

#[test]
fn numbers_are_read_as_c_does() {
    let number = |text: &str| Words::new(format!("{text}\n").as_bytes()).unwrap().number();
    assert_eq!(number("12"), Ok(Some(12)));
    assert_eq!(number("-1"), Ok(Some(-1)));
    assert_eq!(number("0x1f"), Ok(Some(31)));
    assert_eq!(number("010"), Ok(Some(8)));
    assert_eq!(number("0"), Ok(Some(0)));
    assert_eq!(number(""), Ok(None));
    for bad in ["x", "1x", "--1", "-+1", "09", "99999999999999999999"] {
        assert_eq!(number(bad), Err(Status::INVAL), "{bad}");
    }
    let owner = |text: &str| Words::new(format!("{text}\n").as_bytes()).unwrap().owner();
    assert_eq!(owner("-1"), Ok(None));
    assert_eq!(owner("4294967295"), Ok(None));
    assert_eq!(owner("-2"), Ok(Some(u32::MAX - 1)));
    assert_eq!(owner("4294967294"), Ok(Some(u32::MAX - 1)));
    assert_eq!(owner("4294967296"), Err(Status::INVAL));
}

#[test]
fn addresses_belong_to_clients() {
    assert_eq!(
        export::ask_domain(&address(7)).unwrap(),
        b"nfsd 192.0.2.7\n"
    );
    let mut six = [0; 16];
    six[..2].copy_from_slice(&[0x20, 1]);
    assert_eq!(export::ask_domain(&Address(six)).unwrap(), b"nfsd 2001::\n");
    let told = export::told_domain(b"nfsd 192.0.2.7 1700000000 *\n").unwrap();
    assert_eq!((told.key, told.until), (address(7), 1_700_000_000));
    assert_eq!(told.value, Some(b"*".into()));
    let told = export::told_domain(b"nfsd 2001:0:0:0:0:0:0:0 5\n").unwrap();
    assert_eq!((told.key, told.value), (Address(six), None));
    for bad in [
        &b"nfsd 1.2.3 5 *\n"[..],
        b"lockd 1.2.3.4 5 *\n",
        b"nfsd 1.2.3.4\n",
    ] {
        assert_eq!(export::told_domain(bad), Err(Status::INVAL));
    }
}

#[test]
fn users_have_groups() {
    assert_eq!(export::ask_groups(1000).unwrap(), b"1000\n");
    let told = export::told_groups(b"1000 50 3 1 2 3\n").unwrap();
    assert_eq!((told.key, told.value), (1000, Some(vec![1, 2, 3])));
    for bad in [&b"1000 50 3 1 2\n"[..], b"1000 50 9000\n", b"-1 50 0\n"] {
        assert_eq!(export::told_groups(bad), Err(Status::INVAL));
    }
}

/// Lines as `rpc.mountd` and `exportfs` of nfs-utils 3.2.1 write them.
#[test]
fn exports_are_read() {
    let key = PathKey {
        domain: b"*".into(),
        path: b"/srv/a b".into(),
    };
    assert_eq!(export::ask_export(&key).unwrap(), b"* /srv/a\\040b\n");
    let line = b"* /srv/a\\040b 1700000000 1036 0 0 0 uuid \
        \\x00112233445566778899aabbccddeeff secinfo 1 1 1036 xprtsec 3 1 2 4 \n";
    let told = export::told_export(line).unwrap();
    assert_eq!(told.key, key);
    let one = told.value.unwrap();
    assert!(one.has(flag::SQUASHES_ALL | flag::NO_SUBTREE_CHECK));
    assert!(!one.has(flag::READ_ONLY) && !one.needs_tls);
    assert_eq!((one.anonymous, one.uuid.unwrap()[1]), ((0, 0), 0x11));
    assert_eq!((one.flags_for(1), one.flags_for(6)), (Some(1036), None));
    // There is no such export.
    let told = export::told_export(b"* /srv 1700000000\n").unwrap();
    assert_eq!(told.value, None);
    // What `exportfs` tries.
    let tried = export::told_export(b"-test-client- /srv 3 8192 -1 -1 7\n").unwrap();
    let tried = tried.value.unwrap();
    assert_eq!((tried.number, tried.flags_for(5)), (7, Some(8192)));
    assert_eq!(export::check_anonymous(&tried), Err(Status::INVAL));
    assert_eq!(export::check_anonymous(&one), Ok(()));
    // The way to other exports is not one to write to.
    let root = export::told_export(b"* / 5 65536 65534 65534 0\n").unwrap();
    assert!(root.value.unwrap().has(flag::ROOT | flag::READ_ONLY));
    // A word from a newer one ends it.
    let newer = export::told_export(b"* / 5 0 1 1 0 news 1 2\n").unwrap();
    assert!(newer.value.is_some());
    let tls = export::told_export(b"* / 5 0 1 1 0 xprtsec 1 4\n").unwrap();
    assert!(tls.value.unwrap().needs_tls);
    let bad: [(&[u8], Status); 8] = [
        (b"* / 5 262144 1 1 0\n", Status::NOTSUPP),
        (b"* / 5 -1 1 1 0\n", Status::INVAL),
        (b"* / 5 0 1\n", Status::INVAL),
        (b"* / 5 0 1 1 0 uuid \\x0011\n", Status::INVAL),
        (b"* / 5 0 1 1 0 secinfo 9 1 0\n", Status::INVAL),
        // These may not be another for each kind.
        (b"* / 5 0 1 1 0 secinfo 1 1 16\n", Status::INVAL),
        (b"* / 5 0 1 1 0 xprtsec 4 1 1 1 1\n", Status::INVAL),
        // The files are at another server.
        (b"* / 5 0 1 1 0 fsloc 1 other /srv 1\n", Status::NOTSUPP),
    ];
    for (line, wanted) in bad {
        assert_eq!(export::told_export(line).err(), Some(wanted));
    }
}

#[test]
fn names_in_handles_lead_to_paths() {
    let uuid = [0xab; 16];
    let key = FsidKey {
        domain: b"*".into(),
        fsid: Fsid::of_filesystem(uuid),
    };
    let line = export::ask_path(&key).unwrap();
    let text = format!("* 6 \\x{}\n", "ab".repeat(16));
    assert_eq!(line, text.as_bytes());
    let told = export::told_path(format!("* 6 \\x{} 99 /srv\n", "ab".repeat(16)).as_bytes());
    let told = told.unwrap();
    assert_eq!((told.key, told.value), (key, Some(b"/srv".into())));
    // A kind that there is not, and a name that is too short for its kind.
    assert_eq!(export::told_path(b"* 9 \\x00 5 /\n"), Err(Status::INVAL));
    assert_eq!(export::told_path(b"* 6 \\x00 5 /\n"), Err(Status::INVAL));
}

#[test]
fn handles_are_taken_apart() {
    let uuid = [0xab; 16];
    let exports = [
        Fsid::of_number(0),
        Fsid::of_filesystem(uuid),
        Fsid::of_directory(uuid, 77),
        Fsid::of_device(0x0801, 77),
    ];
    let node = File::Node {
        kind: 0x81,
        name: &[1, 2, 3],
    };
    for export in exports {
        for file in [File::Root, node] {
            let handle = compose(&export, file).unwrap();
            assert_eq!(parse(&handle), Ok((export, file)));
            for end in 0..handle.as_slice().len() {
                let cut = Handle::new(&handle.as_slice()[..end]).unwrap();
                assert_ne!(parse(&cut), Ok((export, file)));
            }
        }
    }
    let long = File::Node {
        kind: 1,
        name: &[0; 101],
    };
    assert!(compose(&Fsid::of_directory(uuid, 1), long).is_none());
    let bad: [&[u8]; 6] = [
        &[],
        &[2, 0, 1, 0, 0, 0, 0, 0],
        &[1, 1, 1, 0, 0, 0, 0, 0],
        &[1, 0, 8, 0, 0, 0, 0, 0],
        &[1, 0, 1, 0, 0, 0, 0],
        // The root of an export has no name of its own.
        &[1, 0, 1, 0, 0, 0, 0, 0, 9],
    ];
    for bytes in bad {
        let handle = Handle::new(bytes).unwrap();
        assert_eq!(parse(&handle), Err(Status::BADHANDLE), "{bytes:?}");
    }
}

const START: Now = Now {
    wall: 1_000_000,
    steady: 50 * SECOND,
};

fn cache() -> Cache<u32, &'static str> {
    Cache::new([1, 2])
}

/// The second request finds what the first one asked for.
#[test]
fn a_question_is_asked_once() {
    let cache = &mut cache();
    let place = address(1).place();
    let now = START.steady;
    assert!(!cache.is_asked());
    assert_eq!(cache.look_up(now, 1, place), Found::Asked);
    assert_eq!(cache.look_up(now, 1, place), Found::Asked);
    assert_eq!(cache.look_up(now, 2, place), Found::Asked);
    assert_eq!(cache.next_question(), Some(&1));
    assert_eq!(cache.next_question(), Some(&2));
    assert!(!cache.has_question());
    assert_eq!(cache.look_up(now + SECOND, 1, place), Found::Asked);
    assert!(!cache.has_question());
    cache
        .tell(START, 1, place, START.wall + 100, Some("one"))
        .unwrap();
    assert!(cache.is_asked());
    cache.tell(START, 2, place, START.wall + 100, None).unwrap();
    assert!(!cache.is_asked());
    assert_eq!(cache.look_up(now, 1, place), Found::Is("one"));
    assert_eq!(cache.look_up(now, 2, place), Found::Nothing);
    let known: Vec<_> = cache.iter(now).collect();
    assert_eq!(known, [(&1, Some(&"one"), 100), (&2, None, 100)]);
    // It is asked again before it ends, so that nobody has to wait.
    let late = now + 51 * SECOND;
    assert_eq!(cache.look_up(late, 1, place), Found::Is("one"));
    assert_eq!(cache.next_question(), Some(&1));
    assert_eq!(cache.look_up(now + 100 * SECOND, 1, place), Found::Asked);
    assert!(!cache.has_question());
}

/// Whoever read a question may end before it answers.
#[test]
fn a_question_comes_back() {
    let cache = &mut cache();
    let place = address(1).place();
    let now = START.steady;
    cache.look_up(now, 1, place);
    assert_eq!(cache.next_question(), Some(&1));
    cache.ask_again();
    assert_eq!(cache.next_question(), Some(&1));
    cache.look_up(now + 61 * SECOND, 1, place);
    assert_eq!(cache.next_question(), Some(&1));
    cache
        .tell(START, 1, place, START.wall + 100, Some("one"))
        .unwrap();
    cache.look_up(now, 2, place);
    cache.flush();
    assert_eq!(cache.iter(now).count(), 0);
    assert_eq!(cache.next_question(), Some(&2));
    // An answer that is over already.
    cache
        .tell(START, 3, place, START.wall - 5, Some("old"))
        .unwrap();
    assert_eq!(cache.look_up(now, 3, place), Found::Asked);
}

/// One place has few questions at a time, and what it has the program say no
/// to does not push out what is known of others.
#[test]
fn questions_are_few() {
    let cache = &mut cache();
    let (honest, many) = (address(1).place(), address(2).place());
    let now = START.steady;
    cache
        .tell(START, 0, honest, START.wall + 100_000, Some("known"))
        .unwrap();
    for key in 1..100 {
        cache.look_up(now, key, many);
    }
    cache.look_up(now, 1000, honest);
    let mut count = 0;
    let mut last = None;
    while let Some(&key) = cache.next_question() {
        (count, last) = (count + 1, Some(key));
    }
    assert_eq!((count, last), (9, Some(1000)));
    for key in 2000..12_000 {
        cache.look_up(now, key, many);
        cache.tell(START, key, many, START.wall + 60, None).unwrap();
        assert!(cache.iter(now).count() <= 4096);
    }
    assert_eq!(cache.look_up(now, 0, honest), Found::Is("known"));
}

#[test]
fn lines_may_be_anything() {
    let mut noise = Noise::new(5);
    let lines: [&[u8]; 4] = [
        b"nfsd 192.0.2.7 1700000000 *\n",
        b"1000 50 3 1 2 3\n",
        b"* / 5 0 1 1 0 fsloc 1 a b 0 uuid \\x00112233445566778899aabbccddeeff secinfo 1 1 0\n",
        b"* 1 \\x00000000 99 /srv\n",
    ];
    for round in 0..40_000 {
        let mut line = noise.damage(lines[round % lines.len()]);
        if noise.below(2) == 0 {
            line.push(b'\n');
        }
        let _ = export::told_domain(&line);
        let _ = export::told_groups(&line);
        let _ = export::told_export(&line);
        let _ = export::told_path(&line);
        let handle = Handle::new(&line[..line.len().min(128)]).unwrap();
        let _ = parse(&handle);
    }
}
