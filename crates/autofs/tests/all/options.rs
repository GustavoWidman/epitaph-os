use abi::Errno;
use autofs::options::{check, Current, Options, Shown};

const SYSTEMD: &str = "fd=42,pgrp=1,minproto=5,maxproto=5,direct";

fn parse(text: &str) -> Result<Options, Errno> {
    Options::parse(text.as_bytes())
}

const NOW: Current = Current {
    pipe: Some((42, 9000)),
    pgrp: 1,
    uid: 0,
    gid: 0,
    timeout: 600,
};

#[test]
fn the_options_of_systemd_are_taken_and_shown() {
    let options = parse(SYSTEMD).unwrap();
    assert_eq!((options.fd, options.pgrp), (42, Some(1)));
    assert_eq!((options.uid, options.gid), (None, None));
    assert_eq!(options.shown.kind(), 2);
    assert_eq!(
        options.shown.text(&NOW),
        ",fd=42,pgrp=1,timeout=600,minproto=5,maxproto=5,direct,pipe_ino=9000"
    );
}

#[test]
fn all_options_are_shown_again() {
    let options = parse("offset,strictexpire,ignore,fd=3,uid=0x10,gid=010,").unwrap();
    assert_eq!((options.uid, options.gid), (Some(16), Some(8)));
    assert!(options.shown.is_strict);
    assert_eq!(options.shown.kind(), 4);
    let now = Current {
        pipe: None,
        uid: 16,
        gid: 8,
        ..NOW
    };
    assert_eq!(
        options.shown.text(&now),
        ",fd=-1,uid=16,gid=8,pgrp=1,timeout=600,minproto=3,maxproto=5,offset,\
         strictexpire,ignore,pipe_ino=-1"
    );
}

#[test]
fn an_autofs_is_indirect_unless_it_says_otherwise() {
    // This is how `automount` asks for the protocol.
    let text = "fd=4,pgrp=1,minproto=3,maxproto=5";
    for (text, kind) in [
        (text.into(), 1),
        (format!("{text},indirect"), 1),
        (format!("{text},direct,indirect"), 1),
        (format!("{text},indirect,direct"), 2),
    ] {
        let shown = parse(&text).unwrap().shown;
        assert_eq!((shown.kind(), shown.is_indirect()), (kind, kind == 1));
        let word = if kind == 1 { ",indirect," } else { ",direct," };
        assert!(shown.text(&NOW).contains(word), "{text}");
    }
}

#[test]
fn what_is_missing_unknown_or_no_number_is_refused() {
    for wrong in [
        "",
        "direct",
        "fd=42,direct,minproto=6",
        "fd=42,direct,maxproto=4",
        "fd=42,direct,size=1",
        "fd=42,direct=1",
        "fd,direct",
        "fd=,direct",
        "fd=+4,direct",
        "fd=-1,direct",
        "fd=4294967296,direct",
        "fd=42,direct,uid=-1",
        "fd=42,direct,\u{e9}",
    ] {
        assert_eq!(parse(wrong), Err(Errno::EINVAL), "{wrong}");
    }
    assert_eq!(Options::parse(b"fd=4,direct,\xff"), Err(Errno::EINVAL));
}

#[test]
fn options_are_checked_before_all_are_there() {
    for text in ["", "fd=42", "direct", "pgrp=1,minproto=5"] {
        assert_eq!(check(text.as_bytes()), Ok(()), "{text}");
    }
    assert_eq!(check(b"fd=42,size=1"), Err(Errno::EINVAL));
}

#[test]
fn what_stays_is_shown_as_mount_takes_it() {
    for text in [
        "minproto=5,maxproto=5,direct",
        "minproto=3,maxproto=6,indirect,strictexpire",
        "minproto=4,maxproto=5,offset,strictexpire,ignore",
    ] {
        let shown = Shown::parse(text.as_bytes()).unwrap();
        assert_eq!(shown.settings(), text);
        assert_eq!(parse(&format!("fd=3,{text}")).unwrap().shown, shown);
    }
    assert_eq!(Shown::parse(b"minproto=6"), Err(Errno::EINVAL));
}
