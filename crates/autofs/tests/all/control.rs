use abi::Errno;
use autofs::control::{Command, Control, PATH_MAX, SIZE};

fn control(version: [u32; 2], size: u32, argument: [u32; 2]) -> Control {
    let words = [version[0], version[1], size, 9, argument[0], argument[1]];
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_ne_bytes()).collect();
    Control::decode(bytes.as_slice().try_into().unwrap())
}

fn plain() -> Control {
    control([1, 1], SIZE as u32, [0, 0])
}

#[test]
fn commands_have_the_numbers_of_linux() {
    // As `_IOWR(0x93, 0x71..=0x7e, struct autofs_dev_ioctl)` gives them.
    assert_eq!(Command::of(0xc018_9371), Ok(Command::Version));
    assert_eq!(Command::Expire.number(), 0xc018_937c);
    assert_eq!(Command::of(0xc018_9374), Ok(Command::OpenMount));
    assert_eq!(Command::of(0xc018_9376), Ok(Command::Ready));
    assert_eq!(Command::of(0xc018_937c), Ok(Command::Expire));
    assert_eq!(Command::of(0xc018_937e), Ok(Command::IsMountPoint));
    for wrong in [0xc018_9370, 0xc018_937f, 0xc018_9271, 0] {
        assert_eq!(Command::of(wrong), Err(Errno::ENOTTY));
    }
}

#[test]
fn a_control_goes_both_ways() {
    let mut there = control([1, 0], 30, [3, 4]);
    assert_eq!((there.fd, there.word(0), there.word(1)), (9, 3, 4));
    assert_eq!(Control::decode(&there.encode()), there);
    there.set_number(1 << 40);
    assert_eq!(there.number(), 1 << 40);
    there.set_words([5, 6]);
    there.set_word(7);
    assert_eq!((there.word(0), there.word(1)), (7, 6));
}

#[test]
fn a_call_of_the_daemon_is_one_that_is_taken() {
    let mut there = Control::new(9, 5);
    assert_eq!((there.fd, there.path_len()), (9, Ok(5)));
    assert_eq!(there.check(Command::OpenMount, b"/net\0"), Ok(&b"/net"[..]));
    assert_eq!(Control::new(9, 0), plain());
}

#[test]
fn a_size_is_checked_before_anything_is_read() {
    let len = |size: usize| control([1, 1], size as u32, [0, 0]).path_len();
    assert_eq!(len(SIZE), Ok(0));
    assert_eq!(len(SIZE + PATH_MAX), Ok(PATH_MAX));
    assert_eq!(len(SIZE - 1), Err(Errno::EINVAL));
    assert_eq!(len(0), Err(Errno::EINVAL));
    assert_eq!(len(SIZE + PATH_MAX + 1), Err(Errno::ENAMETOOLONG));
    assert_eq!(len(u32::MAX as usize), Err(Errno::ENAMETOOLONG));
}

#[test]
fn a_newer_version_is_refused_and_the_own_one_told() {
    for wrong in [[2, 1], [0, 1], [1, 2]] {
        let mut there = control(wrong, SIZE as u32, [0, 0]);
        assert_eq!(there.check(Command::Ready, b""), Err(Errno::EINVAL));
        assert_eq!(there, plain());
    }
    let mut old = control([1, 0], SIZE as u32, [0, 0]);
    assert_eq!(old.check(Command::Version, b""), Ok(&b""[..]));
    assert_eq!(old, plain());
}

#[test]
fn a_path_ends_and_has_a_slash() {
    let check = |command, path| plain().check(command, path);
    assert_eq!(check(Command::OpenMount, b"/net\0"), Ok(&b"/net"[..]));
    assert_eq!(check(Command::OpenMount, b"/net\0x\0"), Ok(&b"/net"[..]));
    for wrong in [&b"/net"[..], b"net\0", b"\0", b""] {
        assert_eq!(check(Command::OpenMount, wrong), Err(Errno::EINVAL));
        assert_eq!(check(Command::IsMountPoint, wrong), Err(Errno::EINVAL));
    }
    assert_eq!(check(Command::Timeout, b"net\0"), Ok(&b"net"[..]));
    assert_eq!(check(Command::Timeout, b"/net\0"), Err(Errno::EINVAL));
}

#[test]
fn a_failure_is_an_error_whatever_the_daemon_says() {
    let failure = |status: i32| control([1, 1], 24, [1, status as u32]).failure();
    assert_eq!(failure(-19), Errno::ENODEV);
    for odd in [0, 19, -4096, i32::MIN] {
        assert_eq!(failure(odd), Errno::ENOENT);
    }
}

#[test]
fn few_calls_are_for_everybody() {
    assert!(Command::Version.is_harmless() && Command::IsMountPoint.is_harmless());
    assert!(!Command::Ready.is_harmless() && !Command::OpenMount.is_harmless());
}
