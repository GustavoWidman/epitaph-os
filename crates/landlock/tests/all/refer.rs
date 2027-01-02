//! Links and renames from one directory into another. The cases follow those
//! of `tools/testing/selftests/landlock/fs_test.c` in Linux.

use crate::common;

use abi::Errno;
use common::*;
use landlock::{Domain, Fs, Moved, Refer};

const EVERY: Fs = Fs(0xffff);

fn moved(path: &str) -> Moved {
    Moved {
        object: object(path),
        is_dir: !path.ends_with(".f"),
    }
}

/// What making a file of the kind of `path` takes, and removing it.
fn make(path: &str) -> Fs {
    if path.ends_with(".f") {
        MAKE
    } else {
        MAKE_DIR
    }
}

fn remove(path: &str) -> Fs {
    if path.ends_with(".f") {
        REMOVE
    } else {
        REMOVE_DIR
    }
}

struct Call<'a> {
    limits: &'a Domain,
    from: &'a str,
    to: &'a str,
    mount: &'a str,
}

impl Call<'_> {
    fn run(&self, back: Option<&str>, takes: Fs, gives: Fs) -> Result<(), Errno> {
        let Call {
            limits,
            from,
            to,
            mount,
        } = *self;
        limits.may_refer(Refer {
            moved: moved(from),
            back: back.map(moved),
            from: up(parent(from).unwrap(), mount),
            to: up(to, mount),
            above: up(mount, "/"),
            takes,
            gives,
        })
    }

    fn link(&self) -> Result<(), Errno> {
        self.run(None, Fs(0), make(self.from))
    }

    fn rename(&self) -> Result<(), Errno> {
        self.run(None, remove(self.from), make(self.from))
    }

    /// Changes places with `back`, which is in the other directory.
    fn exchange(&self, back: &str) -> Result<(), Errno> {
        let takes = remove(self.from) | make(back);
        let gives = make(self.from) | remove(back);
        self.run(Some(back), takes, gives)
    }
}

fn call<'a>(limits: &'a Domain, from: &'a str, to: &'a str) -> Call<'a> {
    Call {
        limits,
        from,
        to,
        mount: "/",
    }
}

#[test]
fn a_move_is_denied_though_nobody_handles_it() {
    let limits = domain(&[ruleset(EXECUTE, &[("/a", EXECUTE)])]);
    assert_eq!(
        call(&limits, "/a/x/1.f", "/a/y").rename(),
        Err(Errno::EXDEV)
    );
    assert_eq!(call(&limits, "/a/x/1.f", "/a/y").link(), Err(Errno::EXDEV));
}

#[test]
fn a_move_takes_the_right_on_both_sides() {
    let handled = EXECUTE | REFER;
    let one = domain(&[ruleset(handled, &[("/a", REFER)])]);
    assert_eq!(call(&one, "/a/x/1.f", "/b").rename(), Err(Errno::EXDEV));
    assert_eq!(call(&one, "/b/1.f", "/a/x").rename(), Err(Errno::EXDEV));
    assert_eq!(call(&one, "/a/x/1.f", "/a/y").rename(), Ok(()));
    let both = domain(&[ruleset(handled, &[("/a", REFER), ("/b", REFER)])]);
    assert_eq!(call(&both, "/a/x/1.f", "/b").rename(), Ok(()));
    assert_eq!(call(&both, "/a/x/1.f", "/b").exchange("/b/2.f"), Ok(()));
}

#[test]
fn a_missing_right_of_the_call_comes_first() {
    let handled = MAKE | REMOVE | REFER;
    let to = domain(&[ruleset(handled, &[("/a", REFER | REMOVE), ("/b", REFER)])]);
    assert_eq!(call(&to, "/a/1.f", "/b").rename(), Err(Errno::EACCES));
    assert_eq!(call(&to, "/a/1.f", "/b").link(), Err(Errno::EACCES));
    let no_refer = domain(&[ruleset(handled, &[("/a", REMOVE), ("/b", MAKE)])]);
    assert_eq!(call(&no_refer, "/a/1.f", "/b").rename(), Err(Errno::EXDEV));
    assert_eq!(
        call(&no_refer, "/a/1.f", "/b").exchange("/b/2.f"),
        Err(Errno::EACCES)
    );
}

#[test]
fn a_move_wins_no_right() {
    let handled = READ | REFER;
    let limits = domain(&[ruleset(
        handled,
        &[("/a", REFER), ("/a/open", READ | REFER)],
    )]);
    let shut_to_open = call(&limits, "/a/shut/1.f", "/a/open");
    assert_eq!(shut_to_open.rename(), Err(Errno::EXDEV));
    assert_eq!(shut_to_open.link(), Err(Errno::EXDEV));
    let open_to_shut = call(&limits, "/a/open/1.f", "/a/shut");
    assert_eq!(open_to_shut.rename(), Ok(()));
    assert_eq!(
        open_to_shut.exchange("/a/shut/2.f"),
        Err(Errno::EXDEV),
        "the other file would win one"
    );
}

#[test]
fn a_file_keeps_the_rights_of_its_own_rule() {
    let limits = domain(&[ruleset(
        READ | REFER,
        &[
            ("/a", REFER),
            ("/a/open", READ | REFER),
            ("/a/shut/1.f", READ),
        ],
    )]);
    assert_eq!(call(&limits, "/a/shut/1.f", "/a/open").rename(), Ok(()));
    assert_eq!(
        call(&limits, "/a/shut/2.f", "/a/open").rename(),
        Err(Errno::EXDEV)
    );
}

#[test]
fn a_file_wins_nothing_from_rights_on_directories() {
    let limits = domain(&[ruleset(
        READ_DIR | REFER,
        &[("/a", REFER), ("/a/open", READ_DIR | REFER)],
    )]);
    assert_eq!(call(&limits, "/a/shut/1.f", "/a/open").rename(), Ok(()));
    assert_eq!(
        call(&limits, "/a/shut/dir", "/a/open").rename(),
        Err(Errno::EXDEV)
    );
}

#[test]
fn layers_are_compared_one_by_one() {
    let outer = ruleset(READ | REFER, &[("/a", READ | REFER)]);
    let inner = ruleset(WRITE | REFER, &[("/a", REFER), ("/a/open", WRITE | REFER)]);
    let limits = domain(&[outer, inner]);
    assert_eq!(
        call(&limits, "/a/shut/1.f", "/a/open").rename(),
        Err(Errno::EXDEV)
    );
    assert_eq!(call(&limits, "/a/open/1.f", "/a/shut").rename(), Ok(()));
}

#[test]
fn a_rule_above_the_mount_counts() {
    let rest = EVERY & !WRITE;
    let limits = domain(&[ruleset(EVERY, &[("/mnt", rest)])]);
    let call = Call {
        limits: &limits,
        from: "/mnt/disk/a/1.f",
        to: "/mnt/disk/b",
        mount: "/mnt/disk",
    };
    assert_eq!(call.rename(), Ok(()));
    assert_eq!(call.link(), Ok(()));
    let shut = domain(&[ruleset(EVERY, &[("/mnt/disk/a", rest)])]);
    let call = Call {
        limits: &shut,
        ..call
    };
    assert_eq!(call.rename(), Err(Errno::EACCES));
}
