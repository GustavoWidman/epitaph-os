//! One opening of a file of `/proc` reads one text of it, from when the
//! reading began, in pieces of any size and whatever changes meanwhile.

use std::fmt::Debug;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use cases::fail;
use cases::identity::expect;
use cases::raw::{at, call, text, Sys};

const PR_SET_NAME: u64 = 15;

fn must<T>(result: Result<T, impl Debug>, what: &str) -> T {
    result.unwrap_or_else(|err| fail(format!("{what} failed: {err:?}")))
}

fn rename(name: &str) {
    must(call(Sys::prctl, [PR_SET_NAME, at(&text(name))]), "prctl");
}

/// The first line of what is left to read of `file`, after `start`.
fn first_line(start: &[u8], file: &mut File) -> String {
    let mut rest = String::new();
    must(file.read_to_string(&mut rest), "the rest");
    let whole = String::from_utf8_lossy(start).into_owned() + &rest;
    whole.lines().next().unwrap_or_default().to_owned()
}

fn main() {
    rename("before");
    let mut file = must(File::open("/proc/self/status"), "the status");
    let mut start = [0; 8];
    must(file.read_exact(&mut start), "the start");
    rename("a-longer-name");
    expect(
        first_line(&start, &mut file).as_str(),
        "Name:\tbefore",
        "the name a reading goes on with",
    );
    must(file.seek(SeekFrom::Start(0)), "the way back");
    expect(
        first_line(&[], &mut file).as_str(),
        "Name:\ta-longer-name",
        "the name read from the start again",
    );
}
