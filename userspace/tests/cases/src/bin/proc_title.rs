//! A program that writes a title over its arguments, and on into the
//! environment behind them, shows all of it in `/proc/self/cmdline`.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

use cases::identity::{expect, must};
use cases::memory::{file, Region, MAP_FIXED, MAP_PRIVATE, PAGE, PROT_READ};
use cases::raw::{call, Sys};

const PR_SET_MM: u64 = 35;
const ARG_START: u64 = 8;
const ARG_END: u64 = 9;
const ENV_START: u64 = 10;
const ENV_END: u64 = 11;

/// Where the arguments begin, how long they are, and how long the
/// environment behind them.
const START: usize = 1000;
const ARGS: usize = 100;
const ENV: usize = 200;
/// An environment that makes room for more than a page.
const LONG_ENV: u64 = PAGE as u64 + 1000;

/// Says where the arguments or the environment begin or end.
fn set(which: u64, address: u64) {
    let set = call(Sys::prctl, [PR_SET_MM, which, address, 0, 0]);
    must(set, "PR_SET_MM");
}

/// Puts `text` where the arguments are, with zeros around it.
fn write(region: &Region, text: &[u8]) {
    // SAFETY: only this function uses the memory, and the text fits in it.
    let memory = unsafe { std::slice::from_raw_parts_mut(region.at, 2 * PAGE) };
    memory.fill(0);
    memory[START..][..text.len()].copy_from_slice(text);
}

/// Maps a file of letters over a page of `region`.
fn cover(region: &Region, page: usize) {
    let letters = file(1);
    must(letters.write_all_at(&[b'f'; PAGE], 0), "letters");
    let at = region.page(page) as u64;
    let (protection, flags) = (PROT_READ as u64, (MAP_PRIVATE | MAP_FIXED) as u64);
    let fd = letters.as_raw_fd() as u64;
    let mapped = call(Sys::mmap, [at, PAGE as u64, protection, flags, fd]);
    must(mapped, "mmap");
}

fn expect_cmdline(wanted: &[u8], what: &str) {
    let path = "/proc/self/cmdline";
    let whole = must(fs::read(path), path);
    let show = |text: &[u8]| String::from_utf8_lossy(text).into_owned();
    expect(show(&whole), show(wanted), what);
    let file = must(File::open(path), path);
    let mut piece = [0; 50];
    for at in [
        0,
        1,
        60,
        ARGS - 1,
        ARGS,
        ARGS + 20,
        wanted.len(),
        PAGE,
        PAGE + 1,
    ] {
        let got = must(file.read_at(&mut piece, at as u64), path);
        let rest = wanted.get(at..).unwrap_or_default();
        let rest = &rest[..rest.len().min(piece.len())];
        expect(show(&piece[..got]), show(rest), &format!("{what}, at {at}"));
    }
}

fn main() {
    let region = Region::anonymous(3, MAP_PRIVATE);
    let start = (region.at as usize + START) as u64;
    let (args, env) = (ARGS as u64, ENV as u64);
    for (which, address) in [
        (ARG_START, start),
        (ARG_END, start + args),
        (ENV_START, start + args),
        (ENV_END, start + args + env),
    ] {
        set(which, address);
    }

    // Arguments that end in a zero are shown up to their end and no further.
    let mut text = [b'a'; ARGS + ENV];
    text[ARGS - 1] = 0;
    write(&region, &text);
    expect_cmdline(&text[..ARGS], "arguments");
    write(&region, b"short\0title");
    let mut short = [0; ARGS];
    short[..11].copy_from_slice(b"short\0title");
    expect_cmdline(&short, "a title shorter than the arguments");

    // Any others are a title, which ends with its first zero.
    let mut title = [b't'; ARGS + 51];
    title[ARGS + 50] = 0;
    write(&region, &title);
    expect_cmdline(&title, "a title longer than the arguments");
    title[10] = 0;
    write(&region, &title);
    expect_cmdline(&title[..11], "a title with a zero in it");
    let long = [b'l'; PAGE + 500];
    write(&region, &long);
    expect_cmdline(&long[..ARGS + ENV], "a title up to the environment's end");
    set(ENV_END, start + args + LONG_ENV);
    expect_cmdline(&long[..PAGE], "a title of more than a page");
    set(ENV_START, start + args + 1);
    expect_cmdline(&long[..ARGS], "a title with the environment elsewhere");
    set(ENV_START, start + args);
    region.unmap(1..3);
    expect_cmdline(&long[..PAGE - START], "a title up to memory that is gone");

    // Nobody who lists the processes has to wait for a page of a file.
    cover(&region, 1);
    expect_cmdline(&long[..PAGE - START], "a title up to a file");
    cover(&region, 0);
    expect_cmdline(b"", "arguments in a file");
    let environ = must(fs::read("/proc/self/environ"), "environ");
    expect(environ.len(), 0, "an environment in a file");
}
