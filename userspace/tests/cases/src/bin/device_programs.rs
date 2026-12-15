//! BPF programs that limit the devices of a control group: which are taken,
//! how they are attached, and what they forbid to whom.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;

use cases::groups::{spawn_in, Group};
use cases::identity::{become_user, expect, isolated, must};
use cases::raw::*;
use cases::supervise::close;
use cases::{fail, sys};

const PROG_LOAD: u64 = 5;
const PROG_ATTACH: u64 = 8;
const PROG_DETACH: u64 = 9;
const PROG_GET_FD_BY_ID: u64 = 13;
const OBJ_GET_INFO_BY_FD: u64 = 15;
const PROG_QUERY: u64 = 16;

const CGROUP_DEVICE: u32 = 15;
const TO_DEVICES: u32 = 6;
const OVERRIDABLE: u32 = 1;
const SEVERAL: u32 = 2;
const REPLACE: u32 = 4;

const LOAD_WORD: u8 = 0x61;
const NOT_EQUAL: u8 = 0x55;
const SET: u8 = 0xb7;
const ADD: u8 = 0x07;
const EXIT: [u8; 8] = [0x95, 0, 0, 0, 0, 0, 0, 0];

/// `union bpf_attr`, as the words it is made of.
type Attributes = [u32; 36];

fn bpf(command: u64, attributes: &mut Attributes) -> Result<u64, i32> {
    let size = size_of::<Attributes>() as u64;
    call(Sys::bpf, [command, attributes.as_mut_ptr() as u64, size])
}

fn put(attributes: &mut Attributes, at: usize, address: u64) {
    attributes[at / 4] = address as u32;
    attributes[at / 4 + 1] = (address >> 32) as u32;
}

fn instruction(code: u8, to: u8, from: u8, offset: i16, value: i32) -> [u8; 8] {
    let ([o0, o1], [v0, v1, v2, v3]) = (offset.to_ne_bytes(), value.to_ne_bytes());
    [code, to | from << 4, o0, o1, v0, v1, v2, v3]
}

fn load(program: &[[u8; 8]]) -> Result<i32, i32> {
    let license = text("GPL");
    let mut attributes = [0; 36];
    attributes[0] = CGROUP_DEVICE;
    attributes[1] = program.len() as u32;
    put(&mut attributes, 8, program.as_ptr() as u64);
    put(&mut attributes, 16, at(&license));
    attributes[12] = u32::from_ne_bytes(*b"dev_");
    attributes[13] = u32::from_ne_bytes(*b"test");
    bpf(PROG_LOAD, &mut attributes).map(|fd| fd as i32)
}

/// A program that forbids all that is done with devices of `major`.
fn all_but(major: i32) -> i32 {
    let program = [
        instruction(LOAD_WORD, 2, 1, 4, 0),
        instruction(SET, 0, 0, 0, 0),
        instruction(NOT_EQUAL, 2, 0, 1, major),
        EXIT,
        instruction(SET, 0, 0, 0, 1),
        EXIT,
    ];
    must(load(&program), "BPF_PROG_LOAD")
}

fn attach(group: &File, program: i32, flags: u32, old: i32) -> Result<(), i32> {
    let mut attributes = [0; 36];
    attributes[0] = group.as_raw_fd() as u32;
    attributes[1] = program as u32;
    attributes[2] = TO_DEVICES;
    attributes[3] = flags;
    attributes[4] = old as u32;
    bpf(PROG_ATTACH, &mut attributes).map(|_| ())
}

fn detach(group: &File, program: i32) -> Result<(), i32> {
    let mut attributes = [0; 36];
    attributes[0] = group.as_raw_fd() as u32;
    attributes[1] = program as u32;
    attributes[2] = TO_DEVICES;
    bpf(PROG_DETACH, &mut attributes).map(|_| ())
}

/// The flags of the programs of `group` and the number of each, of which
/// there is room for `room`. Those of the groups above come too, if
/// `effective`.
fn query(group: &File, room: usize, effective: bool) -> Result<(u32, Vec<u32>), (i32, u32)> {
    let mut ids = [0u32; 8];
    let mut attributes = [0; 36];
    attributes[0] = group.as_raw_fd() as u32;
    attributes[1] = TO_DEVICES;
    attributes[2] = effective.into();
    put(&mut attributes, 16, ids.as_mut_ptr() as u64);
    attributes[6] = room as u32;
    let answer = bpf(PROG_QUERY, &mut attributes);
    match answer {
        Ok(_) => Ok((attributes[3], ids[..attributes[6] as usize].to_vec())),
        Err(errno) => Err((errno, attributes[6])),
    }
}

/// The number of the program at `fd`, after checking what else is said of
/// it.
fn number(fd: i32) -> u32 {
    let mut info = [0u32; 58];
    let mut attributes = [0; 36];
    attributes[0] = fd as u32;
    attributes[1] = size_of_val(&info) as u32;
    put(&mut attributes, 8, info.as_mut_ptr() as u64);
    must(
        bpf(OBJ_GET_INFO_BY_FD, &mut attributes),
        "BPF_OBJ_GET_INFO_BY_FD",
    );
    expect(info[0], CGROUP_DEVICE, "the type of the program");
    expect(info[5], 6 * 8, "the size of the program");
    expect(info[12], 0, "who loaded it");
    let name: Vec<u8> = info[16..18]
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .collect();
    expect(&name[..], b"dev_test", "its name");
    info[1]
}

/// What opening `path` gives to a process of `group`.
fn opened(group: &Group, path: &str, write: bool) -> i32 {
    let open = || match OpenOptions::new().read(!write).write(write).open(path) {
        Ok(_) => 0,
        Err(err) => err.raw_os_error().unwrap_or(-1),
    };
    exit_code(spawn_in(group, open))
}

fn exit_code(child: sys::Pid) -> i32 {
    sys::wait(child) >> 8
}

fn main() {
    refused();
    attached();
    alone();
    enforced();
}

fn refused() {
    let zero = instruction(SET, 0, 0, 0, 0);
    let wrong = |program: &[[u8; 8]], want: i32, what: &str| {
        expect(load(program), Err(want), what);
    };
    wrong(&[], E2BIG, "no instructions");
    wrong(&[zero], EINVAL, "no end");
    wrong(&[EXIT], EACCES, "an answer that nothing set");
    let outside = instruction(LOAD_WORD, 0, 1, 12, 0);
    wrong(&[outside, EXIT], EACCES, "a load past the request");
    wrong(&[zero, EXIT, EXIT], EINVAL, "what no way leads to");
    let back = instruction(0x05, 0, 0, -2, 0);
    wrong(&[zero, back, EXIT], EINVAL, "a loop without an end");
    wrong(&[instruction(0x1f, 0, 0, 0, 0)], EINVAL, "no end");
    let division = instruction(0x37, 0, 0, 0, 0);
    wrong(&[zero, division, EXIT], EINVAL, "a division by zero");
    wrong(
        &[instruction(0xff, 0, 0, 0, 0), EXIT],
        EINVAL,
        "an unknown one",
    );

    let mut attributes = [0; 36];
    expect(bpf(999, &mut attributes), Err(EINVAL), "an unknown command");
    let mut large = [0u32; 1024];
    large[1023] = 1;
    let args = [PROG_LOAD, large.as_mut_ptr() as u64, 4096];
    expect(call(Sys::bpf, args), Err(E2BIG), "an unknown field");
    isolated(|| {
        become_user(1000, 100, &[]);
        expect(load(&[zero, EXIT]), Err(EPERM), "by a user");
    });
}

fn open(group: &Group) -> File {
    File::open(group.at("")).unwrap_or_else(|err| fail(format!("open the group: {err}")))
}

fn attached() {
    let group = Group::new("devices", "");
    let below = group.below("below");
    let (dir, dir_below) = (open(&group), open(&below));
    let [one, two, three] = [1, 5, 99].map(all_but);
    let ids = [one, two, three].map(number);

    let null = File::open("/dev/null").expect("/dev/null");
    expect(attach(&null, one, SEVERAL, 0), Err(EBADF), "to a device");
    let itself = attach(&dir, dir.as_raw_fd(), SEVERAL, 0);
    expect(itself, Err(EINVAL), "something that is no program");
    let both = attach(&dir, one, SEVERAL | OVERRIDABLE, 0);
    expect(both, Err(EINVAL), "with two ways to share");

    expect(query(&dir, 8, false), Ok((0, vec![])), "no programs");
    must(attach(&dir, one, SEVERAL, 0), "attach");
    expect(attach(&dir, one, SEVERAL, 0), Err(EINVAL), "twice");
    expect(attach(&dir, two, 0, 0), Err(EPERM), "alone");
    must(attach(&dir, two, SEVERAL, 0), "attach another");
    must(attach(&dir_below, three, SEVERAL, 0), "attach below");
    let own = query(&dir, 8, false);
    expect(own, Ok((SEVERAL, vec![ids[0], ids[1]])), "its programs");
    expect(query(&dir, 1, false), Err((ENOSPC, 2)), "room for one");
    expect(query(&dir, 0, false).is_ok(), true, "only the count");
    let all = query(&dir_below, 8, true);
    expect(all, Ok((0, vec![ids[2], ids[0], ids[1]])), "all that run");

    let replace = |new, old| attach(&dir, new, SEVERAL | REPLACE, old);
    expect(replace(three, three), Err(ENOENT), "in place of no such");
    must(replace(three, one), "in place of the first");
    let own = query(&dir, 8, false);
    expect(own, Ok((SEVERAL, vec![ids[2], ids[1]])), "its programs");
    expect(detach(&dir, one), Err(ENOENT), "detach what is not there");

    let by_id = |id: u32| {
        let mut attributes = [0; 36];
        attributes[0] = id;
        bpf(PROG_GET_FD_BY_ID, &mut attributes).map(|fd| fd as i32)
    };
    // The group keeps a program that nobody has open.
    close(two);
    let again = must(by_id(ids[1]), "BPF_PROG_GET_FD_BY_ID");
    expect(number(again), ids[1], "its number");
    must(detach(&dir, again), "detach");
    must(detach(&dir, three), "detach the last");
    close(again);
    expect(query(&dir, 8, false), Ok((0, vec![])), "no programs");
    must(attach(&dir, one, 0, 0), "attach alone");
    must(detach(&dir, one), "detach it");
    close(one);
    close(three);
}

fn alone() {
    let group = Group::new("alone", "");
    let below = group.below("below");
    let (dir, dir_below) = (open(&group), open(&below));
    let (memory, terminals) = (all_but(1), all_but(5));
    must(attach(&dir, memory, 0, 0), "attach alone");
    expect(attach(&dir_below, terminals, 0, 0), Err(EPERM), "below it");
    must(detach(&dir, memory), "detach");
    must(attach(&dir, memory, OVERRIDABLE, 0), "attach for others");
    expect(opened(&below, "/dev/null", false), EPERM, "what it forbids");
    must(attach(&dir_below, terminals, 0, 0), "attach below it");
    expect(
        opened(&below, "/dev/null", false),
        0,
        "in place of the other",
    );
    expect(opened(&group, "/dev/null", false), EPERM, "above");
    close(memory);
    close(terminals);
}

fn enforced() {
    let group = Group::new("enforced", "");
    let below = group.below("below");
    let memory = all_but(1);
    // Reads of character devices other than of major 5 only.
    let reads = must(
        load(&[
            instruction(LOAD_WORD, 2, 1, 0, 0),
            instruction(SET, 0, 0, 0, 0),
            instruction(NOT_EQUAL, 2, 0, 1, 2 << 16 | 2),
            instruction(ADD, 0, 0, 0, 1),
            EXIT,
        ]),
        "BPF_PROG_LOAD",
    );
    must(attach(&open(&below), reads, SEVERAL, 0), "attach");
    expect(opened(&below, "/dev/zero", false), 0, "a read");
    expect(opened(&below, "/dev/zero", true), EPERM, "a write");
    expect(opened(&group, "/dev/zero", true), 0, "a write above");
    must(attach(&open(&group), memory, SEVERAL, 0), "attach above");
    expect(opened(&below, "/dev/zero", false), EPERM, "a read");
    expect(opened(&below, "/proc/self/stat", false), 0, "a file");

    let path = "/tmp/device_programs";
    let make = |major: u64, minor: u64| {
        let name = text(path);
        let here = -100i64 as u64;
        let result = call(Sys::mknodat, [here, at(&name), 0o20600, major << 8 | minor]);
        let _ = fs::remove_file(path);
        result.err().unwrap_or(0)
    };
    let access = || {
        let name = text("/dev/null");
        let here = -100i64 as u64;
        call(Sys::faccessat2, [here, at(&name), 4, 0])
            .err()
            .unwrap_or(0)
    };
    let ask = |what: &dyn Fn() -> i32| exit_code(spawn_in(&group, what));
    expect(ask(&|| make(1, 3)), EPERM, "mknod");
    expect(ask(&|| make(10, 3)), 0, "mknod of another");
    expect(ask(&|| make(0, 0)), 0, "a whiteout");
    expect(ask(&access), EPERM, "access");
    must(detach(&open(&group), memory), "detach");
    expect(ask(&|| make(1, 3)), 0, "mknod");
    expect(ask(&access), 0, "access");
    close(memory);
    close(reads);
}
