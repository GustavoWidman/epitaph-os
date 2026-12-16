// standalone: Declares socketpair with different Rust types from other tests.
//! Every transition of user and group ids the `set*id` calls allow and
//! refuse, from a table; the supplementary groups; and that ids belong to
//! one thread and pass to its children and to the sockets it makes.

use std::ffi::{c_int, c_void};

use cases::fail;
use cases::identity::{become_user, expect, isolated, must, Identity};
use cases::raw::{call, Sys, EINVAL, EPERM, KEEP};
use cases::sys;

#[derive(Clone, Copy, Debug)]
enum Change {
    Set(u32),
    Re(u32, u32),
    Res(u32, u32, u32),
    /// The filesystem id, and the old one it returns.
    Fs(u32, u32),
}
use Change::{Fs, Re, Res, Set};

struct Row {
    /// Real, effective, saved. An effective 0 has `CAP_SETUID` for the
    /// user ids and is given `CAP_SETGID` for the group ids.
    start: [u32; 3],
    change: Change,
    /// Real, effective, saved, filesystem, or the error.
    end: Result<[u32; 4], i32>,
}

const fn row(start: [u32; 3], change: Change, end: Result<[u32; 4], i32>) -> Row {
    Row { start, change, end }
}

const ROOT: [u32; 3] = [0, 0, 0];
/// Three different ids without privileges.
const MIXED: [u32; 3] = [1000, 1001, 1002];

const TABLE: &[Row] = &[
    row(ROOT, Set(1000), Ok([1000; 4])),
    row([1000, 0, 0], Set(1001), Ok([1001; 4])),
    row([0, 1000, 0], Set(0), Ok([0; 4])),
    row([0, 1000, 0], Set(1000), Err(EPERM)),
    row([1000; 3], Set(1000), Ok([1000; 4])),
    row([1000; 3], Set(0), Err(EPERM)),
    row([1000, 1000, 1001], Set(1001), Ok([1000, 1001, 1001, 1001])),
    row(MIXED, Set(1001), Err(EPERM)),
    row(ROOT, Set(KEEP), Err(EINVAL)),
    row(ROOT, Re(1000, 1001), Ok([1000, 1001, 1001, 1001])),
    row(ROOT, Re(KEEP, 1000), Ok([0, 1000, 1000, 1000])),
    row(ROOT, Re(1000, KEEP), Ok([1000, 0, 0, 0])),
    row(MIXED, Re(KEEP, KEEP), Ok([1000, 1001, 1002, 1001])),
    row(MIXED, Re(1001, KEEP), Ok([1001, 1001, 1001, 1001])),
    row(MIXED, Re(1001, 1000), Ok([1001, 1000, 1000, 1000])),
    row(MIXED, Re(KEEP, 1002), Ok([1000, 1002, 1002, 1002])),
    row(MIXED, Re(KEEP, 1000), Ok([1000, 1000, 1002, 1000])),
    row(MIXED, Re(1002, KEEP), Err(EPERM)),
    row(MIXED, Re(KEEP, 1003), Err(EPERM)),
    row(ROOT, Res(1000, 1001, 1002), Ok([1000, 1001, 1002, 1001])),
    row(ROOT, Res(KEEP, 1000, KEEP), Ok([0, 1000, 0, 1000])),
    row(MIXED, Res(1002, 1000, 1001), Ok([1002, 1000, 1001, 1000])),
    row(MIXED, Res(KEEP, 1002, KEEP), Ok([1000, 1002, 1002, 1002])),
    row(MIXED, Res(KEEP, KEEP, 1003), Err(EPERM)),
    row(MIXED, Res(1003, KEEP, KEEP), Err(EPERM)),
    row(MIXED, Res(KEEP, 0, KEEP), Err(EPERM)),
    row(ROOT, Fs(1000, 0), Ok([0, 0, 0, 1000])),
    row(MIXED, Fs(1002, 1001), Ok([1000, 1001, 1002, 1002])),
    row(MIXED, Fs(1003, 1001), Ok([1000, 1001, 1002, 1001])),
    row(MIXED, Fs(KEEP, 1001), Ok([1000, 1001, 1002, 1001])),
];

/// The calls on user ids or on group ids.
struct Calls {
    set: Sys,
    re: Sys,
    res: Sys,
    fs: Sys,
    get: Sys,
}

const USERS: Calls = Calls {
    set: Sys::setuid,
    re: Sys::setreuid,
    res: Sys::setresuid,
    fs: Sys::setfsuid,
    get: Sys::getresuid,
};
const GROUPS: Calls = Calls {
    set: Sys::setgid,
    re: Sys::setregid,
    res: Sys::setresgid,
    fs: Sys::setfsgid,
    get: Sys::getresgid,
};

fn check_row(calls: &Calls, row: &Row, groups: bool) {
    let what = format!(
        "{} {:?} from {:?}",
        if groups { "groups" } else { "users" },
        row.change,
        row.start
    );
    must(call(calls.res, row.start.map(u64::from)), &what);
    if groups && row.start[1] != 0 {
        must(call(Sys::setresuid, [1000u64; 3]), &what);
    }
    let result = match row.change {
        Set(id) => call(calls.set, [id.into()]),
        Re(real, effective) => call(calls.re, [real, effective].map(u64::from)),
        Res(real, effective, saved) => call(calls.res, [real, effective, saved].map(u64::from)),
        Fs(id, old) => {
            expect(call(calls.fs, [id.into()]), Ok(old.into()), &what);
            Ok(0)
        }
    };
    expect(result, row.end.map(|_| 0), &what);
    let [real, effective, saved] = row.start;
    let end = row.end.unwrap_or([real, effective, saved, effective]);
    let mut ids = [0u32; 3];
    let addresses = [0, 1, 2].map(|index| &raw mut ids[index] as u64);
    must(call(calls.get, addresses), &what);
    // An id nobody can have changes nothing and tells the one in use.
    let filesystem = must(call(calls.fs, [KEEP.into()]), &what) as u32;
    expect([ids[0], ids[1], ids[2], filesystem], end, &what);
}

fn supplementary_groups() {
    let set = |groups: &[u32]| {
        call(
            Sys::setgroups,
            [groups.len() as u64, groups.as_ptr() as u64],
        )
    };
    must(set(&[70, 30, 50]), "setgroups");
    let mut groups = [0u32; 4];
    let address = groups.as_mut_ptr() as u64;
    expect(call(Sys::getgroups, [0, 0]), Ok(3), "getgroups size");
    expect(
        call(Sys::getgroups, [2, address]),
        Err(EINVAL),
        "getgroups into too little room",
    );
    expect(call(Sys::getgroups, [4, address]), Ok(3), "getgroups");
    expect(groups, [30, 50, 70, 0], "the groups");
    expect(Identity::own().groups, vec![30, 50, 70], "status groups");
    expect(set(&[KEEP]), Err(EINVAL), "setgroups of -1");
    expect(
        call(Sys::setgroups, [65537, address]),
        Err(EINVAL),
        "setgroups past NGROUPS_MAX",
    );
    must(call(Sys::setresuid, [1000u64; 3]), "setresuid");
    expect(set(&[]), Err(EPERM), "setgroups without CAP_SETGID");
    expect(Identity::own().groups.len(), 3, "groups after a refusal");
}

/// A thread's ids are its own, and what it forks has them.
fn per_thread() {
    let theirs = std::thread::spawn(|| {
        must(call(Sys::setresuid, [1000, 1001, 1002]), "setresuid");
        let child = sys::spawn(|| {
            expect(
                Identity::own().uids,
                [1000, 1001, 1002, 1001],
                "ids of a thread's child",
            );
            0
        });
        sys::wait(child)
    });
    let status = theirs.join().unwrap_or(-1);
    if status != 0 {
        fail("the child of a thread with other ids failed");
    }
    expect(Identity::own().uids, [0; 4], "ids beside the thread");
}

const AF_UNIX: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const SOL_SOCKET: c_int = 1;
const SO_PASSCRED: c_int = 16;
const SO_PEERCRED: c_int = 17;
const SCM_CREDENTIALS: c_int = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

#[repr(C)]
struct Message {
    name: *mut c_void,
    name_len: u32,
    vectors: *mut [u64; 2],
    vector_count: usize,
    control: *mut c_void,
    control_len: usize,
    flags: c_int,
}

/// A control message that holds credentials, with its padding.
#[repr(C)]
struct Control {
    len: usize,
    level: c_int,
    kind: c_int,
    cred: Ucred,
    padding: u32,
}

extern "C" {
    fn socketpair(domain: c_int, kind: c_int, protocol: c_int, fds: *mut c_int) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32)
        -> c_int;
    fn sendmsg(fd: c_int, message: *const Message, flags: c_int) -> isize;
    fn recvmsg(fd: c_int, message: *mut Message, flags: c_int) -> isize;
}

/// Sends or receives one byte with credentials.
fn exchange(fd: c_int, send: Option<Ucred>) -> Result<Ucred, i32> {
    let mut byte = 0u8;
    let mut vector = [&raw mut byte as u64, 1];
    let mut control = Control {
        len: 16 + size_of::<Ucred>(),
        level: SOL_SOCKET,
        kind: SCM_CREDENTIALS,
        cred: send.unwrap_or_default(),
        padding: 0,
    };
    let mut message = Message {
        name: std::ptr::null_mut(),
        name_len: 0,
        vectors: &mut vector,
        vector_count: 1,
        control: (&raw mut control).cast(),
        control_len: size_of::<Control>(),
        flags: 0,
    };
    // SAFETY: `message` describes buffers that outlive the calls.
    let moved = unsafe {
        match send {
            Some(_) => sendmsg(fd, &message, 0),
            None => recvmsg(fd, &mut message, 0),
        }
    };
    if moved == 1 {
        Ok(control.cred)
    } else {
        Err(sys::errno())
    }
}

/// What `SO_PEERCRED` and `SCM_CREDENTIALS` say about a process, and what
/// it may claim there.
fn socket_credentials() {
    must(call(Sys::setresgid, [2000, 2001, 2002]), "setresgid");
    must(call(Sys::setresuid, [1000, 1001, 1002]), "setresuid");
    let mut fds = [0; 2];
    let mut peer = Ucred::default();
    let mut len = size_of::<Ucred>() as u32;
    let on: c_int = 1;
    // SAFETY: the pointers are to locals of the sizes given.
    let done = unsafe {
        socketpair(AF_UNIX, SOCK_DGRAM, 0, fds.as_mut_ptr())
            | setsockopt(fds[1], SOL_SOCKET, SO_PASSCRED, (&raw const on).cast(), 4)
            | getsockopt(
                fds[0],
                SOL_SOCKET,
                SO_PEERCRED,
                (&raw mut peer).cast(),
                &mut len,
            )
    };
    expect(done, 0, "a socket pair with SO_PASSCRED");
    let pid = std::process::id() as i32;
    let claim = |uid, gid| Ucred { pid, uid, gid };
    expect(peer, claim(1001, 2001), "SO_PEERCRED");
    for (uid, gid) in [(1000, 2000), (1001, 2001), (1002, 2002)] {
        must(
            exchange(fds[0], Some(claim(uid, gid))),
            "a claim of an own id",
        );
        expect(
            exchange(fds[1], None),
            Ok(claim(uid, gid)),
            "SCM_CREDENTIALS",
        );
    }
    let strangers = [
        claim(1003, 2000),
        claim(1000, 2003),
        Ucred {
            pid: 1,
            ..claim(1000, 2000)
        },
    ];
    for stranger in strangers {
        expect(
            exchange(fds[0], Some(stranger)),
            Err(EPERM),
            "a claim of another's id",
        );
    }
}

fn main() {
    // Each thread has ids of its own.
    for row in TABLE {
        for (calls, groups) in [(&USERS, false), (&GROUPS, true)] {
            let checked = std::thread::spawn(move || check_row(calls, row, groups)).join();
            expect(checked.is_ok(), true, "a thread with ids of its own");
        }
    }
    isolated(supplementary_groups);
    isolated(per_thread);
    isolated(socket_credentials);
    isolated(|| {
        become_user(1000, 1000, &[50]);
        let identity = Identity::own();
        expect(identity.uids, [1000; 4], "uids");
        expect(identity.gids, [1000; 4], "gids");
        expect(identity.permitted, 0, "capabilities after root left");
        expect(identity.dumpable, 0, "dumpable after a change of user");
    });
}
