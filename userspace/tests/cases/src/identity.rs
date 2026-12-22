//! Who a thread is and what it may do, read back from the kernel, and
//! programs run with other credentials that report theirs.

use std::ffi::{c_int, c_ulong};
use std::fs;
use std::os::unix::fs::{chown, PermissionsExt};

use super::raw::{at, call, text, Sys};
use super::{fail, sys};

pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_FSETID: u32 = 4;
pub const CAP_KILL: u32 = 5;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SETPCAP: u32 = 8;
pub const CAP_NET_BIND_SERVICE: u32 = 10;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;
pub const CAP_SYS_CHROOT: u32 = 18;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_BOOT: u32 = 22;
pub const CAP_SYS_NICE: u32 = 23;
pub const CAP_SYS_RESOURCE: u32 = 24;
pub const CAP_SYS_TIME: u32 = 25;
pub const CAP_SYS_TTY_CONFIG: u32 = 26;
pub const CAP_MKNOD: u32 = 27;
pub const CAP_AUDIT_CONTROL: u32 = 30;
pub const CAP_SETFCAP: u32 = 31;
pub const CAP_PERFMON: u32 = 38;

pub const PR_GET_DUMPABLE: u64 = 3;
pub const PR_SET_DUMPABLE: u64 = 4;
pub const PR_SET_KEEPCAPS: u64 = 8;
pub const PR_SET_NO_NEW_PRIVS: u64 = 38;

const AT_SECURE: c_ulong = 23;

extern "C" {
    fn getauxval(kind: c_ulong) -> c_ulong;
}

/// The bit of one capability.
pub const fn cap(capability: u32) -> u64 {
    1 << capability
}

/// Every capability the kernel has.
pub fn all_caps() -> u64 {
    let last = fs::read_to_string("/proc/sys/kernel/cap_last_cap").unwrap_or_default();
    let last: u32 = last
        .trim()
        .parse()
        .unwrap_or_else(|_| fail(format!("cap_last_cap reads {last:?}")));
    (1 << (last + 1)) - 1
}

/// The credentials `/proc/self/status` shows, and what else a program
/// learns about its privileges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    /// Real, effective, saved, filesystem.
    pub uids: [u32; 4],
    pub gids: [u32; 4],
    pub groups: Vec<u32>,
    pub inheritable: u64,
    pub permitted: u64,
    pub effective: u64,
    pub bounding: u64,
    pub ambient: u64,
    pub no_new_privs: bool,
    pub dumpable: u64,
    /// `AT_SECURE`.
    pub secure: bool,
}

impl Identity {
    /// The calling thread's, which must be its process's first.
    pub fn own() -> Identity {
        let status = fs::read_to_string("/proc/self/status")
            .unwrap_or_else(|err| fail(format!("cannot read /proc/self/status: {err}")));
        let mut identity = Identity::parse(&status);
        identity.dumpable = call(Sys::prctl, [PR_GET_DUMPABLE]).unwrap_or(u64::MAX);
        // SAFETY: reading the auxiliary vector has no effect.
        identity.secure = unsafe { getauxval(AT_SECURE) } != 0;
        identity
    }

    fn parse(status: &str) -> Identity {
        let field = |name: &str| -> &str {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
                .unwrap_or_else(|| fail(format!("no {name} in\n{status}")))
                .trim()
        };
        let numbers = |name: &str| -> Vec<u32> {
            field(name)
                .split_whitespace()
                .map(|number| number.parse().unwrap_or(u32::MAX))
                .collect()
        };
        let ids = |name: &str| -> [u32; 4] {
            numbers(name)
                .try_into()
                .unwrap_or_else(|_| fail(format!("{name} is {:?}", field(name))))
        };
        let caps = |name: &str| u64::from_str_radix(field(name), 16).unwrap_or(u64::MAX);
        Identity {
            uids: ids("Uid"),
            gids: ids("Gid"),
            groups: numbers("Groups"),
            inheritable: caps("CapInh"),
            permitted: caps("CapPrm"),
            effective: caps("CapEff"),
            bounding: caps("CapBnd"),
            ambient: caps("CapAmb"),
            no_new_privs: field("NoNewPrivs") == "1",
            dumpable: 0,
            secure: false,
        }
    }

    fn print(&self) {
        let groups: Vec<String> = self.groups.iter().map(u32::to_string).collect();
        println!(
            "Uid: {}\nGid: {}\nGroups: {}\nCapInh: {:x}\nCapPrm: {:x}\nCapEff: {:x}\nCapBnd: {:x}\n\
             CapAmb: {:x}\nNoNewPrivs: {}\nDumpable: {}\nSecure: {}",
            self.uids.map(|id| id.to_string()).join(" "),
            self.gids.map(|id| id.to_string()).join(" "),
            groups.join(" "),
            self.inheritable,
            self.permitted,
            self.effective,
            self.bounding,
            self.ambient,
            u8::from(self.no_new_privs),
            self.dumpable,
            u8::from(self.secure),
        );
    }
}

/// Ends the program after it reports its identity, if [`run`] started it.
pub fn report_if_asked() {
    if std::env::args().nth(1).as_deref() == Some("report-identity") {
        Identity::own().print();
        std::process::exit(0);
    }
}

/// Copies the running program, which calls [`report_if_asked`], to `path`,
/// owned by `uid` and `gid` with permissions `mode`.
pub fn install(path: &str, uid: u32, gid: u32, mode: u32) {
    let done = fs::copy("/proc/self/exe", path)
        .map(drop)
        .and_then(|()| chown(path, Some(uid), Some(gid)))
        .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(mode)));
    if let Err(err) = done {
        fail(format!("cannot install {path}: {err}"));
    }
}

/// Runs the program at `path` in a child after `setup`, and returns the
/// identity it reports, or the error `execve` failed with.
pub fn run(path: &str, setup: impl FnOnce()) -> Result<Identity, i32> {
    let (read, write) = sys::pipe_pair();
    let child = sys::spawn(|| {
        setup();
        extern "C" {
            fn dup2(old: c_int, new: c_int) -> c_int;
        }
        // SAFETY: both are descriptors of this process.
        unsafe {
            dup2(write, 1);
            sys::close(write);
            sys::close(read);
        }
        let (program, argument) = (text(path), text("report-identity"));
        let argv = [at(&program), at(&argument), 0];
        let envp = [0u64];
        let failed = call(
            Sys::execve,
            [at(&program), argv.as_ptr() as u64, envp.as_ptr() as u64],
        );
        println!("execve: {}", failed.unwrap_err());
        std::io::Write::flush(&mut std::io::stdout()).map_or(1, |()| 0)
    });
    // SAFETY: the child has its own copy of the write end.
    unsafe { sys::close(write) };
    let output = sys::read_to_end(read).unwrap_or_default();
    // SAFETY: nothing else uses the descriptor.
    unsafe { sys::close(read) };
    let status = sys::wait(child);
    let output = String::from_utf8_lossy(&output).into_owned();
    if let Some(errno) = output.strip_prefix("execve: ") {
        return Err(errno.trim().parse().unwrap_or(0));
    }
    if status != 0 {
        fail(format!("{path} ended with status {status:#x}: {output}"));
    }
    let mut identity = Identity::parse(&output);
    let line = |name: &str| output.lines().find_map(|line| line.strip_prefix(name));
    identity.dumpable = line("Dumpable: ").map_or(u64::MAX, |n| n.parse().unwrap_or(u64::MAX));
    identity.secure = line("Secure: ") == Some("1");
    Ok(identity)
}

/// Runs `test` in a child, so that what it does to its credentials ends
/// with it, and fails with it.
pub fn isolated(test: impl FnOnce()) {
    let child = sys::spawn(|| {
        test();
        0
    });
    match sys::wait(child) {
        0 => {}
        // The child has said why.
        status if sys::exit_code(status) == Some(1) => std::process::exit(1),
        status => fail(format!("an isolated test ended with status {status:#x}")),
    }
}

/// Fails unless `call` worked.
pub fn must<T, E: std::fmt::Display>(result: Result<T, E>, what: &str) -> T {
    result.unwrap_or_else(|errno| fail(format!("{what} failed with error {errno}")))
}

/// Fails unless `got` is `want`.
pub fn expect<T: PartialEq + std::fmt::Debug>(got: T, want: T, what: &str) {
    if got != want {
        fail(format!("{what}: got {got:?}, want {want:?}"));
    }
}

/// Gives up root for user `uid` in group `gid` and the supplementary
/// `groups`.
pub fn become_user(uid: u32, gid: u32, groups: &[u32]) {
    let ids = |id: u32| [u64::from(id); 3];
    let list = groups.as_ptr() as u64;
    must(
        call(Sys::setgroups, [groups.len() as u64, list]),
        "setgroups",
    );
    must(call(Sys::setresgid, ids(gid)), "setresgid");
    must(call(Sys::setresuid, ids(uid)), "setresuid");
}

/// Sets the calling thread's effective, permitted and inheritable sets.
pub fn capset(effective: u64, permitted: u64, inheritable: u64) -> Result<u64, i32> {
    const VERSION_3: u32 = 0x2008_0522;
    let header = [VERSION_3, 0];
    let word = |set: u64, half: u32| (set >> (32 * half)) as u32;
    let data = [0, 1].map(|half| [effective, permitted, inheritable].map(|set| word(set, half)));
    let args = [header.as_ptr() as u64, data.as_ptr() as u64];
    call(Sys::capset, args)
}

/// [`become_user`], keeping the capabilities `kept` in effect.
pub fn become_user_with(uid: u32, gid: u32, groups: &[u32], kept: u64) {
    must(call(Sys::prctl, [PR_SET_KEEPCAPS, 1, 0, 0, 0]), "keepcaps");
    become_user(uid, gid, groups);
    must(capset(kept, kept, 0), "capset");
}

/// An unprivileged user and their group.
pub const USER: u32 = 1000;
pub const GROUP: u32 = 100;

/// What a system call returned: its value, or the error.
pub type Done = Result<u64, i32>;

/// Something only the owner of one of some capabilities may do: what it
/// is, those capabilities, the error everyone else gets, and how to do it.
pub type Privileged<'a> = (&'static str, &'a [u32], i32, &'a dyn Fn() -> Done);

/// Fails unless the action of `case` is refused to a user with no
/// capability and to one with every capability but the ones that allow it,
/// and works for one with nothing else, after `set_up` each time.
pub fn takes_capability(case: Privileged, set_up: impl Fn()) {
    let (what, capabilities, error, action) = case;
    let allowed: u64 = capabilities.iter().map(|&one| cap(one)).sum();
    let run = |who: &str, kept: u64, want: Option<i32>| {
        isolated(|| {
            become_user_with(USER, GROUP, &[GROUP], kept);
            let got = action().err();
            if got != want {
                fail(format!("{what} {who}: error {got:?}, want {want:?}"));
            }
        });
    };
    set_up();
    run("by a user", 0, Some(error));
    run("without the capability", all_caps() & !allowed, Some(error));
    for &one in capabilities {
        set_up();
        run("with the capability", cap(one), None);
    }
}
