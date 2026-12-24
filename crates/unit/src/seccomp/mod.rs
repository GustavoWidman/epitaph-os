//! The settings that are kept by refusing system calls, as the one program the
//! kernel runs on every call: `SystemCallFilter=` and its siblings, and the
//! `Protect*=` and `Restrict*=` settings that go by a call's arguments.

mod groups;
mod program;

use std::collections::BTreeMap;

use abi::native::{DESCRIPTOR, QUEUE};
use abi::{i386_number, Errno, Personality, Sysno};
use bpf::Instruction;

use self::groups::GROUPS;
use self::program::{Rule, Test};
use crate::config::exec::{CallFilter, Exec};
use crate::config::sandbox::ProtectHostname;

const KILL: u32 = 0x8000_0000;
const FAIL: u32 = 0x0005_0000;
pub(crate) const ALLOW: u32 = 0x7fff_0000;

const EPERM: u32 = Errno::EPERM as u32;
const ENOSYS: u32 = Errno::ENOSYS as u32;
const EAFNOSUPPORT: u32 = Errno::EAFNOSUPPORT as u32;

/// Numbers no table reaches. From `__X32_SYSCALL_BIT` on, x86-64 has a
/// second table, which a filter on the first would not cover.
const END: u32 = 1024;
const X32: u32 = 0x4000_0000;

/// The calls that a program makes on Linux for what a queue of Epitaph's own
/// does for it. A queue lets it do no more than all of them do.
const DONE_BY_QUEUES: [&str; 9] = [
    "accept4",
    "close",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "mmap",
    "recvfrom",
    "sendto",
    "shutdown",
];

/// A set of calls by number, which one architecture has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Table {
    Native(Personality),
    /// What a 32-bit program calls on x86-64.
    I386,
}

impl Table {
    fn number(self, name: &str) -> Option<u32> {
        match self {
            Table::Native(personality) => personality.syscall_number(call(name)?),
            Table::I386 => i386_number(name),
        }
    }

    /// `AUDIT_ARCH_*`.
    fn architecture(self) -> u32 {
        const SIXTY_FOUR_BIT: u32 = 0x8000_0000;
        const LITTLE_ENDIAN: u32 = 0x4000_0000;
        const EM_386: u32 = 3;
        match self {
            Table::Native(personality) => {
                SIXTY_FOUR_BIT | LITTLE_ENDIAN | u32::from(personality.elf_machine())
            }
            Table::I386 => LITTLE_ENDIAN | EM_386,
        }
    }
}

fn call(name: &str) -> Option<Sysno> {
    // `ALL` is in the order of the names.
    let place = Sysno::ALL
        .binary_search_by(|known| known.name().cmp(name))
        .ok()?;
    Some(Sysno::ALL[place])
}

/// Whether `name` is a call or a group a filter can hold.
pub fn is_known(name: &str) -> bool {
    GROUPS.iter().any(|(group, _)| *group == name)
        || call(name).is_some()
        || i386_number(name).is_some()
}

/// An error number by its name or value.
pub fn errno(text: &str) -> Option<u32> {
    let named = Errno::ALL.into_iter().find(|errno| errno.name() == text);
    match named {
        Some(errno) => Some(errno as u32),
        None => text.parse().ok().filter(|number| *number < 4096),
    }
}

fn action(error: Option<&str>) -> u32 {
    match error {
        Some("kill") | None => KILL,
        Some(error) => errno(error).map_or(KILL, |number| FAIL | number),
    }
}

/// The calls `filter` names, sorted: those an allow list lets through, or
/// those a deny list refuses, with the error that one of them has of its own.
pub fn listed(filter: &CallFilter) -> Vec<String> {
    let mut listed = BTreeMap::new();
    if !filter.deny_list {
        for name in members("@default") {
            listed.insert(name, None);
        }
    }
    for entry in &filter.entries {
        for name in members(&entry.name) {
            match entry.inverted {
                true => listed.remove(name),
                false => listed.insert(name, entry.error.as_deref().filter(|_| filter.deny_list)),
            };
        }
    }
    let line = |(name, error): (&str, Option<&str>)| match error {
        None => name.to_string(),
        Some(error) => format!("{name}:{}", error_name(error)),
    };
    listed.into_iter().map(line).collect()
}

/// An error given by its name or value, by its name.
fn error_name(text: &str) -> String {
    let named = Errno::ALL
        .into_iter()
        .find(|known| errno(text) == Some(*known as u32));
    named.map_or(text.to_string(), |errno| errno.name().to_string())
}

/// The call called `name`, or every call of the group.
fn members(name: &str) -> Vec<&str> {
    match GROUPS.iter().find(|(group, _)| *group == name) {
        Some((_, all)) => all.iter().flat_map(|name| members(name)).collect(),
        None => vec![name],
    }
}

/// The numbers of a call or of every call of a group.
fn numbers(name: &str, table: Table, into: &mut Vec<u32>) {
    into.extend(
        members(name)
            .into_iter()
            .filter_map(|name| table.number(name)),
    );
}

/// The program for the settings of `exec` that need one. A 32-bit call on
/// x86-64 is filtered by its own numbers unless `SystemCallArchitectures=`
/// forbids it; a call from any other architecture than `personality`'s ends
/// the process, since nothing here knows what it asks for. With
/// `keeps_memory` the kernel itself keeps `MemoryDenyWriteExecute=`.
pub fn compile(
    exec: &Exec,
    personality: Personality,
    keeps_memory: bool,
) -> Option<Vec<Instruction>> {
    if !exec.has_filter() {
        return None;
    }
    let native = Table::Native(personality);
    let mut tables = vec![native];
    if personality == Personality::LinuxX86_64 && !exec.native_calls_only {
        tables.push(Table::I386);
    }
    let sections: Vec<(u32, Vec<(u32, Rule)>)> = tables
        .into_iter()
        .map(|table| {
            let mut ranges = ranges(exec, table, keeps_memory);
            if table == native {
                ranges.push((X32, Rule::Always(KILL)));
            }
            (table.architecture(), ranges)
        })
        .collect();
    Some(program::assemble(&sections, KILL))
}

/// Whether the filter lets the process give up the rights it needs to load
/// the filter.
pub fn allows_dropping(exec: &Exec, personality: Personality) -> bool {
    let table = Table::Native(personality);
    allows_all(exec, table, &["capget", "capset", "prctl"])
}

/// Whether `SystemCallFilter=` lets each of these calls through.
fn allows_all(exec: &Exec, table: Table, names: &[&str]) -> bool {
    let Some(filter) = &exec.call_filter else {
        return true;
    };
    let (rest, verdicts) = verdicts(filter, KILL, table);
    names.iter().all(|name| {
        let verdict = table.number(name).and_then(|number| verdicts.get(&number));
        verdict.copied().unwrap_or(rest) == ALLOW
    })
}

/// What becomes of each range of numbers, by its first.
fn ranges(exec: &Exec, table: Table, keeps_memory: bool) -> Vec<(u32, Rule)> {
    let denied = action(exec.call_error.as_deref());
    let (rest, verdicts) = match &exec.call_filter {
        Some(filter) => verdicts(filter, denied, table),
        None => (ALLOW, BTreeMap::new()),
    };
    let mut checks = checks(exec, table, keeps_memory);
    let mut ranges: Vec<(u32, Rule)> = Vec::new();
    for number in 0..=END {
        let verdict = verdicts.get(&number).copied().unwrap_or(rest);
        let rule = match checks.remove(&number) {
            Some(tests) if verdict == ALLOW => Rule::Unless(tests),
            _ => Rule::Always(verdict),
        };
        if ranges.last().is_none_or(|(_, last)| *last != rule) {
            ranges.push((number, rule));
        }
    }
    if let Table::Native(_) = table {
        // No filter can name these. A program that hears that there are no
        // queues goes on with Linux's calls.
        let queues = match allows_all(exec, table, &DONE_BY_QUEUES) {
            true => ALLOW,
            false => FAIL | ENOSYS,
        };
        ranges.push((QUEUE as u32, Rule::Always(queues)));
        ranges.push((DESCRIPTOR as u32 + 1, Rule::Always(rest)));
    }
    ranges
}

/// The verdict on each call the filter names, and the one on the rest.
fn verdicts(filter: &CallFilter, denied: u32, table: Table) -> (u32, BTreeMap<u32, u32>) {
    let mut verdicts = BTreeMap::new();
    let mut set = |name: &str, verdict: Option<u32>| {
        let mut named = Vec::new();
        numbers(name, table, &mut named);
        for number in named {
            match verdict {
                Some(verdict) => verdicts.insert(number, verdict),
                None => verdicts.remove(&number),
            };
        }
    };
    if !filter.deny_list {
        set("@default", Some(ALLOW));
    }
    for entry in &filter.entries {
        let error = entry.error.as_deref().map(|error| action(Some(error)));
        let verdict = match (filter.deny_list, entry.inverted) {
            (true, false) => Some(error.unwrap_or(denied)),
            (false, false) => Some(ALLOW),
            (true, true) => None,
            (false, true) => error,
        };
        set(&entry.name, verdict);
    }
    let rest = if filter.deny_list { ALLOW } else { denied };
    (rest, verdicts)
}

/// The calls the other settings refuse, always or for some arguments.
struct Checks {
    table: Table,
    /// For each number, the tests that refuse the call and the error.
    tests: BTreeMap<u32, Vec<(Vec<Test>, u32)>>,
}

impl Checks {
    /// Fails a call, or every call of a group, with `error` if all of `tests`
    /// hold.
    fn refuse(&mut self, name: &str, tests: &[Test], error: u32) {
        let mut named = Vec::new();
        numbers(name, self.table, &mut named);
        for number in named {
            let known = self.tests.entry(number).or_default();
            known.push((tests.to_vec(), FAIL | error));
        }
    }
}

/// What to do about the calls whose arguments matter to a setting. Programs
/// pass flags, modes, policies and families as 32-bit numbers, and the kernel
/// looks at no more of them, so neither do the tests.
fn checks(exec: &Exec, table: Table, keeps_memory: bool) -> BTreeMap<u32, Vec<(Vec<Test>, u32)>> {
    const O_CREAT: u32 = 0o100;
    const S_ISUID_OR_GID: u32 = 0o6000;
    const PROT_WRITE: u32 = 2;
    const PROT_EXEC: u32 = 4;
    const SHM_EXEC: u32 = 0o100_000;
    /// `SCHED_OTHER`, `SCHED_BATCH` and `SCHED_IDLE`.
    const ORDINARY_POLICIES: [u32; 3] = [0, 3, 5];
    /// `PER_LINUX`, which every program starts with.
    const PERSONALITY: u32 = 0;

    let sandbox = &exec.sandbox;
    let mut checks = Checks {
        table,
        tests: BTreeMap::new(),
    };
    if sandbox.private_devices {
        checks.refuse("@raw-io", &[], EPERM);
    }
    if sandbox.protect_clock {
        checks.refuse("@clock", &[], EPERM);
    }
    if sandbox.protect_kernel_modules {
        checks.refuse("@module", &[], EPERM);
    }
    if sandbox.protect_kernel_logs {
        checks.refuse("syslog", &[], EPERM);
    }
    if sandbox.protect_kernel_tunables {
        checks.refuse("_sysctl", &[], EPERM);
    }
    if sandbox.protect_hostname == ProtectHostname::Yes {
        checks.refuse("sethostname", &[], EPERM);
        checks.refuse("setdomainname", &[], EPERM);
    }
    if sandbox.lock_personality {
        let other = Test::NoneOf(0, vec![PERSONALITY]);
        checks.refuse("personality", &[other], EPERM);
    }
    if sandbox.restrict_realtime {
        let other = Test::NoneOf(1, ORDINARY_POLICIES.to_vec());
        checks.refuse("sched_setscheduler", &[other], EPERM);
    }
    if let Some(retained) = sandbox.namespaces {
        // Its flags are in memory, where a filter cannot look. Programs fall
        // back to `clone` without it.
        checks.refuse("clone3", &[], ENOSYS);
        let lost = crate::config::sandbox::NAMESPACES
            .iter()
            .fold(0, |all, (_, kind)| all | kind)
            & !retained;
        checks.refuse("unshare", &[Test::AnyBit(0, lost)], EPERM);
        checks.refuse("clone", &[Test::AnyBit(0, lost)], EPERM);
        match retained {
            0 => checks.refuse("setns", &[], EPERM),
            _ => {
                // 0 enters a namespace of any kind.
                checks.refuse("setns", &[Test::OneOf(1, vec![0])], EPERM);
                checks.refuse("setns", &[Test::AnyBit(1, lost)], EPERM);
            }
        }
    }
    if sandbox.restrict_suid_sgid {
        let mode = |argument| Test::AnyBit(argument, S_ISUID_OR_GID);
        for (name, argument) in [
            ("chmod", 1),
            ("fchmod", 1),
            ("fchmodat", 2),
            ("fchmodat2", 2),
            ("mkdir", 1),
            ("mkdirat", 2),
            ("mknod", 1),
            ("mknodat", 2),
            ("creat", 1),
        ] {
            checks.refuse(name, &[mode(argument)], EPERM);
        }
        for (name, flags) in [("open", 1), ("openat", 2)] {
            let creates = Test::AnyBit(flags, O_CREAT);
            checks.refuse(name, &[creates, mode(flags + 1)], EPERM);
        }
        // Its mode is in memory. Programs fall back to `openat` without it.
        checks.refuse("openat2", &[], ENOSYS);
    }
    if sandbox.memory_deny_write_execute && !keeps_memory {
        let both = Test::AllBits(2, PROT_WRITE | PROT_EXEC);
        let executable = Test::AnyBit(2, PROT_EXEC);
        match table {
            Table::Native(_) => {
                checks.refuse("mmap", &[both], EPERM);
                checks.refuse("shmat", &[Test::AnyBit(2, SHM_EXEC)], EPERM);
            }
            // The old call has its arguments in memory.
            Table::I386 => {
                checks.refuse("mmap", &[], EPERM);
                checks.refuse("mmap2", &[both], EPERM);
            }
        }
        checks.refuse("mprotect", std::slice::from_ref(&executable), EPERM);
        checks.refuse("pkey_mprotect", &[executable], EPERM);
    }
    // 32-bit programs also make sockets with `socketcall`, whose arguments
    // are in memory, so nothing is gained by looking at this one.
    if let (Some(set), Table::Native(_)) = (&sandbox.address_families, table) {
        let families = set.families.clone();
        let refused = match set.allow_list {
            true => Test::NoneOf(0, families),
            false => Test::OneOf(0, families),
        };
        checks.refuse("socket", &[refused], EAFNOSUPPORT);
    }
    checks.tests
}
