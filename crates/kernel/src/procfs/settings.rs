//! The values under `/proc/sys` that go on under the next kernel: those that
//! somebody changed. What nobody changed starts as that kernel has it.
//!
//! The first write to a file keeps what it held before, so a file that nobody
//! writes costs nothing.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use cred::UserNs;
use handover::{parts::Setting, sort_by_key, Bytes};
use vfs::Result;

use super::{system::SYS, Entry, File, NextId, Node, Opener, Table};
use crate::{
    kexec::{memory::push, programs::refused},
    log,
    namespace::Net,
    process::current,
    sync::Mutex,
};

/// What files held before the first write that changed them, by their inode
/// numbers. Values of a namespace are here if it is the first one. The limits of
/// System V IPC and of message queues start alike in every namespace, so it does
/// not matter in which one somebody changed them first.
static BEFORE: Mutex<BTreeMap<u64, Vec<u8>>> = Mutex::new(BTreeMap::new());

/// Holds how long this boot has until somebody confirms it, which the command
/// line may start.
const TRIAL: &str = "kernel/epitaph_trial";
/// These hold seconds that run down, so they soon read as something else than
/// was written.
const COUNTDOWNS: [&str; 2] = [TRIAL, "kernel/epitaph_watchdog"];

impl Entry {
    /// Whether the value goes on under the next kernel if somebody changed it,
    /// in a file of this name.
    ///
    /// The last kernel knows which files this one takes, but not which values.
    /// One that this kernel refuses is only named in its log, which is too late
    /// for a setting that a program relies on to keep another one out. So if
    /// such a setting comes to take less than it did, it does not go on: then
    /// the last kernel refuses to start this one if somebody changed it.
    const fn goes_on(self, name: &str) -> bool {
        match self {
            // It keeps nothing, and may wait for a disk or a program, for which
            // `write` must not hold its lock.
            Entry::Control(..) => !matches!(name.as_bytes(), b"drop_caches"),
            Entry::NamesControl(..)
            | Entry::Private(..)
            | Entry::Command(_)
            | Entry::NextId(NextId::Ipc(_))
            | Entry::Limit(_) => true,
            // It sets each interface, as `conf/all/forwarding` does.
            Entry::NetSetting(..) => !matches!(name.as_bytes(), b"ip_forward"),
            // The record has these with the machine.
            Entry::NextId(NextId::Pid) | Entry::Name(_) => false,
            // The network has to be as the kernel found it, or it stands in the
            // way of the next one.
            Entry::Confs(_) => false,
            Entry::File(_)
            | Entry::Long(_)
            | Entry::Lines(_)
            | Entry::Trigger(_)
            | Entry::Own(..)
            | Entry::Pressure(_)
            | Entry::Dir(_) => false,
        }
    }
}

/// Calls `visit` with the path of each file that goes on in `table`, after that
/// of the table in `path`, and with its node.
fn each(
    table: &'static Table,
    path: &mut String,
    visit: &mut impl FnMut(&str, Node) -> Result<()>,
) -> Result<()> {
    let above = path.len();
    for (index, (name, entry)) in table.entries.iter().enumerate() {
        path.push_str(name);
        if let Entry::Dir(below) = entry {
            path.push('/');
            each(below, path, visit)?;
        } else if entry.goes_on(name) {
            visit(path, table.node(index))?;
        }
        path.truncate(above);
    }
    Ok(())
}

fn find(is_wanted: impl Fn(&str, Node) -> bool) -> Option<Node> {
    let mut found = None;
    let looked = each(&SYS, &mut String::new(), &mut |path, node| {
        found = found.or_else(|| is_wanted(path, node).then_some(node));
        Ok(())
    });
    looked.ok().and(found)
}

impl Node {
    /// Whether the value is one for the next kernel, if `opener` has the file.
    fn goes_on(self, opener: &Opener) -> bool {
        let is_of_first = match self {
            Node::File(File::NetSetting { .. }) => {
                opener.net().is_ok_and(|net| *net == Net::INITIAL)
            }
            Node::File(File::Limit { .. }) => opener.cred.user_ns == UserNs::INITIAL,
            _ => true,
        };
        is_of_first && find(|_, node| node.ino() == self.ino()).is_some()
    }

    fn value(self, opener: &Opener) -> Result<Vec<u8>> {
        self.text(current().process().pid_ns(), opener)
    }
}

/// Writes `buf` to the file `node` of `opener`, and keeps what it held if that
/// was the first change.
pub(super) fn write(node: Node, opener: &Opener, offset: u64, buf: &[u8]) -> Result<()> {
    let is_kept = |before: &BTreeMap<_, _>| before.contains_key(&node.ino());
    if is_kept(&BEFORE.lock()) || !node.goes_on(opener) {
        return node.set(opener, offset, buf);
    }
    // Two that are first at once would take what the one wrote for what was
    // there.
    let mut before = BEFORE.lock();
    let held = node.value(opener);
    let result = node.set(opener, offset, buf);
    // A write that fails may have set the first of several numbers.
    if let Ok(held) = held {
        if !is_kept(&before) && node.value(opener).is_ok_and(|value| value != held) {
            before.insert(node.ino(), held);
        }
    }
    result
}

/// Keeps what the file at `path` holds, which something else than a write is
/// about to change.
pub fn keep(path: &str) {
    if let Some(node) = find(|at, _| at == path) {
        let mut before = BEFORE.lock();
        if let Ok(held) = node.value(&Opener::of_caller(node)) {
            before.entry(node.ino()).or_insert(held);
        }
    }
}

/// What the file at `path` held before the first change.
#[cfg(feature = "ktest")]
pub fn held(path: &[u8]) -> Option<Vec<u8>> {
    let node = find(|at, _| at.as_bytes() == path)?;
    BEFORE.lock().get(&node.ino()).cloned()
}

/// What the file at `path` holds.
#[cfg(feature = "ktest")]
pub fn value(path: &[u8]) -> Option<Vec<u8>> {
    let node = find(|at, _| at.as_bytes() == path)?;
    node.value(&Opener::of_caller(node)).ok()
}

/// The settings that differ from those that this kernel started with, in the
/// order of their paths. The caller is in the first namespaces.
pub fn changed() -> Result<Vec<Setting>> {
    let before = BEFORE.lock();
    let mut all = Vec::new();
    each(&SYS, &mut String::new(), &mut |path, node| {
        let held = match before.get(&node.ino()) {
            // The next kernel may be on trial itself, so an end that somebody
            // confirmed is not for it.
            _ if path == TRIAL => &b"0\n"[..],
            Some(held) => held,
            None => return Ok(()),
        };
        let value = node.value(&Opener::of_caller(node)).inspect_err(|why| {
            refused(&format_args!("/proc/sys/{path} cannot be read: {why:?}"));
        })?;
        if value == held {
            return Ok(());
        }
        let path = Bytes(path.as_bytes().to_vec());
        let value = Bytes(value);
        push(&mut all, Setting { path, value })
    })?;
    sort_by_key(&mut all, |setting| setting.path.0.clone());
    Ok(all)
}

/// Sets what the last kernel left, as a program would, and names in the log
/// what this one does not take. The caller is root's, and in the first
/// namespaces.
pub fn go_on(settings: &[Setting]) {
    let find = |setting: &Setting| find(|path, _| path.as_bytes() == setting.path.0);
    let value = |node: Node| node.value(&Opener::of_caller(node)).ok();
    let set = |node: Node, value: &[u8]| write(node, &Opener::of_caller(node), 0, value);
    for setting in settings {
        let _ = find(setting).map(|node| set(node, &setting.value.0));
    }
    // One may have changed another, or have had to be within another.
    for setting in settings.iter().filter(|setting| !is_set(setting)) {
        let Some(node) = find(setting) else {
            continue;
        };
        if set(node, &setting.value.0).is_err() {
            // It may have taken the first of several numbers.
            let first = BEFORE.lock().get(&node.ino()).cloned();
            let first = first.filter(|first| value(node).as_ref() != Some(first));
            let _ = first.map(|first| set(node, &first));
        }
    }
    for setting in settings.iter().filter(|setting| !is_set(setting)) {
        let shown = |value: &[u8]| format!("{}", value.trim_ascii_end().escape_ascii());
        let instead = find(setting).and_then(value);
        log!(
            Warning,
            "Epitaph does not take what /proc/sys/{} had under the last kernel, {}: it has {}",
            setting.path.0.escape_ascii(),
            shown(&setting.value.0),
            instead.map_or("no such file".into(), |value| shown(&value))
        );
    }
}

/// Whether the file of `setting` has its value, or runs down from it.
pub fn is_set(setting: &Setting) -> bool {
    const OFF: &[u8] = b"0\n";
    let (path, wanted) = (&setting.path.0, &setting.value.0);
    let value = find(|other, _| other.as_bytes() == path)
        .and_then(|node| node.value(&Opener::of_caller(node)).ok());
    let is_countdown = COUNTDOWNS.iter().any(|other| other.as_bytes() == path);
    value.is_some_and(|value| {
        value == *wanted || is_countdown && ![&value[..], wanted].contains(&OFF)
    })
}

/// The paths of all that goes on, for a kernel that is about to start this one.
pub static PATHS: [u8; LEN] = Paths::<LEN>::of(&SYS).bytes;

/// In whole words, as a note has to be.
const LEN: usize = Paths::<0>::of(&SYS).len.next_multiple_of(4);

/// Paths with a newline after each, and how many bytes they are. Those that do
/// not fit are only counted.
struct Paths<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

/// Room for the path of a directory.
type Above = ([u8; 64], usize);

impl<const N: usize> Paths<N> {
    const fn of(table: &Table) -> Self {
        let none = Self {
            bytes: [0; N],
            len: 0,
        };
        none.with(table, ([0; 64], 0))
    }

    const fn with(mut self, table: &Table, above: Above) -> Self {
        let mut index = 0;
        while index < table.entries.len() {
            let (name, entry) = &table.entries[index];
            let goes_on = entry.goes_on(name);
            let name = name.as_bytes();
            if let Entry::Dir(below) = entry {
                let (mut path, mut len) = above;
                let mut at = 0;
                while at < name.len() {
                    path[len] = name[at];
                    len += 1;
                    at += 1;
                }
                path[len] = b'/';
                self = self.with(below, (path, len + 1));
            } else if goes_on && !is_left_out(name) {
                let mut at = 0;
                while at < above.1 {
                    self.push(above.0[at]);
                    at += 1;
                }
                at = 0;
                while at < name.len() {
                    self.push(name[at]);
                    at += 1;
                }
                self.push(b'\n');
            }
            index += 1;
        }
        self
    }

    const fn push(&mut self, byte: u8) {
        if self.len < N {
            self.bytes[self.len] = byte;
        }
        self.len += 1;
    }
}

/// For a test of a next kernel that lacks a file.
const fn is_left_out(name: &[u8]) -> bool {
    cfg!(feature = "handover") && matches!(name, b"tcp_rfc1337")
}
