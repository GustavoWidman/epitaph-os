//! The namespaces of programs.

use alloc::vec::Vec;

use super::Place;
use crate::wire::{choices, fields, Bytes};

/// The number of the initial namespace, which has no section.
pub const INITIAL: u32 = 0;
/// How deep user namespaces are below the initial one.
pub const DEEPEST: usize = 33;
/// The most extents of a map.
pub const MOST_EXTENTS: usize = 340;
/// How many kinds of namespaces there are.
pub const KINDS: usize = 8;
/// How deep PID namespaces are below the initial one.
pub const DEEPEST_NUMBERS: usize = 32;
/// Every id and every number of a process is below it.
pub const MOST_NUMBERS: i32 = 1 << 22;
/// The number of the first process of a PID namespace.
pub const FIRST_NUMBER: i32 = 1;

fields! {
    /// A user namespace that somebody is in, that a mount or a file has, or that
    /// is around such a one.
    pub struct UserNamespace {
        pub number: u32,
        /// What programs call it by.
        pub inode: u64,
        /// The one that it was made in, whose number is lower.
        pub parent: u32,
        /// The effective ids of who made it. As all ids of a record they are those
        /// of the initial namespace.
        pub owner: u32,
        pub group: u32,
        /// Who made it could give files capabilities.
        pub maker_set_fcaps: bool,
        /// Whether its members may call `setgroups`.
        pub allows_setgroups: bool,
        /// None as long as nobody wrote the map.
        pub users: Option<Vec<Extent>>,
        pub groups: Option<Vec<Extent>>,
        /// How many each user in it may have: user, pid, uts, ipc, net, mount,
        /// cgroup and time namespaces.
        pub limits: [u32; KINDS],
    }

    /// A namespace of another kind that somebody is in or has the file of.
    pub struct Namespace {
        pub number: u32,
        /// No other namespace has it either.
        pub inode: u64,
        /// The user namespace that it belongs to.
        pub owner: u32,
        /// The user of that one who made it, for whom it counts.
        pub maker: u32,
        pub kind: Kind,
    }

    /// Mounts that are in no namespace, as `open_tree` with `OPEN_TREE_CLONE` and
    /// `fsmount` make them. They are there as long as the open file that a
    /// [`TreeHolder`] names.
    pub struct ApartTree {
        /// Higher than that of every [`Namespace`]. Its mounts name it as those of
        /// a namespace do.
        pub number: u32,
        /// The user namespace whose capabilities decide about it.
        pub owner: u32,
    }

    /// The one open file that an [`ApartTree`] goes with: the mounts go once
    /// nobody has it any more.
    pub struct TreeHolder {
        /// Of a file or directory.
        pub file: u32,
        pub tree: u32,
    }

    /// The namespaces that a thread sees the system through, by their numbers.
    pub struct View {
        pub number: u32,
        pub names: u32,
        pub mounts: u32,
        /// Where its children go: the PID namespace of its process, or one
        /// below that.
        pub processes: u32,
        pub groups: u32,
        pub ipc: u32,
        pub net: u32,
    }

    /// The time namespaces of a [`View`], if one of them is not the initial one.
    pub struct ViewTime {
        pub view: u32,
        pub time: u32,
        /// The one that its children go into, and it with the next program that
        /// it runs.
        pub for_children: u32,
    }

    /// What a time namespace adds to the clocks that count from the boot, in
    /// nanoseconds.
    pub struct Offsets {
        pub monotonic: i64,
        pub boottime: i64,
        /// Somebody has been in it, so they stay as they are.
        pub is_entered: bool,
    }

    /// A file of `/proc/<pid>/ns`, which keeps its namespace.
    pub struct NamespaceFile {
        /// The `CLONE_NEW*` that asks for one of its kind.
        pub kind: u64,
        /// Among the user namespaces or among the others. Of a kind that has none
        /// there it is [`INITIAL`].
        pub namespace: u32,
        /// The credentials of who opened it, or 0.
        pub opener: u32,
        /// Where a mount shows it, if it was opened there and not in `/proc`.
        pub place: Option<Place>,
    }

    /// Who has which number in a PID namespace.
    pub struct Numbers {
        /// The PID namespace that it was made in, whose number is lower.
        pub parent: u32,
        /// The device number of every procfs of it that has no options.
        pub device: u64,
        /// From where it looks for the next free one.
        pub next: i32,
        /// Its first process has come.
        pub has_started: bool,
        /// Its first process has ended, and nobody comes any more.
        pub is_closed: bool,
        /// The signal that `reboot` has its first process end with, or 0.
        pub reboot: u32,
        /// The id in the initial namespace and the number in this one: of its
        /// processes and their threads, of those in the namespaces below, and
        /// of their groups and sessions, whose leaders may be gone. In the
        /// order of the ids.
        pub all: Vec<[i32; 2]>,
    }

    /// `sethostname` and `setdomainname`.
    pub struct Names {
        pub host: Bytes,
        pub domain: Bytes,
    }

    /// `count` ids from `inside` on, which stand for as many from `outside` on.
    pub struct Extent {
        pub inside: u32,
        pub outside: u32,
        pub count: u32,
    }
}

choices! {
    pub enum Kind {
        /// One of `CLONE_NEWUTS`.
        1 => Names(Names),
        /// One of `CLONE_NEWNS`, which comes after all that are older. Its mounts
        /// name it.
        2 => Mounts,
        /// One of `CLONE_NEWPID`.
        3 => Numbers(Numbers),
        /// One of `CLONE_NEWCGROUP`, by the control group that is the root in
        /// there.
        4 => Groups(u64),
        /// One of `CLONE_NEWIPC`, which has an [`super::Ipc`].
        5 => Ipc,
        /// One of `CLONE_NEWNET`.
        6 => Net,
        /// One of `CLONE_NEWTIME`.
        7 => Time(Offsets),
    }
}
