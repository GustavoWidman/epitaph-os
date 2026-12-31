//! Mounts, what they show, and the names under which files were found.

use crate::wire::{choices, fields, Bytes};

/// The type of the [`KernelFilesystem`] that has the variables of the firmware.
pub const VARIABLES: &[u8] = b"efivarfs";
/// That of one that has the control groups, whose files have the same inode
/// numbers under each kernel.
pub const CONTROL_GROUPS: &[u8] = b"cgroup2";
/// That of one for the programs that help with NFS. The same holds for its
/// directories.
pub const PIPES: &[u8] = b"rpc_pipefs";
/// That of one by which a server of NFS is run.
pub const NFS_CONTROL: &[u8] = b"nfsd";
/// That of one that has the processes.
pub const PROCESSES: &[u8] = b"proc";
/// The kind of the filesystem that has the devices and interfaces.
pub const DEVICES: &[u8] = b"sysfs";
/// The kind of filesystem that has the files of namespaces.
pub const NAMESPACES: &[u8] = b"nsfs";

fields! {
    /// A filesystem whose files the kernel makes itself, as `proc` does, or finds
    /// in others, as an overlay does. The next one makes them anew.
    pub struct KernelFilesystem {
        pub number: u32,
        /// Its type as `/proc/mounts` has it.
        pub kind: Bytes,
        /// The device number, as `stat` shows it.
        pub device: u64,
        /// In the form that `mount` takes.
        pub options: Bytes,
        pub shows: Shows,
    }

    /// A file of an efivarfs that somebody changed since the kernel made it.
    pub struct VariableFile {
        pub filesystem: u32,
        /// Nothing for the directory that they are in.
        pub name: Bytes,
        /// The permissions, without the type.
        pub mode: u32,
        pub user: u32,
        pub group: u32,
        /// Nobody may write to it or remove it.
        pub is_immutable: bool,
    }

    /// What a mount of a filesystem has in common with those that were made
    /// from it.
    pub struct MountedFilesystem {
        pub number: u32,
        /// Another one may have it too, as each `mount` of `devtmpfs` does.
        pub filesystem: u32,
        /// The user namespace that it was mounted in.
        pub owner: u32,
        /// The first field of `/proc/mounts`, if `mount` was given one.
        pub source: Option<Bytes>,
        /// Nothing changes through any mount.
        pub is_read_only: bool,
        /// A directory may have left the part of it that a mount shows, so
        /// that `..` leads out of that.
        pub has_strays: bool,
        /// It is in no tree: the kernel has it for files such as that of a
        /// `memfd`. The id of its mount, which those show.
        pub internal: Option<u64>,
    }

    /// A file under one of its names, which a mount shows or a program has.
    /// Each comes after the directory it is in.
    pub struct NamedFile {
        pub number: u32,
        pub mounted: u32,
        /// 0 for the root of the filesystem, which has no name, and for the file
        /// of a namespace, which has one.
        pub directory: u32,
        pub name: Bytes,
        /// Nothing for one that the kernel makes itself, but for the file of a
        /// namespace, which has the number of that.
        pub inode: Option<u64>,
        /// Only of one that the kernel makes itself, and not of a namespace.
        pub made: Option<Made>,
        /// The name does not lead to the file, or not any more.
        pub is_gone: bool,
    }

    /// What `stat` says of a file that the kernel makes itself. The next one
    /// may have none of that name, as a device can be gone.
    pub struct Made {
        pub inode: u64,
        pub mode: u32,
        /// Which one a device node leads to, as `stat` shows it.
        pub device: u64,
        pub user: u32,
        pub group: u32,
        /// It is there as long as a process is. Those go on, so it can only be
        /// gone already.
        pub is_of_process: bool,
        /// Somebody removed it, as the name of the open file says. One that is
        /// gone with its process or its device has its name.
        pub is_removed: bool,
    }

    /// Each comes after the one it is on. Of two on one mount the first is
    /// the one that came first.
    pub struct Mount {
        pub number: u32,
        /// Its id in `/proc/<pid>/mountinfo`.
        pub id: u64,
        pub mounted: u32,
        /// The file that it shows at its place.
        pub root: u32,
        /// Nothing for the one at the bottom, and for one that is in no tree
        /// any more and that a program still uses.
        pub place: Option<Place>,
        /// The mount namespace whose tree it is in, if it is in one.
        pub tree: Option<u32>,
        /// The kernel has it for itself, as the layer of an overlay.
        pub is_internal: bool,
        /// `MNT_*` as `statfs` shows them, and those that stay whatever
        /// `mount` says.
        pub flags: u32,
        pub kept_flags: u32,
        /// It may not be taken off what it covers.
        pub is_locked: bool,
        /// `MNT_EXPIRE` marked it.
        pub is_expiring: bool,
        /// The group that it tells of changes, and the one that it only hears
        /// from, or 0.
        pub peers: u32,
        pub master: u32,
        pub is_unbindable: bool,
        /// The user namespace whose ids own its files here, or 0 for one that
        /// shows them with the owners that they have.
        pub owners: u32,
    }

    /// Where a file was found.
    pub struct Place {
        /// 0 for an internal file, whose mount nobody sees.
        pub mount: u32,
        pub file: u32,
    }

    /// The numbers that the next ones get. None is used twice.
    pub struct NextNumbers {
        pub mount: u64,
        pub group: u32,
        /// The minor number of a filesystem without a disk.
        pub device: u32,
        /// The id of the mount that the files of namespaces are in, once
        /// there was one of them.
        pub namespace_files: Option<u64>,
    }
}

choices! {
    /// What a [`KernelFilesystem`] shows.
    pub enum Shows {
        /// The same as every other of its kind.
        1 => All,
        /// A `proc`: the processes of this PID namespace.
        2 => Processes(u32),
        /// A `cgroup2`: the control groups from this one down.
        3 => Groups(u64),
        /// A `sysfs`: the interfaces of this network namespace. An `nfsd`: its
        /// server.
        4 => Interfaces(u32),
    }
}

impl NamedFile {
    /// Whether the file is that of a namespace, which is in no directory.
    pub fn is_of_namespace(&self) -> bool {
        self.directory == 0 && !self.name.0.is_empty()
    }
}
