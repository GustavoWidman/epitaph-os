//! The dependencies a unit has without naming them: those of its type, and
//! those `DefaultDependencies=yes` adds.

use std::path::Path;

use crate::config::exec::{DirectoryKind, Exec};
use crate::config::sandbox::PrivateTmp;
use crate::config::service::Type;
use crate::config::socket::Listen;
use crate::config::{Body, Dep, Mount, Unit};
use crate::name::{ancestors, escape, Kind, Name};
use crate::value::boolean;

const SYSINIT: &str = "sysinit.target";
const SHUTDOWN: &str = "shutdown.target";
const ROOT_SLICE: &str = "-.slice";

/// Which boot milestones units wait for by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Barriers {
    Systemd,
    Narrow,
}

/// These all precede sysinit on NixOS. Wait for their jobs without
/// pulling them into a transaction that would otherwise omit them.
const EARLY_SETUP: [&str; 4] = [
    "local-fs.target",
    "systemd-tmpfiles-setup.service",
    "systemd-sysctl.service",
    "systemd-modules-load.service",
];

/// Filesystems that need the network before they mount.
const NETWORK_FILESYSTEMS: [&str; 17] = [
    "afs",
    "ceph",
    "cifs",
    "davfs",
    "gfs",
    "gfs2",
    "glusterfs",
    "lustre",
    "ncp",
    "ncpfs",
    "nfs",
    "nfs4",
    "ocfs2",
    "orangefs",
    "pvfs2",
    "smb3",
    "sshfs",
];

/// Whether a filesystem comes over the network.
pub(crate) fn is_network(kind: &str, options: &str) -> bool {
    let kind = kind.strip_prefix("fuse.").unwrap_or(kind);
    NETWORK_FILESYSTEMS.contains(&kind) || options.split(',').any(|option| option == "_netdev")
}

/// Whether a mount goes when its device does.
fn is_bound(options: &str) -> bool {
    let value = options.split(',').rev().find_map(|option| {
        let value = option.strip_prefix("x-systemd.device-bound")?;
        value
            .strip_prefix('=')
            .or(value.is_empty().then_some("yes"))
    });
    value.and_then(boolean).unwrap_or(false)
}

/// Whether a mount shows what is at another path.
pub(crate) fn is_bind(kind: &str, options: &str) -> bool {
    let binds = |it| matches!(it, "bind" | "rbind");
    binds(kind) || options.split(',').any(binds)
}

/// Whether a mount stays for as long as the system runs, which needs it or has
/// it from the kernel. The initrd has made those with `x-initrd.mount`.
pub(crate) fn is_extrinsic(place: &str, options: &str) -> bool {
    let api = ["/run/initramfs", "/run/nextroot", "/proc", "/sys", "/dev"];
    // The systemd of nixpkgs has the two of nix among them.
    matches!(place, "/" | "/usr" | "/etc" | "/nix" | "/nix/store")
        || api.iter().any(|base| Path::new(place).starts_with(base))
        || options.split(',').any(|it| it == "x-initrd.mount")
}

/// Whether a mount waits for the device that it names. The kernel has mounted
/// the root itself, by a path that may be of no device.
fn has_device(mount: &Mount) -> bool {
    let what = mount.what.as_str();
    what.starts_with("/dev/")
        && !matches!(what, "/dev/root" | "/dev/nfs")
        && mount.place != "/"
        && !is_bind(&mount.kind, &mount.options)
}

impl Unit {
    /// Adds the implicit dependencies. `exists` says whether a unit has a
    /// file, which decides the mounts a path needs.
    pub fn add_defaults(&mut self, barriers: Barriers, exists: &dyn Fn(&Name) -> bool) {
        self.settle_private_tmp(exists);
        let mut paths = std::mem::take(&mut self.requires_mounts_for);
        let defaults = self.default_dependencies;
        match self.body.clone() {
            Body::Service(service) => {
                for socket in service.socket_names() {
                    self.add_dep(Dep::Wants, socket.clone());
                    self.add_dep(Dep::After, socket);
                }
                paths.extend(exec_paths(&service.exec));
                self.add_exec(&service.exec);
                self.add_slice();
                if defaults {
                    self.add_boot_order(barriers);
                }
                if service.kind == Type::Dbus {
                    self.add_dep(Dep::Requires, Name::new("dbus.socket"));
                    self.add_dep(Dep::After, Name::new("dbus.socket"));
                }
            }
            Body::Scope(_) => self.add_slice(),
            Body::Socket(socket) => {
                if let Some(service) = self.triggered() {
                    self.add_dep(Dep::Triggers, service.clone());
                    self.add_dep(Dep::Before, service);
                }
                paths.extend(socket.listen.iter().filter_map(Listen::path).map(parent));
                paths.extend(exec_paths(&socket.exec));
                self.add_exec(&socket.exec);
                self.add_slice();
                if defaults {
                    self.add_boot_order(barriers);
                    self.add_dep(Dep::Before, Name::new("sockets.target"));
                }
            }
            Body::Timer(timer) => {
                self.add_triggered();
                if defaults {
                    self.add_boot_order(barriers);
                    self.add_dep(Dep::Before, Name::new("timers.target"));
                    if !timer.calendar.is_empty() {
                        self.add_dep(Dep::After, Name::new("time-set.target"));
                        self.add_dep(Dep::After, Name::new("time-sync.target"));
                    }
                }
            }
            Body::Path(watch) => {
                self.add_triggered();
                paths.extend(watch.watches.iter().map(|(_, path)| path.clone()));
                if defaults {
                    self.add_boot_order(barriers);
                    self.add_dep(Dep::Before, Name::new("paths.target"));
                }
            }
            Body::Swap(swap) => {
                if swap.what.starts_with("/dev/") {
                    if let Some(device) = Name::from_path(&swap.what, Kind::Device) {
                        // The kernel uses the area whether or not udev has a
                        // name for it.
                        self.add_dep(Dep::Requires, device.clone());
                        self.add_dep(Dep::After, device);
                    }
                } else {
                    paths.push(swap.what);
                    // The kernel writes to the file.
                    self.add_dep(Dep::After, Name::new("systemd-remount-fs.service"));
                }
                if defaults {
                    self.add_mount_order("swap", &swap.options);
                }
            }
            Body::Mount(mount) => {
                if mount.place != "/" {
                    paths.push(parent(&mount.place));
                }
                if has_device(&mount) {
                    if let Some(device) = Name::from_path(&mount.what, Kind::Device) {
                        let kind = match is_bound(&mount.options) {
                            true => Dep::BindsTo,
                            false => Dep::Requires,
                        };
                        self.add_dep(kind, device.clone());
                        self.add_dep(Dep::After, device);
                    }
                } else if mount.what.starts_with('/') && mount.place != "/" {
                    paths.push(mount.what.clone());
                }
                if defaults && !is_extrinsic(&mount.place, &mount.options) {
                    self.add_mount_order(&mount.kind, &mount.options);
                }
            }
            Body::Automount(automount) => {
                self.add_triggered();
                paths.push(parent(&automount.place));
                if defaults {
                    self.add_dep(Dep::Before, Name::new("local-fs.target"));
                    self.add_dep(Dep::After, Name::new("local-fs-pre.target"));
                    self.until_unmounted();
                }
            }
            Body::Plain if self.name.kind() == Kind::Slice => self.add_parent_slice(),
            Body::Provided | Body::Plain => {}
        }
        if defaults && matches!(self.name.kind(), Kind::Target | Kind::Slice | Kind::Scope) {
            self.until_shutdown();
        }
        if defaults && self.can_set_managed_oom() && self.resources.managed_oom.is_monitored() {
            let oomd = Name::new("systemd-oomd.service");
            self.add_dep(Dep::Wants, oomd.clone());
            self.add_dep(Dep::After, oomd);
        }
        for path in paths {
            self.add_mounts(&path, Dep::Requires, exists);
        }
        for path in std::mem::take(&mut self.wants_mounts_for) {
            self.add_mounts(&path, Dep::Wants, exists);
        }
    }

    /// Gives a unit that may start before `/tmp` is mounted a private `/tmp`
    /// that does not need it.
    fn settle_private_tmp(&mut self, exists: &dyn Fn(&Name) -> bool) {
        let mount = Name::new("tmp.mount");
        let below = |path: &String| path == "/tmp" || path.starts_with("/tmp/");
        let waits = self.default_dependencies
            || self.requires_mounts_for.iter().any(below)
            || self.wants_mounts_for.iter().any(below)
            || self.deps(Dep::After).contains(&mount);
        let sandbox = match &mut self.body {
            Body::Service(service) => &mut service.exec.sandbox,
            Body::Socket(socket) => &mut socket.exec.sandbox,
            _ => return,
        };
        let connected = sandbox.private_tmp == PrivateTmp::Connected;
        if connected && !waits && !sandbox.has_root() && exists(&mount) {
            sandbox.private_tmp = PrivateTmp::Disconnected;
        }
    }

    /// What the execution environment has to wait for without failing when it
    /// is not there.
    fn add_exec(&mut self, exec: &Exec) {
        let sandbox = &exec.sandbox;
        let wants = &mut self.wants_mounts_for;
        if let Some(directory) = &exec.working_directory {
            if directory.optional && directory.path.starts_with('/') {
                wants.push(directory.path.clone());
            }
        }
        wants.extend(sandbox.root_directory.clone());
        let connected = [
            (sandbox.private_tmp, "/tmp"),
            (sandbox.private_var_tmp, "/var/tmp"),
        ]
        .map(|(kind, path)| (kind == PrivateTmp::Connected).then_some(path));
        wants.extend(connected.into_iter().flatten().map(str::to_string));
        if sandbox.private_var_tmp == PrivateTmp::Disconnected && !sandbox.has_root() {
            wants.push("/var".to_string());
        }
        if connected.iter().any(Option::is_some) {
            self.add_dep(Dep::After, Name::new("systemd-tmpfiles-setup.service"));
        }
        let writes =
            DirectoryKind::ALL
                .into_iter()
                .zip(&exec.directories)
                .any(|(kind, directories)| {
                    kind.root().starts_with("/var/") && !directories.list.is_empty()
                });
        if writes {
            self.add_dep(Dep::After, Name::new("systemd-remount-fs.service"));
        }
    }

    /// The unit a socket, timer, path or automount unit starts.
    pub fn triggered(&self) -> Option<Name> {
        let named = match &self.body {
            Body::Socket(socket) if socket.accept => return None,
            Body::Socket(socket) => &socket.service,
            Body::Timer(timer) => &timer.unit,
            Body::Path(path) => &path.unit,
            Body::Automount(_) => return Some(self.name.with_kind(Kind::Mount)),
            _ => return None,
        };
        match named {
            Some(name) => Name::parse(name),
            None => Some(self.name.with_kind(Kind::Service)),
        }
    }

    fn add_triggered(&mut self) {
        if let Some(unit) = self.triggered() {
            self.add_dep(Dep::Triggers, unit.clone());
            self.add_dep(Dep::Before, unit);
        }
    }

    fn add_boot_order(&mut self, barriers: Barriers) {
        // emergency.target takes the place of sysinit.target. That ends the
        // starts of all that requires it and stops what is up already.
        self.add_dep(Dep::Requires, Name::new(SYSINIT));
        if barriers == Barriers::Systemd || self.systemd_barriers {
            self.add_dep(Dep::After, Name::new(SYSINIT));
            if self.name.kind() == Kind::Service {
                self.add_dep(Dep::After, Name::new("basic.target"));
            }
        } else {
            for name in EARLY_SETUP {
                self.add_dep(Dep::After, Name::new(name));
            }
        }
        self.until_shutdown();
    }

    fn until_shutdown(&mut self) {
        let shutdown = Name::new(SHUTDOWN);
        self.add_dep(Dep::Before, shutdown.clone());
        self.add_dep(Dep::Conflicts, shutdown);
    }

    fn until_unmounted(&mut self) {
        let umount = Name::new("umount.target");
        self.add_dep(Dep::Before, umount.clone());
        self.add_dep(Dep::Conflicts, umount);
    }

    fn add_mount_order(&mut self, kind: &str, options: &str) {
        let has = |option: &str| options.split(',').any(|it| it == option);
        self.until_unmounted();
        // What is swapped out of it need not come back when the swap goes.
        if kind == "tmpfs" {
            self.add_dep(Dep::After, Name::new("swap.target"));
        }
        // Nothing waits for a mount that may fail.
        let required = kind == "swap" || !has("nofail");
        if is_network(kind, options) {
            for after in [
                "remote-fs-pre.target",
                "network.target",
                "network-online.target",
            ] {
                self.add_dep(Dep::After, Name::new(after));
            }
            self.add_dep(Dep::Wants, Name::new("network-online.target"));
            if required {
                self.add_dep(Dep::Before, Name::new("remote-fs.target"));
            }
        } else if kind == "swap" {
            self.add_dep(Dep::Before, Name::new("swap.target"));
        } else {
            self.add_dep(Dep::After, Name::new("local-fs-pre.target"));
            if required {
                self.add_dep(Dep::Before, Name::new("local-fs.target"));
            }
        }
    }

    /// `kind`, and the order, on each mount on the way to `path` that has a
    /// unit file.
    fn add_mounts(&mut self, path: &str, kind: Dep, exists: &dyn Fn(&Name) -> bool) {
        for place in ancestors(path) {
            let Some(mount) = Name::from_path(place, Kind::Mount) else {
                continue;
            };
            if mount != self.name && exists(&mount) {
                self.add_dep(kind, mount.clone());
                self.add_dep(Dep::After, mount);
            }
        }
    }

    /// The slice a service or socket runs in: what `Slice=` names, one shared
    /// by the instances of a template, or `system.slice`.
    pub fn slice(&self) -> Name {
        let given = match &self.body {
            Body::Service(service) => service.exec.slice.as_deref(),
            Body::Scope(scope) => scope.slice.as_deref(),
            Body::Socket(socket) => socket.exec.slice.as_deref(),
            _ => None,
        };
        let shared = || {
            self.name.instance()?;
            Name::parse(&format!("system-{}.slice", escape(self.name.prefix())))
        };
        given
            .and_then(Name::parse)
            .or_else(shared)
            .unwrap_or_else(|| Name::new("system.slice"))
    }

    /// Where the unit's cgroup is below the root of them all. A slice is inside
    /// the slices its name starts with: `a-b.slice` is at
    /// `/a.slice/a-b.slice`.
    pub fn group_path(&self) -> String {
        group_path(&self.slice(), &self.name)
    }

    fn add_slice(&mut self) {
        let slice = self.slice();
        self.add_dep(Dep::Requires, slice.clone());
        self.add_dep(Dep::After, slice);
    }

    /// The enclosing slice of a slice unit. The root has no parent.
    pub(crate) fn parent_slice(&self) -> Option<Name> {
        match self.name.stem() {
            "-" => None,
            stem => match stem.rsplit_once('-') {
                Some((parent, _)) => Name::parse(&format!("{parent}.slice")),
                None => Some(Name::new(ROOT_SLICE)),
            },
        }
    }

    fn add_parent_slice(&mut self) {
        let Some(parent) = self.parent_slice() else {
            return;
        };
        self.add_dep(Dep::Requires, parent.clone());
        self.add_dep(Dep::After, parent);
    }
}

/// The path of the cgroup of a unit in `slice`. Where a slice is, its own name
/// says.
pub fn group_path(slice: &Name, unit: &Name) -> String {
    match unit.kind() {
        Kind::Slice if unit.as_str() == ROOT_SLICE => "/".to_string(),
        Kind::Slice => slice_path(unit),
        _ => format!("{}/{unit}", slice_path(slice)),
    }
}

fn slice_path(slice: &Name) -> String {
    let stem = slice.stem();
    let mut path = String::new();
    if stem != "-" {
        for (at, _) in stem.match_indices('-').chain([(stem.len(), "")]) {
            path.push_str(&format!("/{}.slice", &stem[..at]));
        }
    }
    path
}

/// The paths a service's processes need mounted.
fn exec_paths(exec: &Exec) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(directory) = &exec.working_directory {
        if !directory.optional && directory.path.starts_with('/') {
            paths.push(directory.path.clone());
        }
    }
    for (kind, directories) in DirectoryKind::ALL.into_iter().zip(&exec.directories) {
        for directory in &directories.list {
            paths.push(format!("{}/{}", kind.root(), directory.path));
        }
    }
    paths
}

fn parent(path: &str) -> String {
    match path.rsplit_once('/') {
        Some(("", _)) | None => "/".to_string(),
        Some((parent, _)) => parent.to_string(),
    }
}
