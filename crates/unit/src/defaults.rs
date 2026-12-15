//! The dependencies a unit has without naming them: those of its type, and
//! those `DefaultDependencies=yes` adds.

use crate::config::exec::{DirectoryKind, Exec};
use crate::config::socket::Listen;
use crate::config::{Body, Dep, Unit};
use crate::name::{ancestors, escape, Kind, Name};

const SYSINIT: &str = "sysinit.target";
const SHUTDOWN: &str = "shutdown.target";
const ROOT_SLICE: &str = "-.slice";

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

impl Unit {
    /// Adds the implicit dependencies. `exists` says whether a unit has a
    /// file, which decides the mounts a path needs.
    pub fn add_defaults(&mut self, exists: &dyn Fn(&Name) -> bool) {
        let mut paths = std::mem::take(&mut self.requires_mounts_for);
        let defaults = self.default_dependencies;
        match self.body.clone() {
            Body::Service(service) => {
                for socket in service.socket_names() {
                    self.add_dep(Dep::Wants, socket.clone());
                    self.add_dep(Dep::After, socket);
                }
                paths.extend(exec_paths(&service.exec));
                self.add_slice();
                if defaults {
                    self.after_sysinit();
                    self.add_dep(Dep::After, Name::new("basic.target"));
                }
            }
            Body::Socket(socket) => {
                if let Some(service) = self.triggered() {
                    self.add_dep(Dep::Triggers, service.clone());
                    self.add_dep(Dep::Before, service);
                }
                paths.extend(socket.listen.iter().filter_map(Listen::path).map(parent));
                self.add_slice();
                if defaults {
                    self.after_sysinit();
                    self.add_dep(Dep::Before, Name::new("sockets.target"));
                }
            }
            Body::Timer(timer) => {
                self.add_triggered();
                if defaults {
                    self.after_sysinit();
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
                    self.after_sysinit();
                    self.add_dep(Dep::Before, Name::new("paths.target"));
                }
            }
            Body::Mount(mount) => {
                if mount.place != "/" {
                    paths.push(parent(&mount.place));
                }
                if mount.what.starts_with("/dev/") {
                    if let Some(device) = Name::from_path(&mount.what, Kind::Device) {
                        self.add_dep(Dep::Requires, device.clone());
                        self.add_dep(Dep::After, device);
                    }
                } else if mount.what.starts_with('/') {
                    paths.push(mount.what.clone());
                }
                if defaults && !matches!(mount.place.as_str(), "/" | "/usr") {
                    self.add_mount_order(&mount.kind, &mount.options);
                }
            }
            Body::Plain if self.name.kind() == Kind::Slice => self.add_parent_slice(),
            Body::Plain => {}
        }
        if defaults && matches!(self.name.kind(), Kind::Target | Kind::Slice) {
            self.until_shutdown();
        }
        for path in paths {
            self.add_mounts(&path, Dep::Requires, exists);
        }
        for path in std::mem::take(&mut self.wants_mounts_for) {
            self.add_mounts(&path, Dep::Wants, exists);
        }
    }

    /// The unit a socket, timer or path unit starts.
    pub fn triggered(&self) -> Option<Name> {
        let named = match &self.body {
            Body::Socket(socket) if socket.accept => return None,
            Body::Socket(socket) => &socket.service,
            Body::Timer(timer) => &timer.unit,
            Body::Path(path) => &path.unit,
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

    fn after_sysinit(&mut self) {
        self.add_dep(Dep::Requires, Name::new(SYSINIT));
        self.add_dep(Dep::After, Name::new(SYSINIT));
        self.until_shutdown();
    }

    fn until_shutdown(&mut self) {
        let shutdown = Name::new(SHUTDOWN);
        self.add_dep(Dep::Before, shutdown.clone());
        self.add_dep(Dep::Conflicts, shutdown);
    }

    fn add_mount_order(&mut self, kind: &str, options: &str) {
        let has = |option: &str| options.split(',').any(|it| it == option);
        let umount = Name::new("umount.target");
        self.add_dep(Dep::Before, umount.clone());
        self.add_dep(Dep::Conflicts, umount);
        // Nothing waits for a mount that may fail.
        let required = !has("nofail");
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

    fn add_parent_slice(&mut self) {
        let stem = self.name.stem();
        if stem == "-" {
            return;
        }
        let parent = match stem.rsplit_once('-') {
            Some((parent, _)) => Name::new(&format!("{parent}.slice")),
            None => Name::new(ROOT_SLICE),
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
        for (name, _) in &directories.names {
            paths.push(format!("{}/{name}", kind.root()));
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
