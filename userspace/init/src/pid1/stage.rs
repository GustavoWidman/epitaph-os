//! Carrying out a [`Plan`]: the root a process of a unit gets is put together
//! at [`STAGE`], beside the host's, which the mounts are taken from, and
//! takes its place at the end.

use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::{symlink, DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use libc::{MS_BIND, MS_MOVE, MS_REC, MS_SLAVE};
use unit::config::sandbox::Propagation;
use unit::mount_table;
use unit::mounts::{below, Entry, Plan, State, What, CREDENTIALS, EMPTY, OS_RELEASE, STAGE};

use crate::held::{Place, Trust};
use crate::namespaces::{self as ns, Attributes};
use crate::sys::{self, c_string, check};

/// Files of every type that nobody can open, to mount over others.
const INACCESSIBLE: &str = "/run/systemd/inaccessible";

/// How many links the path of an entry may lead through.
const LINKS_MAX: u32 = 32;

/// Makes what the roots of services are put together with.
pub fn prepare() -> io::Result<()> {
    let make = |path: &str, mode: u32| -> io::Result<()> {
        DirBuilder::new().recursive(true).create(path)?;
        fs::set_permissions(path, Permissions::from_mode(mode))
    };
    make(INACCESSIBLE, 0o755)?;
    make(STAGE, 0o555)?;
    make(EMPTY, 0o500)?;
    // Before any service starts, or it would see those that come later.
    make(CREDENTIALS, 0o755)?;
    make(OS_RELEASE, 0o755)?;
    let _ = fs::copy("/etc/os-release", format!("{OS_RELEASE}/os-release"));
    make(&format!("{INACCESSIBLE}/dir"), 0)?;
    for (name, kind) in [
        ("reg", libc::S_IFREG),
        ("fifo", libc::S_IFIFO),
        ("sock", libc::S_IFSOCK),
        ("chr", libc::S_IFCHR),
        ("blk", libc::S_IFBLK),
    ] {
        make_node(&format!("{INACCESSIBLE}/{name}"), kind, 0)?;
    }
    // What is mounted from here on shows up in the namespaces of services.
    sys::mount("", "/", "", libc::MS_SHARED | MS_REC, "")
}

fn make_node(path: &str, mode: u32, device: u64) -> io::Result<()> {
    let path = c_string(path);
    // SAFETY: `path` outlives the call.
    match check(unsafe { libc::mknod(path.as_ptr(), mode as _, device as _) }) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}

/// Puts this process into a mount namespace of its own with what `plan` says
/// in it. Where there are no namespaces to be had a plan that only takes
/// things away is not carried out, and `without` is told why.
pub fn enter(plan: &mut Plan, without: impl FnOnce(&io::Error)) -> io::Result<()> {
    if let Err(error) = ns::unshare(libc::CLONE_NEWNS) {
        if ns::is_unavailable(&error) && !plan.required {
            without(&error);
            return Ok(());
        }
        return Err(named("a mount namespace", error));
    }
    // SAFETY: no pointers. The modes below are exact.
    let umask = unsafe { libc::umask(0) };
    let result = build(plan);
    // SAFETY: no pointers.
    unsafe { libc::umask(umask) };
    result
}

fn build(plan: &mut Plan) -> io::Result<()> {
    sys::mount("", "/", "", MS_SLAVE | MS_REC, "").map_err(|error| named("/", error))?;
    // `/proc` may be another one, or gone, when it is read.
    let mut table = File::open("/proc/self/mountinfo")?;
    let root = plan.root.as_deref().unwrap_or("/");
    sys::mount(root, STAGE, "", MS_BIND | MS_REC, "").map_err(|error| named(root, error))?;
    sys::mount("", STAGE, "", MS_SLAVE | MS_REC, "").map_err(|error| named(root, error))?;
    if plan.root.is_some() {
        furnish();
    }

    while let Some(index) = plan
        .entries
        .iter()
        .position(|it| it.state == State::Pending)
    {
        let entry = &plan.entries[index];
        if let Some(path) = follow(entry).map_err(|error| named(&entry.path, error))? {
            plan.moved(index, path);
            continue;
        }
        let state = apply(entry).map_err(|error| named(&entry.path, error))?;
        plan.entries[index].state = state;
    }
    for link in &plan.links {
        make_link(&link.target, &format!("{STAGE}{}", link.path))
            .map_err(|error| named(&link.path, error))?;
    }

    let mut text = Vec::new();
    table.read_to_end(&mut text)?;
    let mounts: Vec<(String, bool)> = mount_table::all(&text)
        .filter_map(|mounted| {
            let seen = below(&mounted.place, STAGE)?;
            let seen = if seen.is_empty() { "/" } else { seen };
            Some((seen.to_string(), mounted.is_autofs()))
        })
        .collect();
    for entry in &plan.entries {
        let is_there = entry.is_outside() || mounts.iter().any(|(path, _)| *path == entry.path);
        if entry.state == State::Mounted && !is_there {
            let error = io::Error::other("the mount is not there");
            return Err(named(&entry.path, error));
        }
    }
    // Whoever goes to an automount while somebody else's visit mounts it waits
    // for that, also to change its flags. What is mounted there already has a
    // line of its own.
    let to_change: Vec<&str> = mounts
        .iter()
        .filter(|(_, is_autofs)| !is_autofs)
        .map(|(path, _)| path.as_str())
        .collect();
    for (path, change) in plan.changes(&to_change) {
        let mut attributes = Attributes::default();
        for (on, bit) in [
            (change.read_only, ns::ATTR_RDONLY),
            (change.no_suid, ns::ATTR_NOSUID),
            (change.no_exec == Some(true), ns::ATTR_NOEXEC),
        ] {
            attributes.set |= if on { bit } else { 0 };
        }
        if change.no_exec == Some(false) {
            attributes.clear |= ns::ATTR_NOEXEC;
        }
        if let Err(error) = ns::change(&staged(path), attributes) {
            // A mount that another one covers cannot be reached by anybody.
            let covered = matches!(
                error.raw_os_error(),
                Some(libc::ENOENT | libc::EACCES | libc::ENOTDIR | libc::EINVAL)
            );
            if !covered || plan.entries.iter().any(|entry| entry.path == path) {
                return Err(named(path, error));
            }
        }
    }

    take_over().map_err(|error| named("the new root", error))?;
    let propagation = match plan.propagation {
        Propagation::Shared => libc::MS_SHARED,
        Propagation::Slave => MS_SLAVE,
        Propagation::Private => libc::MS_PRIVATE,
    };
    sys::mount("", "/", "", propagation | MS_REC, "").map_err(|error| named("/", error))
}

fn named(what: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{what}: {error}"))
}

/// Where the path of the service's is while its root is at the stage.
fn staged(path: &str) -> String {
    match path {
        "/" => STAGE.to_string(),
        _ => format!("{STAGE}{path}"),
    }
}

/// The directories a root cannot do without, where they can be made.
fn furnish() {
    let links = [("bin", "usr/bin"), ("sbin", "usr/sbin"), ("lib", "usr/lib")];
    let directories = [
        ("root", 0o750),
        ("usr", 0o755),
        ("var", 0o755),
        ("etc", 0o755),
        ("proc", 0o555),
        ("sys", 0o555),
        ("dev", 0o555),
        ("run", 0o555),
    ];
    for (name, mode) in directories {
        let path = format!("{STAGE}/{name}");
        let _ = DirBuilder::new().mode(mode).create(path);
    }
    for (name, target) in links {
        if Path::new(&format!("{STAGE}/{target}")).is_dir() {
            let _ = symlink(target, format!("{STAGE}/{name}"));
        }
    }
}

/// Where the first symbolic link in the path of `entry` takes it, if it has
/// one.
fn follow(entry: &Entry) -> io::Result<Option<String>> {
    if entry.is_outside() {
        return Ok(None);
    }
    let steps: Vec<&str> = entry.path.split('/').skip(1).collect();
    let mut here = String::new();
    for (index, step) in steps.iter().enumerate() {
        let place = format!("{here}/{step}");
        let Ok(target) = fs::read_link(staged(&place)) else {
            here = place;
            continue;
        };
        if entry.followed >= LINKS_MAX {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        let mut path = PathBuf::from(if here.is_empty() { "/" } else { &here });
        for part in target.components() {
            match part {
                Component::RootDir => path = PathBuf::from("/"),
                Component::ParentDir => drop(path.pop()),
                Component::Normal(name) => path.push(name),
                _ => {}
            }
        }
        path.extend(&steps[index + 1..]);
        return Ok(Some(path.to_string_lossy().into_owned()));
    }
    Ok(None)
}

/// Mounts what `entry` asks for. Its flags come later, when nothing has to be
/// made below it any more.
fn apply(entry: &Entry) -> io::Result<State> {
    let target = match entry.is_outside() {
        true => entry.path.clone(),
        false => staged(&entry.path),
    };
    let found = fs::symlink_metadata(&target);
    let missing = matches!(&found, Err(error) if error.kind() == io::ErrorKind::NotFound);
    match &entry.what {
        What::Inaccessible
        | What::ReadOnly
        | What::ReadWrite
        | What::NoExec
        | What::Exec
        | What::Writable
            if missing && entry.optional =>
        {
            return Ok(State::Skipped)
        }
        What::Inaccessible => {
            uncover(&target);
            let found = fs::symlink_metadata(&target)?.file_type();
            let kind = if found.is_dir() {
                "dir"
            } else if found.is_fifo() {
                "fifo"
            } else if found.is_socket() {
                "sock"
            } else if found.is_char_device() {
                "chr"
            } else if found.is_block_device() {
                "blk"
            } else {
                "reg"
            };
            sys::mount(&format!("{INACCESSIBLE}/{kind}"), &target, "", MS_BIND, "")?;
        }
        What::ReadOnly | What::ReadWrite | What::NoExec | What::Exec | What::Writable => {
            found?;
            // What an automount mounts later would have none of these flags.
            if matches!(entry.what, What::ReadOnly | What::NoExec | What::Exec) {
                ns::visit(&target)?;
            }
            if !ns::is_mount(&target) {
                sys::mount(&target, &target, "", MS_BIND | MS_REC, "")?;
            }
        }
        What::Bind {
            source,
            recursive,
            make,
        } => {
            if let Some(mode) = make {
                DirBuilder::new().mode(*mode).create(source)?;
            }
            if let Err(error) = fs::metadata(source) {
                let absent = matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                );
                return match absent && entry.optional {
                    true => Ok(State::Skipped),
                    false => Err(named(source, error)),
                };
            }
            bind(source, &target, *recursive)?;
        }
        What::PrivateTmp { source } => bind(source, &target, true)?,
        What::PrivateDevices => devices(&target)?,
        What::HostDevices | What::HostSysfs | What::Run => {
            let _ = make_directory(&target);
            if ns::is_mount(&target) {
                return Ok(State::Skipped);
            }
            match entry.what.filesystem() {
                Some((kind, flags, options)) => {
                    sys::mount(kind, &target, kind, flags as _, options)?;
                }
                None => sys::mount(&entry.path, &target, "", MS_BIND | MS_REC, "")?,
            }
        }
        What::Empty | What::Tmpfs { .. } | What::Backing | What::Mqueue => {
            let _ = make_directory(&target);
            uncover(&target);
            let (kind, flags, options) = entry.what.filesystem().expect("it is one");
            sys::mount(kind, &target, kind, flags as _, options)?;
        }
        What::Proc { .. } | What::PrivateSysfs | What::ControlGroups => {
            let (kind, flags, options) = entry.what.filesystem().expect("it is one");
            let _ = make_directory(&target);
            replace(&entry.path, kind, flags, options)?;
        }
    }
    Ok(State::Mounted)
}

fn make_directory(path: &str) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o755).create(path)
}

/// Takes off what is mounted at `path`, with the mounts below it.
fn uncover(path: &str) {
    let flags = libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW;
    while sys::unmount(path, flags).is_ok() {}
}

/// Mounts `source` at `target`, which is made if it is not there.
fn bind(source: &str, target: &str, recursive: bool) -> io::Result<()> {
    let flags = MS_BIND | if recursive { MS_REC } else { 0 };
    match sys::mount(source, target, "", flags, "") {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        result => return result,
    }
    if let Some((parent, _)) = target.rsplit_once('/') {
        make_directory(parent)?;
    }
    match fs::metadata(source)?.is_dir() {
        true => make_directory(target)?,
        false => make_node(target, libc::S_IFREG | 0o644, 0)?,
    }
    sys::mount(source, target, "", flags, "")
}

/// Mounts a new instance of one of the kernel's filesystems at the service's
/// `path`, with what the machine has mounted below its own there. The one that
/// is there stays if the process may not mount another.
fn replace(path: &str, kind: &str, flags: u64, options: &str) -> io::Result<()> {
    let target = &staged(path);
    let made = ns::filesystem(kind, flags, options).or_else(|error| match error.raw_os_error() {
        // A kernel without those options.
        Some(libc::EINVAL) if !options.is_empty() => ns::filesystem(kind, flags, ""),
        _ => Err(error),
    });
    let made = match made {
        Err(error) if error.raw_os_error() == Some(libc::EPERM) && ns::is_mount(target) => {
            return Ok(())
        }
        made => made?,
    };
    let table = fs::read_to_string("/proc/self/mountinfo")?;
    let mut kept: Vec<(String, _)> = Vec::new();
    for place in table.lines().filter_map(|line| line.split(' ').nth(4)) {
        let place = mount_table::unescape(place);
        let is_below = |above: &str| below(&place, above).is_some_and(|rest| !rest.is_empty());
        // Those further down come with the one above them.
        if is_below(path) && !kept.iter().any(|(above, _)| is_below(above)) {
            if let Ok(copy) = ns::copy(&place) {
                kept.push((place, copy));
            }
        }
    }
    uncover(target);
    ns::attach(&made, target)?;
    for (place, copy) in kept {
        // Not every instance has the directory.
        let _ = ns::attach(&copy, &staged(&place));
    }
    Ok(())
}

/// A `/dev` at `target` with the devices that stand for no hardware.
fn devices(target: &str) -> io::Result<()> {
    let _ = make_directory(target);
    uncover(target);
    sys::mount(
        "tmpfs",
        target,
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_STRICTATIME,
        "mode=0755,size=4m,nr_inodes=64k",
    )?;
    let shared = |name: &str| {
        let place = format!("{target}/{name}");
        make_directory(&place)?;
        sys::mount(&format!("/dev/{name}"), &place, "", MS_BIND, "")
    };
    shared("pts")?;
    let mut nodes = vec!["null", "zero", "full", "random", "urandom", "tty"];
    match fs::symlink_metadata("/dev/ptmx")?.is_symlink() {
        true => symlink("pts/ptmx", format!("{target}/ptmx"))?,
        false => nodes.push("ptmx"),
    }
    shared("shm")?;
    for name in ["mqueue", "hugepages"] {
        if Path::new(&format!("/dev/{name}")).is_dir() {
            let _ = shared(name);
        }
    }
    symlink("/run/systemd/journal/dev-log", format!("{target}/log"))?;
    for name in nodes {
        let Ok(found) = fs::metadata(format!("/dev/{name}")) else {
            continue;
        };
        let place = format!("{target}/{name}");
        match make_node(&place, found.mode(), found.rdev()) {
            Err(error) if error.raw_os_error() == Some(libc::EPERM) => {
                make_node(&place, libc::S_IFREG, 0)?;
                sys::mount(&format!("/dev/{name}"), &place, "", MS_BIND, "")?;
            }
            made => made?,
        }
        let by_number = format!("{target}/char");
        make_directory(&by_number)?;
        let (major, minor) = (libc::major(found.rdev()), libc::minor(found.rdev()));
        let _ = symlink(format!("../{name}"), format!("{by_number}/{major}:{minor}"));
    }
    for (name, to) in [
        ("core", "/proc/kcore"),
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        symlink(to, format!("{target}/{name}"))?;
    }
    Ok(())
}

/// Makes a link at `path` to `target`, a path of the service's, unless it is
/// there. Fails if a user's link is on the way.
pub fn make_link(target: &str, path: &str) -> io::Result<()> {
    let place = Place::find(Path::new(path), Some(0o755), Trust::Root)?;
    let seen = below(path, STAGE).unwrap_or(path);
    let target = relative(target, seen);
    match symlink(&target, &place.path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            match fs::read_link(&place.path).is_ok_and(|found| found == Path::new(&target)) {
                true => Ok(()),
                false => Err(error),
            }
        }
        made => made,
    }
}

/// `target` as a link at `path` names it.
fn relative(target: &str, path: &str) -> String {
    let parent: Vec<&str> = path.split('/').collect();
    let parent = &parent[..parent.len() - 1];
    let target: Vec<&str> = target.split('/').collect();
    let shared = parent.iter().zip(&target).take_while(|(a, b)| a == b);
    let shared = shared.count();
    let mut steps = vec![".."; parent.len() - shared];
    steps.extend(&target[shared..]);
    steps.join("/")
}

/// Makes the stage the root, and lets go of the one before.
fn take_over() -> io::Result<()> {
    std::env::set_current_dir(STAGE)?;
    match ns::pivot_root(".", ".") {
        // The old root lies on top of the new one.
        Ok(()) => sys::unmount(".", libc::MNT_DETACH)?,
        // The first root of the kernel cannot be left like this.
        Err(_) => {
            sys::mount(STAGE, "/", "", MS_MOVE, "")?;
            // SAFETY: the string outlives the call.
            check(unsafe { libc::chroot(c".".as_ptr()) })?;
        }
    }
    std::env::set_current_dir("/")
}
