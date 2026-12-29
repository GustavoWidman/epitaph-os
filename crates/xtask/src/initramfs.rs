//! Builds the initramfs: static busybox with its applet links, a skeleton of
//! empty directories and `/dev/console`, and the files under
//! `userspace/rootfs/` on top. The test initramfs adds the test runner as
//! `/init`, the userspace tests under `/tests` and the name of their suite in
//! `/etc/test-suite`; the nix image's adds a nix store under `/nix/store`,
//! with the programs' commands linked from `/nix/profile/bin`. The boots from
//! a disk keep the test files there instead, and boot an initramfs whose
//! `/init` mounts that disk and switches to it.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cpio::Device;

use crate::commands::build::{build_service_manager, Flavor};
use crate::commands::scaled;
use crate::nix_store::{registration, Store};
use crate::platform::Target;
use crate::tree::{add_store_path, link_target, read, read_dir, write_archive, Node, Tree};
use crate::utils::{build_dir, path_as_str, required_env, workspace_root};

const SKELETON: [(&str, u32); 10] = [
    ("bin", 0o755),
    ("dev", 0o755),
    ("etc", 0o755),
    ("home", 0o755),
    ("proc", 0o555),
    ("root", 0o700),
    ("sys", 0o555),
    ("sys/fs", 0o755),
    ("sys/fs/cgroup", 0o755),
    ("tmp", 0o1777),
];

/// The busybox package directories that hold applet links, as nixpkgs lays
/// them out.
const APPLET_DIRS: [&str; 2] = ["bin", "sbin"];

/// Linux opens it for the first process before any devtmpfs is mounted.
const CONSOLE: Device = Device { major: 5, minor: 1 };

/// The initramfs that boots into a shell, with a service manager of `flavor`.
pub(crate) fn build_initramfs(target: Target, flavor: Flavor) -> Result<PathBuf, String> {
    let console = console_files(&build_service_manager(target, flavor, &[])?)?;
    let archive = archive(
        &required_env(target.busybox_env())?,
        &overlay_dir(),
        console,
    )?;
    write(target, target.initramfs_path(), archive)
}

/// What has a machine boot into a shell on its console: `/init`, which is
/// the service manager `manager`, and the units of `userspace/console`.
fn console_files(manager: &Path) -> Result<Tree, String> {
    let mut files = Tree::new();
    add_service_manager(&mut files, manager)?;
    files.insert("var".to_string(), Node::directory(0o755));
    let units = workspace_root().join("userspace").join("console");
    add_overlay(&mut files, &units, "")?;
    Ok(files)
}

/// Adds the service manager `file` as `/init`, its tools, which go before
/// those of busybox, and the units that every system has.
fn add_service_manager(tree: &mut Tree, file: &Path) -> Result<(), String> {
    const UNITS: &str = "usr/lib/systemd/system";
    tree.insert("init".to_string(), Node::file(0o755, read(file)?));
    for tool in SERVICE_TOOLS {
        tree.insert(format!("bin/{tool}"), Node::symlink("/init"));
    }
    for dir in ["run", "usr", "usr/lib", "usr/lib/systemd", UNITS] {
        tree.insert(dir.to_string(), Node::directory(0o755));
    }
    let units = workspace_root()
        .join("userspace")
        .join("init")
        .join("units");
    add_overlay(tree, &units, &format!("{UNITS}/"))
}

/// The name in /tests and the host file that provides it.
#[derive(Clone)]
pub(crate) enum TestFile {
    Tool(String, PathBuf),
    File(String, PathBuf),
    Applet(String, PathBuf),
}

/// The initramfs of the test suite `suite`: its `/init` is `runner`, each
/// `(name, file)` of `tests` is at `/tests/<name>`, and `store`, if any, is
/// under `/nix/store`. `/etc/test-deadline-ms` holds `deadline`, the time
/// each test may take, scaled, and `/etc/test-shared-host` exists when
/// `EPITAPH_SHARED_HOST` is set.
///
/// Given `linux_modules`, it is Linux's, `initramfs-<suite>-linux.cpio`, with
/// them as `(file name, contents)` under `/lib/modules`, where the runner
/// loads them in name order.
pub(crate) fn build_test_initramfs(
    target: Target,
    suite: &str,
    deadline: Duration,
    runner: &Path,
    tests: &[TestFile],
    store: Option<&Store>,
    linux_modules: Option<&[(String, Vec<u8>)]>,
) -> Result<PathBuf, String> {
    let mut extra = test_files(suite, deadline, runner, tests, store)?;
    add_modules(&mut extra, linux_modules.unwrap_or_default());
    let archive = archive(&required_env(target.busybox_env())?, &overlay_dir(), extra)?;
    let name = match linux_modules {
        Some(_) => format!("{suite}-linux"),
        None => suite.to_string(),
    };
    write(target, test_initramfs_path(target, &name), archive)
}

/// The initramfs of the `services` boot. Its `/init` is the service manager,
/// and `units` are in `/etc/systemd/system`. `programs` are in
/// `/usr/lib/epitaph`, the runner among them, and `tests` in `/tests`. Both
/// kernels boot it: the tests load `linux_modules`, which are as in
/// [`build_test_initramfs`], where they need them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_services_initramfs(
    target: Target,
    deadline: Duration,
    manager: &Path,
    programs: &[(String, PathBuf)],
    units: &[(String, PathBuf)],
    fstab: &Path,
    tests: &[TestFile],
    linux_modules: &[(String, Vec<u8>)],
) -> Result<PathBuf, String> {
    const SUITE: &str = "services";
    const PROGRAMS: &str = "usr/lib/epitaph";
    const UNITS: &str = "etc/systemd/system";
    let mut extra = test_files(SUITE, deadline, manager, tests, None)?;
    add_service_manager(&mut extra, manager)?;
    add_modules(&mut extra, linux_modules);
    // Linux leaves the initramfs root at 01777 without an explicit entry.
    // Journal storage requires a trusted path from the root down.
    for dir in [".", PROGRAMS, "etc/systemd", UNITS] {
        extra.insert(dir.to_string(), Node::directory(0o755));
    }
    extra.insert(
        "etc/systemd/journald.conf".into(),
        Node::file(0o644, b"[Journal]\nStorage=volatile\n".to_vec()),
    );
    let files = programs
        .iter()
        .map(|(name, file)| (format!("{PROGRAMS}/{name}"), file.as_path(), 0o755))
        .chain(
            units
                .iter()
                .map(|(name, file)| (format!("{UNITS}/{name}"), file.as_path(), 0o644)),
        )
        .chain([("etc/fstab".to_string(), fstab, 0o644)]);
    for (name, file, permissions) in files {
        extra.insert(name, Node::file(permissions, read(file)?));
    }
    let archive = archive(&required_env(target.busybox_env())?, &overlay_dir(), extra)?;
    write(target, test_initramfs_path(target, SUITE), archive)
}

/// The tools that the service manager is as well.
const SERVICE_TOOLS: [&str; 8] = [
    "epitaph-next-kernel",
    "halt",
    "journalctl",
    "poweroff",
    "reboot",
    "systemctl",
    "systemd-notify",
    "systemd-tmpfiles",
];

/// The files of a disk that boots straight into the test suite `suite`:
/// what [`build_test_initramfs`] puts in its initramfs.
pub(crate) fn test_root(
    target: Target,
    suite: &str,
    deadline: Duration,
    runner: &Path,
    tests: &[TestFile],
    store: &Store,
) -> Result<Tree, String> {
    let extra = test_files(suite, deadline, runner, tests, Some(store))?;
    tree(&required_env(target.busybox_env())?, &overlay_dir(), extra)
}

/// The files of a disk that boots into a shell with the commands of `store`
/// in its path, where programs that nix did not build run too, as
/// [`add_loader`] has it. When nix is one of them, `/nix/registration` has what it is
/// to know of the store paths, and `/etc/nix/nix.conf` sets it up for a
/// machine whose only user is root. `ssh_host_key` is at
/// `/etc/ssh/ssh_host_ed25519_key`, which has sshd take connections.
pub(crate) fn packages_root(
    target: Target,
    manager: &Path,
    store: &Store,
    ssh_host_key: Option<&Path>,
) -> Result<Tree, String> {
    const NIX_CONF: &str = "build-users-group =\n\
        sandbox = false\n\
        experimental-features = nix-command flakes\n\
        nix-path = nixpkgs=flake:nixpkgs\n";
    let mut extra = console_files(manager)?;
    extra.insert("usr/bin".to_string(), Node::directory(0o755));
    extra.insert("usr/bin/env".to_string(), Node::symlink("/bin/env"));
    add_store(&mut extra, store, "nix/profile/bin")?;
    add_loader(&mut extra, store)?;
    if extra.contains_key("nix/profile/bin/nix") {
        extra.insert("etc/nix".to_string(), Node::directory(0o755));
        extra.insert("etc/nix/nix.conf".to_string(), Node::file(0o644, NIX_CONF));
        extra.insert(
            "nix/registration".to_string(),
            Node::file(0o444, registration(&store.closure)?),
        );
    }
    if let Some(key) = ssh_host_key {
        for dir in ["etc/ssh", "var/empty"] {
            extra.insert(dir.to_string(), Node::directory(0o755));
        }
        extra.insert(
            "etc/ssh/ssh_host_ed25519_key".to_string(),
            Node::file(0o600, read(key)?),
        );
    }
    let mut tree = tree(&required_env(target.busybox_env())?, &overlay_dir(), extra)?;
    if let (Some(_), Some(Node::File { data, .. })) = (ssh_host_key, tree.get_mut("etc/passwd")) {
        open_root(data);
    }
    Ok(tree)
}

/// Has root log in to the shell of the console without a password, in
/// `passwd`, the contents of `/etc/passwd`.
fn open_root(passwd: &mut Vec<u8>) {
    const ROOT: &str = "root::0:0:root:/root:/nix/profile/bin/bash";
    let mut users = String::new();
    for line in String::from_utf8_lossy(passwd).lines() {
        users += if line.starts_with("root:") {
            ROOT
        } else {
            line
        };
        users += "\n";
    }
    *passwd = users.into_bytes();
}

/// The initramfs of the disk boot: busybox and the `/init` of
/// `userspace/disk-initramfs`, which mounts the disk at `/newroot` and
/// switches to it, with `modules` as `(file name, contents)` under
/// `/lib/modules`, where `/init` loads them in name order. It is written as
/// `initramfs-<name>.cpio`.
pub(crate) fn build_disk_initramfs(
    target: Target,
    name: &str,
    modules: &[(String, Vec<u8>)],
) -> Result<PathBuf, String> {
    let mut extra = Tree::new();
    extra.insert("newroot".to_string(), Node::directory(0o755));
    add_modules(&mut extra, modules);
    let overlay = workspace_root().join("userspace").join("disk-initramfs");
    let archive = archive(&required_env(target.busybox_env())?, &overlay, extra)?;
    write(target, test_initramfs_path(target, name), archive)
}

/// `/lib/modules` with `modules`, `(file name, contents)`.
pub(crate) fn add_modules(tree: &mut Tree, modules: &[(String, Vec<u8>)]) {
    for dir in ["lib", "lib/modules"] {
        tree.insert(dir.to_string(), Node::directory(0o755));
    }
    for (file, data) in modules {
        tree.insert(
            format!("lib/modules/{file}"),
            Node::file(0o644, data.clone()),
        );
    }
}

/// What the test initramfs of `suite` adds to the default one.
fn test_files(
    suite: &str,
    deadline: Duration,
    runner: &Path,
    tests: &[TestFile],
    store: Option<&Store>,
) -> Result<Tree, String> {
    let mut extra = Tree::new();
    extra.insert("init".to_string(), Node::file(0o755, read(runner)?));
    add_tests(&mut extra, suite, deadline, tests)?;
    if let Some(store) = store {
        add_store(&mut extra, store, "nix/profile/bin")?;
    }
    Ok(extra)
}

/// Adds `tests` at `/tests/<name>`, and what the runner of `suite` reads in
/// `/etc`.
pub(crate) fn add_tests(
    tree: &mut Tree,
    suite: &str,
    deadline: Duration,
    tests: &[TestFile],
) -> Result<(), String> {
    let deadline = scaled(deadline).as_millis();
    let mut settings = vec![
        ("test-suite", format!("{suite}\n")),
        ("test-deadline-ms", format!("{deadline}\n")),
    ];
    if shared_host() {
        settings.push(("test-shared-host", String::new()));
    }
    for (name, text) in settings {
        tree.insert(format!("etc/{name}"), Node::file(0o644, text));
    }
    // As every distribution has it: `fusermount3` looks there for mounts.
    let mounts = Node::symlink("/proc/self/mounts");
    tree.insert("etc/mtab".to_string(), mounts);
    tree.insert("tests".to_string(), Node::directory(0o755));
    for test in tests {
        match test {
            TestFile::Tool(name, file) => {
                tree.insert(format!("bin/{name}"), Node::file(0o755, read(file)?));
            }
            TestFile::File(name, file) => {
                tree.insert(format!("tests/{name}"), Node::file(0o755, read(file)?));
            }
            TestFile::Applet(name, file) => {
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    tree.entry("test-programs".into())
                {
                    entry.insert(Node::file(0o755, read(file)?));
                }
                tree.insert(format!("tests/{name}"), Node::symlink("/test-programs"));
            }
        }
    }
    Ok(())
}

/// Whether `EPITAPH_SHARED_HOST` says other work shares this host's cores,
/// so that tests comparing wall-clock times cannot judge the kernel.
fn shared_host() -> bool {
    std::env::var("EPITAPH_SHARED_HOST").is_ok_and(|value| !value.is_empty() && value != "0")
}

pub(crate) fn test_initramfs_path(target: Target, suite: &str) -> PathBuf {
    build_dir(target).join(format!("initramfs-{suite}.cpio"))
}

/// Writes an initramfs to `path` that has what `initramfs` has, and `files` by
/// their paths from the root.
pub(crate) fn add_files(
    initramfs: &Path,
    files: &[(&str, Vec<u8>)],
    path: &Path,
) -> Result<(), String> {
    let archive = read(initramfs)?;
    let fails = |err: &dyn std::fmt::Display| format!("failed to add to initramfs: {err}");
    let mut writer = cpio::Writer::new(Vec::new());
    let mut last = 0;
    for entry in cpio::Reader::new(&archive) {
        let entry = entry.map_err(|err| fails(&err))?;
        last = last.max(entry.ino);
        writer.append(&entry).map_err(|err| fails(&err))?;
    }
    for (ino, (name, data)) in (last + 1..).zip(files) {
        let entry = cpio::Entry {
            name: name.as_bytes(),
            file_type: cpio::FileType::Regular,
            permissions: 0o644,
            ino,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            dev: Default::default(),
            rdev: Default::default(),
            data,
        };
        writer.append(&entry).map_err(|err| fails(&err))?;
    }
    let archive = writer.finish().map_err(|err| fails(&err))?;
    fs::write(path, archive).map_err(|err| format!("failed to write {}: {err}", path.display()))
}

fn write(target: Target, path: PathBuf, archive: Vec<u8>) -> Result<PathBuf, String> {
    fs::create_dir_all(build_dir(target))
        .map_err(|err| format!("failed to create {}: {err}", build_dir(target).display()))?;
    fs::write(&path, archive)
        .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    Ok(path)
}

/// The release of Epitaph, as `kernel::release` has it. `modprobe` looks
/// for the modules in a directory of that name, and `console::version` holds the
/// kernel's against it.
const RELEASE: &str = concat!("6.18.0-epitaph-", env!("CARGO_PKG_VERSION"));

fn overlay_dir() -> PathBuf {
    workspace_root().join("userspace").join("rootfs")
}

fn archive(busybox_root: &Path, overlay: &Path, extra: Tree) -> Result<Vec<u8>, String> {
    let tree = tree(busybox_root, overlay, extra)?;
    write_archive(&tree, Vec::new()).map_err(|err| format!("failed to encode initramfs: {err}"))
}

fn tree(busybox_root: &Path, overlay: &Path, extra: Tree) -> Result<Tree, String> {
    let mut tree = Tree::new();
    for (path, permissions) in SKELETON {
        tree.insert(path.to_string(), Node::Directory { permissions });
    }
    tree.insert(
        "dev/console".to_string(),
        Node::CharDevice {
            permissions: 0o600,
            device: CONSOLE,
        },
    );
    add_busybox(&mut tree, busybox_root)?;
    add_overlay(&mut tree, overlay, "")?;
    if tree.contains_key("lib/modules/epitaph") {
        tree.insert(format!("lib/modules/{RELEASE}"), Node::symlink("epitaph"));
    }
    tree.extend(extra);
    check_parents(&tree)?;
    Ok(tree)
}

fn add_busybox(tree: &mut Tree, root: &Path) -> Result<(), String> {
    let binary = root.join("bin").join("busybox");
    let data = read(&binary)?;
    tree.insert(
        "bin/busybox".to_string(),
        Node::File {
            permissions: 0o755,
            data,
        },
    );
    let binary = canonical(&binary)?;

    for dir in APPLET_DIRS {
        let source = root.join(dir);
        let Ok(metadata) = fs::symlink_metadata(&source) else {
            continue;
        };
        if metadata.is_symlink() {
            tree.insert(dir.to_string(), Node::symlink(link_target(&source)?));
            continue;
        }
        tree.entry(dir.to_string())
            .or_insert(Node::directory(0o755));
        let target = if dir == "bin" {
            "busybox"
        } else {
            "../bin/busybox"
        };
        for applet in read_dir(&source)? {
            let applet_path = source.join(&applet);
            if applet != "busybox"
                && is_symlink(&applet_path)?
                && canonical(&applet_path)? == binary
            {
                tree.insert(format!("{dir}/{applet}"), Node::symlink(target.to_string()));
            }
        }
    }
    Ok(())
}

fn add_overlay(tree: &mut Tree, dir: &Path, prefix: &str) -> Result<(), String> {
    for name in read_dir(dir)? {
        let source = dir.join(&name);
        let path = format!("{prefix}{name}");
        let metadata = fs::symlink_metadata(&source)
            .map_err(|err| format!("failed to stat {}: {err}", source.display()))?;
        if metadata.is_symlink() {
            tree.insert(path, Node::symlink(link_target(&source)?));
        } else if metadata.is_dir() {
            tree.entry(path.clone()).or_insert(Node::directory(0o755));
            add_overlay(tree, &source, &format!("{path}/"))?;
        } else {
            let permissions = if is_executable(&metadata) {
                0o755
            } else {
                0o644
            };
            tree.insert(path, Node::file(permissions, read(&source)?));
        }
    }
    Ok(())
}

/// Where glibc programs look for the CA certificates they trust: nixpkgs'
/// OpenSSL falls back to it, as NixOS lays it out.
const CA_CERTIFICATES: &str = "etc/ssl/certs/ca-certificates.crt";
/// Where nixpkgs' `cacert` keeps them.
const CA_BUNDLE: &str = "etc/ssl/certs/ca-bundle.crt";

/// Copies every path of the store's closure as it is, modes and links
/// included, links each command of its programs from `bin_dir`,
/// and links the CA certificates of a program that has them from
/// `/etc/ssl/certs`.
pub(crate) fn add_store(tree: &mut Tree, store: &Store, bin_dir: &str) -> Result<(), String> {
    for dir in ["nix", "nix/store", "nix/profile", bin_dir] {
        tree.insert(dir.to_string(), Node::directory(0o755));
    }
    for path in &store.closure {
        let name = path
            .strip_prefix("/")
            .ok()
            .and_then(Path::to_str)
            .filter(|name| name.starts_with("nix/store/"))
            .ok_or_else(|| format!("not a store path: {}", path.display()))?;
        add_store_path(tree, path, name)?;
    }
    for program in &store.programs {
        let bundle = program.join(CA_BUNDLE);
        if bundle.exists() {
            for dir in ["etc/ssl", "etc/ssl/certs"] {
                tree.insert(dir.to_string(), Node::Directory { permissions: 0o755 });
            }
            let target = bundle
                .to_str()
                .ok_or_else(|| format!("path is not UTF-8: {}", bundle.display()))?;
            tree.insert(
                CA_CERTIFICATES.to_string(),
                Node::Symlink {
                    target: target.to_string(),
                },
            );
        }
        let bin = program.join("bin");
        if !bin.exists() {
            continue;
        }
        for command in read_dir(&bin)? {
            let target = bin.join(&command);
            let target = target
                .to_str()
                .ok_or_else(|| format!("path is not UTF-8: {}", target.display()))?;
            tree.entry(format!("{bin_dir}/{command}"))
                .or_insert(Node::symlink(target.to_string()));
        }
    }
    Ok(())
}

/// What `/run/current-system` leads to once the machine is up.
const SYSTEM: &str = "nix/system";
/// Where nix-ld looks for libraries in there, and for the loader of glibc as
/// `ld.so`, when no variable of the environment says otherwise.
const LIBRARIES: &str = "nix/system/sw/share/nix-ld/lib";

/// Has programs run that were built for other distributions, when nix-ld is
/// one of the programs of `store`. It takes the place of the loader they name
/// and hands them to the one of `store`, with the libraries of its programs.
/// `/bin/sh` becomes its bash, since installers read from that program which
/// C library the machine has.
fn add_loader(tree: &mut Tree, store: &Store) -> Result<(), String> {
    let nix_ld = |program: &&PathBuf| program.join("libexec/nix-ld").exists();
    let Some(nix_ld) = store.programs.iter().find(nix_ld) else {
        return Ok(());
    };
    let path = nix_ld.join("nix-support/ldpath");
    let path = String::from_utf8_lossy(&read(&path)?)
        .trim()
        .trim_start_matches('/')
        .to_string();
    let name = path.rsplit('/').next().unwrap_or(&path);
    let loader = store
        .closure
        .iter()
        .map(|path| path.join("lib").join(name))
        .find(|loader| loader.exists())
        .ok_or_else(|| format!("no package has the loader {name}"))?;

    add_link(tree, &path, &nix_ld.join("libexec/nix-ld"))?;
    tree.insert("etc/tmpfiles.d".to_string(), Node::directory(0o755));
    let system = format!("L+ /run/current-system - - - - /{SYSTEM}\n");
    tree.insert(
        "etc/tmpfiles.d/system.conf".to_string(),
        Node::file(0o644, system),
    );
    add_link(tree, &format!("{LIBRARIES}/ld.so"), &loader)?;
    for program in &store.programs {
        let dir = program.join("lib");
        if !dir.exists() {
            continue;
        }
        for library in read_dir(&dir)? {
            let link = format!("{LIBRARIES}/{library}");
            if library.contains(".so") && !tree.contains_key(&link) {
                add_link(tree, &link, &dir.join(&library))?;
            }
        }
    }
    if tree.contains_key("nix/profile/bin/bash") {
        add_link(tree, "bin/sh", Path::new("/nix/profile/bin/bash"))?;
    }
    Ok(())
}

/// Adds a link to `target` at `path`, and the directories it is in.
fn add_link(tree: &mut Tree, path: &str, target: &Path) -> Result<(), String> {
    for (end, _) in path.match_indices('/') {
        tree.entry(path[..end].to_string())
            .or_insert(Node::directory(0o755));
    }
    let target = path_as_str(target)?;
    tree.insert(path.to_string(), Node::symlink(target));
    Ok(())
}

fn check_parents(tree: &Tree) -> Result<(), String> {
    for path in tree.keys() {
        if let Some((parent, _)) = path.rsplit_once('/') {
            if !matches!(tree.get(parent), Some(Node::Directory { .. })) {
                return Err(format!(
                    "initramfs entry /{path} has no parent directory /{parent}"
                ));
            }
        }
    }
    Ok(())
}

fn is_symlink(path: &Path) -> Result<bool, String> {
    fs::symlink_metadata(path)
        .map(|metadata| metadata.is_symlink())
        .map_err(|err| format!("failed to stat {}: {err}", path.display()))
}

fn canonical(path: &Path) -> Result<PathBuf, String> {
    fs::canonicalize(path).map_err(|err| format!("failed to resolve {}: {err}", path.display()))
}

#[cfg(unix)]
fn is_executable(metadata: &fs::Metadata) -> bool {
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_: &fs::Metadata) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use cpio::{Entry, FileType, Reader};

    const EM_X86_64: u16 = 62;
    const EM_AARCH64: u16 = 183;

    fn build(target: Target) -> Vec<u8> {
        let busybox = required_env(target.busybox_env()).unwrap();
        let manager = busybox.join("bin/busybox");
        let console = console_files(&manager).unwrap();
        archive(&busybox, &overlay_dir(), console).unwrap()
    }

    fn check_archive(target: Target, machine: u16) {
        let archive = build(target);
        let entries: Vec<Entry<'_>> = Reader::new(&archive).collect::<Result<_, _>>().unwrap();
        let find = |name: &str| {
            entries
                .iter()
                .find(|entry| entry.name == name.as_bytes())
                .unwrap_or_else(|| panic!("/{name} is missing"))
        };

        let init = find("init");
        assert_eq!(init.file_type, FileType::Regular);
        assert_eq!(init.permissions, 0o755);
        for (tool, target) in [("poweroff", "/init"), ("ls", "busybox")] {
            let link = find(&format!("bin/{tool}")).symlink_target();
            assert_eq!(link, Some(target.as_bytes()), "{tool}");
        }
        assert_eq!(find("libexec/console").permissions, 0o755);
        find("etc/systemd/system/default.target");

        let busybox = find("bin/busybox");
        assert_eq!(busybox.file_type, FileType::Regular);
        assert_eq!(&busybox.data[..4], b"\x7fELF");
        assert_eq!(
            u16::from_le_bytes([busybox.data[18], busybox.data[19]]),
            machine
        );

        assert_eq!(find("bin/sh").symlink_target(), Some(&b"busybox"[..]));
        assert_eq!(find("etc/hostname").data, b"epitaph\n");
        let hosts = String::from_utf8_lossy(find("etc/hosts").data);
        for address in ["127.0.0.1", "::1"] {
            assert!(
                hosts
                    .lines()
                    .any(|line| line.split_whitespace().take(2).eq([address, "localhost"])),
                "/etc/hosts does not name {address} localhost"
            );
        }
        let console = find("dev/console");
        assert_eq!(console.file_type, FileType::CharDevice);
        assert_eq!(console.rdev, CONSOLE);
        for (dir, permissions) in SKELETON {
            let entry = find(dir);
            assert_eq!(
                (entry.file_type, entry.permissions),
                (FileType::Directory, permissions)
            );
        }

        let names: Vec<_> = entries.iter().map(|entry| entry.name).collect();
        assert!(names.is_sorted(), "entries are not in path order");
        assert!(entries
            .iter()
            .all(|entry| entry.uid == 0 && entry.gid == 0 && entry.mtime == 0));
        assert_eq!(build(target), archive, "two builds differ");
    }

    #[test]
    fn programs_of_other_distributions_find_a_loader_and_libraries() {
        let dir = std::env::temp_dir().join(format!("epitaph-loader-{}", std::process::id()));
        let package = |name: &str, files: &[(&str, &str)]| {
            for (file, text) in files {
                let file = dir.join(name).join(file);
                fs::create_dir_all(file.parent().unwrap()).unwrap();
                fs::write(file, text).unwrap();
            }
            dir.join(name)
        };
        let nix_ld = package(
            "nix-ld",
            &[
                ("libexec/nix-ld", ""),
                ("nix-support/ldpath", "/lib64/ld-linux-x86-64.so.2\n"),
            ],
        );
        let glibc = package("glibc", &[("lib/ld-linux-x86-64.so.2", "")]);
        let ours = package("ours", &[("lib/libz.so.1", ""), ("lib/libz.a", "")]);
        let base = package("base", &[("lib/libz.so.1", ""), ("lib/libssl.so", "")]);
        let mut store = Store {
            programs: vec![ours.clone(), nix_ld.clone(), base.clone()],
            closure: vec![base.clone(), glibc.clone(), nix_ld.clone(), ours.clone()],
        };
        let mut tree = Tree::new();
        tree.insert("bin/sh".to_string(), Node::symlink("busybox"));
        tree.insert("nix/profile/bin/bash".to_string(), Node::symlink("bash"));
        add_loader(&mut tree, &store).unwrap();
        store.programs.remove(1);
        let mut without = Tree::new();
        add_loader(&mut without, &store).unwrap();
        fs::remove_dir_all(&dir).unwrap();

        let links: Vec<(&str, PathBuf)> = tree
            .iter()
            .filter_map(|(path, node)| match node {
                Node::Symlink { target } => Some((path.as_str(), PathBuf::from(target))),
                _ => None,
            })
            .collect();
        let library = |name: &str| format!("{LIBRARIES}/{name}");
        assert_eq!(
            links,
            [
                ("bin/sh", "/nix/profile/bin/bash".into()),
                ("lib64/ld-linux-x86-64.so.2", nix_ld.join("libexec/nix-ld")),
                ("nix/profile/bin/bash", "bash".into()),
                (&library("ld.so"), glibc.join("lib/ld-linux-x86-64.so.2")),
                (&library("libssl.so"), base.join("lib/libssl.so")),
                (&library("libz.so.1"), ours.join("lib/libz.so.1")),
            ]
        );
        assert!(matches!(tree.get("lib64"), Some(Node::Directory { .. })));
        assert!(matches!(tree.get(LIBRARIES), Some(Node::Directory { .. })));
        assert!(without.is_empty());
    }

    #[test]
    fn x86_64_archive_holds_init_and_busybox() {
        check_archive(Target::X86_64, EM_X86_64);
    }

    #[test]
    fn aarch64_archive_holds_init_and_busybox() {
        check_archive(Target::Aarch64, EM_AARCH64);
    }
}
