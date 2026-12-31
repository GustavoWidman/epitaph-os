//! Run on a Linux host with a built generation and permission to set owners.
use super::*;
use std::process::Command;

#[derive(Debug, PartialEq)]
struct Node {
    mode: u32,
    uid: u32,
    gid: u32,
    target: Option<PathBuf>,
    contents: Option<Vec<u8>>,
}

fn snapshot(root: &Path, dir: &Path, tree: &mut BTreeMap<PathBuf, Node>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let info = path.symlink_metadata().unwrap();
        let node = Node {
            mode: info.mode(),
            uid: info.uid(),
            gid: info.gid(),
            target: info.is_symlink().then(|| fs::read_link(&path).unwrap()),
            contents: info.is_file().then(|| fs::read(&path).unwrap()),
        };
        tree.insert(path.strip_prefix(root).unwrap().to_owned(), node);
        if info.is_dir() {
            snapshot(root, &path, tree);
        }
    }
}

fn prepare(root: &Path, system: &Path, plan: &serde_json::Value) {
    fs::create_dir(root).unwrap();
    for directory in DIRECTORIES {
        let source = system.join(&directory[1..]);
        if !source.is_dir() {
            continue;
        }
        let target = root.join(&directory[1..]);
        fs::create_dir_all(&target).unwrap();
        for file in fs::read_dir(source).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), target.join(file.file_name())).unwrap();
        }
    }
    for name in ["/etc/passwd", "/etc/group"] {
        let entries = plan["persistent"].as_array().unwrap();
        let entry = entries.iter().find(|e| e["path"] == name).unwrap();
        fs::write(root.join(&name[1..]), entry["data"].as_str().unwrap()).unwrap();
    }
    fs::write(
        root.join("etc/machine-id"),
        "0123456789abcdef0123456789abcdef\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("var/empty")).unwrap();
    fs::write(root.join("var/empty/discard"), "stale").unwrap();
    fs::write(root.join("etc/passwd.lock"), "").unwrap();
    fs::create_dir_all(root.join("dev/net")).unwrap();
    fs::write(root.join("dev/net/tun"), "").unwrap();
}

/// Runs lines of `tmpfiles.d` as at boot, on a directory of its own. Returns
/// the problems.
fn apply(root: &Path, lines: &str) -> Vec<String> {
    let files = [("test.conf".to_string(), lines.to_string())];
    let (mut items, mut problems) = tmpfiles::parse_as(&files, &host(), None);
    assert_eq!(problems, [""; 0]);
    boot_at(&mut items, &host(), root, &mut problems);
    problems
}

fn scratch(name: &str) -> PathBuf {
    let name = format!("epitaph-tmpfiles-{name}-{}", std::process::id());
    let root = std::env::temp_dir().join(name);
    fs::create_dir(&root).unwrap();
    root
}

/// Directories of which the second lets nobody but root remove its file.
fn guarded(root: &Path) {
    for name in ["t/1", "t/2", "t/3"] {
        fs::create_dir_all(root.join(name)).unwrap();
        fs::write(root.join(name).join("file"), "").unwrap();
    }
    fs::set_permissions(root.join("t/2"), Permissions::from_mode(0o500)).unwrap();
}

fn left(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn what_cannot_be_removed_keeps_nothing_else() {
    if sys::ids().0 == 0 {
        eprintln!("skipped: nothing keeps root from removing a file");
        return;
    }
    for rule in ["R /t/*", "D /t"] {
        let root = scratch("guarded");
        guarded(&root);
        assert_eq!(apply(&root, rule).len(), 1, "{rule}");
        assert_eq!(left(&root.join("t")), ["2"], "{rule}");
        fs::set_permissions(root.join("t/2"), Permissions::from_mode(0o700)).unwrap();
        held::remove(&root).unwrap();
    }
}

#[test]
fn removing_leaves_what_other_lines_are_about() {
    let root = scratch("claimed");
    for name in ["t/a", "t/x/below", "t/y"] {
        fs::create_dir_all(root.join(name)).unwrap();
        fs::write(root.join(name).join("file"), "").unwrap();
    }
    let sticky = root.join("t/sticky");
    fs::write(&sticky, "").unwrap();
    fs::set_permissions(&sticky, Permissions::from_mode(0o1644)).unwrap();
    let _live = std::os::unix::net::UnixListener::bind(root.join("t/live")).unwrap();
    drop(std::os::unix::net::UnixListener::bind(root.join("t/dead")).unwrap());
    let problems = apply(&root, "D /t\nx /t/x\nX /t/y\n");
    assert_eq!(problems, [""; 0]);
    assert_eq!(left(&root.join("t")), ["live", "sticky", "x", "y"]);
    assert_eq!(left(&root.join("t/x")), ["below"]);
    assert_eq!(left(&root.join("t/x/below")), ["file"]);
    assert_eq!(left(&root.join("t/y")), ["file"]);
    held::remove(&root).unwrap();
}

#[test]
fn writing_does_not_wait_for_a_reader() {
    let root = scratch("fifo");
    let name = c_string(&root.join("fifo").to_string_lossy());
    // SAFETY: `name` outlives the call.
    check(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }).unwrap();
    assert_eq!(apply(&root, "w /fifo - - - - text").len(), 1);
    held::remove(&root).unwrap();
}

#[test]
fn a_copy_is_private_until_it_is_whole() {
    let root = scratch("copy");
    let source = root.join("source");
    let name = c_string(&source.to_string_lossy());
    // SAFETY: `name` outlives the call.
    check(unsafe { libc::mkfifo(name.as_ptr(), 0o640) }).unwrap();
    std::thread::scope(|scope| {
        let copy = scope.spawn(|| apply(&root, "C /copy - - - - /source"));
        // The copy waits for somebody to write into the FIFO.
        let made = loop {
            match fs::metadata(root.join("copy")) {
                Ok(made) => break made,
                Err(_) if copy.is_finished() => panic!("no copy: {:?}", copy.join().unwrap()),
                Err(_) => std::thread::sleep(Duration::from_millis(1)),
            }
        };
        // It would wait for this even if a check failed.
        fs::write(&source, "secret").unwrap();
        assert_eq!(copy.join().unwrap(), [""; 0]);
        assert_eq!(made.mode() & 0o077, 0);
    });
    let copy = root.join("copy");
    assert_eq!(fs::read_to_string(&copy).unwrap(), "secret");
    assert_eq!(fs::metadata(copy).unwrap().mode() & 0o777, 0o640);
    held::remove(&root).unwrap();
}

#[test]
fn cleaning_can_keep_the_first_level() {
    let root = scratch("level");
    fs::create_dir_all(root.join("t/a/b")).unwrap();
    for name in ["t/file", "t/a/file", "t/a/b/file"] {
        fs::write(root.join(name), "").unwrap();
    }
    std::thread::sleep(Duration::from_millis(1100));
    let line = format!("d {}/t - - - ~0\n", root.display());
    let (items, problems) = tmpfiles::parse_as(&[(String::new(), line)], &host(), None);
    assert_eq!(problems, [""; 0]);
    let mut run = Run {
        items: &items,
        users: HashMap::new(),
        groups: HashMap::new(),
    };
    run.step(&items[0], Step::Clean, false).unwrap();
    assert_eq!(left(&root.join("t")), ["a", "file"]);
    assert_eq!(left(&root.join("t/a")), [""; 0]);
    held::remove(&root).unwrap();
}

#[test]
fn compiled_tmpfiles() {
    let Some(systems) = std::env::var_os("NIXOS_TMPFILES") else {
        eprintln!("skipped: set NIXOS_TMPFILES to the colon-separated system profiles");
        return;
    };
    if sys::ids().0 != 0
        || Command::new("systemd-tmpfiles")
            .arg("--version")
            .output()
            .is_err()
    {
        eprintln!("skipped: needs root and systemd-tmpfiles");
        return;
    }
    // Keep both trees on the same scratch filesystem.
    let scratch = PathBuf::from(format!("/dev/shm/epitaph-tmpfiles-{}", std::process::id()));
    fs::create_dir(&scratch).unwrap();
    for system in std::env::split_paths(&systems) {
        eprintln!("comparing {}", system.display());
        let manifest = fs::read_to_string(system.join("epitaph-activation")).unwrap();
        let (_, plan) = activation::parse(&manifest).unwrap();
        let rules = plan.tmpfiles.unwrap();
        assert!(!rules.residual);
        let json = serde_json::from_str(manifest.split_once('\n').unwrap().1).unwrap();
        let expected = scratch.join("expected");
        let actual = scratch.join("actual");
        prepare(&expected, &system, &json);
        prepare(&actual, &system, &json);
        let host = Host {
            machine_id: "0123456789abcdef0123456789abcdef".into(),
            ..host()
        };
        for _ in 0..2 {
            let status = Command::new("systemd-tmpfiles")
                .args(["--create", "--remove", "--boot"])
                .arg(format!("--root={}", expected.display()))
                .status()
                .unwrap();
            assert!(status.success(), "{status}");
            let mut problems = Vec::new();
            boot_at(&mut rules.items.clone(), &host, &actual, &mut problems);
            assert!(problems.is_empty(), "{problems:?}");
            let (mut left, mut right) = (BTreeMap::new(), BTreeMap::new());
            snapshot(&expected, &expected, &mut left);
            snapshot(&actual, &actual, &mut right);
            for path in left.keys().chain(right.keys()) {
                assert_eq!(
                    left.get(path),
                    right.get(path),
                    "{}: {path:?}",
                    system.display()
                );
            }
        }
        for root in [expected, actual] {
            // The NixOS rule for /var/empty sets the immutable bit on
            // filesystems that support it, including recent tmpfs.
            let empty = File::open(root.join("var/empty")).unwrap();
            let _ = attributes::flags(&empty, true, "-i");
            fs::remove_dir_all(root).unwrap();
        }
    }
    fs::remove_dir(scratch).unwrap();
}
