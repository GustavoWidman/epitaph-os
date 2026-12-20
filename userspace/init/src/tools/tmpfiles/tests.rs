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
