//! Every unit file of a NixOS configuration, read from the directory that
//! `NIXOS_UNITS` names.

#[path = "all/common/mod.rs"]
mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use unit::config::{JobMode, Load, NoticeKind};
use unit::defaults::Barriers;
use unit::load::snapshot::{Snapshot, Tree};
use unit::load::{Files, Loader};
use unit::manager::{Action, Clock, Event, Manager, Request};
use unit::name::Name;
use unit::words;

struct Disk;

impl Files for Disk {
    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn list(&self, path: &str) -> Vec<String> {
        let entries = std::fs::read_dir(path).into_iter().flatten().flatten();
        entries
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect()
    }

    fn link(&self, path: &str) -> Option<String> {
        let target = std::fs::read_link(Path::new(path)).ok()?;
        Some(target.to_string_lossy().into_owned())
    }

    /// The directory stays as it is.
    fn stamp(&self, _path: &str) -> u128 {
        0
    }
}

#[test]
fn every_unit_loads_and_nothing_in_it_is_unknown() {
    let Ok(directory) = std::env::var("NIXOS_UNITS") else {
        eprintln!("skipped: NIXOS_UNITS names no directory");
        return;
    };
    let loader = Loader::new(Disk, common::host(), vec![directory]);
    let mut problems = Vec::new();
    let mut not_applied: Vec<String> = Vec::new();
    let known = loader.known();
    assert!(known.len() > 100, "{} units are too few", known.len());
    for name in known {
        let name = match name.is_template() {
            true => name.with_instance("x").expect("a valid instance"),
            false => name,
        };
        let unit = loader.load(&loader.canonical(&name));
        match &unit.load {
            Load::Loaded | Load::Masked => {}
            load => problems.push(format!("{name}: {load:?}")),
        }
        for notice in &unit.notices {
            match notice.kind {
                NoticeKind::NotApplied => not_applied.push(notice.key.clone()),
                kind => problems.push(format!("{name}: {kind:?} {}", notice.text)),
            }
        }
    }
    not_applied.sort();
    not_applied.dedup();
    println!("not applied: {}", not_applied.join(" "));
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn narrow_order_is_implied_by_systemd_and_keeps_the_boot_jobs() {
    let Ok(directory) = std::env::var("NIXOS_UNITS") else {
        eprintln!("skipped: NIXOS_UNITS names no directory");
        return;
    };
    let manager = |barriers| {
        let loader = Loader::new(Disk, common::host(), vec![directory.clone()]);
        let mut manager = Manager::new(loader, Clock::default(), 0);
        manager.set_barriers(barriers);
        manager
    };
    let jobs = |mut manager: Manager<Disk>| {
        let request = Event::Request {
            client: None,
            request: Request::Start,
            units: vec![Name::new("multi-user.target")],
            mode: JobMode::Replace,
        };
        manager
            .handle(Clock::default(), request)
            .into_iter()
            .filter_map(|action| match action {
                Action::JobNew { unit, .. } => Some(manager.name_of(unit).clone()),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
    };
    let full = jobs(manager(Barriers::Systemd));
    for name in [
        "sysinit.target",
        "basic.target",
        "multi-user.target",
        "nginx.service",
    ] {
        assert!(full.contains(&Name::new(name)), "{name}");
    }
    assert_eq!(jobs(manager(Barriers::Narrow)), full);

    // Include inverse Before= edges and the ordering the manager adds for
    // targets, even for units outside the boot transaction.
    let order = |mut manager: Manager<Disk>| {
        for name in manager.loader().known() {
            let instance = if name.is_template() {
                name.with_instance("x").unwrap()
            } else {
                name
            };
            manager.look_up(&instance);
        }
        let mut edges = BTreeSet::new();
        for unit in manager.list() {
            let id = manager.find(&unit.name).unwrap();
            for (key, value) in manager.properties(id) {
                if key == "After" {
                    for other in words::split(&value).unwrap() {
                        edges.insert((unit.name.clone(), Name::new(&other)));
                    }
                }
            }
        }
        edges
    };
    let full = order(manager(Barriers::Systemd));
    let narrow = order(manager(Barriers::Narrow));
    let sysinit = Name::new("sysinit.target");
    assert!(narrow.contains(&(
        Name::new("nginx.service"),
        Name::new("systemd-sysctl.service")
    )));
    assert!(!narrow.contains(&(Name::new("nginx.service"), sysinit.clone())));
    // Every added edge replaces a two-edge path. Any cycle containing
    // one would therefore already exist under systemd ordering.
    for (unit, other) in narrow.difference(&full) {
        assert!(full.contains(&(unit.clone(), sysinit.clone())), "{unit}");
        assert!(full.contains(&(sysinit.clone(), other.clone())), "{other}");
    }
}

fn build(directory: &str) -> Result<Tree, String> {
    let builder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../nixos/units.py");
    let output = std::process::Command::new("python3")
        .arg(builder)
        .arg(directory)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let root = fs::canonicalize(directory).unwrap();
    Tree::parse(
        std::str::from_utf8(&output.stdout).unwrap(),
        root.to_str().unwrap(),
    )
}

#[test]
fn every_unit_loads_the_same_from_the_snapshot() {
    let Ok(directory) = std::env::var("NIXOS_UNITS") else {
        eprintln!("skipped: NIXOS_UNITS names no directory");
        return;
    };
    let paths = vec![directory.clone()];
    let disk = Loader::new(Disk, common::host(), paths.clone());
    let files = Snapshot::new(Disk, directory, build);
    let cached = Loader::new(files, common::host(), paths);
    let known = disk.known();
    assert_eq!(cached.known(), known);
    assert_eq!(cached.files().take_status(), Some(Ok(())));
    for name in known {
        let instance = name.is_template().then(|| name.with_instance("x").unwrap());
        for name in std::iter::once(name).chain(instance) {
            let canonical = disk.canonical(&name);
            assert_eq!(cached.canonical(&name), canonical);
            let expected = disk.load(&canonical);
            let mut actual = cached.load(&canonical);
            assert_eq!(actual.load, expected.load, "{name}");
            assert_eq!(actual.deps, expected.deps, "{name}");
            // A snapshot has one stamp for all its files, which is not the disk's.
            actual.written = expected.written;
            // Unit and its type-specific settings derive Debug but not PartialEq.
            assert_eq!(format!("{actual:?}"), format!("{expected:?}"), "{name}");
        }
    }
}

#[test]
fn a_bad_snapshot_falls_back_for_the_whole_index() {
    let disk = common::Tree::units(&[("real.target", "[Unit]\nDescription=Disk")]);
    type Open = fn(&str) -> Result<Tree, String>;
    let cases: [Open; 5] = [
        |_| Err("missing file".into()),
        |_| Tree::parse("garbage", "/store"),
        |_| Tree::parse(r#"[2,"/store",{}]"#, "/store"),
        |_| Tree::parse(r#"[1,"/old",{}]"#, "/store"),
        |_| Tree::parse(r#"[1,"/store",{"bad.target":42}]"#, "/store"),
    ];
    for open in cases {
        let directory = "/etc/systemd/system".to_string();
        let files = Snapshot::new(disk.clone(), directory.clone(), open);
        let loader = Loader::new(files, common::host(), vec![directory]);
        assert_eq!(loader.load(&Name::new("real.target")).description, "Disk");
        assert!(matches!(loader.files().take_status(), Some(Err(_))));
        assert!(loader.files().take_status().is_none());
    }
}

#[test]
fn immutable_names_and_links_last_until_rescan() {
    use std::os::unix::fs::symlink;

    let base = std::env::temp_dir().join(format!("unit-snapshot-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let root = base.join("system");
    let generation = base.join("first");
    fs::create_dir(&generation).unwrap();
    symlink(&generation, &root).unwrap();
    fs::write(root.join("real.target"), "[Unit]\nDescription=First").unwrap();
    symlink("real.target", root.join("alias.target")).unwrap();
    symlink("/dev/null", root.join("mask.target")).unwrap();
    symlink("mask.target", root.join("indirect.target")).unwrap();
    let outside = base.join("system.control");
    symlink(&outside, root.join("live.target")).unwrap();

    let directory = root.to_str().unwrap().to_owned();
    let files = Snapshot::new(Disk, directory.clone(), build);
    let mut loader = Loader::new(files, common::host(), vec![directory.clone()]);
    let real = Name::new("real.target");
    assert_eq!(loader.canonical(&Name::new("alias.target")), real);
    let files = loader.files();
    assert_eq!(files.take_status(), Some(Ok(())));
    let stamp = files.stamp(&directory);
    fs::remove_file(root.join("real.target")).unwrap();
    fs::write(root.join("late.target"), "late").unwrap();
    fs::write(&outside, "live").unwrap();
    assert_eq!(
        files.read(outside.to_str().unwrap()).as_deref(),
        Some("live")
    );
    assert_eq!(
        files.read(&format!("{directory}/live.target")).as_deref(),
        Some("live")
    );
    assert_eq!(files.read(&format!("{directory}/late.target")), None);
    assert_eq!(loader.load(&real).description, "First");
    assert_eq!(loader.load(&Name::new("mask.target")).load, Load::Masked);
    assert_eq!(
        loader.load(&Name::new("indirect.target")).load,
        Load::Masked
    );
    assert_eq!(files.stamp(&directory), stamp);

    let next = base.join("second");
    fs::create_dir(&next).unwrap();
    fs::write(next.join("real.target"), "[Unit]\nDescription=Second").unwrap();
    fs::remove_file(&root).unwrap();
    symlink(next, &root).unwrap();
    loader.rescan();
    assert_eq!(loader.load(&real).description, "Second");
    assert_eq!(loader.files().take_status(), Some(Ok(())));
    assert_ne!(loader.files().stamp(&directory), stamp);
    fs::remove_dir_all(base).unwrap();
}
