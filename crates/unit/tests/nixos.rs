//! Every unit file of a NixOS configuration, read from the directory that
//! `NIXOS_UNITS` names.

mod common;

use std::path::Path;

use unit::config::{Load, NoticeKind};
use unit::load::{Files, Loader};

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
            // D-Bus services need a bus, which the manager does not speak to.
            Load::Bad(reason) if reason.contains("dbus") => {}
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
