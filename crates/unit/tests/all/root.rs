//! The root filesystem of an installed machine.

use std::time::Duration;
use unit::mount::READ_ONLY;

use unit::root::{verdict, Extension, Root, Verdict};

const SYSTEM: &str = "epitaph.system=/nix/store/x-system";

fn parse(line: &str) -> Root {
    Root::parse(&format!("{line} {SYSTEM}")).unwrap()
}

#[test]
fn names_of_devices() {
    for (name, path) in [
        ("/dev/vda2", "/dev/vda2"),
        ("/dev/disk/by-label/nixos", "/dev/disk/by-label/nixos"),
        ("LABEL=Root", "/dev/disk/by-label/Root"),
        ("UUID=AB-CD", "/dev/disk/by-uuid/ab-cd"),
        ("PARTUUID=AB-CD", "/dev/disk/by-partuuid/ab-cd"),
        ("PARTLABEL=Root", "/dev/disk/by-partlabel/Root"),
    ] {
        assert_eq!(parse(&format!("root={name}")).device, path);
    }
    assert_eq!(parse("root=/dev/vda1 root=/dev/vda2").device, "/dev/vda2");
    for line in [
        "",
        "root=",
        "root=vda2",
        "root=UUID=",
        "root=ID=1",
        "-- root=/dev/vda2",
    ] {
        assert!(Root::parse(&format!("{SYSTEM} {line}")).is_err(), "{line}");
    }
}

#[test]
fn options_and_system() {
    let root = parse("root=/dev/vda2 rootflags=noatime,commit=60");
    assert_eq!(root.options.data, "commit=60");
    assert_eq!(root.options.flags, 1 << 10);
    assert_eq!(root.system, "/nix/store/x-system");
    let read_only = |line| parse(line).options.flags & READ_ONLY != 0;
    assert!(!read_only("root=/dev/vda2"));
    assert!(read_only("root=/dev/vda2 rw ro"));
    assert!(!read_only("root=/dev/vda2 ro rw"));
    assert!(read_only("root=/dev/vda2 rootflags=ro"));
    assert!(Root::parse("root=/dev/vda2").is_err());
    assert!(Root::parse("root=/dev/vda2 epitaph.system=x").is_err());
    // As systemd-boot starts an entry that NixOS wrote.
    let line = "initrd=\\EFI\\nixos\\x.efi init=/nix/store/x-system/init root=/dev/vda2";
    assert_eq!(Root::parse(line).unwrap().system, "/nix/store/x-system");
    assert!(Root::parse("root=/dev/vda2 init=/bin/sh").is_err());
}

#[test]
fn policy_of_the_check() {
    let check = |line: &str| parse(&format!("root=/dev/vda2 {line}")).check;
    assert_eq!(check(""), Some(vec!["-p"]));
    assert_eq!(check("fsck.mode=skip"), None);
    assert_eq!(check("fsck.mode=force"), Some(vec!["-p", "-f"]));
    assert_eq!(check("fsck.repair=yes"), Some(vec!["-y"]));
    assert_eq!(check("fsck.repair=no"), Some(vec!["-n"]));
}

#[test]
fn the_deadline_waits_for_a_check_that_gets_on() {
    assert!(Extension::new(0).is_none());
    let mut extension = Extension::new(290).unwrap();
    let mut renew =
        |work: &str, seconds| extension.renew(work.to_string(), Duration::from_secs(seconds));
    assert_eq!(renew("syscr: 5", 1), Some(290));
    assert_eq!(renew("syscr: 6", 2), Some(290));
    // The disk does not answer.
    assert_eq!(renew("syscr: 6", 3), None);
    assert_eq!(renew("syscr: 6", 200), None);
    assert_eq!(renew("syscr: 7", 201), Some(290));
    // It turns in a circle.
    assert_eq!(renew("syscr: 900", 3599), Some(290));
    assert_eq!(renew("syscr: 901", 3600), None);
}

#[test]
fn verdicts() {
    for status in [0, 1] {
        assert_eq!(verdict(Some(status)), Verdict::Mount);
    }
    for status in [2, 3] {
        assert_eq!(verdict(Some(status)), Verdict::Restart);
    }
    for status in [4, 6, 8, 16, 32, 128] {
        assert_eq!(verdict(Some(status)), Verdict::Fail);
    }
    assert_eq!(verdict(None), Verdict::Fail);
}
