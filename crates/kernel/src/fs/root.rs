//! The disk root when the archive has no init program.

use alloc::{format, string::String, sync::Arc};
use vfs::{MountFlags, Vfs};

use super::ext4;
use crate::{
    block::{self, BlockDevice},
    cmdline, dev, fail, log,
};

/// An ext4 volume name and UUID live in the first 136 bytes of the
/// superblock. Leave validation and journal recovery to the actual mount.
#[derive(Default)]
pub(crate) struct Volume {
    label: String,
    uuid: String,
}

impl Volume {
    pub(crate) fn parse(bytes: &[u8; 136]) -> Self {
        if bytes[0x38..0x3a] != [0x53, 0xef] {
            return Self::default();
        }
        let name = bytes[0x78..].split(|&b| b == 0).next().unwrap_or_default();
        Self {
            label: String::from_utf8_lossy(name).into_owned(),
            uuid: block::uuid(bytes[0x68..0x78].try_into().unwrap()),
        }
    }

    fn read(device: &BlockDevice) -> Self {
        let mut bytes = [0; 136];
        if device.bytes() < 1024 + bytes.len() as u64
            || device.cache.read(device, 1024, &mut bytes).is_err()
        {
            return Self::default();
        }
        Self::parse(&bytes)
    }
}

pub(crate) fn matches(root: &str, name: &str, partition: &str, volume: &Volume) -> bool {
    match root.split_once('=') {
        Some((_, "")) => false,
        Some(("LABEL", label)) => volume.label == label,
        Some(("UUID", uuid)) => volume.uuid.eq_ignore_ascii_case(uuid),
        Some(("PARTUUID", uuid)) => partition.eq_ignore_ascii_case(uuid),
        _ => root.strip_prefix("/dev/") == Some(name),
    }
}

fn partuuid(device: &BlockDevice) -> &str {
    device.partition.as_ref().map_or("", |p| &p.uuid)
}

/// The PCI drivers publish their partitions before device probing returns.
/// Take one snapshot. Device names and partition IDs need no filesystem I/O.
fn find(root: &str) -> Arc<BlockDevice> {
    let devices = block::devices();
    for device in &devices {
        let volume = if root.starts_with("LABEL=") || root.starts_with("UUID=") {
            Volume::read(device)
        } else {
            Volume::default()
        };
        if matches(root, &device.name, partuuid(device), &volume) {
            return device.clone();
        }
    }
    for device in devices {
        let volume = Volume::read(&device);
        log!(
            Emergency,
            "/dev/{} LABEL={:?} UUID={} PARTUUID={}",
            device.name,
            volume.label,
            volume.uuid,
            partuuid(&device)
        );
    }
    fail(format_args!("no block device matches root={root}"))
}

pub(super) fn mount() -> Vfs {
    let root = cmdline::value("root").unwrap_or_default();
    let kind = cmdline::value("rootfstype").unwrap_or("ext4");
    if kind != "ext4" {
        fail(format_args!("unsupported rootfstype={kind}"));
    }
    let options = cmdline::value("rootflags").unwrap_or_default();
    if ext4::check_options(options.as_bytes()).is_err() {
        fail(format_args!("invalid ext4 rootflags={options}"));
    }
    let read_only = cmdline::options()
        .filter(|s| matches!(*s, "ro" | "rw"))
        .last()
        != Some("rw");
    let device = find(root);
    let source = format!("/dev/{}", device.name);
    let fs = ext4::mount(device, source, read_only)
        .unwrap_or_else(|err| fail(format_args!("cannot mount root={root}: {err:?}")));
    let vfs = Vfs::new(fs, Arc::new(dev::Devices));
    let mut flags = MountFlags::RELATIME;
    if read_only {
        flags = flags | MountFlags::RDONLY;
    }
    vfs.mounts()
        .set_flags(&vfs.root(), false, None, |_| flags)
        .unwrap_or_else(|err| fail(format_args!("cannot set root mount flags: {err:?}")));
    vfs
}
