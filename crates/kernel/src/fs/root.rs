//! The disk root when the archive has no init program.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use vfs::{MountFlags, Vfs};

use super::ext4;
use crate::{
    block::{self, BlockDevice},
    cmdline, dev, fail, log,
};

/// Keep the original label bytes, including non-UTF-8 names.
#[derive(Default)]
pub(crate) struct Volume {
    pub(super) label: Vec<u8>,
    pub(super) uuid: String,
}

impl Volume {
    pub(crate) fn parse(bytes: &[u8; 136]) -> Self {
        if bytes[0x38..0x3a] != [0x53, 0xef] {
            return Self::default();
        }
        let name = bytes[0x78..].split(|&b| b == 0).next().unwrap_or_default();
        Self::new(name.to_vec(), bytes[0x68..0x78].try_into().unwrap())
    }

    fn new(label: Vec<u8>, uuid: [u8; 16]) -> Self {
        Self {
            label,
            uuid: if uuid == [0; 16] {
                String::new()
            } else {
                block::uuid(uuid)
            },
        }
    }

    /// Only ext filesystems are candidates for the disk root.
    fn ext(device: &BlockDevice) -> Self {
        let mut bytes = [0; 136];
        if device.bytes() < 1024 + bytes.len() as u64
            || device.cache.read(device, 1024, &mut bytes).is_err()
        {
            return Self::default();
        }
        Self::parse(&bytes)
    }

    pub(super) fn read(device: &BlockDevice) -> Self {
        let bytes = device.bytes();
        if bytes < swap::PAGE as u64 {
            return Self::default();
        }
        let mut page = vec![0; swap::PAGE];
        if device.cache.read(device, 0, &mut page).is_err() {
            return Self::default();
        }
        if let Ok(area) = swap::Header::parse(&page, bytes / swap::PAGE as u64, false) {
            return Self::new(area.label, area.uuid);
        }
        let boot = page[..512].try_into().unwrap();
        if let Ok((serial, label)) = fat::identity(boot, bytes, device.disk.logical(), |at, buf| {
            device
                .cache
                .read(device, at, buf)
                .map_err(|_| fat::Error::Io)
        }) {
            return Self {
                label: label.to_vec(),
                uuid: if serial == 0 {
                    String::new()
                } else {
                    format!("{:04X}-{:04X}", serial >> 16, serial & 0xffff)
                },
            };
        }
        Self::parse(page[1024..1024 + 136].try_into().unwrap())
    }
}

pub(crate) fn matches(root: &str, name: &str, partition: &str, volume: &Volume) -> bool {
    match root.split_once('=') {
        Some((_, "")) => false,
        Some(("LABEL", label)) => volume.label == label.as_bytes(),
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
            Volume::ext(device)
        } else {
            Volume::default()
        };
        if matches(root, &device.name, partuuid(device), &volume) {
            return device.clone();
        }
    }
    for device in devices {
        let volume = Volume::ext(&device);
        log!(
            Emergency,
            "/dev/{} LABEL={:?} UUID={} PARTUUID={}",
            device.name,
            String::from_utf8_lossy(&volume.label),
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
    let options = ext4::MountOptions::parse(options.as_bytes())
        .unwrap_or_else(|_| fail(format_args!("invalid ext4 rootflags={options}")));
    let read_only = cmdline::options()
        .filter(|s| matches!(*s, "ro" | "rw"))
        .last()
        != Some("rw");
    let device = find(root);
    let source = format!("/dev/{}", device.name);
    let fs = ext4::mount_with(device, source, read_only, options)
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
