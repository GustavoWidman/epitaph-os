//! The devices a machine's disks are on.

use std::path::Path;
use std::time::Duration;

use clap::ValueEnum;

use crate::platform::Target;
use crate::utils::{image_path_as_str, path_as_str};

/// What a disk is attached as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum DiskDevice {
    VirtioBlk,
    VirtioScsi,
    Sata,
    Usb,
    Nvme,
    /// An NVMe namespace with logical blocks of 4 KiB.
    #[value(name = "nvme-4k")]
    Nvme4k,
}

impl DiskDevice {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::VirtioBlk => "virtio-blk",
            Self::VirtioScsi => "virtio-scsi",
            Self::Sata => "sata",
            Self::Usb => "usb",
            Self::Nvme => "nvme",
            Self::Nvme4k => "nvme-4k",
        }
    }

    /// The bytes of its logical block.
    pub(crate) fn logical_block(self) -> u64 {
        match self {
            Self::Nvme4k => 4096,
            _ => 512,
        }
    }
}

/// A disk of a machine, whose image QEMU writes to.
#[derive(Clone, Copy)]
pub(crate) struct Drive<'a> {
    pub(crate) id: &'a str,
    pub(crate) image: &'a Path,
    /// A `blkdebug` configuration that says which requests fail.
    pub(crate) faults: Option<&'a Path>,
    /// Whether the firmware boots from it.
    pub(crate) boots: bool,
    /// Whether a flush takes what the machine wrote to the host's disk. It is
    /// in the host's cache without one, which outlives QEMU, however QEMU
    /// ends.
    pub(crate) flushes: bool,
    /// What it can do, if that is less than the host can.
    pub(crate) limit: Option<Limit>,
}

#[derive(Clone, Copy)]
pub(crate) enum Limit {
    /// How many KiB it moves in a second at most.
    KibASecond(u32),
    /// How many MiB it takes until it answers no write any more, but for one
    /// that is on its way.
    SilentAfterMib(u32),
}

/// `drives`, each on a `device` of its own, in the order a kernel finds
/// them.
pub(crate) fn drive_args(
    target: Target,
    device: DiskDevice,
    drives: &[Drive],
) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut add = |option: &str, value: String| args.extend([option.to_string(), value]);
    if device == DiskDevice::VirtioScsi && !drives.is_empty() {
        add("-device", "virtio-scsi-pci,id=scsi".into());
    }
    if device == DiskDevice::Sata && target == Target::Aarch64 && !drives.is_empty() {
        add("-device", "ich9-ahci,id=sata".into());
    }
    if device == DiskDevice::Usb && !drives.is_empty() {
        add("-device", "qemu-xhci,id=xhci".into());
    }
    for (port, drive) in drives.iter().enumerate() {
        let mut file = image_path_as_str(drive.image)?.to_string();
        if let Some(faults) = drive.faults {
            file = format!("blkdebug:{}:{file}", path_as_str(faults)?);
        }
        let id = drive.id;
        let flush = match drive.flushes {
            true => "",
            false => ",cache.no-flush=on",
        };
        let speed = match drive.limit {
            None => String::new(),
            Some(Limit::KibASecond(kib)) => {
                format!(",throttling.bps-total={}", u64::from(kib) << 10)
            }
            // A byte a second, once the burst is over.
            Some(Limit::SilentAfterMib(mib)) => format!(
                ",throttling.bps-write=1,throttling.bps-write-max={}",
                u64::from(mib) << 20
            ),
        };
        add(
            "-drive",
            format!("if=none,id={id},format=raw,discard=unmap{flush}{speed},file={file}"),
        );
        let model = match device {
            DiskDevice::VirtioBlk => "virtio-blk-pci".to_string(),
            DiskDevice::VirtioScsi => "scsi-hd,bus=scsi.0".to_string(),
            DiskDevice::Sata => {
                let bus = if target == Target::Aarch64 {
                    "sata"
                } else {
                    "ide"
                };
                format!("ide-hd,bus={bus}.{port},serial={id},wwn=0x500000000000000{port}")
            }
            DiskDevice::Usb => format!("usb-storage,id=usb{port},bus=xhci.0,port={}", port + 1),
            DiskDevice::Nvme => format!("nvme,serial={id}"),
            DiskDevice::Nvme4k => {
                format!("nvme,serial={id},logical_block_size=4096,physical_block_size=4096")
            }
        };
        let boot = if drive.boots { ",bootindex=0" } else { "" };
        add("-device", format!("{model},drive={id}{boot}"));
    }
    Ok(args)
}

/// A virtio entropy device, on the host's random numbers.
pub(crate) const RNG_ARGS: [&str; 2] = ["-device", "virtio-rng-pci"];

/// A virtio disk on `image` that answers reads at once and takes `delay` for a
/// write. For a flush after one it takes three times that. QEMU logs both to
/// another device first, which is the slow one.
pub(crate) fn slow_flush_args(image: &Path, delay: Duration) -> Result<[String; 4], String> {
    let drive = format!(
        "if=none,id=slow-flush,driver=blklogwrites,file.driver=file,file.filename={},\
         log.driver=null-co,log.size=64M,log.latency-ns={}",
        image_path_as_str(image)?,
        delay.as_nanos()
    );
    Ok([
        "-drive".into(),
        drive,
        "-device".into(),
        "virtio-blk-pci,drive=slow-flush".into(),
    ])
}

/// SCSI, NVMe and SATA disks and an optical drive that read as zeros and keep
/// nothing they are sent, for tests of their drivers alone.
pub(crate) fn null_drive_args(target: Target) -> Vec<String> {
    let null = |id| format!("if=none,id={id},driver=null-co,size=16M,read-zeroes=on");
    let mut args = [
        "-drive",
        &null("null-scsi"),
        "-device",
        "virtio-scsi-pci,id=scsi",
        "-device",
        "scsi-hd,bus=scsi.0,drive=null-scsi",
        "-drive",
        &null("null-nvme"),
        "-device",
        "nvme,serial=null,drive=null-nvme",
    ]
    .map(str::to_string)
    .to_vec();
    let bus = if target == Target::Aarch64 {
        args.extend(["-device", "ich9-ahci,id=sata"].map(str::to_string));
        "sata"
    } else {
        "ide"
    };
    // The raw driver emits read_aio for blkdebug. Fail every fourth
    // sector of the 32 reads in sata_bad_sectors.
    let mut sata = String::from(
        "if=none,id=null-sata,driver=raw,\
        file.driver=blkdebug,file.image.driver=null-co,file.image.size=16M,\
        file.image.read-zeroes=on",
    );
    for index in 0..8 {
        let sector = 1024 + index * 4;
        sata.push_str(&format!(
            ",file.inject-error.{index}.event=read_aio,\
            file.inject-error.{index}.sector={sector},file.inject-error.{index}.errno=5"
        ));
    }
    args.extend([
        "-drive".into(),
        sata,
        "-device".into(),
        format!("ide-hd,bus={bus}.0,drive=null-sata"),
        "-drive".into(),
        format!("{},readonly=on", null("null-cd")),
        "-device".into(),
        format!("ide-cd,bus={bus}.1,drive=null-cd"),
    ]);
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive(id: &str, boots: bool) -> Drive<'_> {
        Drive {
            id,
            image: Path::new("disk.img"),
            faults: None,
            boots,
            flushes: true,
            limit: None,
        }
    }

    #[test]
    fn disks_come_in_order_each_on_its_device() {
        for (device, model) in [
            (DiskDevice::VirtioBlk, "virtio-blk-pci,"),
            (DiskDevice::VirtioScsi, "scsi-hd,"),
            (DiskDevice::Nvme, "nvme,"),
            (DiskDevice::Sata, "ide-hd,"),
            (DiskDevice::Usb, "usb-storage,"),
            (DiskDevice::Nvme4k, "nvme,"),
        ] {
            let args = drive_args(
                Target::Aarch64,
                device,
                &[drive("spare", false), drive("data", true)],
            )
            .unwrap();
            let devices: Vec<&String> = args.iter().filter(|a| a.starts_with(model)).collect();
            assert_eq!(devices.len(), 2, "{args:?}");
            assert!(devices[0].ends_with(",drive=spare"), "{args:?}");
            assert!(devices[1].ends_with(",drive=data,bootindex=0"), "{args:?}");
            let blocks = devices
                .iter()
                .all(|d| d.contains("logical_block_size=4096"));
            assert_eq!(blocks, device.logical_block() == 4096, "{args:?}");
        }
    }

    #[test]
    fn faults_come_between_a_disk_and_its_image() {
        let drive = Drive {
            faults: Some(Path::new("/faults.conf")),
            ..drive("spare", false)
        };
        let args = drive_args(Target::Aarch64, DiskDevice::Nvme, &[drive]).unwrap();
        assert!(
            args[1].ends_with(",file=blkdebug:/faults.conf:disk.img"),
            "{args:?}"
        );
    }

    #[test]
    fn a_slow_disk_has_a_limit() {
        let slow = Drive {
            limit: Some(Limit::KibASecond(100 << 10)),
            ..drive("slow", false)
        };
        let drives = [slow, drive("data", false)];
        let args = drive_args(Target::Aarch64, DiskDevice::VirtioBlk, &drives).unwrap();
        let limits: Vec<bool> = args
            .iter()
            .filter(|arg| arg.starts_with("if=none"))
            .map(|arg| arg.contains(",throttling.bps-total=104857600,"))
            .collect();
        assert_eq!(limits, [true, false], "{args:?}");
    }
}
