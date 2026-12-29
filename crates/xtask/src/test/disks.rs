//! The disks of a console script that tests how a machine ends with one of
//! them that is slow, or no longer answers. Beside it is one that works. The
//! scripts set `epitaph.disk-patience=3`, after which a disk that gets nowhere
//! is given up, and the slow ones take longer than that and the second in which
//! PID 1 looks once.

use std::fs;
use std::path::Path;
use std::time::Duration;

use super::boot::{blank_file, data_drive};
use crate::commands::{drive_args, slow_flush_args, DiskDevice, Drive, Limit};
use crate::disk::{self, MIB};
use crate::platform::Target;

/// The disk that works, `/dev/vda`.
const KEPT: &str = "kept.img";
/// The other one, `/dev/vdb`.
const OTHER: &str = "other.img";

/// What the script writes to the one that works.
const LINE: &[u8] = b"kept\n";

/// What makes a flush take 4.5 s, more than the kernel waits. QEMU does not end
/// before it is over.
const FLUSH_DELAY: Duration = Duration::from_millis(1500);

/// What the silent disk still takes, and what the slow one takes in a second.
const SILENT_AFTER_MIB: u32 = 8;
const SLOW_MIB_A_SECOND: u32 = 4;
/// What the disk with the full journal takes in a second. The 10 MiB that the
/// script's directories are take it 4 s, once into the journal and once to
/// their places. A single write of the journal is much shorter than what PID 1
/// waits.
const JOURNAL_KIB_A_SECOND: u32 = 2560;
/// The size of that journal. A quarter of it, the most that a transaction has,
/// is enough for all the directories.
const JOURNAL_MIB: u32 = 64;
/// The size of the file that the script writes to either, as `yes` prints it.
/// The slow disk takes 6 s for that.
const FILE_BYTES: usize = 24 << 20;
const FILE_LINE: &[u8] = b"epitaph\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Disks {
    /// Two without a filesystem, the second of which takes long to answer a
    /// flush.
    SlowFlush,
    /// Two with an ext4 filesystem. The second one stops to answer writes
    /// before the file is on it.
    Silent,
    /// Two with an ext4 filesystem, the second of which is slow.
    Slow,
    /// As [`Disks::Slow`], with a journal that takes long to write.
    SlowJournal,
}

impl Disks {
    pub(super) fn parse(name: &str) -> Option<Disks> {
        match name {
            "slow-flush" => Some(Disks::SlowFlush),
            "silent" => Some(Disks::Silent),
            "slow" => Some(Disks::Slow),
            "slow-journal" => Some(Disks::SlowJournal),
            _ => None,
        }
    }

    /// How much longer a boot with them may take than others.
    pub(super) fn patience(self) -> Duration {
        match self {
            Disks::SlowFlush => Duration::ZERO,
            Disks::Silent | Disks::Slow | Disks::SlowJournal => Duration::from_secs(20),
        }
    }

    /// Makes them in `work`. Returns the arguments of a machine with them.
    pub(super) fn make(self, target: Target, work: &Path) -> Result<Vec<String>, String> {
        let (kept, other) = (work.join(KEPT), work.join(OTHER));
        let limit = match self {
            Disks::SlowFlush => {
                blank_file(&kept, 16 * MIB)?;
                blank_file(&other, 16 * MIB)?;
                let mut args = drive_args(target, DiskDevice::VirtioBlk, &[data_drive(&kept)])?;
                args.extend(slow_flush_args(&other, FLUSH_DELAY)?);
                return Ok(args);
            }
            Disks::Silent => Limit::SilentAfterMib(SILENT_AFTER_MIB),
            Disks::Slow => Limit::KibASecond(SLOW_MIB_A_SECOND << 10),
            Disks::SlowJournal => Limit::KibASecond(JOURNAL_KIB_A_SECOND),
        };
        disk::make_small(&kept, 16 * MIB)?;
        match self {
            Disks::SlowJournal => disk::make_with_journal(&other, 256 * MIB, JOURNAL_MIB)?,
            _ => disk::make_small(&other, 256 * MIB)?,
        }
        let limited = Drive {
            id: "limited",
            limit: Some(limit),
            ..data_drive(&other)
        };
        let drives = [data_drive(&kept), limited];
        drive_args(target, DiskDevice::VirtioBlk, &drives)
    }

    /// That what the script wrote is on them, as far as they took it, by the
    /// `output` of the machine and what it left in `work`.
    pub(super) fn check(self, work: &Path, output: &str) -> Result<(), String> {
        let kept = work.join(KEPT);
        if self == Disks::SlowFlush {
            let bytes = fs::read(&kept)
                .map_err(|err| format!("failed to read {}: {err}", kept.display()))?;
            return has_line(bytes.get(..LINE.len()).unwrap_or(&[]));
        }
        disk::fsck_at(&kept, 0)?;
        has_line(&disk::file_of(&kept, "/line", &work.join("line"))?)?;
        if self == Disks::Silent {
            return Ok(());
        }
        if output.contains("given up") {
            return Err("a disk that is only slow was given up".into());
        }
        let other = work.join(OTHER);
        disk::fsck_at(&other, 0)?;
        if self == Disks::SlowJournal {
            has_line(&disk::file_of(&other, "/line", &work.join("line"))?)?;
        } else {
            let file = disk::file_of(&other, "/file", &work.join("file"))?;
            if file.len() != FILE_BYTES || !file.chunks(FILE_LINE.len()).eq(repeat_line()) {
                return Err("the slow disk does not have all that was written to it".into());
            }
        }
        Ok(())
    }
}

fn repeat_line() -> impl Iterator<Item = &'static [u8]> {
    std::iter::repeat_n(FILE_LINE, FILE_BYTES / FILE_LINE.len())
}

fn has_line(bytes: &[u8]) -> Result<(), String> {
    match bytes == LINE {
        true => Ok(()),
        false => Err("a disk does not have the line that was written to it".into()),
    }
}
