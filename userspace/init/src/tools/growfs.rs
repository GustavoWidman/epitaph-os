//! `systemd-growfs`: has a file system fill its device. On Linux that is
//! systemd's program. Epitaph's ext4 does not grow while it is mounted, so
//! there it is an error to have room left, and none if there is nothing to do.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use unit::mount_table::Table;

const SYSTEMDS: &str = "/run/current-system/systemd/lib/systemd/systemd-growfs";
/// Only Epitaph has it.
const EPITAPH: &str = "/proc/sys/kernel/epitaph_trial";
/// Where the superblock of ext4 is, and how much of it matters here.
const SUPERBLOCK: (u64, usize) = (1024, 0x154);
/// A group of blocks holds tables of its own, so fewer blocks than these stay
/// unused at the end of a device.
const SMALLEST_GROUP: u64 = 2048;

pub fn run(name: &str, arguments: &[String]) -> i32 {
    if !Path::new(EPITAPH).exists() {
        let error = Command::new(SYSTEMDS).args(arguments).exec();
        eprintln!("{name}: cannot run {SYSTEMDS}: {error}");
        return 1;
    }
    let [place] = arguments else {
        eprintln!("{name}: it takes one argument, a mount point");
        return 1;
    };
    match room(place) {
        Ok((device, 0)) => {
            println!("The file system on {place} fills {device}.");
            0
        }
        Ok((device, bytes)) => {
            eprintln!(
                "{name}: cannot grow {place} by the {bytes} bytes that {device} has left: \
                 Epitaph does not grow a file system while it is mounted. \
                 Run `resize2fs {device}` while it is not, or start Linux once."
            );
            1
        }
        Err(problem) => {
            eprintln!("{name}: cannot tell whether {place} fills its device: {problem}");
            1
        }
    }
}

/// The device of the ext4 at `place`, and how many bytes of it a larger file
/// system could use.
fn room(place: &str) -> Result<(String, u64), String> {
    let mut table = Table::default();
    let read = |text: &mut Vec<u8>| File::open("/proc/self/mountinfo")?.read_to_end(text);
    table.update(read).map_err(|error| error.to_string())?;
    let mounts = table.whole().came;
    let mount = mounts.iter().rfind(|mount| mount.place == place);
    let mount = mount.ok_or("nothing is mounted there")?;
    if mount.kind != "ext4" {
        return Err(format!("it is of the type {}", mount.kind));
    }
    let device = fs::canonicalize(&mount.what)
        .map_err(|error| format!("{}: {error}", mount.what))?
        .to_string_lossy()
        .into_owned();
    let left = File::open(&device)
        .and_then(left_of)
        .map_err(|error| format!("{device}: {error}"))?;
    Ok((device, left))
}

fn left_of(mut device: impl Read + Seek) -> io::Result<u64> {
    let size = device.seek(SeekFrom::End(0))?;
    let (at, length) = SUPERBLOCK;
    device.seek(SeekFrom::Start(at))?;
    let mut superblock = vec![0; length];
    device.read_exact(&mut superblock)?;
    let word = |at: usize| {
        let bytes = superblock[at..at + 4].try_into().expect("four bytes");
        u64::from(u32::from_le_bytes(bytes))
    };
    if word(0x38) & 0xffff != 0xef53 {
        return Err(io::Error::other("no superblock of ext4"));
    }
    let block = 1024 << word(0x18).min(6);
    // Only a file system with 64-bit block numbers has the upper half.
    let upper = match word(0x60) & 0x80 {
        0 => 0,
        _ => word(0x150) << 32,
    };
    let left = size.saturating_sub((word(0x4) | upper) * block);
    Ok(match left / block < SMALLEST_GROUP {
        true => 0,
        false => left,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A device of `size` blocks of 4 KiB with a file system of `used`.
    fn device(size: usize, used: u64) -> Cursor<Vec<u8>> {
        let mut disk = vec![0; size * 4096];
        let mut put = |at: usize, value: u32| {
            disk[1024 + at..1024 + at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(0x4, used as u32);
        put(0x18, 2);
        put(0x38, 0xef53);
        put(0x60, 0x80);
        put(0x150, (used >> 32) as u32);
        Cursor::new(disk)
    }

    #[test]
    fn only_room_for_a_group_is_room() {
        let left = |size, used| left_of(device(size, used)).unwrap();
        assert_eq!(left(8192, 8192), 0);
        assert_eq!(left(8192, 8000), 0);
        assert_eq!(left(8192, 4096), 4096 * 4096);
        // A device that got smaller, and one with more blocks than 32 bits.
        assert_eq!(left(8192, 9000), 0);
        assert_eq!(left(8192, 1 << 32), 0);
        assert!(left_of(Cursor::new(vec![0; 8192])).is_err());
    }
}
