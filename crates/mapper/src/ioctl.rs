//! The data that goes with an ioctl, in and out.

use alloc::vec::Vec;
use core::fmt;

use abi::{
    device_mapper::{
        DmIoctl, DmTargetSpec, DM_NAME_LEN, DM_NAME_LIST_FLAG_DOESNT_HAVE_UUID,
        DM_NAME_LIST_FLAG_HAS_UUID, DM_UUID_LEN,
    },
    Errno, Pod,
};

use crate::layout::Extent;

/// Where an answer's data starts.
pub const DATA: usize = size_of::<DmIoctl>();
const SPEC: usize = size_of::<DmTargetSpec>();
/// What everything in the data is aligned to.
const ALIGN: usize = 8;

/// The string at the start of `bytes`, up to its NUL: `EINVAL` if there is
/// none or it is no text.
fn string(bytes: &[u8]) -> Result<&str, Errno> {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(Errno::EINVAL)?;
    str::from_utf8(&bytes[..end]).map_err(|_| Errno::EINVAL)
}

/// The string in a field of [`DmIoctl`], whose last byte ends it whatever it
/// is.
pub fn name_in(field: &[u8]) -> Result<&str, Errno> {
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(field.len().saturating_sub(1));
    str::from_utf8(&field[..end]).map_err(|_| Errno::EINVAL)
}

/// One target that `DM_TABLE_LOAD` was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table<'a> {
    pub extent: Extent,
    pub kind: &'a str,
    pub line: &'a str,
}

/// The `count` targets in `buffer`, all that the ioctl was given, whose data
/// starts at `start`. Ends after the first error.
pub fn tables(
    buffer: &[u8],
    start: u32,
    count: u32,
) -> impl Iterator<Item = Result<Table<'_>, Errno>> {
    let mut at = Some(start as usize);
    (0..count).map_while(move |_| {
        let from = at.take()?;
        Some(table(buffer, from).map(|(table, next)| {
            // One that does not lead on is an error only if another is to
            // come, whose place is wrong then.
            at = Some(from.saturating_add(next));
            table
        }))
    })
}

fn table(buffer: &[u8], from: usize) -> Result<(Table<'_>, usize), Errno> {
    let within = DATA - size_of::<[u8; 7]>();
    let bytes = buffer
        .get(from..)
        .filter(|_| from >= within)
        .ok_or(Errno::EINVAL)?;
    let spec = DmTargetSpec::read_from(bytes).ok_or(Errno::EINVAL)?;
    let kind = &bytes[SPEC - spec.target_type.len()..SPEC];
    let table = Table {
        extent: Extent {
            start: spec.sector_start,
            sectors: spec.length,
        },
        kind: name_in(kind)?,
        line: string(&bytes[SPEC..])?,
    };
    // A next one inside this one would be read from its parameters.
    let next = (spec.next as usize).max(SPEC);
    Ok((table, next))
}

/// The sector and the words that `DM_TARGET_MSG` was given.
pub fn message(buffer: &[u8], start: u32) -> Result<(u64, &str), Errno> {
    let bytes = buffer.get(start as usize..).ok_or(Errno::EINVAL)?;
    let sector = u64::read_from(bytes).ok_or(Errno::EINVAL)?;
    Ok((sector, string(&bytes[size_of::<u64>()..])?))
}

/// The name or UUID that `DM_DEV_RENAME` was given.
pub fn new_name(buffer: &[u8], start: u32, uuid: bool) -> Result<&str, Errno> {
    let most = if uuid { DM_UUID_LEN } else { DM_NAME_LEN };
    let name = string(buffer.get(start as usize..).ok_or(Errno::EINVAL)?)?;
    match name.is_empty() || name.len() >= most {
        true => Err(Errno::EINVAL),
        false => Ok(name),
    }
}

/// A device in the answer to `DM_LIST_DEVICES`.
pub struct Listed<'a> {
    pub dev: u64,
    pub name: &'a str,
    pub uuid: &'a str,
    pub events: u32,
}

/// The data of an answer, of no more bytes than the caller has room for.
///
/// It has its memory from the start and is zeroed at its end, as the line of
/// a table may have a key in it.
pub struct Reply {
    bytes: Vec<u8>,
    room: usize,
    full: bool,
    /// Where the last record starts, which the next one is linked to.
    last: Option<usize>,
}

impl Drop for Reply {
    fn drop(&mut self) {
        aes::wipe(&mut self.bytes);
    }
}

/// Text is cut off at the end of the room.
impl fmt::Write for Reply {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.put(text.as_bytes());
        Ok(())
    }
}

impl Reply {
    /// One of `room` bytes at most. `ENOMEM` if there is no memory for them.
    pub fn new(room: usize) -> Result<Reply, Errno> {
        failing::may_fail!(return Err(Errno::ENOMEM));
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(room).map_err(|_| Errno::ENOMEM)?;
        Ok(Reply {
            bytes,
            room,
            full: false,
            last: None,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether something did not fit.
    pub fn is_full(&self) -> bool {
        self.full
    }

    fn put(&mut self, bytes: &[u8]) {
        let fits = bytes.len().min(self.room - self.bytes.len());
        self.full |= fits < bytes.len();
        self.bytes.extend_from_slice(&bytes[..fits]);
    }

    fn align(&mut self) {
        let end = self.bytes.len().next_multiple_of(ALIGN);
        self.put(&[0; ALIGN][..end - self.bytes.len()]);
    }

    /// Sets the 32 bits at `at`, unless they did not fit.
    fn set(&mut self, at: usize, value: u32) {
        if let Some(field) = self.bytes.get_mut(at..at + 4) {
            field.copy_from_slice(&value.to_ne_bytes());
        }
    }

    /// The targets of a table are linked from the first one on, each to where
    /// the next would start.
    pub fn table(&mut self, extent: Extent, kind: &str, line: impl FnOnce(&mut Reply)) {
        let at = self.bytes.len();
        let mut spec = DmTargetSpec::zeroed();
        spec.sector_start = extent.start;
        spec.length = extent.sectors;
        let len = kind.len().min(spec.target_type.len() - 1);
        spec.target_type[..len].copy_from_slice(&kind.as_bytes()[..len]);
        self.put(spec.as_bytes());
        line(self);
        self.put(&[0]);
        self.align();
        self.set(
            at + core::mem::offset_of!(DmTargetSpec, next),
            self.bytes.len() as u32,
        );
    }

    /// Links the record that starts here to the one before it.
    fn link(&mut self, field: usize) {
        let at = self.bytes.len();
        if let Some(last) = self.last.replace(at) {
            self.set(last + field, (at - last) as u32);
        }
    }

    /// A device of the list. An empty list is a zero for a device.
    pub fn device(&mut self, device: &Listed<'_>) {
        self.link(8);
        self.put(&device.dev.to_ne_bytes());
        self.put(&[0; 4]);
        self.put(device.name.as_bytes());
        self.put(&[0]);
        self.align();
        self.put(&device.events.to_ne_bytes());
        let flags = match device.uuid {
            "" => DM_NAME_LIST_FLAG_DOESNT_HAVE_UUID,
            _ => DM_NAME_LIST_FLAG_HAS_UUID,
        };
        self.put(&flags.to_ne_bytes());
        if !device.uuid.is_empty() {
            self.put(device.uuid.as_bytes());
            self.put(&[0]);
        }
        self.align();
    }

    pub fn no_devices(&mut self) {
        self.put(&[0; 16]);
    }

    /// A kind of target and its version.
    pub fn target(&mut self, name: &str, version: [u32; 3]) {
        self.link(0);
        self.put(&[0; 4]);
        for part in version {
            self.put(&part.to_ne_bytes());
        }
        self.put(name.as_bytes());
        self.put(&[0]);
        self.align();
    }

    /// The devices that a table is on.
    pub fn devices(&mut self, devices: &[u64]) {
        self.put(&(devices.len() as u32).to_ne_bytes());
        self.put(&[0; 4]);
        for dev in devices {
            self.put(&dev.to_ne_bytes());
        }
    }
}
