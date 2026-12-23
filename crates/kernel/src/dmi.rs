//! What the firmware says of the machine, from the copy of its SMBIOS table
//! that the loader made. Programs find it in `/sys/class/dmi/id`, by which
//! systemd knows a virtual machine, and whole in `/sys/firmware/dmi/tables`.

use alloc::{string::String, vec::Vec};

use epitaph_boot::{BootInfo, SMBIOS_TABLE};
use smbios::{Entry, Field, Table};
use spin::Once;
use vfs::Result;

use crate::{
    acpi::Bytes,
    sysfs::file::{File, Files, Read, PAGE},
};

/// The entry point and the table.
static FOUND: Once<(&'static [u8], Table<'static>)> = Once::new();

pub(crate) fn init(boot_info: &BootInfo) {
    let len = boot_info.smbios_len as usize;
    if len < SMBIOS_TABLE {
        return;
    }
    let copy = Bytes::at(boot_info.smbios_phys, len).slice(0, len);
    let (entry_point, table) = copy.split_at(SMBIOS_TABLE);
    if let Some(entry) = Entry::parse(entry_point) {
        FOUND.call_once(|| (&entry_point[..entry.size], entry.table(table)));
    }
}

/// Whether the firmware has the table.
pub fn is_there() -> bool {
    FOUND.is_completed()
}

/// The name that udev's hardware database has for the machine.
pub fn modalias() -> Option<String> {
    let (_, table) = FOUND.get()?;
    let mut name = String::new();
    table.modalias(|c| name.push(c));
    Some(name)
}

/// The files of `/sys/firmware/dmi/tables`, where there is a table.
pub const TABLES: &[File<()>] = &[
    File {
        name: "DMI",
        read: Read::PrivateBytes(
            |_| Ok(FOUND.get().map_or(&[][..], |(_, table)| table.bytes).into()),
            |_| FOUND.get().map_or(0, |(_, table)| table.bytes.len() as u64),
        ),
        write: None,
    },
    File {
        name: "smbios_entry_point",
        read: Read::PrivateBytes(
            |_| Ok(FOUND.get().map_or(&[][..], |(entry, _)| entry).into()),
            |_| FOUND.get().map_or(0, |(entry, _)| entry.len() as u64),
        ),
        write: None,
    },
];

/// The files of `/sys/class/dmi/id`: one for each thing that the table
/// tells.
pub struct Identity;

impl Files for Identity {
    fn directory(&self) -> &str {
        ""
    }

    fn list(&self, emit: &mut dyn FnMut(&str, u32, u64)) {
        let Some((_, table)) = FOUND.get() else {
            return;
        };
        for (field, name, private) in Field::ALL {
            if table.value(field).is_some() {
                emit(name, if private { 0o400 } else { 0o444 }, PAGE);
            }
        }
    }

    fn read(&self, name: &str) -> Option<Result<Vec<u8>>> {
        let (_, table) = FOUND.get()?;
        let (field, ..) = Field::ALL.into_iter().find(|(_, of, _)| *of == name)?;
        let mut line = Vec::new();
        table
            .value(field)?
            .write(|text| line.extend_from_slice(text));
        line.push(b'\n');
        Some(Ok(line))
    }

    fn write(&self, _name: &str, _text: &[u8]) -> Option<Result<()>> {
        None
    }
}
