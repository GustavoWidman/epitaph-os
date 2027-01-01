//! Puts a section into an EFI program, which is a PE file.

/// Where the header says at which offset the one of the PE format is.
const HEADER_AT: usize = 0x3c;
/// The magic and the file header, which the optional header follows.
const FILE_HEADER_SIZE: usize = 24;
const SECTION_HEADER_SIZE: usize = 40;
const NAME_SIZE: usize = 8;
/// The magic of an optional header for 64 bits.
const PE32_PLUS: u16 = 0x20b;
/// Initialized data that is only read.
const READ_ONLY_DATA: u32 = 0x4000_0040;

// Fields of the optional header.
const INITIALIZED_DATA_SIZE: usize = 8;
const SECTION_ALIGNMENT: usize = 32;
const FILE_ALIGNMENT: usize = 36;
const IMAGE_SIZE: usize = 56;
const HEADERS_SIZE: usize = 60;
const CHECKSUM: usize = 64;

/// `program` with `contents` as its last section, under the name `name`. The
/// firmware has that in memory along with the others.
pub(crate) fn with_section(program: &[u8], name: &str, contents: &[u8]) -> Result<Vec<u8>, String> {
    let mut file = program.to_vec();
    let header = read_u32(&file, HEADER_AT)? as usize;
    if file.get(header..header + 4) != Some(b"PE\0\0") {
        return Err("no PE header".into());
    }
    let count = read_u16(&file, header + 6)?;
    let optional = header + FILE_HEADER_SIZE;
    if read_u16(&file, optional)? != PE32_PLUS {
        return Err("no optional header for 64 bits".into());
    }
    let table = optional + usize::from(read_u16(&file, header + 20)?);
    let field = |file: &[u8], at| read_u32(file, optional + at);
    let blocks = field(&file, FILE_ALIGNMENT)?;
    let image_size = field(&file, IMAGE_SIZE)?;
    let own = table + usize::from(count) * SECTION_HEADER_SIZE;
    if own + SECTION_HEADER_SIZE > field(&file, HEADERS_SIZE)? as usize {
        return Err("no room for the header of another section".into());
    }
    let size = u32::try_from(contents.len()).map_err(|err| err.to_string())?;
    let size_in_file = size.next_multiple_of(blocks);

    file.resize(file.len().next_multiple_of(blocks as usize), 0);
    let offset = u32::try_from(file.len()).map_err(|err| err.to_string())?;
    file.extend(contents);
    file.resize(file.len().next_multiple_of(blocks as usize), 0);

    let mut padded = [0; NAME_SIZE];
    padded
        .get_mut(..name.len())
        .ok_or("the name of a section has 8 bytes at most")?
        .copy_from_slice(name.as_bytes());
    let entry = &mut file[own..own + SECTION_HEADER_SIZE];
    entry.fill(0);
    entry[..NAME_SIZE].copy_from_slice(&padded);
    for (at, value) in [
        (8, size),
        (12, image_size),
        (16, size_in_file),
        (20, offset),
        (36, READ_ONLY_DATA),
    ] {
        entry[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    file[header + 6..header + 8].copy_from_slice(&(count + 1).to_le_bytes());
    let pages = field(&file, SECTION_ALIGNMENT)?;
    let data = field(&file, INITIALIZED_DATA_SIZE)?;
    for (at, value) in [
        (INITIALIZED_DATA_SIZE, data + size_in_file),
        (IMAGE_SIZE, image_size + size.next_multiple_of(pages)),
        // The firmware asks for none from a program that it starts.
        (CHECKSUM, 0),
    ] {
        file[optional + at..optional + at + 4].copy_from_slice(&value.to_le_bytes());
    }
    Ok(file)
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = data.get(offset..).and_then(|rest| rest.first_chunk());
    let bytes = bytes.ok_or("the headers are cut short")?;
    Ok(u16::from_le_bytes(*bytes))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = data.get(offset..).and_then(|rest| rest.first_chunk());
    let bytes = bytes.ok_or("the headers are cut short")?;
    Ok(u32::from_le_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use epitaph_boot::pe::{section, Place, KERNEL};

    use super::*;

    /// A program with one section and room for the headers of `room` more.
    fn program(room: usize) -> Vec<u8> {
        let optional = 0x40 + FILE_HEADER_SIZE;
        let table = optional + 112;
        let headers = table + (1 + room) * SECTION_HEADER_SIZE;
        let mut file = vec![0; 0x400];
        let mut set =
            |at: usize, value: u32| file[at..at + 4].copy_from_slice(&value.to_le_bytes());
        set(HEADER_AT, 0x40);
        set(0x40, u32::from_le_bytes(*b"PE\0\0"));
        set(0x40 + 20, 112);
        set(optional, PE32_PLUS.into());
        set(optional + SECTION_ALIGNMENT, 0x1000);
        set(optional + FILE_ALIGNMENT, 0x200);
        set(optional + IMAGE_SIZE, 0x2000);
        set(optional + HEADERS_SIZE, headers as u32);
        set(table, u32::from_le_bytes(*b".tex"));
        set(table + 8, 4);
        set(table + 12, 0x1000);
        set(table + 16, 0x200);
        set(table + 20, 0x200);
        file[0x40 + 6] = 1;
        file[0x200..0x204].copy_from_slice(b"code");
        file
    }

    #[test]
    fn a_section_comes_behind_the_others() {
        let kernel: Vec<u8> = (0..=255).cycle().take(0x1234).collect();
        let file = with_section(&program(1), KERNEL, &kernel).unwrap();
        assert_eq!(section(&file, ".tex", Place::File), Some(&b"code"[..]));
        assert_eq!(section(&file, KERNEL, Place::File), Some(&kernel[..]));
        assert_eq!(file.len(), 0x400 + 0x1400);

        // What the firmware makes of it.
        let size = read_u32(&file, 0x40 + FILE_HEADER_SIZE + IMAGE_SIZE).unwrap();
        assert_eq!(size, 0x4000);
        let mut memory = vec![0; size as usize];
        memory[..0x400].copy_from_slice(&file[..0x400]);
        memory[0x2000..0x3400].copy_from_slice(&file[0x400..]);
        assert_eq!(section(&memory, KERNEL, Place::Memory), Some(&kernel[..]));
    }

    #[test]
    fn a_program_without_room_is_refused() {
        assert!(with_section(&program(0), KERNEL, b"x").is_err());
        assert!(with_section(&program(1), ".kernel-x", b"x").is_err());
        assert!(with_section(b"\x7fELF", KERNEL, b"x").is_err());
    }
}
