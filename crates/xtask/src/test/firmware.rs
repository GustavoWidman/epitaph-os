//! The store that edk2's firmware keeps its variables in: a header, and the
//! variables one after another. What was never written has all bits set.

use std::fs;
use std::path::Path;

use crate::utils::path_as_str;

/// Where the header of the store is in the image, behind that of the volume.
const STORE: usize = 0x48;
const STORE_HEADER: usize = 28;
/// `gEfiAuthenticatedVariableGuid`.
const FORMAT: [u8; 16] = [
    0x78, 0x2c, 0xf3, 0xaa, 0x7b, 0x94, 0x9a, 0x43, 0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92,
];
const START: u16 = 0x55aa;
/// The state of a variable that is there.
const ADDED: u8 = 0x3f;
/// Kept, and there for the firmware before the start and for the system.
const ATTRIBUTES: u32 = 7;
/// Whose the variables are.
const VENDOR: [u8; 16] = *b"epitaph filling!";

const VARIABLES: usize = 44;
const SIZE: usize = 4 << 10;

/// Writes variables into the empty store of the image `vars` that take most
/// of its room, since the firmware is slow to write them itself.
pub(super) fn fill(vars: &Path) -> Result<(), String> {
    let name = path_as_str(vars)?;
    let mut image = fs::read(vars).map_err(|err| format!("failed to read {name}: {err}"))?;
    let added: Vec<u8> = (0..VARIABLES).flat_map(variable).collect();
    let start = (STORE + STORE_HEADER).next_multiple_of(4);
    let is_known = image.get(STORE..STORE + 16) == Some(&FORMAT);
    let place = image
        .get_mut(start..start + added.len())
        .filter(|place| is_known && place.iter().all(|&byte| byte == 0xff))
        .ok_or_else(|| format!("{name} is no empty store of variables"))?;
    place.copy_from_slice(&added);
    fs::write(vars, image).map_err(|err| format!("failed to write {name}: {err}"))
}

/// The variable `Filling<number>` as the store has it.
fn variable(number: usize) -> Vec<u8> {
    let name: Vec<u8> = format!("Filling{number}\0")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut bytes = START.to_le_bytes().to_vec();
    bytes.extend([ADDED, 0]);
    bytes.extend(ATTRIBUTES.to_le_bytes());
    // The count, the time and the key of one that is signed.
    bytes.extend([0; 28]);
    bytes.extend((name.len() as u32).to_le_bytes());
    bytes.extend((SIZE as u32).to_le_bytes());
    bytes.extend(VENDOR);
    bytes.extend(name);
    // The contents and the next variable start at a multiple of 4.
    bytes.resize(bytes.len().next_multiple_of(4), 0xff);
    bytes.extend([0; SIZE]);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_variable_has_its_header_name_and_contents() {
        let bytes = variable(7);
        assert_eq!(bytes[..4], [0xaa, 0x55, 0x3f, 0]);
        // 60 of the header, 9 characters of the name and 2 up to the contents.
        assert_eq!(bytes.len(), 60 + 18 + 2 + SIZE);
        assert_eq!(bytes[36..44], [18, 0, 0, 0, 0, 16, 0, 0]);
    }
}
