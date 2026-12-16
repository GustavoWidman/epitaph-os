//! What a controller and its namespaces are called, which no other ones are.

use alloc::{format, string::String};
use core::ops::Range;

use crate::identify::LEN;

/// What a controller says it is, each text as long as its field, with spaces
/// at its end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub vendor: u16,
    pub id: u16,
    pub serial: String,
    pub model: String,
    pub revision: String,
}

impl Identity {
    /// Reads an identify controller page.
    pub fn read(page: &[u8; LEN]) -> Identity {
        let text = |field: Range<usize>| {
            let shown = |&byte: &u8| match byte {
                b' '..=b'~' => char::from(byte),
                _ => ' ',
            };
            page[field].iter().map(shown).collect()
        };
        Identity {
            vendor: u16::from_le_bytes([page[0], page[1]]),
            id: u16::from_le_bytes([page[78], page[79]]),
            serial: text(4..24),
            model: text(24..64),
            revision: text(64..72),
        }
    }
}

/// The names of a namespace; one of zeros is none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Names {
    pub eui64: [u8; 8],
    pub nguid: [u8; 16],
    pub uuid: [u8; 16],
}

impl Names {
    /// The kinds of a name in the list that [`Names::add`] reads.
    const EUI64: u8 = 1;
    const NGUID: u8 = 2;
    const UUID: u8 = 3;

    /// Reads those in an identify namespace page.
    pub fn read(page: &[u8; LEN]) -> Names {
        let mut names = Names::default();
        names.nguid.copy_from_slice(&page[104..120]);
        names.eui64.copy_from_slice(&page[120..128]);
        names
    }

    /// Adds those in the list that [`crate::Identify::NamesOf`] returns.
    pub fn add(&mut self, page: &[u8; LEN]) {
        let mut rest = &page[..];
        while let [kind, len, _, _, after @ ..] = rest {
            let Some((name, next)) = after.split_at_checked(usize::from(*len)) else {
                return;
            };
            let field: &mut [u8] = match *kind {
                Self::EUI64 => &mut self.eui64,
                Self::NGUID => &mut self.nguid,
                Self::UUID => &mut self.uuid,
                _ => &mut [],
            };
            if name.is_empty() {
                return;
            }
            if field.len() == name.len() {
                field.copy_from_slice(name);
            }
            rest = next;
        }
    }

    /// The best of them as text, or else one made of what the controller
    /// `on` is and the number of the namespace there.
    pub fn best(&self, on: &Identity, namespace: u32) -> String {
        let is_one = |name: &[u8]| name.iter().any(|&byte| byte != 0);
        if is_one(&self.uuid) {
            return format!("uuid.{}", uuid(&self.uuid));
        }
        if is_one(&self.nguid) {
            return format!("eui.{}", hex(&self.nguid));
        }
        if is_one(&self.eui64) {
            return format!("eui.{}", hex(&self.eui64));
        }
        let [serial, model] = [&on.serial, &on.model].map(|text| hex(text.trim_end().as_bytes()));
        format!("nvme.{:04x}-{serial}-{model}-{namespace:08x}", on.vendor)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn uuid(bytes: &[u8; 16]) -> String {
    let [a, b, c, d, e] = [0..4, 4..6, 6..8, 8..10, 10..16].map(|part| hex(&bytes[part]));
    format!("{a}-{b}-{c}-{d}-{e}")
}
