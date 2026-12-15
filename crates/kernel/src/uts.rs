//! The names the system goes by: what `uname` reports and `sethostname`
//! and `setdomainname` change.

use alloc::{string::String, vec::Vec};

use abi::Errno;

use crate::sync::IrqSpinLock;

/// `__NEW_UTS_LEN`.
pub const NAME_MAX: usize = 64;

/// One of the names, of at most [`NAME_MAX`] bytes.
pub struct Name(IrqSpinLock<([u8; NAME_MAX], usize)>);

pub static HOST: Name = Name::new(b"epitaph");
pub static DOMAIN: Name = Name::new(b"(none)");

impl Name {
    const fn new(text: &[u8]) -> Name {
        let mut name = [0; NAME_MAX];
        let mut index = 0;
        while index < text.len() {
            name[index] = text[index];
            index += 1;
        }
        Name(IrqSpinLock::new((name, text.len())))
    }

    pub fn get(&self) -> Vec<u8> {
        let (name, len) = *self.0.lock();
        name[..len].to_vec()
    }

    /// `EINVAL` for a name that is too long.
    pub fn set(&self, text: &[u8]) -> Result<(), Errno> {
        let mut name = [0; NAME_MAX];
        name.get_mut(..text.len())
            .ok_or(Errno::EINVAL)?
            .copy_from_slice(text);
        *self.0.lock() = (name, text.len());
        Ok(())
    }

    /// The name as its file in `/proc/sys/kernel` reads.
    pub fn line(&self) -> String {
        let mut line = String::from_utf8_lossy(&self.get()).into_owned();
        line.push('\n');
        line
    }

    /// Takes the name from a write to its file: the first line, cut to
    /// what fits.
    pub fn set_line(&self, text: &[u8]) -> Result<(), Errno> {
        let end = text.iter().position(|byte| matches!(byte, b'\n' | 0));
        let line = &text[..end.unwrap_or(text.len())];
        self.set(&line[..line.len().min(NAME_MAX)])
    }
}
