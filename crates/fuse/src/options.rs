//! The mount options of `fuse` and `fuseblk`.

use alloc::{
    format,
    string::{String, ToString},
};

use abi::Errno;

use crate::{answer::is_file_type, PAGE_SIZE};

const DEFAULT_BLOCK_SIZE: u32 = 512;

/// What the options of a mount say. The ids are as the mounter wrote them,
/// in the mounter's user namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub fd: Option<u32>,
    pub root_mode: Option<u32>,
    pub user_id: Option<u32>,
    pub group_id: Option<u32>,
    /// The kernel checks the permission bits of files instead of leaving
    /// that to the server.
    pub default_permissions: bool,
    /// Others than the user who mounted it may use the filesystem.
    pub allow_other: bool,
    /// The most one `READ` asks for.
    pub max_read: Option<u32>,
    pub block_size: u32,
    /// What `/proc/mounts` shows after `fuse.`.
    pub subtype: Option<String>,
    pub read_only: Option<bool>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            fd: None,
            root_mode: None,
            user_id: None,
            group_id: None,
            default_permissions: false,
            allow_other: false,
            max_read: None,
            block_size: DEFAULT_BLOCK_SIZE,
            subtype: None,
            read_only: None,
        }
    }
}

/// A number as `kstrtouint` takes it: decimal, octal after `0`, hexadecimal
/// after `0x`.
fn number(text: &str) -> Result<u32, Errno> {
    let text = text.strip_prefix('+').unwrap_or(text);
    let (digits, radix) = match text.strip_prefix("0x").or(text.strip_prefix("0X")) {
        Some(digits) => (digits, 16),
        None if text.len() > 1 && text.starts_with('0') => (&text[1..], 8),
        None => (text, 10),
    };
    digits_of(digits, radix)
}

fn digits_of(digits: &str, radix: u32) -> Result<u32, Errno> {
    if !digits.starts_with(|c: char| c.is_digit(radix)) {
        return Err(Errno::EINVAL);
    }
    u32::from_str_radix(digits, radix).map_err(|err| match err.kind() {
        core::num::IntErrorKind::PosOverflow => Errno::ERANGE,
        _ => Errno::EINVAL,
    })
}

impl Options {
    /// Reads the text that `mount` takes, options with commas between them.
    /// `block` is whether the filesystem is on a block device.
    pub fn parse(text: &[u8], block: bool) -> Result<Options, Errno> {
        let text = core::str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
        let mut options = Options::default();
        for item in text.split(',') {
            match item.split_once('=') {
                Some(("", _)) => {}
                None if item.is_empty() => {}
                Some((key, value)) => options.set(key, Some(value), block)?,
                None => options.set(item, None, block)?,
            }
        }
        Ok(options)
    }

    /// Takes one option, with its value if it has one.
    pub fn set(&mut self, key: &str, value: Option<&str>, block: bool) -> Result<(), Errno> {
        if let Some(value) = value {
            return self.set_value(key, value, block);
        }
        match key {
            "default_permissions" => self.default_permissions = true,
            "allow_other" => self.allow_other = true,
            "ro" => self.read_only = Some(true),
            "rw" => self.read_only = Some(false),
            "sync" | "async" | "dirsync" | "lazytime" | "nolazytime" | "nomand" => {}
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    fn set_value(&mut self, key: &str, value: &str, block: bool) -> Result<(), Errno> {
        match key {
            "source" => {}
            "fd" => self.fd = Some(number(value)?),
            "rootmode" => {
                let mode = digits_of(value, 8)?;
                if !is_file_type(mode) {
                    return Err(Errno::EINVAL);
                }
                self.root_mode = Some(mode);
            }
            "user_id" => self.user_id = Some(number(value)?),
            "group_id" => self.group_id = Some(number(value)?),
            "max_read" => self.max_read = Some(number(value)?),
            "blksize" if block => {
                let size = number(value)?;
                let fits = DEFAULT_BLOCK_SIZE..=PAGE_SIZE as u32;
                if !size.is_power_of_two() || !fits.contains(&size) {
                    return Err(Errno::EINVAL);
                }
                self.block_size = size;
            }
            "subtype" if self.subtype.is_none() => self.subtype = Some(value.to_string()),
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    /// What one `READ` asks for at most.
    pub fn read_limit(&self) -> u32 {
        self.max_read.unwrap_or(u32::MAX).max(PAGE_SIZE as u32)
    }

    /// The options as `/proc/mounts` shows them, each after a comma.
    pub fn show(&self, block: bool) -> String {
        let mut text = format!(
            ",user_id={},group_id={}",
            self.user_id.unwrap_or(0),
            self.group_id.unwrap_or(0)
        );
        if self.default_permissions {
            text += ",default_permissions";
        }
        if self.allow_other {
            text += ",allow_other";
        }
        if self.read_limit() != u32::MAX {
            text += &format!(",max_read={}", self.read_limit());
        }
        if block && self.block_size != DEFAULT_BLOCK_SIZE {
            text += &format!(",blksize={}", self.block_size);
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::Noise;

    fn parse(text: &str) -> Result<Options, Errno> {
        Options::parse(text.as_bytes(), false)
    }

    #[test]
    fn what_fusermount_passes() {
        let text = "fd=3,rootmode=40000,user_id=1000,group_id=100,default_permissions";
        let options = parse(text).unwrap();
        assert_eq!(options.fd, Some(3));
        assert_eq!(options.root_mode, Some(0o40000));
        assert_eq!(options.user_id, Some(1000));
        assert!(options.default_permissions && !options.allow_other);
        assert_eq!(
            options.show(false),
            ",user_id=1000,group_id=100,default_permissions"
        );
    }

    #[test]
    fn numbers_take_the_bases_of_linux() {
        assert_eq!(parse("fd=0x10").unwrap().fd, Some(16));
        assert_eq!(parse("fd=010").unwrap().fd, Some(8));
        assert_eq!(parse("fd=0").unwrap().fd, Some(0));
        assert_eq!(parse("fd=+7").unwrap().fd, Some(7));
        for bad in ["fd=", "fd", "fd=-1", "fd=++1", "fd=0x", "fd=09", "fd=3x"] {
            assert_eq!(parse(bad), Err(Errno::EINVAL), "{bad}");
        }
        assert_eq!(parse("fd=4294967296"), Err(Errno::ERANGE));
    }

    #[test]
    fn rejects_what_linux_rejects() {
        for bad in [
            "rootmode=0",
            "rootmode=170000",
            "blksize=4096",
            "allow_other=1",
            "subtype=a,subtype=b",
            "nonempty",
        ] {
            assert_eq!(parse(bad), Err(Errno::EINVAL), "{bad}");
        }
        assert_eq!(parse(",,=x,").unwrap(), Options::default());
    }

    #[test]
    fn sizes() {
        let block = |text: &str| Options::parse(text.as_bytes(), true);
        let options = block("blksize=4096,max_read=100").unwrap();
        assert_eq!(options.read_limit(), 4096);
        assert!(options.show(true).ends_with(",max_read=4096,blksize=4096"));
        for bad in ["blksize=0", "blksize=1000", "blksize=8192"] {
            assert_eq!(block(bad), Err(Errno::EINVAL), "{bad}");
        }
    }

    #[test]
    fn noise_never_panics() {
        let mut noise = Noise::new(1);
        let keys = [
            "fd=",
            "rootmode=",
            "blksize=",
            "0x",
            "+",
            ",",
            "=",
            "é",
            "7",
        ];
        for _ in 0..20_000 {
            let mut text = String::new();
            for _ in 0..noise.below(6) {
                text += keys[noise.below(keys.len())];
            }
            let _ = Options::parse(text.as_bytes(), true);
            let _ = Options::parse(&noise.bytes(24), false);
        }
    }
}
