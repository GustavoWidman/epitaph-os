//! The mount options of tmpfs and ramfs.

use cred::{Capability, Cred};

use crate::{Errno, Host, Result};

/// What an inode counts for, in bytes, as Linux's `BOGO_INODE_SIZE`. The count
/// of all of them has to fit 64 bits.
pub(super) const INODE_SIZE: u64 = 1024;

pub(super) const RAMFS_MODE: u32 = 0o755;

/// Linux accepts arbitrary options on ramfs and interprets only `mode`.
pub fn ramfs_mode(text: &[u8]) -> Result<u32> {
    let mut mode = RAMFS_MODE;
    for option in text.split(|&byte| byte == b',') {
        if option == b"mode" {
            return Err(Errno::EINVAL);
        }
        if let Some(value) = option.strip_prefix(b"mode=") {
            let value = core::str::from_utf8(value).map_err(|_| Errno::EINVAL)?;
            let value = value.strip_suffix('\n').unwrap_or(value);
            mode = u32::from_str_radix(value, 8).map_err(|_| Errno::EINVAL)? & 0o7777;
        }
    }
    Ok(mode)
}

/// What a text of options asks for, with nothing for what it leaves open.
/// A limit of 0 is none.
#[derive(Default)]
pub struct Asked {
    pub perm: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub pages: Option<u64>,
    pub inodes: Option<u64>,
    pub noswap: bool,
}

impl Asked {
    /// The options `cred` passes to `mount`, whose ids are those of its user
    /// namespace. `EINVAL` for an option tmpfs does not have and a value
    /// that is none.
    pub fn parse(text: &[u8], cred: &Cred, host: &dyn Host) -> Result<Asked> {
        let mut asked = Asked::default();
        let names = &cred.user_ns;
        let text = core::str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
        for option in text.split(',').filter(|option| !option.is_empty()) {
            let (name, value) = option.split_once('=').unwrap_or((option, ""));
            let number = |radix| u32::from_str_radix(value, radix).map_err(|_| Errno::EINVAL);
            let checked = |value: Option<u64>| value.ok_or(Errno::EINVAL).map(Some);
            match name {
                "mode" => asked.perm = Some(number(8)? & 0o7777),
                "uid" => asked.uid = Some(names.global_uid(number(10)?).ok_or(Errno::EINVAL)?),
                "gid" => asked.gid = Some(names.global_gid(number(10)?).ok_or(Errno::EINVAL)?),
                "size" => asked.pages = checked(size(value, host.total_pages()))?,
                "nr_blocks" => {
                    let count = whole(value).filter(|&count| count <= i64::MAX as u64);
                    asked.pages = checked(count)?;
                }
                "nr_inodes" => {
                    let count = whole(value).filter(|&count| count <= u64::MAX / INODE_SIZE);
                    asked.inodes = checked(count)?;
                }
                "noswap" if option == "noswap" && cred.capable(Capability::SysAdmin) => {
                    asked.noswap = true;
                }
                "huge" | "mpol" | "inode32" | "inode64" => {}
                _ => return Err(Errno::EINVAL),
            }
        }
        Ok(asked)
    }
}

/// The pages of a size in bytes, or in percent of the `total` of the
/// machine.
fn size(text: &str, total: u64) -> Option<u64> {
    let (number, rest) = amount(text)?;
    match rest {
        "" => Some(number.div_ceil(crate::PAGE_SIZE as u64)),
        "%" => Some(total.checked_mul(number)?.div_ceil(100)),
        _ => None,
    }
}

fn whole(text: &str) -> Option<u64> {
    amount(text)
        .filter(|(_, rest)| rest.is_empty())
        .map(|(number, _)| number)
}

/// The number `text` starts with and what follows it. It is octal after a
/// `0` and hexadecimal after `0x`, and a letter behind it multiplies it by a
/// power of 1024, as in Linux's `memparse`.
fn amount(text: &str) -> Option<(u64, &str)> {
    let (radix, digits) = match text.strip_prefix("0x").or(text.strip_prefix("0X")) {
        Some(digits) => (16, digits),
        None if text.starts_with('0') => (8, text),
        None => (10, text),
    };
    let end = digits
        .find(|digit: char| !digit.is_digit(radix))
        .unwrap_or(digits.len());
    let number = u64::from_str_radix(&digits[..end], radix).ok()?;
    let rest = &digits[end..];
    let letter = rest
        .chars()
        .next()
        .map(|letter| letter.to_ascii_lowercase());
    let power = letter.and_then(|letter| "kmgtpe".find(letter));
    Some(match power {
        Some(power) => {
            let unit = 1 << (10 * (power + 1));
            (number.checked_mul(unit)?, &rest[1..])
        }
        None => (number, rest),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ramfs_takes_only_the_last_mode() {
        assert_eq!(ramfs_mode(b"uid=1,gid=bad,size=\xff,noswap"), Ok(0o755));
        assert_eq!(ramfs_mode(b"mode=0,mode=10751"), Ok(0o751));
        assert_eq!(ramfs_mode(b"mode=+7777\n"), Ok(0o7777));
        for bad in [
            "mode",
            "mode=",
            "mode=8,mode=1",
            "mode=-1",
            "mode=40000000000",
        ] {
            assert_eq!(ramfs_mode(bad.as_bytes()), Err(Errno::EINVAL), "{bad}");
        }
    }

    #[test]
    fn sizes() {
        let pages = |text| size(text, 1000);
        assert_eq!(pages("4096"), Some(1));
        assert_eq!(pages("4097"), Some(2));
        assert_eq!(pages("0"), Some(0));
        assert_eq!(pages("8k"), Some(2));
        assert_eq!(pages("1M"), Some(256));
        assert_eq!(pages("2g"), Some(1 << 19));
        assert_eq!(pages("0x2000"), Some(2));
        assert_eq!(pages("010k"), Some(2));
        assert_eq!(pages("50%"), Some(500));
        assert_eq!(pages("33%"), Some(330));
        assert_eq!(pages("1k%"), Some(10240));
        for wrong in ["", "k", "-1", "1x", "1kb", "5%%", "16e", "09"] {
            assert_eq!(pages(wrong), None, "{wrong}");
        }
    }
}
