//! Numbers as Linux's files take them.

use abi::Errno;

use super::Result;

/// The text of a write without the blanks around it.
pub(crate) fn trimmed(data: &[u8]) -> Result<&str> {
    let data = data.split(|&byte| byte == 0).next().unwrap_or_default();
    let text = core::str::from_utf8(data).map_err(|_| Errno::EINVAL)?;
    Ok(text.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\u{b}'))
}

/// A number in decimal, hexadecimal after `0x`, or octal after `0`, and
/// nothing after it: `EINVAL` for anything else, and `ERANGE` for one that
/// does not fit.
pub(crate) fn integer(text: &str) -> Result<i64> {
    let (negative, digits) = match text.split_at_checked(1) {
        Some(("-", digits)) => (true, digits),
        Some(("+", digits)) => (false, digits),
        _ => (false, text),
    };
    let lower = digits
        .get(..2)
        .map(|prefix| prefix.eq_ignore_ascii_case("0x"));
    let (digits, radix) = match (lower, digits.as_bytes()) {
        (Some(true), _) if digits.len() > 2 => (&digits[2..], 16),
        (_, [b'0', _, ..]) => (&digits[1..], 8),
        _ => (digits, 10),
    };
    if digits.is_empty() || !digits.chars().all(|digit| digit.is_digit(radix)) {
        return Err(Errno::EINVAL);
    }
    let value = i64::from_str_radix(digits, radix).map_err(|_| Errno::ERANGE)?;
    Ok(if negative { -value } else { value })
}

/// [`integer`], for a file that keeps an `int`.
pub(crate) fn int(text: &str) -> Result<i32> {
    i32::try_from(integer(text)?).map_err(|_| Errno::ERANGE)
}
