//! systemd's object path components use a different escape from unit names.

use dbus::Value;

use crate::manager::JobId;
use crate::name::Name;

pub const MANAGER: &str = "/org/freedesktop/systemd1";
/// Where `systemctl log-level` looks.
pub(super) const LOG_CONTROL: &str = "/org/freedesktop/LogControl1";
const UNIT: &str = "/org/freedesktop/systemd1/unit/";
const JOB: &str = "/org/freedesktop/systemd1/job/";

pub fn bus_label_escape(text: &str) -> String {
    escaped("", text)
}

fn escaped(prefix: &str, text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    // Leave room for the suffix separator and a few other escaped bytes.
    let mut label = String::with_capacity(prefix.len() + text.len() + 8);
    label.push_str(prefix);
    if text.is_empty() {
        label.push('_');
    }
    for (i, byte) in text.bytes().enumerate() {
        if byte.is_ascii_alphabetic() || i != 0 && byte.is_ascii_digit() {
            label.push(byte as char);
        } else {
            label.push('_');
            label.push(HEX[(byte >> 4) as usize] as char);
            label.push(HEX[(byte & 15) as usize] as char);
        }
    }
    label
}

/// As in bus_label_unescape, leave incomplete or non-hex escapes literal.
/// The decoded bytes may not be UTF-8.
pub fn bus_label_unescape(label: &str) -> Option<String> {
    if label == "_" {
        return Some(String::new());
    }
    let mut decoded = Vec::with_capacity(label.len());
    let mut rest = label.as_bytes();
    while let [byte, tail @ ..] = rest {
        if let [b'_', high, low, after @ ..] = rest {
            if let (Some(a), Some(b)) = ((*high as char).to_digit(16), (*low as char).to_digit(16))
            {
                decoded.push((a * 16 + b) as u8);
                rest = after;
                continue;
            }
        }
        decoded.push(*byte);
        rest = tail;
    }
    String::from_utf8(decoded).ok()
}

pub fn unit_path(name: &Name) -> Value {
    Value::ObjectPath(escaped(UNIT, name.as_str()))
}

pub fn parse_unit_path(path: &Value) -> Option<Name> {
    let Value::ObjectPath(path) = path else {
        return None;
    };
    let label = path.strip_prefix(UNIT)?;
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    Name::parse(&bus_label_unescape(label)?)
}

pub fn job_path(id: JobId) -> Value {
    Value::ObjectPath(format!("{JOB}{id}"))
}

pub fn parse_job_path(path: &Value) -> Option<JobId> {
    let Value::ObjectPath(path) = path else {
        return None;
    };
    let id = path.strip_prefix(JOB)?;
    if !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    id.parse().ok()
}
