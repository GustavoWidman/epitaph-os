//! HID short items. Track bit offsets independently per report ID and
//! direction, including padding and usages the input driver ignores.
use alloc::{vec, vec::Vec};

#[derive(Clone, Copy, Default)]
struct Globals {
    page: u32,
    size: u32,
    count: u32,
    id: u8,
    minimum: i32,
    maximum: i32,
}
#[derive(Clone, Copy)]
struct Field {
    bit: u16,
    width: u8,
    usage: u32,
    array: bool,
    range: (i32, i32),
    relative: bool,
}
#[derive(Default)]
struct Report {
    id: u8,
    bits: u16,
    fields: Vec<Field>,
}
#[derive(Default)]
pub struct Layout {
    input: Vec<Report>,
    output: Vec<Report>,
    numbered: bool,
}
#[derive(Default, Debug)]
pub struct Sample {
    /// Report ID, zero for a device with unnumbered reports.
    pub id: u8,
    /// Linux key codes held down in this report.
    pub keys: Vec<u16>,
    /// Relative flag, Linux axis code and value in device logical units.
    pub axes: Vec<(bool, u16, i32)>,
}

impl Layout {
    /// The fixed format selected by SET_PROTOCOL(boot).
    pub fn boot_keyboard() -> Self {
        Self::parse(&[
            5, 7, 25, 224, 41, 231, 117, 1, 149, 8, 129, 2, 129, 1, 25, 0, 41, 255, 117, 8, 149, 6,
            129, 0, 5, 8, 25, 1, 41, 5, 117, 1, 149, 5, 145, 2,
        ])
        .unwrap()
    }

    /// Checks a HID report descriptor and records each field in bit units.
    pub fn parse(mut bytes: &[u8]) -> Option<Self> {
        let mut layout = Self::default();
        let mut globals = Globals::default();
        let mut stack = Vec::new();
        let mut usages = Vec::new();
        let mut min = None;
        let mut fields = 0;
        let mut depth = 0usize;
        while let Some((&prefix, tail)) = bytes.split_first() {
            if prefix == 254 {
                bytes = tail.get(2 + usize::from(*tail.first()?)..)?;
                continue;
            }
            let length = [0, 1, 2, 4][usize::from(prefix & 3)];
            let (payload, rest) = tail.split_at_checked(length)?;
            bytes = rest;
            let mut raw = [0; 4];
            raw[..length].copy_from_slice(payload);
            let value = u32::from_le_bytes(raw);
            let signed = match length {
                1 => value as i8 as i32,
                2 => value as i16 as i32,
                _ => value as i32,
            };
            let usage = if length == 4 {
                value
            } else {
                globals.page << 16 | value
            };
            match prefix & 0xfc {
                4 => globals.page = value,
                0x14 => globals.minimum = signed,
                0x24 => {
                    globals.maximum = if globals.minimum < 0 {
                        signed
                    } else {
                        value as i32
                    }
                }
                0x74 => globals.size = value,
                0x84 => {
                    globals.id = u8::try_from(value).ok().filter(|id| *id != 0)?;
                    layout.numbered = true;
                }
                0x94 => globals.count = value,
                0xa4 => {
                    if stack.len() == 16 {
                        return None;
                    }
                    stack.push(globals);
                }
                0xb4 => globals = stack.pop()?,
                8 => usages.push(usage),
                0x18 => min = Some(usage),
                0x28 => {
                    let start = min.take()?;
                    if usage.checked_sub(start)? > 1024 {
                        return None;
                    }
                    usages.extend(start..=usage);
                }
                0x80 | 0x90 => {
                    let reports = if prefix & 0xfc == 0x80 {
                        &mut layout.input
                    } else {
                        &mut layout.output
                    };
                    let index = reports
                        .iter()
                        .position(|report| report.id == globals.id)
                        .unwrap_or_else(|| {
                            reports.push(Report {
                                id: globals.id,
                                ..Report::default()
                            });
                            reports.len() - 1
                        });
                    let report = &mut reports[index];
                    if !(1..=32).contains(&globals.size) || globals.count > 1024 {
                        return None;
                    }
                    let end = u32::from(report.bits) + globals.count * globals.size;
                    if end > 8192 {
                        return None;
                    }
                    if value & 1 == 0 {
                        fields += globals.count;
                        if fields > 2048 {
                            return None;
                        }
                        for offset_bit in 0..globals.count {
                            let usage = usages
                                .get(offset_bit as usize)
                                .or_else(|| usages.last())
                                .copied()
                                .unwrap_or(globals.page << 16);
                            report.fields.push(Field {
                                bit: report.bits + (offset_bit * globals.size) as u16,
                                width: globals.size as u8,
                                usage,
                                array: value & 2 == 0,
                                range: (globals.minimum, globals.maximum),
                                relative: value & 4 != 0,
                            });
                        }
                    }
                    report.bits = end as u16;
                }
                0xa0 => depth += 1,
                0xc0 => depth = depth.checked_sub(1)?,
                _ => {}
            }
            if prefix & 12 == 0 {
                usages.clear();
                min = None;
            }
            if usages.len() > 2048 {
                return None;
            }
        }
        if depth != 0 || layout.input.is_empty() {
            return None;
        }
        Some(layout)
    }

    /// Decodes an input report, including its leading ID when present.
    pub fn decode(&self, bytes: &[u8]) -> Option<Sample> {
        let (id, data) = if self.numbered {
            (*bytes.first()?, &bytes[1..])
        } else {
            (0, bytes)
        };
        let report = self.input.iter().find(|report| report.id == id)?;
        if data.len() < usize::from(report.bits.div_ceil(8)) {
            return None;
        }
        let mut sample = Sample {
            id,
            ..Sample::default()
        };
        for field in &report.fields {
            let mut raw_value = 0u32;
            for offset_bit in 0..field.width {
                let bit = usize::from(field.bit) + usize::from(offset_bit);
                raw_value |= u32::from(data[bit / 8] >> (bit % 8) & 1) << offset_bit;
            }
            let usage = if field.array {
                field.usage & 0xffff0000 | raw_value & 65535
            } else {
                field.usage
            };
            if field.array && matches!(usage, 0x70001..=0x70003) {
                return None;
            }
            if let Some(key) = key_code(usage) {
                if raw_value != 0 && !sample.keys.contains(&key) {
                    sample.keys.push(key);
                }
            } else if let Some(axis) = axis_code(usage) {
                let shift = 32 - field.width;
                let value = if field.range.0 < 0 {
                    ((raw_value << shift) as i32) >> shift
                } else {
                    raw_value as i32
                };
                if !field.relative || raw_value != 0 {
                    sample.axes.push((field.relative, axis, value));
                }
            }
        }
        Some(sample)
    }
    /// Linux axis codes and the logical bounds of their absolute reports.
    pub fn absolute_ranges(&self) -> impl Iterator<Item = (u16, (i32, i32))> + '_ {
        self.input
            .iter()
            .flat_map(|report| &report.fields)
            .filter(|field| !field.relative)
            .filter_map(|field| Some((axis_code(field.usage)?, field.range)))
    }
    /// Emits each supported Linux event type and code.
    pub fn capabilities(&self, mut add: impl FnMut(u16, u16)) {
        for field in self.input.iter().flat_map(|report| &report.fields) {
            if field.array && field.usage >> 16 == 7 {
                for usage_id in 4..=231 {
                    if let Some(code) = key_code(0x70000 | usage_id) {
                        add(1, code);
                    }
                }
            } else if let Some(code) = key_code(field.usage) {
                add(1, code);
            } else if let Some(code) = axis_code(field.usage) {
                add(if field.relative { 2 } else { 3 }, code);
            }
        }
        for field in self.output.iter().flat_map(|report| &report.fields) {
            if matches!(field.usage, 0x80001..=0x80005) {
                add(17, (field.usage - 0x80001) as u16);
            }
        }
    }
    /// Builds an output report and its ID from the Linux LED bit mask.
    pub fn leds(&self, mask: u8) -> Option<(u8, Vec<u8>)> {
        let report = self
            .output
            .iter()
            .find(|report| report.fields.iter().any(|field| field.usage >> 16 == 8))?;
        let offset = usize::from(self.numbered);
        let mut data = vec![0; offset + usize::from(report.bits.div_ceil(8))];
        if self.numbered {
            data[0] = report.id;
        }
        for field in &report.fields {
            if matches!(field.usage, 0x80001..=0x80005)
                && mask & (1 << (field.usage - 0x80001)) != 0
            {
                data[offset + usize::from(field.bit / 8)] |= 1 << (field.bit % 8);
            }
        }
        Some((report.id, data))
    }
}
fn axis_code(usage: u32) -> Option<u16> {
    Some(match usage {
        0x10030 => 0,
        0x10031 => 1,
        0x10032 => 2,
        0x10038 => 8,
        0xc0238 => 6,
        _ => return None,
    })
}
fn key_code(usage: u32) -> Option<u16> {
    if (0x90001..=0x90010).contains(&usage) {
        return Some(272 + (usage - 0x90001) as u16);
    }
    if usage >> 16 != 7 {
        return None;
    }
    let usage_id = usage as u16;
    Some(match usage_id {
        4..=29 => [
            30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47,
            17, 45, 21, 44,
        ][usize::from(usage_id - 4)],
        30..=39 => usage_id - 28,
        40..=57 => [
            28, 1, 14, 15, 57, 12, 13, 26, 27, 43, 43, 39, 40, 41, 51, 52, 53, 58,
        ][usize::from(usage_id - 40)],
        58..=67 => usage_id + 1,
        68 => 87,
        69 => 88,
        70..=103 => [
            99, 70, 119, 110, 102, 104, 111, 107, 109, 106, 105, 108, 103, 69, 98, 55, 74, 78, 96,
            79, 80, 81, 75, 76, 77, 71, 72, 73, 82, 83, 86, 127, 116, 117,
        ][usize::from(usage_id - 70)],
        104..=115 => usage_id + 79,
        127 => 113,
        128 => 115,
        129 => 114,
        224..=231 => [29, 42, 56, 125, 97, 54, 100, 126][usize::from(usage_id - 224)],
        _ => return None,
    })
}
