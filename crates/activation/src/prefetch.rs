//! Decode a generation's ELF plan into bounded, page-aligned readahead calls.

use std::path::{Component, Path};

const BUDGET: u64 = 32 << 20;
const PAGE: u64 = 4096;
const CALL_LIMIT: u64 = 2 << 20;

pub struct Entry<'a> {
    pub unit: bool,
    pub path: &'a str,
    pub ranges: Vec<(u64, u64)>,
}

/// Ignore stale plans. Truncate at the page budget even when the last
/// segment alone would exceed it.
pub fn parse<'a>(text: &'a str, system: &Path) -> Option<Vec<Entry<'a>>> {
    let mut lines = text.lines();
    if lines.next()?.strip_prefix("v1 ")? != system.to_str()? {
        return None;
    }
    let mut remaining = BUDGET;
    let mut entries = Vec::new();
    let mut unit = false;
    for line in lines {
        if line == "units" && !unit {
            unit = true;
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let path = fields.next()?;
        let relative = Path::new(path).strip_prefix("/nix/store").ok()?;
        if relative.as_os_str().is_empty()
            || !relative
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
        {
            return None;
        }
        let mut ranges = Vec::new();
        for field in fields {
            let (offset, size) = field.split_once(':')?;
            let offset = offset.parse::<u64>().ok()?;
            let size = size.parse::<u64>().ok()?;
            let end = offset.checked_add(size)?;
            if size == 0 || end > i64::MAX as u64 {
                return None;
            }
            // Charge whole pages. An unaligned call still stops after 512 pages.
            let mut start = offset / PAGE * PAGE;
            let end = end.div_ceil(PAGE) * PAGE;
            while start < end && remaining > 0 {
                let count = (end - start).min(CALL_LIMIT).min(remaining);
                ranges.push((start, count));
                remaining -= count;
                start += count;
            }
        }
        if ranges.is_empty() {
            return None;
        }
        entries.push(Entry { unit, path, ranges });
        if remaining == 0 {
            break;
        }
    }
    Some(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_stale_and_invalid_ranges() {
        let boot = Path::new("/nix/store/boot");
        assert!(parse("v1 /nix/store/old\n/nix/store/bin 0:10", boot).is_none());
        for row in [
            "/etc/file 0:10",
            "/nix/store/../outside 0:10",
            "/nix/store/bin 0:0",
            "/nix/store/bin 18446744073709551615:2",
            "/nix/store/bin 0:10 broken",
        ] {
            assert!(parse(&format!("v1 /nix/store/boot\n{row}"), boot).is_none());
        }
    }

    #[test]
    fn charges_pages_and_splits_large_segments() {
        let plan = "v1 /nix/store/boot\n/nix/store/first 4095:2\nunits\n/nix/store/large 0:80000000\n/nix/store/late 0:1";
        let files = parse(plan, Path::new("/nix/store/boot")).unwrap();
        assert_eq!(files.len(), 2);
        assert!(!files[0].unit);
        assert!(files[1].unit);
        assert_eq!(files[0].ranges, [(0, 2 * PAGE)]);
        let chunks = &files[1].ranges;
        assert_eq!(chunks[0], (0, CALL_LIMIT));
        assert_eq!(chunks[1], (CALL_LIMIT, CALL_LIMIT));
        assert_eq!(
            chunks.iter().map(|&(_, n)| n).sum::<u64>(),
            BUDGET - 2 * PAGE
        );
    }
}
