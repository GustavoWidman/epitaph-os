//! The image of a vDSO, as far as a kernel reads that of an earlier one: a
//! shared object at the virtual address 0 whose addresses are places in it.

const PT_DYNAMIC: u32 = 2;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;

const PROGRAM_HEADERS: usize = 32;
const PROGRAM_HEADER_COUNT: usize = 56;
const PROGRAM_HEADER_SIZE: usize = 56;
const SYMBOL_SIZE: usize = 24;

/// Where in `image` the function `name` starts, if it has that.
pub fn function(image: &[u8], name: &str) -> Option<usize> {
    let headers = place(image, PROGRAM_HEADERS)?;
    let count = u16::from_le_bytes(bytes(image, PROGRAM_HEADER_COUNT)?);
    let mut headers = (0..usize::from(count)).map(|n| headers.checked_add(n * PROGRAM_HEADER_SIZE));
    let dynamic = headers.find_map(|header| {
        let header = header?;
        (word(image, header)? == PT_DYNAMIC).then(|| place(image, header.checked_add(16)?))?
    })?;
    let entry = |tag| {
        let entries = image.get(dynamic..)?.as_chunks::<16>().0.iter();
        let mut entries = entries.map_while(|entry| match place(entry, 0)? as u64 {
            0 => None,
            tag => Some((tag, place(entry, 8)?)),
        });
        entries.find_map(|(own, value)| (own == tag).then_some(value))
    };
    let (hash, names, symbols) = (entry(DT_HASH)?, entry(DT_STRTAB)?, entry(DT_SYMTAB)?);
    // The table of the hashes has a word for each symbol, after two counts.
    let count = word(image, hash.checked_add(4)?)? as usize;
    let symbols = image.get(symbols..)?.as_chunks::<SYMBOL_SIZE>().0;
    let mut found = symbols.iter().take(count).filter(|symbol| {
        let own = word(*symbol, 0).and_then(|at| names.checked_add(at as usize));
        let own = own.and_then(|at| image.get(at..)?.split(|byte| *byte == 0).next());
        own == Some(name.as_bytes())
    });
    let start = place(found.next()?, 8)?;
    (start < image.len()).then_some(start)
}

fn bytes<const N: usize>(from: &[u8], at: usize) -> Option<[u8; N]> {
    from.get(at..)?.first_chunk().copied()
}

fn word(from: &[u8], at: usize) -> Option<u32> {
    bytes(from, at).map(u32::from_le_bytes)
}

fn place(from: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u64::from_le_bytes(bytes(from, at)?)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One with the functions `clock` and `clocks`, at 0x1c0 and 0x1d0.
    fn image() -> Vec<u8> {
        let mut image = vec![0; 0x200];
        let mut put = |at: usize, words: &[u64]| {
            for (at, word) in (at..).step_by(8).zip(words) {
                image[at..at + 8].copy_from_slice(&word.to_le_bytes());
            }
        };
        put(PROGRAM_HEADERS, &[64]);
        put(PROGRAM_HEADER_COUNT, &[2]);
        // One of another type, then the dynamic one.
        put(64, &[1]);
        put(64 + 56, &[2, 0, 0xc0]);
        put(0xc0, &[DT_HASH, 0x110, DT_STRTAB, 0x120]);
        put(0xe0, &[DT_SYMTAB, 0x140, 0, 0]);
        put(0x110, &[3 << 32 | 1]);
        put(0x140, &[0; 3]);
        put(0x158, &[7, 0x1d0, 0]);
        put(0x170, &[1, 0x1c0, 0]);
        // Not one of the three that the hashes count.
        put(0x188, &[14, 0x1c0, 0]);
        image[0x121..][..20].copy_from_slice(b"clock\0clocks\0other\0\0");
        image
    }

    #[test]
    fn functions_are_found_by_their_whole_names() {
        let image = image();
        assert_eq!(function(&image, "clock"), Some(0x1c0));
        assert_eq!(function(&image, "clocks"), Some(0x1d0));
        assert_eq!(function(&image, "cloc"), None);
        assert_eq!(function(&image, "other"), None, "past the last symbol");
    }

    #[test]
    fn an_image_that_is_damaged_has_none() {
        let whole = image();
        for len in 0..whole.len() {
            let found = function(&whole[..len], "clock");
            assert!(found.is_none_or(|at| at < len), "of {len} bytes: {found:?}");
        }
        for at in 0..whole.len() {
            let mut damaged = whole.clone();
            damaged[at] = 0xff;
            let found = function(&damaged, "clocks");
            assert!(found.is_none_or(|at| at < whole.len()), "{at}: {found:?}");
        }
    }
}
