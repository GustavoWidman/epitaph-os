//! `/proc/<pid>/coredump_filter`: which memory a core dump holds.

/// A kind of memory, as the bit that asks for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Memory {
    /// Private memory without a file, and private pages of a file that the
    /// program has written.
    AnonymousPrivate = 1 << 0,
    AnonymousShared = 1 << 1,
    FilePrivate = 1 << 2,
    FileShared = 1 << 3,
    /// The first page of an ELF file, by which a debugger knows it.
    ElfHeaders = 1 << 4,
}

/// The set that `coredump_filter` shows in hexadecimal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filter(pub u32);

impl Filter {
    /// Anonymous memory, ELF headers, and private memory of huge pages.
    pub const DEFAULT: Filter = Filter(0x33);
    /// What there are names for.
    const ALL: u32 = 0x1ff;

    /// What a program wrote to the file: a number in any base of C's.
    pub fn parse(text: &[u8]) -> Option<Filter> {
        let text = core::str::from_utf8(text).ok()?.trim();
        let value = if let Some(digits) = text.strip_prefix("0x").or(text.strip_prefix("0X")) {
            u32::from_str_radix(digits, 16)
        } else if text.len() > 1 && text.starts_with('0') {
            u32::from_str_radix(&text[1..], 8)
        } else {
            text.parse()
        };
        Some(Filter(value.ok()? & Filter::ALL))
    }

    pub fn wants(self, memory: Memory) -> bool {
        self.0 & memory as u32 != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_of_c() {
        let parse = |text: &str| Filter::parse(text.as_bytes()).map(|filter| filter.0);
        assert_eq!(parse("0x33\n"), Some(0x33));
        assert_eq!(parse("063"), Some(0x33));
        assert_eq!(parse("51\n"), Some(0x33));
        assert_eq!(parse("0"), Some(0));
        assert_eq!(parse("0xffffffff"), Some(0x1ff));
        assert_eq!(parse("core"), None);
        assert_eq!(parse(""), None);
    }

    #[test]
    fn the_usual_filter() {
        let wants = |memory| Filter::DEFAULT.wants(memory);
        assert!(wants(Memory::AnonymousPrivate));
        assert!(wants(Memory::AnonymousShared));
        assert!(wants(Memory::ElfHeaders));
        assert!(!wants(Memory::FilePrivate));
        assert!(!wants(Memory::FileShared));
    }
}
