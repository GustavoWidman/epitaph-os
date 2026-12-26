//! Programs of the other architecture.

use abi::{Personality, EM_AARCH64, EM_X86_64};

/// This architecture.
pub const HOST: Personality = if cfg!(target_arch = "x86_64") {
    Personality::LinuxX86_64
} else {
    Personality::LinuxAarch64
};
pub const PERSONALITY: Personality = if cfg!(target_arch = "x86_64") {
    Personality::LinuxAarch64
} else {
    Personality::LinuxX86_64
};
pub const MACHINE: &str = match PERSONALITY {
    Personality::LinuxX86_64 => "x86_64",
    Personality::LinuxAarch64 => "aarch64",
};
pub const INTERPRETER: &str = "/tmp/translated-program/interpreter";

/// Where the program is in memory, and its first instruction there.
pub const BASE: u64 = 0x40_0000;
pub const ENTRY: u64 = 0x120;
/// The bytes of the program in memory, of which the last page is not in the
/// file.
pub const SIZE: u64 = 0x2000;

/// A program, or one that loads anywhere if `is_shared`, of one segment which
/// holds no instructions: nothing here reads them.
pub fn elf(is_shared: bool, interpreter: Option<&str>) -> Vec<u8> {
    const HEADER: u64 = 64;
    const SEGMENT: u64 = 56;
    let (kind, base) = match is_shared {
        true => (3u16, 0),
        false => (2, BASE),
    };
    let machine = match PERSONALITY {
        Personality::LinuxX86_64 => EM_X86_64,
        Personality::LinuxAarch64 => EM_AARCH64,
    };
    let segments = 1 + u16::from(interpreter.is_some());
    let mut file = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
    file.extend(kind.to_le_bytes());
    file.extend(machine.to_le_bytes());
    file.extend(1u32.to_le_bytes());
    for word in [base + ENTRY, HEADER, 0] {
        file.extend(word.to_le_bytes());
    }
    file.extend(0u32.to_le_bytes());
    for half in [HEADER as u16, SEGMENT as u16, segments, 0, 0, 0] {
        file.extend(half.to_le_bytes());
    }
    let mut segment = |kind: u32, flags: u32, at: u64, len: u64, size: u64, align: u64| {
        file.extend(kind.to_le_bytes());
        file.extend(flags.to_le_bytes());
        for word in [at, base + at, base + at, len, size, align] {
            file.extend(word.to_le_bytes());
        }
    };
    let name = interpreter.map(|name| format!("{name}\0"));
    if let Some(name) = &name {
        let len = name.len() as u64;
        segment(3, 4, 0x200, len, len, 1);
    }
    segment(1, 6, 0, 0x1000, SIZE, 0x1000);
    file.resize(0x200, 0);
    file.extend(name.unwrap_or_default().as_bytes());
    file.resize(0x1000, 0);
    file
}
