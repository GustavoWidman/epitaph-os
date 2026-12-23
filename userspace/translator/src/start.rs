//! The kernel supplies two Linux stacks. Only the program's vector changes.
use crate::{
    archive::{trusted_auxv, AT_EGID, AT_EUID, AT_GID, AT_SECURE, AT_UID},
    GUEST, SP,
};

use epitaph::translation::{AT_PROGRAM_ENTRY, AT_PROGRAM_STACK};
use translate::{Arch, Features, State};

const AT_HWCAP: u64 = 16;
const AT_HWCAP2: u64 = 26;
const AT_SYSINFO_EHDR: u64 = 33;

pub struct Start {
    pub state: State,
    pub images: crate::mappings::Images,
    pub features: Features,
    pub log: bool,
    pub directory: Option<alloc::vec::Vec<u8>>,
}

struct Stack(*mut u64);
impl Stack {
    fn next(&mut self) -> u64 {
        // SAFETY: the kernel terminates both lists and the vector with zeros.
        unsafe {
            let value = self.0.read();
            self.0 = self.0.add(1);
            value
        }
    }
    fn environment(&mut self, mut visit: impl FnMut(&[u8])) {
        let count = self.next();
        for _ in 0..=count {
            self.next();
        }
        loop {
            let name = self.next();
            if name == 0 {
                break;
            }
            // SAFETY: the kernel supplied each NUL-terminated string
            // on the initial stack. Guest execution has not begun.
            unsafe {
                let start = name as *const u8;
                let mut len = 0;
                while start.add(len).read_volatile() != 0 {
                    len += 1;
                }
                visit(core::slice::from_raw_parts(start, len));
            }
        }
    }
    fn vector(&mut self, mut visit: impl FnMut(u64, &mut u64)) {
        loop {
            let kind = self.next();
            if kind == 0 {
                return;
            }
            // SAFETY: each tag precedes a writable word in the initial stack.
            unsafe {
                visit(kind, &mut *self.0);
            }
            self.next();
        }
    }
}

pub fn read(sp: *mut u64) -> Start {
    let mut host = Stack(sp);
    host.environment(|_| {});
    let mut state = State::default();
    let mut host_vdso = 0;
    let mut caps = [0; 2];
    let mut host_aux = [(0u64, 0u64); 8];
    let mut host_len = 0usize;

    host.vector(|kind, value| {
        if matches!(kind, AT_UID | AT_EUID | AT_GID | AT_EGID | AT_SECURE)
            && host_len < host_aux.len()
        {
            host_aux[host_len] = (kind, *value);
            host_len += 1;
        }
        match kind {
            AT_SYSINFO_EHDR => host_vdso = *value,
            AT_PROGRAM_ENTRY => state.pc = *value,
            AT_PROGRAM_STACK => state.r[SP] = *value,
            AT_HWCAP => caps[0] = *value,
            AT_HWCAP2 => caps[1] = *value,

            _ => {}
        }
    });
    assert_ne!(state.r[SP], 0);
    let mut program = Stack(state.r[SP] as *mut u64);
    let mut log = false;
    let mut directory = None;
    let mut seen_directory = false;
    program.environment(|entry| {
        log |= entry.starts_with(b"EPITAPH_TRANSLATE_LOG=");
        if !seen_directory {
            if let Some(value) = crate::archive::directory(entry) {
                seen_directory = true;
                directory = value;
            }
        }
    });
    let mut images = crate::mappings::Images {
        stack: state.r[SP],
        ..Default::default()
    };
    let mut program_secure = 0u64;
    program.vector(|kind, value| {
        match kind {
            3 => images.headers = *value,     // AT_PHDR
            5 => images.count = *value,       // AT_PHNUM
            7 => images.interpreter = *value, // AT_BASE
            31 => images.name = *value,       // AT_EXECFN
            AT_SECURE => program_secure |= *value,
            _ => {}
        }
        if kind == AT_SYSINFO_EHDR {
            *value = crate::vdso::install(host_vdso);
        }
        if kind == AT_HWCAP {
            *value = match GUEST {
                Arch::Arm => 3, // FP and ASIMD
                Arch::X86 => translate::X86_HWCAP,
            };
        }
    });
    if !trusted_auxv(
        host_aux[..host_len].iter().copied(),
        [(AT_SECURE, program_secure)],
    ) {
        directory = None;
    }
    let mut features = features(caps);
    features.signal = Some(crate::Thread::SIGNAL);
    features.gated = true;
    features.private_memory = GUEST == Arch::X86 && !cfg!(feature = "ordered");
    Start {
        state,
        images,
        features,
        directory,
        log,
    }
}

#[cfg(target_arch = "aarch64")]
fn features([hwcap, _hwcap2]: [u64; 2]) -> Features {
    let has = |bit: u32| hwcap & (1u64 << bit) != 0;
    Features {
        aes: has(3),
        carryless: has(4),
        sha: has(5) && has(6),
        crc32: has(7),
        lse: has(8),
        rcpc: has(15),
        rcpc2: has(26),
        flagm: has(27),
        ..Features::default()
    }
}

#[cfg(target_arch = "x86_64")]
fn features(_caps: [u64; 2]) -> Features {
    use core::arch::x86_64::__cpuid;
    let ecx = __cpuid(1).ecx;
    let has = |bit: u32| ecx & (1u32 << bit) != 0;
    Features {
        aes: has(25),
        crc32: has(20),
        carryless: has(1),
        popcnt: has(23),
        ssse3: has(9),
        // SAFETY: OSXSAVE permits XGETBV with ECX=0. FMA3 needs
        // both XMM and YMM state enabled by the kernel.
        fma: has(12) && has(27) && has(28) && unsafe { core::arch::x86_64::_xgetbv(0) & 6 == 6 },
        sha: __cpuid(0).eax >= 7 && __cpuid(7).ebx & (1 << 29) != 0,
        ..Features::default()
    }
}
