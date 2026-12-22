//! A signal handler starts with the vector and floating point registers of a
//! new program on x86_64. A debugger that stops it there sees those, and not
//! what the program had in them before the signal.
//!
//! Epitaph saves every register at a stop, into memory of its own. An image
//! whose header leaves registers out, with bytes from before in their place,
//! does not come up here: `a_debugger_sees_nothing_from_before` in
//! `crates/ptrace` has those.

#[cfg(target_arch = "x86_64")]
fn main() {
    x86_64::main();
}

/// Handlers have the registers of the interrupted program there.
#[cfg(not(target_arch = "x86_64"))]
fn main() {}

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use std::arch::asm;
    use std::ffi::c_int;

    use cases::identity::must;
    use cases::{fail, sys, trace::*};

    /// Where the image has what differs in a new program, and the others.
    const FCW: usize = 0;
    const MXCSR: usize = 24;
    const X87: std::ops::Range<usize> = 32..160;
    const XMM: std::ops::Range<usize> = 160..416;
    const SW_RESERVED: usize = 464;
    const YMM: std::ops::Range<usize> = 576..832;
    const FCW_DEFAULT: [u8; 2] = 0x037fu16.to_le_bytes();
    const MXCSR_DEFAULT: [u8; 4] = 0x1f80u32.to_le_bytes();

    extern "C" fn handler(_signal: c_int) {}

    /// Fills registers of each kind and is then interrupted.
    fn interrupted() -> c_int {
        sys::set_handler(sys::SIGUSR1, handler as *const () as usize, 0);
        let (tid, number) = (own_tid(), 200);
        let has_avx = u64::from(is_x86_feature_detected!("avx"));
        // SAFETY: tkill of the calling thread. The registers are named, and the
        // one value on the x87 stack is taken off again.
        unsafe {
            asm!(
                "fld1",
                "pcmpeqd xmm0, xmm0",
                "pcmpeqd xmm9, xmm9",
                "test {avx}, {avx}",
                "jz 2f",
                "vcmptrueps ymm3, ymm3, ymm3",
                "2:",
                "syscall",
                "fstp st(0)",
                avx = in(reg) has_avx,
                inout("rax") number => _,
                in("rdi") tid,
                in("rsi") sys::SIGUSR1,
                out("rcx") _,
                out("r11") _,
                out("xmm0") _,
                out("xmm3") _,
                out("xmm9") _,
                out("st(0)") _,
                out("st(1)") _,
                out("st(2)") _,
                out("st(3)") _,
                out("st(4)") _,
                out("st(5)") _,
                out("st(6)") _,
                out("st(7)") _,
            );
        }
        0
    }

    fn is_zero(bytes: &[u8]) -> bool {
        bytes.iter().all(|&byte| byte == 0)
    }

    pub fn main() {
        let has_avx = is_x86_feature_detected!("avx");
        let pid = traced(0, interrupted);
        go_on(pid, 0);
        expect_next(pid, Event::Signal(sys::SIGUSR1), "the signal");
        let mut before = [0u8; 512];
        must(get_set(pid, NT_PRFPREG, &mut before), "NT_PRFPREG");
        if before[XMM][..16] != [0xff; 16] || is_zero(&before[X87]) {
            fail("the registers of the program are not there");
        }
        must(
            ptrace(SINGLESTEP, pid, 0, sys::SIGUSR1 as u64),
            "stepping into the handler",
        );
        expect_next(pid, Event::Signal(SIGTRAP), "the handler's start");

        let mut wrong = Vec::new();
        let mut look = |set: &str, image: &[u8]| {
            let parts = [
                ("the x87 control word", image[FCW..][..2] == FCW_DEFAULT),
                ("the x87 registers", is_zero(&image[X87])),
                ("MXCSR", image[MXCSR..][..4] == MXCSR_DEFAULT),
                ("the SSE registers", is_zero(&image[XMM])),
                (
                    "the AVX registers",
                    image.len() <= YMM.start || is_zero(&image[YMM]),
                ),
            ];
            let bad = parts.iter().filter(|(_, is_new)| !is_new);
            wrong.extend(bad.map(|(what, _)| format!("{what} in {set}")));
        };
        let mut image = [0u8; 512];
        must(get_set(pid, NT_PRFPREG, &mut image), "NT_PRFPREG");
        look("NT_PRFPREG", &image);
        if !is_zero(&image[SW_RESERVED..]) {
            fail("NT_PRFPREG has more than registers");
        }
        if has_avx {
            let mut image = vec![0u8; 16384];
            let size = must(get_set(pid, NT_X86_XSTATE, &mut image), "NT_X86_XSTATE");
            look("NT_X86_XSTATE", &image[..size as usize]);
        }
        go_on(pid, 0);
        expect_next(pid, Event::Exited(0), "the end");
        if !wrong.is_empty() {
            fail(format!("a handler starts with {}", wrong.join(", ")));
        }
    }
}
