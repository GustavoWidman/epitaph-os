//! What a program learns of an exception that it raised: the signal, its code
//! and the address, and on aarch64 the syndrome in the signal frame, by which a
//! sanitizer tells a write from a read.

use std::arch::asm;

use cases::faults::{caught, Caught, SIGBUS, SIGFPE, SIGILL, SIGSEGV};
use cases::identity::expect;

const BUS_ADRALN: i32 = 1;
const FPE_FLTDIV: i32 = 3;

/// What `access` raises, which has to be something.
fn raised(what: &str, access: impl FnOnce()) -> Caught {
    caught(0, access).unwrap_or_else(|| cases::fail(format!("{what} raised no signal")))
}

#[cfg(target_arch = "x86_64")]
fn main() {
    use cases::faults::SI_KERNEL;

    const ILL_ILLOPN: i32 = 2;
    const FPE_FLTOVF: i32 = 4;
    const FPE_FLTUND: i32 = 5;
    const FPE_FLTRES: i32 = 6;
    const FPE_FLTINV: i32 = 7;

    let check = |what: &str, got: Caught, signal: i32, code: i32| {
        expect((got.signal, got.code), (signal, code), what);
    };

    let got = raised("ud2", || {
        // SAFETY: the handler ends the process.
        unsafe { asm!("ud2") }
    });
    check("ud2", got, SIGILL, ILL_ILLOPN);
    assert_ne!(got.address, 0, "ud2 has an address");

    // A division by zero that the x87 control word does not mask. The next
    // instruction of the x87 finds it.
    let got = raised("an x87 division", || {
        let control = 0x37bu16;
        // SAFETY: the handler ends the process.
        unsafe {
            asm!(
                "fldcw [{}]", "fld1", "fldz", "fdivp", "fwait",
                in(reg) &control,
                out("st(0)") _, out("st(1)") _,
            )
        }
    });
    check("an x87 division", got, SIGFPE, FPE_FLTDIV);

    // QEMU raises none of these for an emulated CPU.
    if cases::emulated() {
        return;
    }

    // An address that is not canonical, through the stack segment.
    let got = raised("a load through rbp", || {
        // SAFETY: the handler ends the process.
        unsafe {
            asm!(
                "mov rbp, {}", "mov rax, [rbp]",
                in(reg) 1u64 << 63,
                options(noreturn)
            )
        }
    });
    check("a load through rbp", got, SIGBUS, SI_KERNEL);
    expect(got.address, 0, "the address of a load through rbp");

    let got = raised("an access that is not aligned", || {
        let bytes = [0u64; 2];
        // SAFETY: the handler ends the process.
        unsafe {
            asm!(
                "pushfq", "or dword ptr [rsp], 0x40000", "popfq",
                "mov eax, [{} + 1]",
                in(reg) bytes.as_ptr(),
                out("eax") _,
            )
        }
    });
    check("an access that is not aligned", got, SIGBUS, BUS_ADRALN);
    expect(got.address, 0, "the address of one that is not aligned");

    // Each divides or multiplies two numbers with one exception not masked.
    let cases = [
        ("0 / 0", 0x0001, 0.0f32, 0.0f32, FPE_FLTINV),
        ("1 / 0", 0x0004, 1.0, 0.0, FPE_FLTDIV),
        ("the greatest / 0.5", 0x0008, f32::MAX, 0.5, FPE_FLTOVF),
        ("the least / 3", 0x0010, f32::MIN_POSITIVE, 3.0, FPE_FLTUND),
        ("1 / 3", 0x0020, 1.0, 3.0, FPE_FLTRES),
    ];
    for (what, exception, dividend, divisor, code) in cases {
        let got = raised(what, || {
            let mxcsr = 0x1f80u32 & !(exception << 7);
            // SAFETY: the handler ends the process.
            unsafe {
                asm!(
                    "ldmxcsr [{}]", "divss {}, {}",
                    in(reg) &mxcsr,
                    inout(xmm_reg) dividend => _,
                    in(xmm_reg) divisor,
                )
            }
        });
        check(what, got, SIGFPE, code);
        assert_ne!(got.address, 0, "{what} has an address");
    }
    // One that comes to a page that is not there.
    let got = raised("a load from no page", || {
        // SAFETY: the handler ends the process.
        unsafe { asm!("mov rax, [{}]", in(reg) 0x1238u64, out("rax") _) }
    });
    check("a load from no page", got, SIGSEGV, 1);
    expect(got.address, 0x1238, "the address of a load from no page");
}

#[cfg(target_arch = "aarch64")]
fn main() {
    const SEGV_MAPERR: i32 = 1;
    const FPE_FLTUNK: i32 = 14;
    const ILL_ILLOPC: i32 = 1;
    const DATA_ABORT: u64 = 0x24;
    const STACK_ALIGNMENT: u64 = 0x26;
    const IS_WRITE: u64 = 1 << 6;
    const KERNEL: u64 = 0xffff_8000_0000_0000;

    let class = |got: &Caught| got.syndrome.map(|syndrome| syndrome >> 26);
    let load = |address: u64| {
        raised("a load", || {
            // SAFETY: the handler ends the process.
            unsafe { asm!("ldr xzr, [{}]", in(reg) address) }
        })
    };

    let got = load(0x1238);
    expect(
        (got.signal, got.code, got.address),
        (SIGSEGV, SEGV_MAPERR, 0x1238),
        "a load",
    );
    expect(class(&got), Some(DATA_ABORT), "the class of a load");
    expect(
        got.syndrome.map(|syndrome| syndrome & IS_WRITE),
        Some(0),
        "the syndrome of a load",
    );

    let got = raised("a store", || {
        // SAFETY: the handler ends the process.
        unsafe { asm!("str xzr, [{}]", in(reg) 0x1238u64) }
    });
    expect((got.signal, got.address), (SIGSEGV, 0x1238), "a store");
    expect(
        got.syndrome.map(|syndrome| syndrome & IS_WRITE),
        Some(IS_WRITE),
        "the syndrome of a store",
    );

    // What the kernel has there does not show.
    let got = load(KERNEL);
    expect((got.signal, got.address), (SIGSEGV, KERNEL), "the kernel's");
    expect(
        got.syndrome.map(|syndrome| syndrome & 0x3f),
        Some(4),
        "the syndrome of a load from the kernel",
    );

    // QEMU does not check the stack of an emulated CPU.
    if !cases::emulated() {
        let mut place = [0u64; 4];
        let stack = (place.as_mut_ptr() as u64 & !15) + 8;
        let got = raised("a stack that is not aligned", || {
            // SAFETY: the handler has a stack of its own and ends the process.
            unsafe { asm!("mov sp, {}", "ldr xzr, [sp]", in(reg) stack, options(noreturn)) }
        });
        expect(
            (got.signal, got.code, got.address),
            (SIGBUS, BUS_ADRALN, stack),
            "a stack that is not aligned",
        );
        expect(class(&got), Some(STACK_ALIGNMENT), "the class of that");
    }

    let got = raised("udf", || {
        // SAFETY: the handler ends the process.
        unsafe { asm!("udf #0") }
    });
    expect((got.signal, got.code), (SIGILL, ILL_ILLOPC), "udf");
    expect(got.syndrome, None, "the syndrome of udf");

    // Few CPUs can raise a signal for a division by zero. The others drop the
    // bit that asks for it.
    let got = caught(0, || {
        // SAFETY: the handler ends the process if this raises a signal.
        unsafe {
            asm!(
                "msr fpcr, {}", "isb", "fdiv {:s}, {:s}, {:s}",
                in(reg) 1u64 << 9,
                out(vreg) _,
                in(vreg) 1.0f32,
                in(vreg) 0.0f32,
            )
        }
    });
    if let Some(got) = got {
        let is_right = got.signal == SIGFPE && [FPE_FLTDIV, FPE_FLTUNK].contains(&got.code);
        assert!(is_right, "a division by zero: {got:?}");
    }
}
