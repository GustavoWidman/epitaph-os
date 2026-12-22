//! On aarch64 the CPU ignores the top byte of an address, where a program may
//! keep a tag. A fault names the address without it, unless the handler asks
//! for it with `SA_EXPOSE_TAGBITS`. System calls refuse one.

#[cfg(target_arch = "x86_64")]
fn main() {}

#[cfg(target_arch = "aarch64")]
fn main() {
    use std::arch::asm;
    use std::hint::black_box;

    use cases::faults::{caught, SIGSEGV};
    use cases::identity::expect;
    use cases::raw::{call, Sys};

    const TAG: u64 = 0xa5 << 56;
    const SA_EXPOSE_TAGBITS: i32 = 0x800;
    const EFAULT: i32 = 14;
    const NOWHERE: u64 = 0x1238;

    let load = |address: u64| -> u64 {
        let value;
        // SAFETY: the address is that of a number, or the handler ends the
        // process.
        unsafe { asm!("ldr {}, [{}]", out(reg) value, in(reg) address) };
        value
    };

    let mut number = black_box(7u64);
    let place = &raw mut number as u64 | TAG;
    expect(load(place), 7, "a load");
    // SAFETY: the address is that of `number`.
    unsafe { asm!("str {}, [{}]", in(reg) 8u64, in(reg) place) };
    expect(black_box(number), 8, "a store");

    extern "C" fn twice(number: u64) -> u64 {
        number * 2
    }
    let mut result = 21u64;
    // SAFETY: this is a call of `twice`.
    unsafe {
        asm!(
            "blr {}",
            in(reg) twice as extern "C" fn(u64) -> u64 as usize as u64 | TAG,
            inout("x0") result,
            clobber_abi("C"),
        )
    };
    expect(result, 42, "a call");

    for (flags, address) in [(0, NOWHERE), (SA_EXPOSE_TAGBITS, NOWHERE | TAG)] {
        let got = caught(flags, || {
            load(NOWHERE | TAG);
        });
        expect(
            got.map(|got| (got.signal, got.address)),
            Some((SIGSEGV, address)),
            &format!("a load from nowhere with flags {flags:#x}"),
        );
    }

    let pipe = cases::sys::pipe_pair();
    let written = call(Sys::write, [pipe.1 as u64, place, 8]);
    expect(written, Err(EFAULT), "a write from a tagged address");
}
