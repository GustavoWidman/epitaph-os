#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn zombie_named_call_probe_add_u64(a: u64, b: u64) -> u64 {
    a + b
}

pub(crate) fn keep_exports() {
    let _ =
        core::hint::black_box(zombie_named_call_probe_add_u64 as extern "C" fn(u64, u64) -> u64);
}
