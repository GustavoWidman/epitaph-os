//! CPU affinity and the current CPU. `sched_getaffinity` reports the online
//! CPUs, as many as `/proc/cpuinfo` lists processors, `/proc/stat` lists
//! `cpuN` lines and `sysconf` counts. Pinning to each CPU in turn moves the
//! thread there at once, as `sched_getcpu` shows, and on x86_64 the CPU
//! itself. A mask with no online CPU is refused with `EINVAL`.

use std::ffi::c_int;
use std::fs;

use cases::{cpu, ev, fail};

/// `_SC_NPROCESSORS_ONLN` in musl.
const SC_NPROCESSORS_ONLN: c_int = 84;

extern "C" {
    fn sysconf(name: c_int) -> i64;
}

fn main() {
    let start =
        cpu::affinity().unwrap_or_else(|err| fail(format!("sched_getaffinity failed: {err}")));
    let cpus = cpu::cpus_in(&start);
    counts_agree(cpus.len());
    for &want in &cpus {
        cpu::pin(want);
        let on = cpu::current();
        if on != want {
            fail(format!("pinned to CPU {want}, running on CPU {on}"));
        }
        #[cfg(target_arch = "x86_64")]
        names_itself(want);
    }
    refuses(&cpu::mask_of(&[]), "an empty mask");
    // The last CPU a mask can name; QEMU machines have far fewer.
    refuses(
        &cpu::mask_of(&[1023]),
        "a mask of only CPU 1023, which is not online",
    );
    if let Err(err) = cpu::set_affinity(&start) {
        fail(format!("restoring the affinity failed: {err}"));
    }
}

/// `rdtscp` and `rdpid` give the number of the CPU, below that of its node.
#[cfg(target_arch = "x86_64")]
fn names_itself(want: usize) {
    use std::arch::asm;
    use std::arch::x86_64::{__cpuid, __cpuid_count, __rdtscp};

    let check = |on: u64, how: &str| {
        if on & 0xfff != want as u64 {
            fail(format!("{how} gives {on:#x} on CPU {want}"));
        }
    };
    if __cpuid(0x8000_0001).edx & 1 << 27 != 0 {
        let mut on = 0;
        // SAFETY: the CPU has the instruction, which writes to `on`.
        unsafe { __rdtscp(&mut on) };
        check(on.into(), "rdtscp");
    }
    if __cpuid(0).eax >= 7 && __cpuid_count(7, 0).ecx & 1 << 22 != 0 {
        let on: u64;
        // SAFETY: the CPU has the instruction, `rdpid rax`.
        unsafe { asm!(".byte 0xf3, 0x0f, 0xc7, 0xf8", out("rax") on, options(nomem, nostack)) };
        check(on, "rdpid");
    }
}

fn counts_agree(online: usize) {
    if online == 0 {
        fail("sched_getaffinity reports no CPU");
    }
    let cpuinfo = read("/proc/cpuinfo");
    let processors = cpuinfo
        .lines()
        .filter(|line| {
            line.split(':')
                .next()
                .is_some_and(|key| key.trim() == "processor")
        })
        .count();
    let stat = read("/proc/stat");
    let stat_cpus = stat
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| {
            name.strip_prefix("cpu")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .count();
    // SAFETY: plain libc call.
    let sysconf_count = unsafe { sysconf(SC_NPROCESSORS_ONLN) };
    let counts = [
        ("/proc/cpuinfo processor lines", processors as i64),
        ("/proc/stat cpuN lines", stat_cpus as i64),
        ("sysconf(_SC_NPROCESSORS_ONLN)", sysconf_count),
    ];
    for (what, count) in counts {
        if count != online as i64 {
            fail(format!(
                "sched_getaffinity reports {online} CPUs, {what} {count}"
            ));
        }
    }
}

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| fail(format!("cannot read {path}: {err}")))
}

fn refuses(mask: &cpu::Mask, what: &str) {
    match cpu::set_affinity(mask) {
        Err(err) if err.raw_os_error() == Some(ev::EINVAL) => {}
        other => fail(format!(
            "sched_setaffinity with {what} returned {other:?}, expected EINVAL"
        )),
    }
}
