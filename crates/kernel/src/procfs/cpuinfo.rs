//! `/proc/cpuinfo`.

use alloc::string::String;
use core::fmt::Write;

use crate::percpu;

#[cfg(target_arch = "x86_64")]
pub(super) fn show() -> String {
    use core::arch::x86_64::__cpuid;

    let leaf0 = __cpuid(0);
    let mut vendor = [0u8; 12];
    let words = [leaf0.ebx, leaf0.edx, leaf0.ecx];
    for (chunk, word) in vendor.as_chunks_mut().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    let leaf1 = __cpuid(1);
    let family = (leaf1.eax >> 8) & 0xf;
    let family = if family == 0xf {
        family + ((leaf1.eax >> 20) & 0xff)
    } else {
        family
    };
    let model = ((leaf1.eax >> 4) & 0xf) | (((leaf1.eax >> 16) & 0xf) << 4);
    let stepping = leaf1.eax & 0xf;
    let mut brand = [0u8; 48];
    if __cpuid(0x8000_0000).eax >= 0x8000_0004 {
        for (index, leaf) in (0x8000_0002..=0x8000_0004).enumerate() {
            let regs = __cpuid(leaf);
            for (offset, word) in [regs.eax, regs.ebx, regs.ecx, regs.edx]
                .into_iter()
                .enumerate()
            {
                let at = index * 16 + offset * 4;
                brand[at..at + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
    }
    let brand = String::from_utf8_lossy(&brand);
    let brand = brand.trim_end_matches('\0').trim();
    let flags = flags();
    let vendor = String::from_utf8_lossy(&vendor);
    let cpus = percpu::online();
    let count = cpus.len();
    let mut out = String::new();
    for cpu in cpus.iter().filter_map(percpu::get) {
        let id = cpu.id;
        let _ = write!(
            out,
            "processor\t: {id}\n\
             vendor_id\t: {vendor}\n\
             cpu family\t: {family}\n\
             model\t\t: {model}\n\
             model name\t: {brand}\n\
             stepping\t: {stepping}\n\
             physical id\t: 0\n\
             siblings\t: {count}\n\
             core id\t\t: {id}\n\
             cpu cores\t: {count}\n\
             apicid\t\t: {}\n\
             flags\t\t: {flags}\n\
             bogomips\t: 2000.00\n\
             \n",
            cpu.hardware_id
        );
    }
    out
}

/// What the CPU has for programs, as Linux names it. Left out is what only a
/// kernel uses and what programs have to have from this one, but do not.
#[cfg(target_arch = "x86_64")]
fn flags() -> String {
    use core::arch::x86_64::{__cpuid, __cpuid_count, CpuidResult};

    const LEAF_1_EDX: &str = "fpu vme de pse tsc msr pae mce cx8 apic - sep mtrr pge mca cmov \
        pat pse36 pn clflush - dts acpi mmx fxsr sse sse2 ss ht tm ia64 pbe";
    const EXTENDED_EDX: &str = "- - - - - - - - - - - syscall - - - - - - - - nx - mmxext - - \
        fxsr_opt pdpe1gb rdtscp - lm 3dnowext 3dnow";
    const LEAF_1_ECX: &str = "pni pclmulqdq dtes64 monitor ds_cpl vmx smx est tm2 ssse3 cid sdbg \
        fma cx16 xtpr pdcm - pcid dca sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes \
        xsave - avx f16c rdrand hypervisor";
    const EXTENDED_ECX: &str = "lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse \
        3dnowprefetch osvw ibs xop skinit wdt - lwp fma4 tce - nodeid_msr - tbm topoext \
        perfctr_core perfctr_nb - bpext ptsc perfctr_llc mwaitx";
    const LEAF_7_EBX: &str = "- tsc_adjust - bmi1 - avx2 - smep bmi2 erms invpcid - - - - - \
        avx512f avx512dq rdseed adx smap avx512ifma - clflushopt clwb - avx512pf avx512er \
        avx512cd sha_ni avx512bw avx512vl";
    const XSAVE_EAX: &str = "xsaveopt xsavec xgetbv1";
    const LEAF_7_1_EAX: &str = "- - - - avx_vnni avx512_bf16";
    const LEAF_7_ECX: &str = "- avx512vbmi - - - waitpkg avx512_vbmi2 - gfni vaes vpclmulqdq \
        avx512_vnni avx512_bitalg - avx512_vpopcntdq - - - - - - - rdpid - - cldemote - movdiri \
        movdir64b";
    const LEAF_7_EDX: &str = "- - avx512_4vnniw avx512_4fmaps fsrm - - - avx512_vp2intersect - \
        md_clear - - - serialize - - - - - - - - avx512_fp16";
    const NONE: CpuidResult = CpuidResult {
        eax: 0,
        ebx: 0,
        ecx: 0,
        edx: 0,
    };
    let leaf = |leaf: u32, part: u32| match __cpuid(leaf & 0x8000_0000).eax >= leaf {
        true => __cpuid_count(leaf, part),
        false => NONE,
    };

    let (basic, more) = (leaf(1, 0), leaf(7, 0));
    let extended = leaf(0x8000_0001, 0);
    let registers = [
        (LEAF_1_EDX, basic.edx),
        (EXTENDED_EDX, extended.edx),
        (LEAF_1_ECX, basic.ecx),
        (EXTENDED_ECX, extended.ecx),
        (LEAF_7_EBX, more.ebx),
        (XSAVE_EAX, leaf(0xd, 1).eax),
        (LEAF_7_1_EAX, leaf(7, 1).eax),
        (LEAF_7_ECX, more.ecx),
        (LEAF_7_EDX, more.edx),
    ];
    let mut flags = String::new();
    for (names, register) in registers {
        let names = names.split_whitespace().enumerate();
        for (_, name) in names.filter(|&(bit, name)| register & 1 << bit != 0 && name != "-") {
            if !flags.is_empty() {
                flags.push(' ');
            }
            flags.push_str(name);
        }
    }
    flags
}

#[cfg(target_arch = "aarch64")]
pub(super) fn show() -> String {
    use core::arch::asm;

    const FEATURES: [&str; 11] = [
        "fp", "asimd", "evtstrm", "aes", "pmull", "sha1", "sha2", "crc32", "atomics", "fphp",
        "asimdhp",
    ];
    let midr: u64;
    // SAFETY: MIDR_EL1 is readable at EL1 and has no side effects.
    unsafe { asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack, preserves_flags)) };
    let hwcap = crate::exec::hwcap();
    let mut features = String::new();
    for (bit, name) in FEATURES.iter().enumerate() {
        if hwcap & (1 << bit) != 0 {
            if !features.is_empty() {
                features.push(' ');
            }
            features.push_str(name);
        }
    }
    let mut out = String::new();
    for id in percpu::online().iter() {
        let _ = write!(
            out,
            "processor\t: {id}\n\
             BogoMIPS\t: 125.00\n\
             Features\t: {features}\n\
             CPU implementer\t: {:#04x}\n\
             CPU architecture: 8\n\
             CPU variant\t: {:#x}\n\
             CPU part\t: {:#05x}\n\
             CPU revision\t: {}\n\
             \n",
            (midr >> 24) & 0xff,
            (midr >> 20) & 0xf,
            (midr >> 4) & 0xfff,
            midr & 0xf,
        );
    }
    out
}
