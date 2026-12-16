use std::arch::x86_64::{__cpuid, __cpuid_count, CpuidResult};

pub const FIELD: &str = "flags";

/// Linux can suppress features it leaves disabled. Check each advertised
/// hardware bit against the processor whose section we are reading.
pub fn check(flags: &[&str]) {
    let leaf = |n, sub| {
        if __cpuid(n & 0x8000_0000).eax >= n {
            __cpuid_count(n, sub)
        } else {
            CpuidResult {
                eax: 0,
                ebx: 0,
                ecx: 0,
                edx: 0,
            }
        }
    };
    let basic = leaf(1, 0);
    let more = leaf(7, 0);
    let mut ext = leaf(0x8000_0001, 0);
    // Linux also infers PREFETCHW on AMD from long mode or 3DNow.
    let vendor = __cpuid(0);
    let amd = [vendor.ebx, vendor.edx, vendor.ecx].map(u32::to_le_bytes)
        == [*b"Auth", *b"enti", *b"cAMD"];
    if amd && ext.edx & ((1 << 29) | (1 << 31)) != 0 {
        ext.ecx |= 1 << 8;
    }
    let registers = [
        (
            basic.edx,
            "fpu vme de pse tsc msr pae mce cx8 apic - sep mtrr pge mca cmov pat pse36 pn \
            clflush - dts acpi mmx fxsr sse sse2 ss ht tm ia64 pbe",
        ),
        (
            basic.ecx,
            "pni pclmulqdq dtes64 monitor ds_cpl vmx smx est tm2 ssse3 cid sdbg fma cx16 \
            xtpr pdcm - pcid dca sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes \
            xsave osxsave avx f16c rdrand hypervisor",
        ),
        (
            ext.edx,
            "- - - - - - - - - - - syscall - - - - - - - - nx - mmxext - - fxsr_opt pdpe1gb \
            rdtscp - lm 3dnowext 3dnow",
        ),
        (
            ext.ecx,
            "lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch \
            osvw ibs xop skinit wdt - lwp fma4 tce - nodeid_msr - tbm topoext perfctr_core \
            perfctr_nb - bpext ptsc perfctr_llc mwaitx",
        ),
        (
            more.ebx,
            "fsgsbase tsc_adjust sgx bmi1 hle avx2 fdp_excptn_only smep bmi2 erms invpcid \
            rtm cqm fpcsds mpx - avx512f avx512dq rdseed adx smap avx512ifma pcommit \
            clflushopt clwb intel_pt avx512pf avx512er avx512cd sha_ni avx512bw \
            avx512vl",
        ),
        (
            more.ecx,
            "prefetchwt1 avx512vbmi umip pku ospke waitpkg avx512_vbmi2 shstk gfni vaes \
            vpclmulqdq avx512_vnni avx512_bitalg tme avx512_vpopcntdq - la57 - - - - - \
            rdpid keylocker bus_lock_detect cldemote - movdiri movdir64b enqcmd sgx_lc \
            pks",
        ),
        (
            more.edx,
            "- - avx512_4vnniw avx512_4fmaps fsrm uintr - - avx512_vp2intersect srbds_ctrl \
            md_clear rtm_always_abort - tsx_force_abort serialize hybrid tsxldtrk - \
            pconfig arch_lbr ibt - amx_bf16 avx512_fp16 amx_tile amx_int8 - - - \
            arch_capabilities - -",
        ),
        (
            leaf(7, 1).eax,
            "sha512 sm3 sm4 rao_int avx_vnni avx512_bf16 lass cmpccxadd arch_perfmon_ext - \
            fzrm fsrs fsrc - fred lkgs wrmsrns - - avx_ifma",
        ),
        (leaf(13, 1).eax, "xsaveopt xsavec xgetbv1 xsaves xfd"),
        (leaf(0x8000_0007, 0).edx, "- - - - - - - - constant_tsc"),
    ];
    assert!(flags.contains(&"sse2"));
    for (value, names) in registers {
        for (bit, name) in names.split_whitespace().enumerate() {
            if name != "-" && flags.contains(&name) {
                assert_ne!(value & (1 << bit), 0, "{name} absent from CPUID");
            }
        }
    }
}
