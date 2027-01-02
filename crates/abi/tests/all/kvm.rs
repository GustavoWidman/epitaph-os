use crate::common;

use abi::{kvm::*, Personality};
use common::CheckFile;

#[test]
fn the_kvm_abi_matches_the_headers() {
    let mut file = CheckFile::new(Personality::LinuxX86_64, &["linux/kvm.h"]);
    for &(name, value) in ALL {
        file.value(name, value);
    }
    layout!(
        file,
        "struct kvm_regs",
        Regs {
            rax,
            rbx,
            rcx,
            rdx,
            rsi,
            rdi,
            rsp,
            rbp,
            r8,
            r9,
            r10,
            r11,
            r12,
            r13,
            r14,
            r15,
            rip,
            rflags
        }
    );
    layout!(
        file,
        "struct kvm_segment",
        Segment {
            base,
            limit,
            selector,
            present,
            dpl,
            db,
            s,
            l,
            g,
            avl,
            unusable,
            padding
        }
    );
    layout!(
        file,
        "struct kvm_dtable",
        Dtable {
            base,
            limit,
            padding
        }
    );
    layout!(
        file,
        "struct kvm_sregs",
        Sregs {
            cs,
            ds,
            es,
            fs,
            gs,
            ss,
            tr,
            ldt,
            gdt,
            idt,
            cr0,
            cr2,
            cr3,
            cr4,
            cr8,
            efer,
            apic_base,
            interrupt_bitmap
        }
    );
    layout!(
        file,
        "struct kvm_msr_entry",
        MsrEntry {
            index,
            reserved,
            data
        }
    );
    layout!(
        file,
        "struct kvm_cpuid_entry2",
        CpuidEntry2 {
            function,
            index,
            flags,
            eax,
            ebx,
            ecx,
            edx,
            padding
        }
    );
    layout!(
        file,
        "struct kvm_userspace_memory_region",
        MemoryRegion {
            slot,
            flags,
            guest_phys_addr,
            memory_size,
            userspace_addr
        }
    );
    layout!(
        file,
        "struct kvm_clock_data",
        ClockData {
            clock,
            flags,
            pad0,
            realtime,
            host_tsc,
            pad
        }
    );
    layout!(
        file,
        "struct kvm_debugregs",
        Debugregs {
            db,
            dr6,
            dr7,
            flags,
            reserved
        }
    );
    layout!(
        file,
        "struct kvm_xcrs",
        Xcrs {
            nr_xcrs,
            flags,
            xcrs,
            padding
        }
    );
    layout!(
        file,
        "struct kvm_enable_cap",
        EnableCap {
            cap,
            flags,
            args,
            pad
        }
    );
    layout!(
        file,
        "struct kvm_irqfd",
        Irqfd {
            fd,
            gsi,
            flags,
            resamplefd,
            pad
        }
    );
    layout!(
        file,
        "struct kvm_msi",
        Msi {
            address_lo,
            address_hi,
            data,
            flags,
            devid,
            pad
        }
    );
    file.size(
        "struct kvm_irq_level",
        size_of::<IrqLevel>(),
        align_of::<IrqLevel>(),
    );
    file.size(
        "struct kvm_irq_routing_entry",
        size_of::<RoutingEntry>(),
        align_of::<RoutingEntry>(),
    );
    file.size(
        "struct kvm_vcpu_events",
        size_of::<VcpuEvents>(),
        align_of::<VcpuEvents>(),
    );
    file.check();
}

/// The parts of structures that have no names of their own in C.
#[test]
fn the_nameless_parts_match_the_headers() {
    use core::mem::offset_of;
    let mut file = CheckFile::new(Personality::LinuxX86_64, &["linux/kvm.h"]);
    let mut at = |of: &str, field: &str, offset: usize| {
        file.value(
            &format!("__builtin_offsetof(struct {of}, {field})"),
            offset as i64,
        );
    };
    const EVENTS: &str = "kvm_vcpu_events";
    at(
        EVENTS,
        "exception.pending",
        offset_of!(VcpuEvents, exception_pending),
    );
    at(
        EVENTS,
        "exception.error_code",
        offset_of!(VcpuEvents, exception_error_code),
    );
    at(
        EVENTS,
        "interrupt.injected",
        offset_of!(VcpuEvents, interrupt_injected),
    );
    at(
        EVENTS,
        "interrupt.shadow",
        offset_of!(VcpuEvents, interrupt_shadow),
    );
    at(EVENTS, "nmi.injected", offset_of!(VcpuEvents, nmi_injected));
    at(EVENTS, "nmi.pending", offset_of!(VcpuEvents, nmi_pending));
    at(EVENTS, "nmi.masked", offset_of!(VcpuEvents, nmi_masked));
    at(EVENTS, "sipi_vector", offset_of!(VcpuEvents, sipi_vector));
    at(EVENTS, "flags", offset_of!(VcpuEvents, flags));
    at(EVENTS, "smi", offset_of!(VcpuEvents, smi));
    at(
        EVENTS,
        "triple_fault.pending",
        offset_of!(VcpuEvents, triple_fault_pending),
    );
    at(
        EVENTS,
        "exception_has_payload",
        offset_of!(VcpuEvents, exception_has_payload),
    );
    at(
        EVENTS,
        "exception_payload",
        offset_of!(VcpuEvents, exception_payload),
    );

    at("kvm_irq_level", "irq", offset_of!(IrqLevel, irq));
    at("kvm_irq_level", "level", offset_of!(IrqLevel, level));
    at("kvm_irq_routing", "entries", 2 * size_of::<u32>());
    const ROUTE: &str = "kvm_irq_routing_entry";
    at(ROUTE, "gsi", offset_of!(RoutingEntry, gsi));
    at(ROUTE, "type", offset_of!(RoutingEntry, kind));
    at(ROUTE, "flags", offset_of!(RoutingEntry, flags));
    at(
        ROUTE,
        "u.msi.address_lo",
        offset_of!(RoutingEntry, address_lo),
    );
    at(
        ROUTE,
        "u.msi.address_hi",
        offset_of!(RoutingEntry, address_hi),
    );
    at(ROUTE, "u.msi.data", offset_of!(RoutingEntry, data));

    const RUN: &str = "kvm_run";
    at(
        RUN,
        "request_interrupt_window",
        offset_of!(Run, request_interrupt_window),
    );
    at(RUN, "immediate_exit", offset_of!(Run, immediate_exit));
    at(RUN, "exit_reason", offset_of!(Run, exit_reason));
    at(
        RUN,
        "ready_for_interrupt_injection",
        offset_of!(Run, ready_for_interrupt_injection),
    );
    at(RUN, "if_flag", offset_of!(Run, if_flag));
    at(RUN, "flags", offset_of!(Run, flags));
    at(RUN, "cr8", offset_of!(Run, cr8));
    at(RUN, "apic_base", offset_of!(Run, apic_base));
    at(RUN, "kvm_valid_regs", size_of::<Run>());
    let exit = offset_of!(Run, exit);
    at(RUN, "io.size", exit + offset_of!(Io, size));
    at(RUN, "io.port", exit + offset_of!(Io, port));
    at(RUN, "io.count", exit + offset_of!(Io, count));
    at(RUN, "io.data_offset", exit + offset_of!(Io, data_offset));
    at(RUN, "mmio.phys_addr", exit + offset_of!(Mmio, phys_addr));
    at(RUN, "mmio.data", exit + offset_of!(Mmio, data));
    at(RUN, "mmio.len", exit + offset_of!(Mmio, len));
    at(RUN, "mmio.is_write", exit + offset_of!(Mmio, is_write));
    at(RUN, "eoi.vector", exit);
    const FAILURE: &str = "emulation_failure";
    let failure = |field: &str| format!("{FAILURE}.{field}");
    at(
        RUN,
        &failure("ndata"),
        exit + offset_of!(EmulationFailure, ndata),
    );
    at(
        RUN,
        &failure("flags"),
        exit + offset_of!(EmulationFailure, flags),
    );
    at(
        RUN,
        &failure("insn_size"),
        exit + offset_of!(EmulationFailure, insn_size),
    );
    at(
        RUN,
        &failure("insn_bytes"),
        exit + offset_of!(EmulationFailure, insn_bytes),
    );
    file.check();
}
