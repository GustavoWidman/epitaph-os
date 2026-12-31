//! `/dev/kvm` and the files of virtual machines and their CPUs, on x86_64.

use crate::{consts::values, pod::pod};

values! {
    KVM_API_VERSION: i32 = 12;

    KVM_GET_API_VERSION: u32 = 0xae00;
    KVM_CREATE_VM: u32 = 0xae01;
    KVM_GET_MSR_INDEX_LIST: u32 = 0xc004_ae02;
    KVM_CHECK_EXTENSION: u32 = 0xae03;
    KVM_GET_VCPU_MMAP_SIZE: u32 = 0xae04;
    KVM_GET_SUPPORTED_CPUID: u32 = 0xc008_ae05;
    KVM_X86_GET_MCE_CAP_SUPPORTED: u32 = 0x8008_ae9d;

    KVM_CREATE_VCPU: u32 = 0xae41;
    KVM_SET_USER_MEMORY_REGION: u32 = 0x4020_ae46;
    KVM_SET_TSS_ADDR: u32 = 0xae47;
    KVM_SET_IDENTITY_MAP_ADDR: u32 = 0x4008_ae48;
    KVM_IRQ_LINE: u32 = 0x4008_ae61;
    KVM_SET_GSI_ROUTING: u32 = 0x4008_ae6a;
    KVM_IRQFD: u32 = 0x4020_ae76;
    KVM_SET_CLOCK: u32 = 0x4030_ae7b;
    KVM_GET_CLOCK: u32 = 0x8030_ae7c;
    KVM_ENABLE_CAP: u32 = 0x4068_aea3;
    KVM_SIGNAL_MSI: u32 = 0x4020_aea5;

    KVM_RUN: u32 = 0xae80;
    KVM_GET_REGS: u32 = 0x8090_ae81;
    KVM_SET_REGS: u32 = 0x4090_ae82;
    KVM_GET_SREGS: u32 = 0x8138_ae83;
    KVM_SET_SREGS: u32 = 0x4138_ae84;
    KVM_INTERRUPT: u32 = 0x4004_ae86;
    KVM_GET_MSRS: u32 = 0xc008_ae88;
    KVM_SET_MSRS: u32 = 0x4008_ae89;
    KVM_SET_SIGNAL_MASK: u32 = 0x4004_ae8b;
    KVM_GET_LAPIC: u32 = 0x8400_ae8e;
    KVM_SET_LAPIC: u32 = 0x4400_ae8f;
    KVM_SET_CPUID2: u32 = 0x4008_ae90;
    KVM_GET_CPUID2: u32 = 0xc008_ae91;
    KVM_GET_MP_STATE: u32 = 0x8004_ae98;
    KVM_SET_MP_STATE: u32 = 0x4004_ae99;
    KVM_NMI: u32 = 0xae9a;
    KVM_X86_SETUP_MCE: u32 = 0x4008_ae9c;
    KVM_GET_VCPU_EVENTS: u32 = 0x8040_ae9f;
    KVM_SET_VCPU_EVENTS: u32 = 0x4040_aea0;
    KVM_GET_DEBUGREGS: u32 = 0x8080_aea1;
    KVM_SET_DEBUGREGS: u32 = 0x4080_aea2;
    KVM_SET_TSC_KHZ: u32 = 0xaea2;
    KVM_GET_TSC_KHZ: u32 = 0xaea3;
    KVM_GET_XSAVE: u32 = 0x9000_aea4;
    KVM_SET_XSAVE: u32 = 0x5000_aea5;
    KVM_GET_XCRS: u32 = 0x8188_aea6;
    KVM_SET_XCRS: u32 = 0x4188_aea7;

    KVM_CAP_IRQCHIP: u64 = 0;
    KVM_CAP_USER_MEMORY: u64 = 3;
    KVM_CAP_SET_TSS_ADDR: u64 = 4;
    KVM_CAP_EXT_CPUID: u64 = 7;
    KVM_CAP_NR_VCPUS: u64 = 9;
    KVM_CAP_NR_MEMSLOTS: u64 = 10;
    KVM_CAP_MP_STATE: u64 = 14;
    KVM_CAP_SYNC_MMU: u64 = 16;
    KVM_CAP_DESTROY_MEMORY_REGION_WORKS: u64 = 21;
    KVM_CAP_USER_NMI: u64 = 22;
    KVM_CAP_IRQ_ROUTING: u64 = 25;
    KVM_CAP_JOIN_MEMORY_REGIONS_WORKS: u64 = 30;
    KVM_CAP_MCE: u64 = 31;
    KVM_CAP_IRQFD: u64 = 32;
    KVM_CAP_SET_IDENTITY_MAP_ADDR: u64 = 37;
    KVM_CAP_ADJUST_CLOCK: u64 = 39;
    KVM_CAP_INTERNAL_ERROR_DATA: u64 = 40;
    KVM_CAP_VCPU_EVENTS: u64 = 41;
    KVM_CAP_DEBUGREGS: u64 = 50;
    KVM_CAP_X86_ROBUST_SINGLESTEP: u64 = 51;
    KVM_CAP_XSAVE: u64 = 55;
    KVM_CAP_XCRS: u64 = 56;
    KVM_CAP_GET_TSC_KHZ: u64 = 61;
    KVM_CAP_MAX_VCPUS: u64 = 66;
    KVM_CAP_TSC_DEADLINE_TIMER: u64 = 72;
    KVM_CAP_SIGNAL_MSI: u64 = 77;
    KVM_CAP_READONLY_MEM: u64 = 81;
    KVM_CAP_ENABLE_CAP_VM: u64 = 98;
    KVM_CAP_CHECK_EXTENSION_VM: u64 = 105;
    KVM_CAP_SPLIT_IRQCHIP: u64 = 121;
    KVM_CAP_MAX_VCPU_ID: u64 = 128;
    KVM_CAP_IMMEDIATE_EXIT: u64 = 136;

    KVM_EXIT_IO: u32 = 2;
    KVM_EXIT_HLT: u32 = 5;
    KVM_EXIT_MMIO: u32 = 6;
    KVM_EXIT_IRQ_WINDOW_OPEN: u32 = 7;
    KVM_EXIT_SHUTDOWN: u32 = 8;
    KVM_EXIT_FAIL_ENTRY: u32 = 9;
    KVM_EXIT_INTR: u32 = 10;
    KVM_EXIT_INTERNAL_ERROR: u32 = 17;
    KVM_EXIT_IOAPIC_EOI: u32 = 26;
    KVM_INTERNAL_ERROR_EMULATION: u32 = 1;
    KVM_INTERNAL_ERROR_EMULATION_FLAG_INSTRUCTION_BYTES: u64 = 1;

    KVM_MEM_LOG_DIRTY_PAGES: u32 = 1;
    KVM_MEM_READONLY: u32 = 2;
    KVM_CPUID_FLAG_SIGNIFCANT_INDEX: u32 = 1;
    KVM_MP_STATE_RUNNABLE: u32 = 0;
    KVM_MP_STATE_UNINITIALIZED: u32 = 1;
    KVM_MP_STATE_INIT_RECEIVED: u32 = 2;
    KVM_MP_STATE_HALTED: u32 = 3;
    KVM_IRQ_ROUTING_MSI: u32 = 2;
    KVM_IRQFD_FLAG_DEASSIGN: u32 = 1;
    KVM_VCPUEVENT_VALID_NMI_PENDING: u32 = 1;
    KVM_VCPUEVENT_VALID_SHADOW: u32 = 4;
}

pod! {
    /// `struct kvm_regs`.
    pub struct Regs {
        pub rax: u64,
        pub rbx: u64,
        pub rcx: u64,
        pub rdx: u64,
        pub rsi: u64,
        pub rdi: u64,
        pub rsp: u64,
        pub rbp: u64,
        pub r8: u64,
        pub r9: u64,
        pub r10: u64,
        pub r11: u64,
        pub r12: u64,
        pub r13: u64,
        pub r14: u64,
        pub r15: u64,
        pub rip: u64,
        pub rflags: u64,
    }
    size = 144;
}

pod! {
    /// `struct kvm_segment`.
    pub struct Segment {
        pub base: u64,
        pub limit: u32,
        pub selector: u16,
        pub kind: u8,
        pub present: u8,
        pub dpl: u8,
        pub db: u8,
        pub s: u8,
        pub l: u8,
        pub g: u8,
        pub avl: u8,
        pub unusable: u8,
        pub padding: u8,
    }
    size = 24;
}

pod! {
    /// `struct kvm_dtable`.
    pub struct Dtable {
        pub base: u64,
        pub limit: u16,
        pub padding: [u16; 3],
    }
    size = 16;
}

pod! {
    /// `struct kvm_sregs`.
    pub struct Sregs {
        pub cs: Segment,
        pub ds: Segment,
        pub es: Segment,
        pub fs: Segment,
        pub gs: Segment,
        pub ss: Segment,
        pub tr: Segment,
        pub ldt: Segment,
        pub gdt: Dtable,
        pub idt: Dtable,
        pub cr0: u64,
        pub cr2: u64,
        pub cr3: u64,
        pub cr4: u64,
        pub cr8: u64,
        pub efer: u64,
        pub apic_base: u64,
        pub interrupt_bitmap: [u64; 4],
    }
    size = 312;
}

pod! {
    /// `struct kvm_msr_entry`, of which some follow a count of eight bytes.
    pub struct MsrEntry {
        pub index: u32,
        pub reserved: u32,
        pub data: u64,
    }
    size = 16;
}

pod! {
    /// `struct kvm_cpuid_entry2`, of which some follow a count of eight bytes.
    pub struct CpuidEntry2 {
        pub function: u32,
        pub index: u32,
        pub flags: u32,
        pub eax: u32,
        pub ebx: u32,
        pub ecx: u32,
        pub edx: u32,
        pub padding: [u32; 3],
    }
    size = 40;
}

pod! {
    /// `struct kvm_userspace_memory_region`.
    pub struct MemoryRegion {
        pub slot: u32,
        pub flags: u32,
        pub guest_phys_addr: u64,
        pub memory_size: u64,
        pub userspace_addr: u64,
    }
    size = 32;
}

pod! {
    /// `struct kvm_enable_cap`.
    pub struct EnableCap {
        pub cap: u32,
        pub flags: u32,
        pub args: [u64; 4],
        pub pad: [u8; 64],
    }
    size = 104;
}

pod! {
    /// `struct kvm_irq_level`, whose number is in a union.
    pub struct IrqLevel {
        pub irq: u32,
        pub level: u32,
    }
    size = 8;
}

pod! {
    /// `struct kvm_irq_routing_entry` with a `struct kvm_irq_routing_msi`. Some
    /// follow a count and flags of eight bytes.
    pub struct RoutingEntry {
        pub gsi: u32,
        pub kind: u32,
        pub flags: u32,
        pub pad: u32,
        pub address_lo: u32,
        pub address_hi: u32,
        pub data: u32,
        pub pad1: u32,
        pub more: [u64; 2],
    }
    size = 48;
}

pod! {
    /// `struct kvm_irqfd`.
    pub struct Irqfd {
        pub fd: u32,
        pub gsi: u32,
        pub flags: u32,
        pub resamplefd: u32,
        pub pad: [u8; 16],
    }
    size = 32;
}

pod! {
    /// `struct kvm_msi`.
    pub struct Msi {
        pub address_lo: u32,
        pub address_hi: u32,
        pub data: u32,
        pub flags: u32,
        pub devid: u32,
        pub pad: [u8; 12],
    }
    size = 32;
}

pod! {
    /// `struct kvm_clock_data`.
    pub struct ClockData {
        pub clock: u64,
        pub flags: u32,
        pub pad0: u32,
        pub realtime: u64,
        pub host_tsc: u64,
        pub pad: [u32; 4],
    }
    size = 48;
}

pod! {
    /// `struct kvm_debugregs`.
    pub struct Debugregs {
        pub db: [u64; 4],
        pub dr6: u64,
        pub dr7: u64,
        pub flags: u64,
        pub reserved: [u64; 9],
    }
    size = 128;
}

pod! {
    /// `struct kvm_xcr`.
    pub struct Xcr {
        pub xcr: u32,
        pub reserved: u32,
        pub value: u64,
    }
    size = 16;
}

pod! {
    /// `struct kvm_xcrs`.
    pub struct Xcrs {
        pub nr_xcrs: u32,
        pub flags: u32,
        pub xcrs: [Xcr; 16],
        pub padding: [u64; 16],
    }
    size = 392;
}

pod! {
    /// `struct kvm_vcpu_events`, whose parts have no names in C.
    pub struct VcpuEvents {
        pub exception_injected: u8,
        pub exception_nr: u8,
        pub exception_has_error_code: u8,
        pub exception_pending: u8,
        pub exception_error_code: u32,
        pub interrupt_injected: u8,
        pub interrupt_nr: u8,
        pub interrupt_soft: u8,
        pub interrupt_shadow: u8,
        pub nmi_injected: u8,
        pub nmi_pending: u8,
        pub nmi_masked: u8,
        pub nmi_pad: u8,
        pub sipi_vector: u32,
        pub flags: u32,
        pub smi: [u8; 4],
        pub triple_fault_pending: u8,
        pub reserved: [u8; 26],
        pub exception_has_payload: u8,
        pub exception_payload: u64,
    }
    size = 64;
}

pod! {
    /// The first 288 bytes of `struct kvm_run`, up to the end of the union.
    pub struct Run {
        pub request_interrupt_window: u8,
        pub immediate_exit: u8,
        pub padding1: [u8; 6],
        pub exit_reason: u32,
        pub ready_for_interrupt_injection: u8,
        pub if_flag: u8,
        pub flags: u16,
        pub cr8: u64,
        pub apic_base: u64,
        /// One of the structures below, by the reason.
        pub exit: [u64; 32],
    }
    size = 288;
}

pod! {
    /// `kvm_run.io`.
    pub struct Io {
        pub direction: u8,
        pub size: u8,
        pub port: u16,
        pub count: u32,
        /// Where the data is, from the start of `struct kvm_run`.
        pub data_offset: u64,
    }
    size = 16;
}

pod! {
    /// `kvm_run.mmio`.
    pub struct Mmio {
        pub phys_addr: u64,
        pub data: [u8; 8],
        pub len: u32,
        pub is_write: u8,
        pub pad: [u8; 3],
    }
    size = 24;
}

pod! {
    /// `kvm_run.emulation_failure`.
    pub struct EmulationFailure {
        pub suberror: u32,
        pub ndata: u32,
        pub flags: u64,
        pub insn_size: u8,
        pub insn_bytes: [u8; 15],
    }
    size = 32;
}
