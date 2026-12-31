//! `/dev/kvm`: a machine of a few instructions, whose devices are played here.
//! Most kernels under test have none, as only some CPUs can.

#[cfg(target_arch = "x86_64")]
fn main() {
    x86_64::main();
}

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    cases::skip("virtual machines of x86_64");
}

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use std::{
        arch::asm,
        fs::{read_to_string, File},
        io::Write,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        slice, thread,
        time::Duration,
    };

    use abi::{kvm::*, Pod};
    use cases::{
        cputime::Usage,
        fail,
        identity::must,
        memory::{check, Region, PAGE},
        namespaces::with_sys,
        raw::{call, Sys},
        signals::interrupt_after,
        skip, sys,
    };

    const EINTR: i32 = 4;
    const EIO: i32 = 5;
    const ENXIO: i32 = 6;
    const E2BIG: i32 = 7;
    const EBUSY: i32 = 16;
    const EEXIST: i32 = 17;
    const EINVAL: i32 = 22;
    const ENOTTY: i32 = 25;
    const MAP_SHARED: i32 = 1;
    const MAP_PRIVATE: i32 = 2;

    /// The memory of the guest, from its address 0.
    const PAGES: usize = 16;
    /// The tables that map three times 2 MiB: the start of its memory, the
    /// devices, and the page that takes no stores.
    const TABLES: u64 = 0x1000;
    const IDT: u64 = 0x4000;
    const CODE: u64 = 0x5000;
    const HANDLERS: u64 = 0x6000;
    const GDT: u64 = 0x7000;
    const STACK: u64 = 0x8000;
    const TEXT: u64 = 0x9000;
    /// Where the guest's code has the devices, and where they are.
    const DEVICES: u64 = 0xfee0_0000;
    const READ_ONLY: u64 = 0x40_0000;
    const END: u64 = (PAGES * PAGE) as u64;

    /// Where another CPU starts.
    const START: u64 = 0xa000;
    /// Interrupts whose handlers tell the CPU's controller that they are over.
    const WITH_END: [u64; 3] = [0x41, 0x42, 0x43];
    /// Of the controller that the owner has.
    const PINS: u64 = 24;

    const PRESENT: u64 = 1 << 0;
    const WRITABLE: u64 = 1 << 1;
    const LARGE: u64 = 1 << 7;
    const FLAG_INTERRUPTS: u64 = 1 << 9;

    /// The bytes of a guest's code, which has no address in it.
    macro_rules! code {
        ($($line:literal),+ $(,)?) => {{
            let (start, end): (*const u8, *const u8);
            // SAFETY: the code only lies there.
            unsafe {
                asm!(
                    ".pushsection .rodata.guest, \"a\"",
                    "77:",
                    $($line,)+
                    "78:",
                    ".popsection",
                    "lea {start}, [rip + 77b]",
                    "lea {end}, [rip + 78b]",
                    start = out(reg) start,
                    end = out(reg) end,
                    options(nomem, nostack, preserves_flags),
                );
                slice::from_raw_parts(start, end.offset_from(start) as usize)
            }
        }};
    }

    /// The kernel has the controllers of the CPUs, and the owner one with so many
    /// pins.
    fn split(pins: u64) -> EnableCap {
        EnableCap {
            cap: KVM_CAP_SPLIT_IRQCHIP as u32,
            args: [pins, 0, 0, 0],
            ..EnableCap::zeroed()
        }
    }

    /// Why the guest stopped.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Stop {
        In {
            port: u16,
            size: u8,
        },
        Out {
            port: u16,
            size: u8,
            value: u32,
        },
        Load {
            at: u64,
            size: u32,
        },
        Store {
            at: u64,
            size: u32,
            value: u64,
        },
        Unknown {
            size: u8,
            bytes: [u8; 15],
        },
        /// It is through with this interrupt.
        Ended(u8),
        Other(u32),
    }

    fn ioctl(fd: &impl AsRawFd, cmd: u32, arg: u64) -> Result<u64, i32> {
        call(Sys::ioctl, [fd.as_raw_fd() as u64, cmd.into(), arg])
    }

    fn set<T: Pod>(fd: &impl AsRawFd, cmd: u32, value: &T) -> Result<u64, i32> {
        ioctl(fd, cmd, (&raw const *value) as u64)
    }

    fn get<T: Pod>(fd: &impl AsRawFd, cmd: u32) -> T {
        let mut value = T::zeroed();
        must(ioctl(fd, cmd, (&raw mut value) as u64), "reading a state");
        value
    }

    fn owned(made: Result<u64, i32>, what: &str) -> OwnedFd {
        let fd = must(made, what) as i32;
        // SAFETY: the call made it for the caller.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    /// `struct kvm_cpuid2` or `struct kvm_msrs`.
    #[repr(C)]
    struct List<T, const N: usize> {
        count: u32,
        padding: u32,
        entries: [T; N],
    }

    impl<T: Pod, const N: usize> List<T, N> {
        fn new(count: u32) -> Box<Self> {
            Box::new(List {
                count,
                padding: 0,
                entries: [T::zeroed(); N],
            })
        }

        fn ask(&mut self, fd: &impl AsRawFd, cmd: u32) -> Result<u64, i32> {
            ioctl(fd, cmd, (&raw mut *self) as u64)
        }
    }

    struct Machine {
        machine: OwnedFd,
        cpu: Cpu,
        memory: Region,
        read_only: Region,
    }

    struct Cpu {
        file: OwnedFd,
        run: Region,
    }

    impl AsRawFd for Cpu {
        fn as_raw_fd(&self) -> i32 {
            self.file.as_raw_fd()
        }
    }

    impl Machine {
        /// One whose CPU has 64 bits and is at `code`.
        fn new(kvm: &File, code: &[u8]) -> Machine {
            let machine = owned(ioctl(kvm, KVM_CREATE_VM, 0), "a machine");
            Machine::of(kvm, machine, code)
        }

        /// The same, and the kernel has the controllers of its CPUs.
        fn with_controllers(kvm: &File, code: &[u8]) -> Machine {
            let machine = owned(ioctl(kvm, KVM_CREATE_VM, 0), "a machine");
            must(set(&machine, KVM_ENABLE_CAP, &split(PINS)), "controllers");
            Machine::of(kvm, machine, code)
        }

        fn of(kvm: &File, machine: OwnedFd, code: &[u8]) -> Machine {
            let memory = Region::anonymous(PAGES, MAP_PRIVATE);
            let read_only = Region::anonymous(1, MAP_PRIVATE);
            let slots = [
                (0, 0, 0, &memory),
                (1, KVM_MEM_READONLY, READ_ONLY, &read_only),
            ];
            for (slot, flags, guest_phys_addr, region) in slots {
                let region = MemoryRegion {
                    slot,
                    flags,
                    guest_phys_addr,
                    memory_size: (region.pages * PAGE) as u64,
                    userspace_addr: region.at as u64,
                };
                must(set(&machine, KVM_SET_USER_MEMORY_REGION, &region), "a slot");
            }
            let this = Machine {
                cpu: Cpu::new(kvm, &machine, 0),
                machine,
                memory,
                read_only,
            };
            this.set_up(kvm, code);
            this
        }

        fn set_up(&self, kvm: &File, code: &[u8]) {
            let mut told = List::<CpuidEntry2, 256>::new(256);
            must(told.ask(kvm, KVM_GET_SUPPORTED_CPUID), "what CPUs have");
            must(told.ask(&self.cpu, KVM_SET_CPUID2), "telling it");

            let table = |level: u64| TABLES + level * PAGE as u64;
            for level in 0..2 {
                self.write(table(level), &(table(level + 1) | 3).to_le_bytes());
            }
            for (at, page) in [(0, 0), (8, DEVICES), (16, READ_ONLY)] {
                let entry = page | PRESENT | WRITABLE | LARGE;
                self.write(table(2) + at, &entry.to_le_bytes());
            }
            // Each interrupt stores its number to the port with that.
            for vector in [13_u64, 0x40] {
                let at = HANDLERS + 16 * vector;
                self.write(at, &[0xe6, vector as u8]);
                self.write(at + 2, code!("hlt", "iretq"));
                let gate = at & 0xffff | 8 << 16 | 0x8e << 40;
                self.write(IDT + 16 * vector, &gate.to_le_bytes());
            }
            for vector in WITH_END {
                let at = HANDLERS + 16 * vector;
                self.write(at, &[0xe6, vector as u8]);
                let end = code!("mov dword ptr [rbx + 0xb0], 0", "iretq");
                self.write(at + 2, end);
                let gate = at & 0xffff | 8 << 16 | 0x8e << 40;
                self.write(IDT + 16 * vector, &gate.to_le_bytes());
            }
            for (at, segment) in [(8, 0x00af_9b00_0000_ffff_u64), (16, 0x00cf_9300_0000_ffff)] {
                self.write(GDT + at, &segment.to_le_bytes());
            }
            self.write(CODE, code);

            let flat = |selector: u16, kind: u8| Segment {
                limit: u32::MAX,
                selector,
                kind,
                present: 1,
                s: 1,
                g: 1,
                ..Segment::zeroed()
            };
            let mut sregs: Sregs = get(&self.cpu, KVM_GET_SREGS);
            sregs.cs = Segment {
                l: 1,
                ..flat(8, 11)
            };
            (sregs.ds, sregs.es, sregs.ss) = (flat(16, 3), flat(16, 3), flat(16, 3));
            sregs.tr = Segment {
                s: 0,
                g: 0,
                limit: 0x67,
                ..flat(24, 11)
            };
            (sregs.gdt.base, sregs.gdt.limit) = (GDT, 23);
            (sregs.idt.base, sregs.idt.limit) = (IDT, 0xfff);
            sregs.cr0 = 1 << 31 | 1 << 5 | 1 << 4 | 1 << 1 | 1 << 0;
            sregs.cr3 = TABLES;
            // SSE, and tables of 64 bits.
            sregs.cr4 = 1 << 9 | 1 << 5;
            sregs.efer = 1 << 10 | 1 << 8;
            must(set(&self.cpu, KVM_SET_SREGS, &sregs), "special registers");
            self.cpu.go_to(CODE, 0);
        }

        fn write(&self, guest: u64, bytes: &[u8]) {
            assert!(guest as usize + bytes.len() <= PAGES * PAGE);
            let to = self.memory.at.wrapping_add(guest as usize);
            // SAFETY: it is in the region, and the guest does not run.
            unsafe { to.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
        }

        fn read<const N: usize>(&self, guest: u64) -> [u8; N] {
            let from = self.memory.at.wrapping_add(guest as usize);
            // SAFETY: as above.
            unsafe { from.cast::<[u8; N]>().read_volatile() }
        }
    }

    impl Cpu {
        fn new(kvm: &File, machine: &OwnedFd, id: u64) -> Cpu {
            let file = owned(ioctl(machine, KVM_CREATE_VCPU, id), "a CPU");
            let size = must(ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0), "the size") as usize;
            let run = Region::map(size / PAGE, 3, MAP_SHARED, file.as_raw_fd());
            Cpu {
                file,
                run: must(run, "mapping the state of a run"),
            }
        }

        fn go_to(&self, rip: u64, rflags: u64) {
            let regs = Regs {
                rip,
                rflags: rflags | 2,
                rsp: STACK,
                rbx: 0x20_0000,
                rbp: 0x40_0000,
                ..Regs::zeroed()
            };
            must(set(self, KVM_SET_REGS, &regs), "registers");
        }

        fn state(&self) -> *mut Run {
            self.run.at.cast()
        }

        fn go(&self) -> Result<u64, i32> {
            ioctl(self, KVM_RUN, 0)
        }

        /// What the guest stops for next.
        fn next(&self) -> Stop {
            must(self.go(), "running a guest");
            // SAFETY: the kernel wrote it, and no longer does.
            let run = unsafe { self.state().read_volatile() };
            let more = run.exit.as_bytes();
            match run.exit_reason {
                KVM_EXIT_IO => {
                    let io = Io::read_from(more).unwrap();
                    assert_eq!(io.count, 1);
                    // SAFETY: the data is in the mapping.
                    let data = unsafe { self.data(&io).read_volatile() };
                    let (port, size) = (io.port, io.size);
                    match io.direction {
                        0 => Stop::In { port, size },
                        _ => Stop::Out {
                            port,
                            size,
                            value: data & u32::MAX >> (32 - 8 * u32::from(size)),
                        },
                    }
                }
                KVM_EXIT_MMIO => {
                    let mmio = Mmio::read_from(more).unwrap();
                    let (at, size) = (mmio.phys_addr, mmio.len);
                    match mmio.is_write {
                        0 => Stop::Load { at, size },
                        _ => Stop::Store {
                            at,
                            size,
                            value: u64::from_le_bytes(mmio.data) & u64::MAX >> (64 - 8 * size),
                        },
                    }
                }
                KVM_EXIT_INTERNAL_ERROR => {
                    let error = EmulationFailure::read_from(more).unwrap();
                    check("the kind of error", error.suberror, 1);
                    check("whether it has bytes", (error.ndata, error.flags), (3, 1));
                    Stop::Unknown {
                        size: error.insn_size,
                        bytes: error.insn_bytes,
                    }
                }
                KVM_EXIT_IOAPIC_EOI => Stop::Ended(more[0]),
                other => Stop::Other(other),
            }
        }

        fn data(&self, io: &Io) -> *mut u32 {
            self.run.at.wrapping_add(io.data_offset as usize).cast()
        }

        /// The guest stops for this.
        fn wants(&self, wanted: Stop) {
            check("what a guest stops for", self.next(), wanted);
        }

        /// The same, and gets `value`.
        fn wants_value(&self, wanted: Stop, value: u64) {
            self.wants(wanted);
            // SAFETY: the kernel reads it with the next run.
            unsafe {
                let exit = &raw mut (*self.state()).exit;
                match wanted {
                    Stop::In { .. } => {
                        let io = Io::read_from(exit.read_volatile().as_bytes()).unwrap();
                        self.data(&io).write_volatile(value as u32);
                    }
                    _ => {
                        let mut mmio = Mmio::read_from(exit.read_volatile().as_bytes()).unwrap();
                        mmio.data = value.to_le_bytes();
                        exit.cast::<Mmio>().write_volatile(mmio);
                    }
                }
            }
        }

        /// The guest is not to go further than it has to.
        fn stop_at_once(&self, is_on: bool) {
            // SAFETY: the kernel reads it with the next run.
            unsafe { (&raw mut (*self.state()).immediate_exit).write_volatile(is_on.into()) };
        }

        fn regs(&self) -> Regs {
            get(self, KVM_GET_REGS)
        }

        /// Reads the state of the CPU and sets it again, but for a change. An
        /// owner does so on the way, before it runs the guest again.
        fn synchronize(&self, change: impl FnOnce(&mut Regs)) {
            let mut regs = self.regs();
            let sregs: Sregs = get(self, KVM_GET_SREGS);
            let events: VcpuEvents = get(self, KVM_GET_VCPU_EVENTS);
            change(&mut regs);
            must(set(self, KVM_SET_REGS, &regs), "the registers again");
            must(set(self, KVM_SET_SREGS, &sregs), "the special ones");
            must(set(self, KVM_SET_VCPU_EVENTS, &events), "the events");
        }
    }

    const HALTED: Stop = Stop::Other(KVM_EXIT_HLT);

    fn store(at: u64, size: u32, value: u64) -> Stop {
        Stop::Store { at, size, value }
    }

    fn load(at: u64, size: u32) -> Stop {
        Stop::Load { at, size }
    }

    /// Ports, and what the kernel does for the guest at a device.
    fn devices(kvm: &File) {
        let guest = Machine::new(
            kvm,
            code!(
                "mov eax, 0x1234",
                "out 0x10, ax",
                "in al, 0x11",
                "mov dword ptr [rbx + 8], eax",
                "mov rcx, qword ptr [rbx + 16]",
                "mov byte ptr [rbx], cl",
                "add dword ptr [rbx + 4], 5",
                "movups xmm0, xmmword ptr [rbx + 32]",
                "movups xmmword ptr [rbx + 48], xmm0",
                "hlt",
            ),
        );
        guest.cpu.wants(Stop::Out {
            port: 0x10,
            size: 2,
            value: 0x1234,
        });
        guest.cpu.wants_value(
            Stop::In {
                port: 0x11,
                size: 1,
            },
            0x5a,
        );
        guest.cpu.wants(store(DEVICES + 8, 4, 0x125a));
        guest
            .cpu
            .wants_value(load(DEVICES + 16, 8), 0x1122_3344_5566_7788);
        // The guest has the answer although it goes no further.
        guest.cpu.stop_at_once(true);
        check("a run that is to stop at once", guest.cpu.go(), Err(EINTR));
        check(
            "what a device gave",
            guest.cpu.regs().rcx,
            0x1122_3344_5566_7788,
        );
        guest.cpu.stop_at_once(false);
        guest.cpu.wants(store(DEVICES, 1, 0x88));
        guest.cpu.wants_value(load(DEVICES + 4, 4), 7);
        guest.cpu.wants(store(DEVICES + 4, 4, 12));
        guest.cpu.wants_value(load(DEVICES + 32, 8), 0x0101);
        guest.cpu.wants_value(load(DEVICES + 40, 8), 0x0202);
        guest.cpu.wants(store(DEVICES + 48, 8, 0x0101));
        guest.cpu.wants(store(DEVICES + 56, 8, 0x0202));
        guest.cpu.wants(HALTED);
    }

    /// The owner sets the registers while a device is asked. The device is asked
    /// once, and the guest has both its answer and the registers.
    fn registers_on_the_way(kvm: &File) {
        let guest = Machine::new(
            kvm,
            code!(
                "in al, 0x11",
                "mov ecx, dword ptr [rbx + 8]",
                "mov dword ptr [rbx + 12], ecx",
                "add dword ptr [rbx + 16], 3",
                "movups xmm0, xmmword ptr [rbx + 32]",
                "movups xmmword ptr [rbx + 48], xmm0",
                "mov rcx, qword ptr [rbx + 24]",
                "hlt",
            ),
        );
        let asks = Stop::In {
            port: 0x11,
            size: 1,
        };
        guest.cpu.wants_value(asks, 0x5a);
        guest.cpu.synchronize(|regs| regs.rax = 0x7700);
        guest.cpu.wants_value(load(DEVICES + 8, 4), 0x1234);
        check("what a port gave", guest.cpu.regs().rax, 0x775a);
        guest.cpu.synchronize(|_| {});
        guest.cpu.synchronize(|regs| regs.rdx = 5);
        guest.cpu.wants(store(DEVICES + 12, 4, 0x1234));
        check("what the owner gave", guest.cpu.regs().rdx, 5);
        guest.cpu.synchronize(|_| {});
        guest.cpu.synchronize(|regs| regs.rdx = 6);
        guest.cpu.wants_value(load(DEVICES + 16, 4), 4);
        check("what it gave at a store", guest.cpu.regs().rdx, 6);
        guest.cpu.synchronize(|_| {});
        guest.cpu.wants(store(DEVICES + 16, 4, 7));
        guest.cpu.synchronize(|_| {});
        for (at, value) in [(32, 0x0101), (40, 0x0202)] {
            guest.cpu.wants_value(load(DEVICES + at, 8), value);
            guest.cpu.synchronize(|_| {});
        }
        for (at, value) in [(48, 0x0101), (56, 0x0202)] {
            guest.cpu.wants(store(DEVICES + at, 8, value));
            guest.cpu.synchronize(|_| {});
        }
        // Behind the load, which has four bytes.
        guest.cpu.wants_value(load(DEVICES + 24, 8), 1);
        guest.cpu.synchronize(|regs| regs.rip += 4);
        guest.cpu.wants(HALTED);
        check("what nobody loaded", guest.cpu.regs().rcx, 0x1234);
    }

    /// What goes through strings, over the end of memory, and to a page that
    /// takes no stores.
    fn memory(kvm: &File) {
        let guest = Machine::new(
            kvm,
            code!(
                "mov esi, 0x9000",
                "mov ecx, 3",
                "mov edx, 0x20",
                "rep outsb",
                "mov ecx, 2",
                "lea rdi, [rbx + 64]",
                "rep movsd",
                "mov eax, 0x44332211",
                "mov edi, 0xfffe",
                "mov dword ptr [rdi], eax",
                "mov ecx, dword ptr [rbp + 4]",
                "mov dword ptr [rbp + 4], eax",
                "lock add dword ptr [rbp + 4], 1",
                "hlt",
            ),
        );
        guest.write(TEXT, b"abc01234567");
        // SAFETY: it is in the region, and the guest does not run.
        unsafe { guest.read_only.at.cast::<u32>().add(1).write_volatile(77) };
        for value in b"abc".map(u32::from) {
            guest.cpu.wants(Stop::Out {
                port: 0x20,
                size: 1,
                value,
            });
        }
        let word = |text: [u8; 4]| u32::from_le_bytes(text).into();
        guest.cpu.wants(store(DEVICES + 64, 4, word(*b"0123")));
        guest.cpu.wants(store(DEVICES + 68, 4, word(*b"4567")));
        guest.cpu.wants(store(END, 2, 0x4433));
        check("what got to memory", guest.read(END - 2), [0x11, 0x22]);
        guest.cpu.wants(store(READ_ONLY + 4, 4, 0x4433_2211));
        guest.cpu.wants(store(READ_ONLY + 4, 4, 78));
        guest.cpu.wants(HALTED);
        check("a load of what takes no stores", guest.cpu.regs().rcx, 77);
    }

    /// Writes of `CR0` and `CR4`, and what no CPU takes there.
    fn control(kvm: &File) {
        let guest = Machine::new(
            kvm,
            code!(
                "mov rax, cr4",
                "or rax, 0x80",
                "mov cr4, rax",
                "mov rax, cr0",
                "or rax, 0x10000",
                "mov cr0, rax",
                "hlt",
                "bts rax, 40",
                "mov cr4, rax",
            ),
        );
        guest.cpu.wants(HALTED);
        let sregs: Sregs = get(&guest.cpu, KVM_GET_SREGS);
        let bits = (sregs.cr4 & 0x80, sregs.cr0 & 0x1_0000);
        check("what the guest turned on", bits, (0x80, 0x1_0000));
        guest.cpu.wants(Stop::Out {
            port: 13,
            size: 1,
            value: guest.cpu.regs().rax as u32 & 0xff,
        });
    }

    /// What nobody can do in place of the CPU.
    fn unknown(kvm: &File) {
        let guest = Machine::new(kvm, code!("fld dword ptr [rbx]"));
        match guest.cpu.next() {
            Stop::Unknown {
                size: 15,
                bytes: [0xd9, 0x03, ..],
            } => {}
            other => fail(format!("an unknown instruction gave {other:x?}")),
        }
        check("where the guest is", guest.cpu.regs().rip, CODE);
    }

    /// Interrupts for the guest, and signals for its owner. The guest never
    /// ends.
    fn interrupts(kvm: &File) {
        let guest = Machine::new(kvm, code!("2:", "pause", "jmp 2b"));
        let before = Usage::of(1);
        interrupt_after(Duration::from_millis(500));
        check("a run until a signal", guest.cpu.go(), Err(EINTR));
        // SAFETY: the kernel no longer writes it.
        let reason = unsafe { (*guest.cpu.state()).exit_reason };
        check("why it ended", reason, KVM_EXIT_INTR);
        let usage = Usage::of(1);
        let user = usage.user - before.user;
        if user < Duration::from_millis(150) {
            fail(format!(
                "a guest that ran for 500 ms took {user:?} of its owner"
            ));
        }

        // SAFETY: the kernel reads it with the next run.
        unsafe { (*guest.cpu.state()).request_interrupt_window = 1 };
        guest.cpu.go_to(CODE, FLAG_INTERRUPTS);
        guest.cpu.wants(Stop::Other(KVM_EXIT_IRQ_WINDOW_OPEN));
        let send = || set(&guest.cpu, KVM_INTERRUPT, &0x40_u32);
        check("an interrupt", send(), Ok(0));
        check("one more on the way", send(), Err(EEXIST));
        guest.cpu.wants(Stop::Out {
            port: 0x40,
            size: 1,
            value: 0,
        });
        guest.cpu.wants(HALTED);
    }

    /// The handler of `vector` ran, or the guest stored to the port itself.
    fn interrupt(vector: u16, value: u32) -> Stop {
        Stop::Out {
            port: vector,
            size: 1,
            value,
        }
    }

    /// The controller of a CPU in the kernel: interrupts that the CPU sends
    /// itself, that its timer sends and that its owner does.
    fn controllers(kvm: &File) {
        let guest = Machine::with_controllers(
            kvm,
            code!(
                "mov dword ptr [rbx + 0xf0], 0x1ff",
                "sti",
                // One to itself.
                "mov dword ptr [rbx + 0x300], 0x40041",
                "cli",
                // The timer, after 20 ms.
                "mov dword ptr [rbx + 0x3e0], 0xb",
                "mov dword ptr [rbx + 0x320], 0x42",
                "mov dword ptr [rbx + 0x380], 20000000",
                "sti",
                "hlt",
                "out 0x10, al",
                // Something more important than an interrupt to itself.
                "mov eax, 5",
                "mov cr8, rax",
                "mov dword ptr [rbx + 0x300], 0x40043",
                "out 0x11, al",
                "xor eax, eax",
                "mov cr8, rax",
                "2:",
                "hlt",
                "jmp 2b",
            ),
        );
        let (machine, cpu) = (&guest.machine, &guest.cpu);
        for (port, value) in [(0x41, 0), (0x42, 0), (0x10, 0), (0x11, 5), (0x43, 0)] {
            cpu.wants(interrupt(port, value));
        }

        // It waits, and takes no part of its owner.
        interrupt_after(Duration::from_millis(50));
        check("a halted CPU until a signal", cpu.go(), Err(EINTR));
        let state = || get::<u32>(cpu, KVM_GET_MP_STATE);
        check("what it does", state(), KVM_MP_STATE_HALTED);

        let message = Msi {
            address_lo: 0xfee0_0000,
            data: 0x41,
            ..Msi::zeroed()
        };
        let send = || set(machine, KVM_SIGNAL_MSI, &message);
        check("a message", send(), Ok(1));
        check("the same before it came", send(), Ok(0));
        cpu.wants(interrupt(0x41, 0));

        let mut routes = List::<RoutingEntry, 2>::new(2);
        // A line that stays up, and a device that sends a message itself.
        for (route, (gsi, data)) in routes.entries.iter_mut().zip([(4, 0xc043), (30, 0x42)]) {
            *route = RoutingEntry {
                gsi,
                kind: KVM_IRQ_ROUTING_MSI,
                address_lo: 0xfee0_0000,
                data,
                ..RoutingEntry::zeroed()
            };
        }
        check("routes", routes.ask(machine, KVM_SET_GSI_ROUTING), Ok(0));
        let line = IrqLevel { irq: 4, level: 1 };
        must(set(machine, KVM_IRQ_LINE, &line), "raising a line");
        cpu.wants(interrupt(0x43, 0));
        cpu.wants(Stop::Ended(0x43));

        let event = owned(call(Sys::eventfd2, [0, 0]), "an eventfd");
        let wire = Irqfd {
            fd: event.as_raw_fd() as u32,
            gsi: 30,
            ..Irqfd::zeroed()
        };
        let signal =
            || File::from(must(event.try_clone(), "a copy")).write_all(&1_u64.to_ne_bytes());
        must(signal(), "a signal before anybody listens");
        check("an eventfd", set(machine, KVM_IRQFD, &wire), Ok(0));
        check("once more", set(machine, KVM_IRQFD, &wire), Err(EBUSY));
        cpu.wants(interrupt(0x42, 0));
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(50));
                must(signal(), "a signal while the CPU waits");
            });
            cpu.wants(interrupt(0x42, 0));
        });
        let cut = Irqfd {
            flags: KVM_IRQFD_FLAG_DEASSIGN,
            ..wire
        };
        check("taking it away", set(machine, KVM_IRQFD, &cut), Ok(0));
        must(signal(), "a signal that nobody listens to");
        check("an eventfd again", set(machine, KVM_IRQFD, &wire), Ok(0));
        cpu.wants(interrupt(0x42, 0));
        // The machine goes on without one that no program has any more.
        drop(event);
        check("another message", send(), Ok(1));
        cpu.wants(interrupt(0x41, 0));

        let mut registers: [u32; 256] = get(cpu, KVM_GET_LAPIC);
        check("a register", registers[0xf0 / 4], 0x1ff);
        // The rank, which `CR8` has a part of.
        registers[0x80 / 4] = 0x20;
        check("setting them", set(cpu, KVM_SET_LAPIC, &registers), Ok(0));
        let sregs: Sregs = get(cpu, KVM_GET_SREGS);
        check("the rank after that", sregs.cr8, 2);
    }

    /// One CPU starts another, which waits for that.
    fn another_cpu(kvm: &File) {
        let guest = Machine::with_controllers(
            kvm,
            code!(
                "mov dword ptr [rbx + 0xf0], 0x1ff",
                "mov dword ptr [rbx + 0x310], 0x1000000",
                "mov dword ptr [rbx + 0x300], 0x4500",
                "mov dword ptr [rbx + 0x300], 0x460a",
                "out 0x10, al",
            ),
        );
        let second = Cpu::new(kvm, &guest.machine, 1);
        // Of 16 bits: `mov al, 7`, `out 0x12, al` and `hlt`.
        guest.write(START, &[0xb0, 7, 0xe6, 0x12, 0xf4]);
        let state = || get::<u32>(&second, KVM_GET_MP_STATE);
        interrupt_after(Duration::from_millis(50));
        check("a CPU that nobody started", second.go(), Err(EINTR));
        check("what it does", state(), KVM_MP_STATE_UNINITIALIZED);
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(50));
                guest.cpu.wants(interrupt(0x10, 0));
            });
            second.wants(interrupt(0x12, 7));
        });
        check("what it does after that", state(), KVM_MP_STATE_RUNNABLE);
        let sregs: Sregs = get(&second, KVM_GET_SREGS);
        check("where it started", sregs.cs.base, START);
    }

    /// What a program gets that asks for what there is not.
    fn refusals(kvm: &File) {
        let guest = Machine::new(kvm, &[0xf4]);
        let (machine, cpu) = (&guest.machine, &guest.cpu);
        check("version", ioctl(kvm, KVM_GET_API_VERSION, 0), Ok(12));
        check(
            "an unknown extension",
            ioctl(kvm, KVM_CHECK_EXTENSION, 9999),
            Ok(0),
        );
        check("another kind", ioctl(kvm, KVM_CREATE_VM, 1), Err(EINVAL));
        let mut told = List::<CpuidEntry2, 256>::new(1);
        let few = told.ask(kvm, KVM_GET_SUPPORTED_CPUID);
        check("room for one leaf", few, Err(E2BIG));
        check(
            "the same CPU",
            ioctl(machine, KVM_CREATE_VCPU, 0),
            Err(EEXIST),
        );
        check(
            "a CPU too far",
            ioctl(machine, KVM_CREATE_VCPU, 256),
            Err(EINVAL),
        );
        // An interrupt controller.
        check("a request too many", ioctl(machine, 0xae60, 0), Err(ENOTTY));
        let late = set(machine, KVM_ENABLE_CAP, &split(PINS));
        check("controllers after a CPU", late, Err(EEXIST));
        let line = IrqLevel { irq: 4, level: 1 };
        let nowhere = set(machine, KVM_IRQ_LINE, &line);
        check("a line without them", nowhere, Err(ENXIO));
        let region = MemoryRegion {
            slot: 2,
            memory_size: PAGE as u64,
            userspace_addr: guest.memory.at as u64,
            ..MemoryRegion::zeroed()
        };
        let twice = set(machine, KVM_SET_USER_MEMORY_REGION, &region);
        check("two slots at an address", twice, Err(EEXIST));

        let before: Sregs = get(cpu, KVM_GET_SREGS);
        let mut sregs = before;
        (sregs.apic_base, sregs.cr8) = (before.apic_base ^ 0x1000, 16);
        let wrong = set(cpu, KVM_SET_SREGS, &sregs);
        check("a rank that no CPU has", wrong, Err(EINVAL));
        let after: Sregs = get(cpu, KVM_GET_SREGS);
        check("the base after that", after.apic_base, before.apic_base);

        let mut registers = List::<MsrEntry, 3>::new(3);
        // The TSC's auxiliary value, one that no CPU has, and EFER.
        registers.entries[0].index = 0xc000_0103;
        registers.entries[1].index = 0x1234_5678;
        registers.entries[2].index = 0xc000_0080;
        registers.entries[0].data = 5;
        check("registers", registers.ask(cpu, KVM_SET_MSRS), Ok(1));
        registers.entries[0].data = 0;
        check("reading them", registers.ask(cpu, KVM_GET_MSRS), Ok(1));
        check("the first", registers.entries[0].data, 5);

        let mut image = [0_u32; 1024];
        let vectors = ioctl(cpu, KVM_GET_XSAVE, (&raw mut image) as u64);
        must(vectors, "the vector registers");
        check(
            "they go back",
            ioctl(cpu, KVM_SET_XSAVE, (&raw const image) as u64),
            Ok(0),
        );
        // No CPU takes this bit of MXCSR, which the image says it has.
        image[6] |= 1 << 31;
        image[128] |= 1 << 1;
        let wrong = ioctl(cpu, KVM_SET_XSAVE, (&raw const image) as u64);
        check("wrong ones", wrong, Err(EINVAL));

        with_sys(|| {
            let what = read_to_string("/sys/kernel/epitaph_handover");
            let what = what.unwrap_or_else(|why| fail(format!("what is in the way: {why}")));
            if !what.contains("virtual machines: there are 1") {
                fail(format!(
                    "no machine is in the way of another kernel: {what}"
                ));
            }
        });

        let child = sys::spawn(|| match ioctl(machine, KVM_CREATE_VCPU, 1) {
            Err(EIO) => 0,
            other => {
                eprintln!("another program got {other:?}");
                1
            }
        });
        check(
            "a child with the machine",
            sys::exit_code(sys::wait(child)),
            Some(0),
        );
    }

    pub fn main() {
        let kvm = match File::options().read(true).write(true).open("/dev/kvm") {
            Ok(kvm) => kvm,
            Err(why) => skip(format!("/dev/kvm: {why}")),
        };
        refusals(&kvm);
        devices(&kvm);
        registers_on_the_way(&kvm);
        memory(&kvm);
        control(&kvm);
        unknown(&kvm);
        interrupts(&kvm);
        controllers(&kvm);
        another_cpu(&kvm);
        println!("a guest had its devices, interrupts and memory");
    }
}
