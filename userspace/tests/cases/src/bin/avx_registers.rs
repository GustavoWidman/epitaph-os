// standalone: Executes itself and looks at registers that nothing used yet.
//! The AVX and AVX-512 registers of x86_64. A thread keeps its own while
//! others run and through its signals, a child starts with those of its
//! parent and a new program with none, and signal frames and debuggers have
//! them where the CPU says.

#[cfg(target_arch = "x86_64")]
fn main() {
    x86_64::main();
}

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    cases::skip("registers of x86_64");
}

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use std::{
        arch::{
            asm,
            x86_64::{__cpuid_count, _xgetbv},
        },
        ffi::{c_int, c_ulong},
        sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
        thread,
    };

    use cases::{
        cpu,
        identity::{expect, must},
        raw::{self, call, Sys},
        skip, sys,
        trace::{
            expect_next, get_set, go_on, set_set, traced, Event, NT_PRFPREG, NT_X86_XSTATE,
            SI_KERNEL,
        },
    };

    const AVX: u64 = 1 << 2;
    const AVX512: u64 = 0b111 << 5;
    /// Registers that a program has to ask for: the tiles of AMX.
    const ASKED_FOR: u64 = 1 << 18;
    const SA_ONSTACK: c_int = 0x0800_0000;
    const SA_NODEFER: c_int = 0x4000_0000;

    /// What `xgetbv` says that programs may use.
    #[target_feature(enable = "xsave")]
    fn enabled() -> u64 {
        // SAFETY: the CPU has the instruction.
        unsafe { _xgetbv(0) }
    }

    fn has(features: u64) -> bool {
        // SAFETY: the CPU has `xgetbv` if the kernel lets programs use it.
        is_x86_feature_detected!("xsave") && unsafe { enabled() } & features == features
    }

    /// The size of the CPU's image of the registers, and where in it those of
    /// a bit of `XCR0` are.
    fn image_size() -> usize {
        __cpuid_count(0xd, 0).ebx as usize
    }

    fn place_of(bit: u32) -> usize {
        __cpuid_count(0xd, bit).ebx as usize
    }

    /// The size of the image in a signal frame.
    fn frame_image_size() -> usize {
        // SAFETY: without `xsave` there is no image to ask about.
        let there = unsafe { enabled() } & !ASKED_FOR;
        let end = |bit: u32| place_of(bit) + __cpuid_count(0xd, bit).eax as usize;
        let ends = (2..63).filter(|bit| there >> bit & 1 != 0).map(end);
        ends.max().expect("AVX")
    }

    #[repr(C, align(64))]
    #[derive(Clone, PartialEq)]
    struct Vectors {
        /// The first 32 bytes of 16 of them without AVX-512.
        wide: [[u8; 64]; 32],
        masks: [u64; 8],
    }

    impl Vectors {
        const ZERO: Vectors = Vectors {
            wide: [[0; 64]; 32],
            masks: [0; 8],
        };

        /// Registers that differ from those of any other `seed`.
        fn of(seed: usize) -> Vectors {
            let mut vectors = Vectors::ZERO;
            let (count, size) = if has(AVX512) { (32, 64) } else { (16, 32) };
            for (n, vector) in vectors.wide[..count].iter_mut().enumerate() {
                for (at, byte) in vector[..size].iter_mut().enumerate() {
                    *byte = (seed * 31 + n * 7 + at) as u8 | 1;
                }
            }
            if has(AVX512) {
                let masks = vectors.masks.iter_mut().enumerate();
                masks.for_each(|(n, mask)| *mask = (seed << 8 | n | 0x100) as u64);
            }
            vectors
        }

        /// What remains if only `FXSAVE` saves them.
        fn narrow(&self) -> Vectors {
            let mut narrow = Vectors::ZERO;
            for (to, from) in narrow.wide.iter_mut().zip(&self.wide[..16]) {
                to[..16].copy_from_slice(&from[..16]);
            }
            narrow
        }

        /// Puts them in the CPU, counts `spins` down and makes call `number`.
        /// Returns what that does and leaves what is in the CPU then.
        fn through(&mut self, spins: u64, number: u64, args: [u64; 3]) -> i64 {
            let result;
            // SAFETY: the calls of this test touch no memory that Rust knows
            // of, and the registers are declared as changed.
            unsafe {
                asm!(
                    "test r13, r13",
                    "jnz 2f",
                    ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                    "vmovdqu ymm\\i, [r12 + 64 * \\i]",
                    ".endr",
                    "jmp 3f",
                    "2:",
                    ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
                    "vmovdqu64 zmm\\i, [r12 + 64 * \\i]",
                    ".endr",
                    ".irp i,0,1,2,3,4,5,6,7",
                    "kmovq k\\i, [r12 + 2048 + 8 * \\i]",
                    ".endr",
                    "3:",
                    "dec r8",
                    "jns 3b",
                    "syscall",
                    "test r13, r13",
                    "jnz 4f",
                    ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                    "vmovdqu [r12 + 64 * \\i], ymm\\i",
                    ".endr",
                    "jmp 5f",
                    "4:",
                    ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
                    "vmovdqu64 [r12 + 64 * \\i], zmm\\i",
                    ".endr",
                    ".irp i,0,1,2,3,4,5,6,7",
                    "kmovq [r12 + 2048 + 8 * \\i], k\\i",
                    ".endr",
                    "5:",
                    "vzeroupper",
                    in("r12") self,
                    in("r13") u64::from(has(AVX512)),
                    inout("r8") spins => _,
                    inout("rax") number => result,
                    in("rdi") args[0],
                    in("rsi") args[1],
                    in("rdx") args[2],
                    clobber_abi("C"),
                );
            }
            result
        }

        /// Raises SIGUSR1, whose handler runs before anything else.
        fn through_signal(&mut self) {
            // SAFETY: only asks.
            let pid = unsafe { sys::getpid() } as u64;
            let tid = call(Sys::gettid, [0]).expect("gettid");
            let args = [pid, tid, sys::SIGUSR1 as u64];
            expect(
                self.through(0, Sys::tgkill.number() as u64, args),
                0,
                "tgkill",
            );
        }
    }

    /// Threads that all have their own, some giving way and some not.
    fn among_threads() {
        let rounds = if cases::emulated() { 50 } else { 1000 };
        thread::scope(|scope| {
            for seed in 1..=2 * cpu::usable().len() + 1 {
                scope.spawn(move || {
                    let mine = Vectors::of(seed);
                    let mut vectors = mine.clone();
                    let spins = [0, 20_000][seed % 2];
                    for round in 0..rounds {
                        vectors.through(spins, Sys::sched_yield.number() as u64, [0; 3]);
                        if vectors != mine {
                            cases::fail(format!("thread {seed} has others after {round} rounds"));
                        }
                    }
                });
            }
        });
    }

    /// The start of `struct ucontext`.
    #[repr(C)]
    struct Context {
        flags: u64,
        link: u64,
        stack: [u64; 3],
        registers: [u64; 23],
        fpstate: *mut u8,
    }

    /// What the handler of SIGUSR1 does to its frame.
    static CHANGE: AtomicUsize = AtomicUsize::new(0);
    const NOTHING: usize = 0;
    const ONE: usize = 1;
    const NO_MAGIC: usize = 2;
    const NO_AVX: usize = 3;
    const NO_REGISTERS: usize = 4;
    /// The CPU does not look at all of the header.
    const END_OF_HEADER: usize = 5;
    /// The CPU takes none of what these do.
    const FULL_HEADER: usize = 6;
    const FULL_MXCSR: usize = 7;

    static HANDLED: AtomicUsize = AtomicUsize::new(0);
    /// The upper half of the sixth register when the handler started.
    static FOUND: AtomicU64 = AtomicU64::new(0);

    extern "C" fn handle(_: c_int, _: *const sys::SigInfo, context: &mut Context) {
        let found: u64;
        // SAFETY: the registers are the handler's own.
        unsafe {
            asm!(
                "vextractf128 xmm0, ymm5, 1",
                "vmovq rax, xmm0",
                "vpcmpeqb xmm0, xmm0, xmm0",
                "vinsertf128 ymm0, ymm0, xmm0, 1",
                ".irp i,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                "vmovaps ymm\\i, ymm0",
                ".endr",
                out("rax") found,
                clobber_abi("C"),
            );
        }
        FOUND.store(found, Relaxed);
        check(context);
        HANDLED.fetch_add(1, Relaxed);
        let set = |at: usize, value: u64| {
            // SAFETY: this is in the image, whose size `check` looked at.
            unsafe { context.fpstate.add(at).cast::<u64>().write_unaligned(value) };
        };
        match CHANGE.load(Relaxed) {
            ONE => set(place_of(2) + 16 * 3, 0x1234_5678),
            NO_MAGIC => set(464, 0),
            NO_AVX => set(512, 0b11),
            NO_REGISTERS => context.fpstate = std::ptr::null_mut(),
            END_OF_HEADER => set(536, 1),
            FULL_HEADER => set(528, 1),
            FULL_MXCSR => set(24, u64::MAX),
            _ => {}
        }
    }

    /// The frame says that there is an image and how large it is, and fits in
    /// what the auxiliary vector promises.
    fn check(context: &Context) {
        extern "C" {
            fn getauxval(kind: c_ulong) -> c_ulong;
        }
        const AT_MINSIGSTKSZ: c_ulong = 51;
        let word = |at: usize| {
            // SAFETY: it is in the frame if the words before are right.
            unsafe { context.fpstate.add(at).cast::<u32>().read_unaligned() }
        };
        let size = frame_image_size();
        expect(context.flags & 1, 1, "UC_FP_XSTATE");
        expect(context.fpstate as usize % 64, 0, "where the image is");
        expect(word(464), 0x4650_5853, "the first magic word");
        expect(word(468) as usize, size + 4, "the extended size");
        expect(word(472) & 7, 7, "the registers there may be");
        expect(word(480) as usize, size, "the size");
        expect(word(size), 0x4650_5845, "the second magic word");
        expect(word(512) & 3, 3, "those that every program knows");
        let start = (&raw const *context as usize) - 8;
        let end = context.fpstate as usize + size + 4;
        // SAFETY: only looks a number up.
        let promised = unsafe { getauxval(AT_MINSIGSTKSZ) } as usize;
        expect(end - start <= promised, true, "the size of the frame");
    }

    const REFUSED: c_int = 7;

    /// The kernel says that it could not go back to what was interrupted.
    extern "C" fn refused(_: c_int, info: &sys::SigInfo, _: *const Context) {
        // SAFETY: ends the child.
        unsafe { sys::_exit(if info.code == SI_KERNEL { REFUSED } else { 1 }) };
    }

    fn through_signals() {
        sys::set_handler(sys::SIGUSR1, handle as *const () as usize, sys::SA_SIGINFO);
        let mine = Vectors::of(1);
        let after = |change: usize| {
            CHANGE.store(change, Relaxed);
            let mut vectors = mine.clone();
            vectors.through_signal();
            vectors
        };
        let same = |got: Vectors, want: &Vectors, what: &str| expect(got == *want, true, what);
        same(after(NOTHING), &mine, "after a handler that uses them");
        expect(FOUND.load(Relaxed), 0, "what the handler starts with");
        let mut changed = mine.clone();
        changed.wide[3][16..24].copy_from_slice(&0x1234_5678u64.to_le_bytes());
        same(after(ONE), &changed, "after a change of the frame");
        same(after(NO_MAGIC), &mine.narrow(), "from half a frame");
        same(after(NO_AVX), &mine.narrow(), "without the bits for AVX");
        same(after(NO_REGISTERS), &Vectors::ZERO, "from no image");
        same(after(END_OF_HEADER), &mine, "with a byte that nobody reads");
        expect(HANDLED.load(Relaxed), 6, "signals");
        // QEMU's CPU takes any MXCSR.
        let refused_here = if cases::emulated() {
            &[FULL_HEADER][..]
        } else {
            &[FULL_HEADER, FULL_MXCSR]
        };
        for &change in refused_here {
            let pid = sys::spawn(|| {
                let handler = refused as *const () as usize;
                sys::set_handler(sys::SIGSEGV, handler, sys::SA_SIGINFO);
                after(change);
                0
            });
            let what = format!("image {change}, which no CPU takes");
            expect(sys::exit_code(sys::wait(pid)), Some(REFUSED), &what);
        }
    }

    /// Signals that interrupt whatever a thread does.
    fn at_any_time() {
        CHANGE.store(NOTHING, Relaxed);
        let last = HANDLED.load(Relaxed) + 200;
        let is_over = || HANDLED.load(Relaxed) >= last;
        // SAFETY: only asks.
        let pid = unsafe { sys::getpid() } as u64;
        let tid = call(Sys::gettid, [0]).expect("gettid");
        thread::scope(|scope| {
            // A signal that comes before the handler of the last one returns
            // has it run again at once, so the thread may not get to do
            // anything until the signals end by themselves.
            scope.spawn(|| {
                while !is_over() {
                    must(call(Sys::tgkill, [pid, tid, sys::SIGUSR1 as u64]), "tgkill");
                    thread::yield_now();
                }
            });
            let mine = Vectors::of(2);
            let mut vectors = mine.clone();
            while !is_over() {
                vectors.through(5000, Sys::sched_yield.number() as u64, [0; 3]);
                expect(vectors == mine, true, "between signals");
            }
        });
    }

    const FORK: u64 = 57;
    const EXECVE: u64 = 59;

    /// The first program finds nothing in its registers but what it does with
    /// them itself, which is nothing with the upper halves.
    fn in_children() {
        let mine = Vectors::of(3);
        let mut vectors = mine.clone();
        let pid = vectors.through(0, FORK, [0; 3]);
        let is_same = vectors == mine;
        if pid == 0 {
            // SAFETY: ends the child.
            unsafe { sys::_exit(c_int::from(!is_same)) };
        }
        expect(is_same, true, "after a fork");
        expect(sys::wait(pid as i32), 0, "what the child has");

        let pid = sys::spawn(|| {
            let args = [c"avx_registers".as_ptr(), c"new".as_ptr(), std::ptr::null()];
            let none: [*const i8; 1] = [std::ptr::null()];
            let path = c"/proc/self/exe".as_ptr() as u64;
            let args = [path, args.as_ptr() as u64, none.as_ptr() as u64];
            mine.clone().through(0, EXECVE, args);
            1
        });
        expect(sys::wait(pid), 0, "what a new program has");
    }

    fn is_new() -> bool {
        let mut upper = [0u64; 2];
        // SAFETY: the registers may be read.
        unsafe {
            asm!(
                "vorps ymm0, ymm1, ymm2",
                ".irp i,3,4,5,6,7,8,9,10,11,12,13,14,15",
                "vorps ymm0, ymm0, ymm\\i",
                ".endr",
                "vextractf128 [r12], ymm0, 1",
                in("r12") &raw mut upper,
                clobber_abi("C"),
            );
        }
        upper == [0; 2]
    }

    /// What a debugger sees and changes.
    fn for_debuggers() {
        let pid = traced(0, || {
            let mut vectors = Vectors::of(4);
            vectors.through_signal();
            let mut want = Vectors::of(4);
            want.wide[5][16..24].copy_from_slice(&0x1234_5678u64.to_le_bytes());
            want.wide[6][..8].copy_from_slice(&0x1234_5678u64.to_le_bytes());
            c_int::from(vectors == want)
        });
        go_on(pid, 0);
        expect_next(pid, Event::Signal(sys::SIGUSR1), "a stop");
        let size = image_size();
        let mut image = vec![0u8; 1 << 16];
        expect(
            get_set(pid, NT_X86_XSTATE, &mut image),
            Ok(size),
            "NT_X86_XSTATE",
        );
        image.truncate(size);
        let mine = Vectors::of(4);
        let word =
            |image: &[u8], at: usize| u64::from_le_bytes(image[at..][..8].try_into().unwrap());
        expect(word(&image, 464) & 7, 7, "the registers there may be");
        expect(word(&image, 512) & AVX, AVX, "those that are in use");
        let upper = place_of(2);
        for (n, vector) in mine.wide[..16].iter().enumerate() {
            expect(&image[160 + 16 * n..][..16], &vector[..16], "a lower half");
            expect(
                &image[upper + 16 * n..][..16],
                &vector[16..32],
                "an upper half",
            );
        }
        let set = |image: &[u8]| set_set(pid, NT_X86_XSTATE, image);
        let mut unknown = image.clone();
        unknown[519] |= 0x40;
        expect(set(&unknown), Err(raw::EINVAL), "registers there are not");
        let mut control = image.clone();
        control[24..28].fill(0xff);
        expect(set(&control), Err(raw::EINVAL), "all of MXCSR");
        expect(set(&image[..size - 8]), Err(raw::EFAULT), "half an image");
        image[upper + 16 * 5..][..8].copy_from_slice(&0x1234_5678u64.to_le_bytes());
        must(set(&image), "setting NT_X86_XSTATE");
        // The set that is older than AVX leaves the rest alone.
        let mut old = [0u8; 512];
        expect(get_set(pid, NT_PRFPREG, &mut old), Ok(512), "NT_PRFPREG");
        expect(&old[160..416], &image[160..416], "the same registers");
        old[160 + 16 * 6..][..8].copy_from_slice(&0x1234_5678u64.to_le_bytes());
        must(set_set(pid, NT_PRFPREG, &old), "setting NT_PRFPREG");
        let mut again = vec![0u8; size];
        must(get_set(pid, NT_X86_XSTATE, &mut again), "NT_X86_XSTATE");
        expect(&again[upper..][..256], &image[upper..][..256], "the rest");
        // Without the bit they are as in a new program.
        let mut without = image.clone();
        without[512] &= !4;
        must(set(&without), "setting it without AVX");
        must(get_set(pid, NT_X86_XSTATE, &mut again), "NT_X86_XSTATE");
        expect(&again[upper..][..256], &[0; 256][..], "what is left out");
        image[160 + 16 * 6..][..8].copy_from_slice(&0x1234_5678u64.to_le_bytes());
        must(set(&image), "setting it again");
        go_on(pid, 0);
        expect_next(pid, Event::Exited(1), "what the tracee found");
    }

    /// Where the stack was in the last handlers, the newest first.
    static STACK: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
    /// How many more handlers interrupt each other.
    static MORE: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn again(_: c_int) {
        let here = 0u8;
        STACK[1].store(STACK[0].load(Relaxed), Relaxed);
        STACK[0].store(&raw const here as usize, Relaxed);
        let more = MORE.load(Relaxed);
        if more > 0 {
            MORE.store(more - 1, Relaxed);
            // SAFETY: only asks.
            let pid = unsafe { sys::getpid() } as u64;
            let _ = call(Sys::kill, [pid, sys::SIGUSR2 as u64]);
        }
    }

    /// Frames on an alternate stack end the process when there is no more
    /// room on it, and write nothing beside it.
    fn on_a_small_stack() {
        const ROOM: usize = 1 << 16;
        const FRAMES: usize = 3;
        extern "C" {
            fn mmap(
                at: usize,
                len: usize,
                prot: c_int,
                flags: c_int,
                fd: c_int,
                offset: i64,
            ) -> *mut u8;
        }
        // SAFETY: a new mapping, shared and anonymous, to read and write. Its
        // first word is for the size of the stack.
        let memory = unsafe { mmap(0, ROOM, 3, 0x21, -1, 0) };
        let nested = |size: usize, count: usize| {
            let stack = [(memory as usize + ROOM - size) as u64, 0, size as u64];
            must(
                call(Sys::sigaltstack, [stack.as_ptr() as u64, 0]),
                "sigaltstack",
            );
            MORE.store(count, Relaxed);
            again(0);
        };
        let pid = sys::spawn(|| {
            let handler = again as *const () as usize;
            sys::set_handler(sys::SIGUSR2, handler, SA_ONSTACK | SA_NODEFER);
            nested(ROOM / 2, 2);
            let frame = STACK[1].load(Relaxed) - STACK[0].load(Relaxed);
            // Once half a frame is left, a handler still has room itself. One
            // that had none would not count as running on this stack.
            let size = FRAMES * frame + frame / 2;
            // SAFETY: nobody else uses the memory meanwhile.
            unsafe { memory.cast::<usize>().write(size) };
            nested(size, FRAMES);
            nested(size, FRAMES + 1);
            0
        });
        let ended = sys::term_signal(sys::wait(pid));
        expect(ended, Some(sys::SIGSEGV), "a full stack");
        // SAFETY: the child is gone, and the memory is mapped.
        let (size, memory) = unsafe {
            (
                memory.cast::<usize>().read(),
                std::slice::from_raw_parts(memory, ROOM),
            )
        };
        expect(size > 0, true, "room for a few frames");
        let is_untouched = memory[8..ROOM - size].iter().all(|&byte| byte == 0);
        expect(is_untouched, true, "what is below the stack");
    }

    pub fn main() {
        if std::env::args().nth(1).as_deref() == Some("new") {
            std::process::exit(c_int::from(!is_new()));
        }
        on_a_small_stack();
        if !has(AVX) {
            skip("a CPU without AVX");
        }
        in_children();
        for_debuggers();
        through_signals();
        at_any_time();
        among_threads();
    }
}
