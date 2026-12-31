//! Reading the files of the next kernel, and getting it ready: what the
//! loader does for the first one.

use alloc::{sync::Arc, vec::Vec};
use core::{fmt::Display, iter, ops::Range, ptr, slice};

use abi::{Errno, OpenFlags};
use epitaph_boot::{
    elf::{self, KernelImage, NOTE_HANDOVER, NOTE_SETTINGS},
    map::{self, Layout},
    tables::{self, Access, Frames, Native, Tables},
    BootInfo, BootRange, EfiMemoryDescriptor, BOOT_INFO_VERSION, MEMORY_TYPE_BOOT_DATA,
    MEMORY_TYPE_FRAME_NOTES, MEMORY_TYPE_HANDOVER, MEMORY_TYPE_INITRD,
    MEMORY_TYPE_INTERRUPT_TABLES, MEMORY_TYPE_KERNEL_IMAGE, MEMORY_TYPE_PAGE_TABLES, PHYS_OFFSET,
    RAM_END, SEED_MAX,
};
use handover::note::takes_watchdog;
use kexec::Taken;
use vfs::{FileType, OpenFile, Running};

use super::{
    memory::{Memory, Supply, TableBuilder, TableFrames, STEP},
    programs::{Holding, Programs, Room},
    steps,
};
use crate::{
    arch::{
        kexec::{self as leave, Entry},
        CurrentArch, Paging,
    },
    block::zram,
    fatal, log,
    mm::{self, frame, PhysAddr},
    native, percpu, process, random,
    sched::reschedule_if_needed,
    trial::{self, hardware},
    vdso,
};

const PAGE: u64 = mm::PAGE_SIZE as u64;
const TABLES: &str = "its page tables";
/// Linux takes no larger file.
const MOST_BYTES: u64 = 4 << 30;

/// A file that nobody writes meanwhile.
struct Source {
    file: Arc<OpenFile>,
    _running: Running,
    size: u64,
}

impl Source {
    fn open(fd: i32) -> Result<Self, Errno> {
        let file = process::file(fd)?;
        if file.is_path_only() || file.flags() & OpenFlags::O_ACCMODE == OpenFlags::O_WRONLY {
            return Err(Errno::EBADF);
        }
        let path = file.path().ok_or(Errno::EINVAL)?;
        if path.metadata().file_type != FileType::Regular {
            return Err(Errno::EINVAL);
        }
        let running = path.run()?;
        let size = path.metadata().size;
        match size {
            0 => Err(Errno::EINVAL),
            1..=MOST_BYTES => Ok(Source {
                file,
                _running: running,
                size,
            }),
            _ => Err(Errno::EFBIG),
        }
    }

    /// Fills `bytes` from `offset` on.
    fn read(&self, mut offset: u64, mut bytes: &mut [u8]) -> Result<(), Errno> {
        while !bytes.is_empty() {
            let at = i64::try_from(offset).map_err(|_| Errno::EFBIG)?;
            let read = self.file.pread(bytes, at)?;
            if read == 0 {
                return Err(Errno::EIO);
            }
            offset += read as u64;
            bytes = &mut bytes[read..];
        }
        Ok(())
    }
}

/// Says in the log what there is no memory for.
fn no_room(what: impl Display) -> Errno {
    log!(
        Error,
        "Epitaph cannot load the next kernel: no memory for {what}"
    );
    Errno::ENOMEM
}

/// Reads the kernel's file as far as its segments go. The debug information
/// behind them is many times their size. Of what is no kernel it reads a page,
/// in which `parse` finds what is wrong.
pub fn read_kernel(fd: i32) -> Result<Vec<u8>, Errno> {
    let source = Source::open(fd)?;
    let mut file = zeros(source.size.min(PAGE))?;
    source.read(0, &mut file)?;
    let end = elf::segments_end(&file).unwrap_or(0) as u64;
    let read = file.len();
    let rest = end.min(source.size).saturating_sub(read as u64) as usize;
    file.try_reserve_exact(rest)
        .map_err(|_| no_room("its file"))?;
    let end = read + rest;
    while file.len() < end {
        let at = file.len();
        file.resize(end.min(at + STEP as usize), 0);
        source.read(at as u64, &mut file[at..])?;
        reschedule_if_needed();
    }
    Ok(file)
}

fn zeros(len: u64) -> Result<Vec<u8>, Errno> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len as usize)
        .map_err(|_| no_room("its file"))?;
    bytes.resize(len as usize, 0);
    Ok(bytes)
}

/// What Linux answers to a file that is no kernel, or not one for this CPU.
const NO_KERNEL: Errno = Errno::ENOEXEC;

pub fn parse(file: &[u8]) -> Result<KernelImage<'_>, Errno> {
    kexec::kernel(file).map_err(|why| {
        log!(Error, "Epitaph cannot load the next kernel: {why}");
        NO_KERNEL
    })
}

/// Fails if programs cannot go on under the next kernel, which may start
/// without them all the same.
pub fn check_programs(kernel: &KernelImage<'_>) -> Result<(), Errno> {
    kexec::takes_programs(kernel, &vdso::versions(), native::REVISION).map_err(|why| {
        log!(
            Error,
            "Epitaph cannot keep programs under the next kernel: {why}"
        );
        Errno::EOPNOTSUPP
    })?;
    let note = kernel.note(NOTE_HANDOVER).unwrap_or_default();
    let in_the_way = zram::record::in_the_way(note)?;
    for line in in_the_way.lines() {
        log!(
            Error,
            "Epitaph cannot keep programs under the next kernel: {line}"
        );
    }
    match in_the_way.is_empty() {
        true => Ok(()),
        false => Err(Errno::EOPNOTSUPP),
    }
}

/// Where the memory for the next kernel comes from. Without a place for the
/// notes of that one it is anywhere, and [`check_layout`] has the last word.
pub fn supply() -> Supply {
    let free = kexec::without_kernels(mm::firmware_map(mm::boot_info()));
    let mut kept: Vec<Taken> = interrupt_tables().collect();
    kept.push(boot_data(frame::notes()));
    Supply::new(kexec::room_for_notes(&free, kept).unwrap_or(0..0))
}

fn interrupt_tables() -> impl Iterator<Item = Taken> {
    leave::interrupt_tables().map(|(start, bytes)| Taken {
        memory_type: MEMORY_TYPE_INTERRUPT_TABLES,
        start: start.as_u64(),
        pages: bytes / PAGE,
    })
}

/// Whole pages at the addresses in `range` that hold boot information.
fn boot_data(range: Range<u64>) -> Taken {
    pages_of(MEMORY_TYPE_BOOT_DATA, range)
}

fn pages_of(memory_type: u32, range: Range<u64>) -> Taken {
    Taken {
        memory_type,
        start: range.start,
        pages: (range.end - range.start) / PAGE,
    }
}

/// The next kernel's initramfs, and its length.
pub struct Initramfs(Memory, u64);

pub fn read_initramfs(fd: i32, supply: &mut Supply) -> Result<Initramfs, Errno> {
    let source = Source::open(fd)?;
    let mut memory = Memory::new(MEMORY_TYPE_INITRD, source.size, supply)
        .ok_or_else(|| no_room("its initramfs"))?;
    let mut offset = 0;
    memory.fill(0..source.size, |bytes| {
        source.read(offset, bytes)?;
        offset += bytes.len() as u64;
        Ok(())
    })?;
    Ok(Initramfs(memory, source.size))
}

/// What a kernel takes for itself and its devices before it goes on with
/// programs, in bytes: with 4 CPUs and a dozen devices it was 14 MiB.
const OWN_MEMORY: u64 = 32 << 20;
/// The same for each CPU.
const FOR_CPU: u64 = 1 << 20;

/// What the file of a kernel says of what it takes, each as in its note.
pub struct Takes {
    pub settings: Vec<u8>,
    /// Of the record of programs.
    pub sections: Vec<u8>,
}

/// A kernel in memory, ready to run.
pub struct Next {
    entry: Entry,
    /// The page that leads to the programs that go on under it, if any do.
    handover: Option<Memory>,
    room: Room,
    takes: Takes,
    watchdog: hardware::Next,
    /// What it consists of.
    _image: Memory,
    _initramfs: Option<Memory>,
    data: Data,
    _tables: TableFrames,
}

impl Next {
    pub fn new(
        kernel: &KernelImage<'_>,
        initramfs: Option<Initramfs>,
        command_line: &[u8],
        keeps_programs: bool,
        supply: &mut Supply,
    ) -> Result<Self, Errno> {
        let now = mm::boot_info();
        let free = kexec::without_kernels(mm::firmware_map(now));
        let (image, virt_base) = copy_image(kernel, supply)?;
        let mut tables = TableFrames::new();
        let entry_page = leave::entry_page().ok_or(Errno::ENOMEM)?;
        let mut frames = TableBuilder {
            tables: &mut tables,
            supply,
        };
        let roots = build_tables(kernel, &image, virt_base, &free, &mut frames, entry_page)?;

        let (initramfs, initrd_len) = match initramfs {
            Some(Initramfs(memory, len)) => (Some(memory), len),
            None => (None, 0),
        };
        let mut taken: Vec<Taken> = image.taken().collect();
        taken.extend(initramfs.iter().flat_map(Memory::taken));
        taken.extend(tables.taken(MEMORY_TYPE_PAGE_TABLES));
        taken.extend(interrupt_tables());
        let handover = match keeps_programs {
            true => Some(
                Memory::new(MEMORY_TYPE_HANDOVER, PAGE, supply)
                    .ok_or_else(|| no_room("what leads to the programs"))?,
            ),
            false => None,
        };
        taken.extend(handover.iter().flat_map(Memory::taken));
        // With programs in memory it cannot look for a place for its notes, and
        // takes this kernel's.
        let place = match keeps_programs {
            true => {
                taken.push(pages_of(MEMORY_TYPE_FRAME_NOTES, frame::notes()));
                frame::room()
            }
            false => frame::notes(),
        };

        let initrd_ranges: Vec<BootRange> = initramfs
            .iter()
            .flat_map(|memory| memory.runs(0..initrd_len))
            .collect();
        let mut seed = [0; SEED_MAX];
        random::fill(&mut seed);
        let command_line = kexec::command_line(command_line);
        let smbios = handed_over(now.smbios_phys, now.smbios_len);
        let efi_attributes = handed_over(now.efi_attributes_phys, now.efi_attributes_len);

        // Each page that is taken splits a range in up to three.
        let most_ranges = free.len() + 2 * (taken.len() + 1);
        let len = size_of::<BootInfo>()
            + size_of_val(&initrd_ranges[..])
            + size_of_val(&free[..])
            + most_ranges * size_of::<EfiMemoryDescriptor>()
            + SEED_MAX
            + command_line.len()
            + smbios.len()
            + efi_attributes.len();
        let mut data = Data::new(len as u64, place.clone())?;
        data.used = size_of::<BootInfo>() as u64;
        // All of the room stays that, for the kernel after the next.
        taken.push(match keeps_programs {
            true => boot_data(place),
            false => boot_data(data.place.clone()),
        });
        let map = kexec::with_kernel(&free, taken).map_err(|why| {
            log!(Error, "Epitaph cannot load the next kernel: {why}");
            Errno::ENOMEM
        })?;
        check_layout(&map, keeps_programs)?;
        let usable = map::usable(map::in_reach(map.iter().copied()));
        let cpus = percpu::all().count() as u64;
        let room = Room {
            frames: usable
                .map(|frames| frames.start as u64..frames.end as u64)
                .collect(),
            // It has the files of its initramfs once more.
            own: (OWN_MEMORY + cpus * FOR_CPU + initrd_len).div_ceil(PAGE),
        };

        // SAFETY: none of these types has padding.
        let boot_info = unsafe {
            BootInfo {
                version: BOOT_INFO_VERSION,
                memory_map_desc_version: now.memory_map_desc_version,
                memory_map_phys: data.add(&map),
                memory_map_len: size_of_val(&map[..]) as u64,
                memory_map_desc_size: size_of::<EfiMemoryDescriptor>() as u64,
                firmware_map_phys: data.add(&free),
                firmware_map_len: size_of_val(&free[..]) as u64,
                phys_offset: PHYS_OFFSET,
                kernel_phys_base: image.pieces()[0].phys,
                kernel_virt_base: virt_base,
                kernel_size: image.len(),
                rsdp_addr: now.rsdp_addr,
                initrd_ranges_phys: data.add(&initrd_ranges),
                initrd_ranges_count: initrd_ranges.len() as u64,
                seed_phys: data.add(&seed),
                seed_len: SEED_MAX as u64,
                cmdline_phys: data.add(&command_line),
                cmdline_len: command_line.len() as u64,
                smbios_phys: data.add_table(smbios),
                smbios_len: now.smbios_len,
                framebuffer: now.framebuffer,
                efi_system_table: now.efi_system_table,
                efi_supported: now.efi_supported,
                efi_attributes_phys: data.add_table(efi_attributes),
                efi_attributes_len: now.efi_attributes_len,
            }
        };
        ::random::wipe(&mut seed);
        data.used = 0;
        // SAFETY: as above.
        let boot_info = unsafe { data.add(&[boot_info]) };

        let entry = Entry::new(kernel.entry(), PHYS_OFFSET + boot_info, roots, entry_page)
            .ok_or_else(|| no_room(TABLES))?;
        Ok(Self {
            entry,
            handover,
            room,
            takes: Takes {
                settings: kernel.note(NOTE_SETTINGS).unwrap_or_default().to_vec(),
                sections: kernel.note(NOTE_HANDOVER).unwrap_or_default().to_vec(),
            },
            watchdog: hardware::Next {
                knows: kernel.note(NOTE_HANDOVER).is_some_and(takes_watchdog),
                asks: trial::is_limited(&command_line),
            },
            _image: image,
            _initramfs: initramfs,
            data,
            _tables: tables,
        })
    }

    /// Has the programs go on under it, if it was loaded for that. `find` gets
    /// what its file says of what it takes. What this returns has to stay until [`Next::enter`].
    pub fn leave_programs(
        &mut self,
        find: impl FnOnce(&Takes) -> Result<Holding, Errno>,
    ) -> Result<Option<Programs>, Errno> {
        let Some(page) = &mut self.handover else {
            return Ok(None);
        };
        Programs::leave(find(&self.takes)?, page, &self.room).map(Some)
    }

    pub fn watchdog(&self) -> hardware::Next {
        self.watchdog
    }

    /// Tells it how long the way to it took so far, if programs go on under it.
    pub fn leave_steps(&mut self) {
        if let Some(page) = &mut self.handover {
            steps::leave(page.page(0));
        }
    }

    /// Starts it.
    ///
    /// # Safety
    ///
    /// Interrupts are masked, no other CPU runs, and no device writes to
    /// memory.
    pub unsafe fn enter(&self) -> ! {
        // SAFETY: the caller says so, and the rest is as `new` left it. What
        // runs after the notes on frames are gone is `Data::put`, with
        // `random::wipe`, and `Entry::enter`, which on aarch64 calls
        // `smp::sctlr`, `smp::clean` and `smp::clean_start_code`. None of them
        // allocates, frees or maps memory or looks a frame up, and none may.
        unsafe {
            self.data.put();
            self.entry.enter()
        }
    }
}

/// The boot information and what it points at, one after the other, which the
/// next kernel reads as one piece. A piece of free memory of that size may not
/// be there, so it goes where this kernel has its notes on frames, once it
/// needs them no more. If programs go on, the next kernel wants that place for
/// its own notes, and the boot information goes behind it.
struct Data {
    /// Holds it until then.
    memory: Memory,
    /// The pages where it goes, by physical address.
    place: Range<u64>,
    used: u64,
}

impl Data {
    /// Room for `len` bytes, that go to the start of `room` in the end.
    fn new(len: u64, room: Range<u64>) -> Result<Self, Errno> {
        let place = room.start..room.start + len.next_multiple_of(PAGE);
        let kib = len.div_ceil(1024);
        if place.end > room.end {
            let most = (room.end - room.start) / 1024;
            log!(
                Error,
                "Epitaph cannot load the next kernel: its boot information has {kib} KiB, \
                 with room for {most} KiB"
            );
            return Err(Errno::ENOMEM);
        }
        // It holds nothing when the next kernel starts.
        let mut anywhere = Supply::new(0..0);
        let memory = Memory::new(MEMORY_TYPE_BOOT_DATA, len, &mut anywhere)
            .ok_or_else(|| no_room(format_args!("its boot information, {kib} KiB")))?;
        Ok(Self {
            memory,
            place,
            used: 0,
        })
    }

    /// Puts it in its place, which may be over this kernel's notes on frames,
    /// and leaves nothing of the seed elsewhere. The next kernel reads it with its caches
    /// on, so it may still be in them.
    ///
    /// # Safety
    ///
    /// Nothing else runs, and the caller never needs a note on a frame again.
    unsafe fn put(&self) {
        if self.place.start == frame::notes().start {
            fatal::give_up_notes();
        }
        let mut to = PhysAddr::new(self.place.start).to_virt().as_ptr::<u8>();
        for piece in self.memory.pieces() {
            let from = PhysAddr::new(piece.phys).to_virt().as_ptr::<u8>();
            let len = piece.len as usize;
            // SAFETY: the pieces are this value's own and as long as the
            // place, where the caller lets go of what was there.
            unsafe {
                ptr::copy_nonoverlapping(from, to, len);
                ::random::wipe(slice::from_raw_parts_mut(from, len));
                to = to.add(len);
            }
        }
    }

    /// Adds `values` and returns the physical address that the first will
    /// have.
    ///
    /// # Safety
    ///
    /// `T` has no padding.
    unsafe fn add<T: Copy>(&mut self, values: &[T]) -> u64 {
        let at = self.used.next_multiple_of(align_of::<T>() as u64);
        // SAFETY: every byte of the values has one.
        let bytes =
            unsafe { slice::from_raw_parts(values.as_ptr().cast::<u8>(), size_of_val(values)) };
        self.memory.write(at, bytes);
        self.used = at + bytes.len() as u64;
        self.place.start + at
    }

    /// Adds one of the firmware's tables, and returns zero if there is none.
    fn add_table(&mut self, table: &[u8]) -> u64 {
        match table {
            [] => 0,
            // SAFETY: bytes have no padding.
            _ => unsafe { self.add(table) },
        }
    }
}

impl Drop for Data {
    /// Leaves nothing of the seed.
    fn drop(&mut self) {
        let _ = self.memory.fill(0..self.memory.len(), |bytes| {
            ::random::wipe(bytes);
            Ok(())
        });
    }
}

/// The copy of a table of the firmware's that this kernel got.
fn handed_over(phys: u64, len: u64) -> &'static [u8] {
    match phys {
        0 => &[],
        // SAFETY: who started this kernel left that many bytes there, in frames
        // that the allocator never gets.
        _ => unsafe { slice::from_raw_parts(PhysAddr::new(phys).to_virt().as_ptr(), len as usize) },
    }
}

/// Copies the kernel into memory as it is laid out at its link address, which
/// is returned with it.
fn copy_image(kernel: &KernelImage<'_>, supply: &mut Supply) -> Result<(Memory, u64), Errno> {
    let span = kernel.span().map_err(|_| NO_KERNEL)?;
    let len = span.end - span.start;
    let mut image =
        Memory::new(MEMORY_TYPE_KERNEL_IMAGE, len, supply).ok_or_else(|| no_room("its image"))?;
    image.fill(0..len, |bytes| {
        bytes.fill(0);
        Ok(())
    })?;
    for segment in kernel.segments() {
        let segment = segment.map_err(|_| NO_KERNEL)?;
        image.write(segment.virtual_address() - span.start, segment.file_data());
    }
    image.fill(0..len, |bytes| {
        CurrentArch::sync_code(bytes);
        Ok(())
    })?;
    Ok((image, span.start))
}

/// The next kernel's tables, by the physical addresses of their roots.
#[derive(Clone, Copy)]
pub struct Roots {
    pub kernel: u64,
    /// The one that maps the page of code that enters the kernel at its
    /// physical address. It may be the same.
    pub identity: u64,
}

fn build_tables(
    kernel: &KernelImage<'_>,
    image: &Memory,
    virt_base: u64,
    memory_map: &[EfiMemoryDescriptor],
    frames: &mut TableBuilder<'_>,
    entry_page: u64,
) -> Result<Roots, Errno> {
    let gib_blocks = leave::has_gib_blocks();
    let mut root = || frames.allocate().ok_or_else(|| no_room(TABLES));
    let kernel_root = root()?;
    let identity_root = match leave::SPLIT_ROOTS {
        true => root()?,
        false => kernel_root,
    };
    let tables = Tables::new(kernel_root, gib_blocks);
    let ranges = memory_map.iter().copied();
    tables
        .map_ram::<Native>(frames, ranges, RAM_END, PHYS_OFFSET, Access::DATA)
        .map_err(errno)?;
    for segment in kernel.segments() {
        let segment = segment.map_err(|_| NO_KERNEL)?;
        let pages = segment.pages().map_err(|_| NO_KERNEL)?;
        let access = Access {
            writable: segment.is_writable(),
            executable: segment.is_executable(),
        };
        let mut at = pages.start;
        for run in image.runs(pages.start - virt_base..pages.end - virt_base) {
            tables
                .map_range::<Native>(frames, at, run.phys, run.len, access)
                .map_err(errno)?;
            at += run.len;
        }
    }
    Tables::new(identity_root, gib_blocks)
        .map_range::<Native>(frames, entry_page, entry_page, PAGE, Access::STUB)
        .map_err(errno)?;
    Ok(Roots {
        kernel: kernel_root,
        identity: identity_root,
    })
}

fn errno(err: tables::Error) -> Errno {
    match err {
        tables::Error::OutOfMemory => no_room(TABLES),
        // Two segments share a page.
        tables::Error::AlreadyMapped | tables::Error::Unaligned => NO_KERNEL,
    }
}

/// Makes sure that the next kernel finds room for what it needs before it can
/// allocate memory, as it could not say what is wrong.
fn check_layout(map: &[EfiMemoryDescriptor], keeps_programs: bool) -> Result<(), Errno> {
    let map = map.iter().copied();
    let layout = match keeps_programs {
        // Nobody has the low pages, whichever the programs have.
        true => Layout::after(map, iter::once(0..usize::MAX)),
        false => Layout::of(map),
    };
    let why = match layout {
        Ok(layout) if layout.low.is_some() || frame::low_pages().is_none() => return Ok(()),
        Ok(_) => "it finds no free pages below 1 MiB",
        Err(map::Error::NoRoomForNotes | map::Error::NoPlace) => {
            "no free range is long enough for its notes on frames"
        }
        Err(map::Error::NoRam) => "it finds no memory",
    };
    log!(Error, "Epitaph cannot load the next kernel: {why}");
    Err(Errno::ENOMEM)
}
