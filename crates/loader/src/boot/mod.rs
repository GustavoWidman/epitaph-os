mod firmware;
mod initrd;
mod options;
mod screen;
mod seed;
mod smbios;

use core::convert::Infallible;
use core::slice;

use epitaph_boot::{
    elf::{self, KernelImage, LoadSegment, Machine},
    pe::{self, Place},
    source::{self, Source},
    tables::{self, Access, Native, Tables},
    BootInfo, BootRange, EfiMemoryDescriptor, BOOT_INFO_VERSION, COMMAND_LINE_MAX,
    MEMORY_TYPE_BOOT_DATA, MEMORY_TYPE_INITRD, MEMORY_TYPE_KERNEL_IMAGE, PAGE_SIZE, PHYS_OFFSET,
    RAM_END, SEED_MAX,
};
use uefi::boot::{self, MemoryType};
use uefi::mem::memory_map::{MemoryMap as _, MemoryMapMut as _};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::file::{File, FileAttribute, FileInfo, FileMode, RegularFile};
use uefi::table::cfg::{ACPI2_GUID, ACPI_GUID};
use uefi::{cstr16, println, CStr16, Guid, Status};

use crate::{
    arch,
    paging::{allocate_table, FirmwareFrames, IN_REACH},
};

/// The longest path of a file that an option names, with its end.
const PATH_MAX: usize = 256;

pub(crate) fn boot() -> Result<Infallible, Status> {
    let gib_blocks = arch::prepare()?;
    // `BootInfo`, with the place of the initramfs, the random seed and the
    // command line after it.
    let boot_info_page = allocate(MemoryType(MEMORY_TYPE_BOOT_DATA), 1)?;
    let initrd_ranges_phys = boot_info_page + size_of::<BootInfo>() as u64;
    let seed_phys = initrd_ranges_phys + size_of::<BootRange>() as u64;
    // SAFETY: that part of the page is this array's alone.
    let seed_len = seed::gather(unsafe { &mut *(seed_phys as *mut [u8; SEED_MAX]) });
    let cmdline_phys = seed_phys + SEED_MAX as u64;
    const {
        let used = size_of::<BootInfo>() + size_of::<BootRange>() + SEED_MAX + COMMAND_LINE_MAX;
        assert!(used <= PAGE_SIZE as usize);
    }
    // SAFETY: that part of the page is this slice's alone.
    let cmdline = unsafe { slice::from_raw_parts_mut(cmdline_phys as *mut u8, COMMAND_LINE_MAX) };
    let cmdline_len = read_command_line(cmdline)?;
    let options = &cmdline[..cmdline_len];

    let own = own_kernel();
    let source = source::kernel(options, own.is_some());
    let mut path = [0; PATH_MAX];
    let (file, kernel_name) = match (source, own) {
        (Source::Named(name), _) => {
            let path = options::path(name, &mut path)?;
            (read_kernel(path)?, path)
        }
        (Source::Given, Some(kernel)) => (kernel, cstr16!("The kernel in the loader's file")),
        _ => (read_kernel(arch::KERNEL_PATH)?, arch::KERNEL_PATH),
    };
    let image = KernelImage::parse(file).map_err(|_| Status::LOAD_ERROR)?;
    if image.machine() != Machine::THIS {
        return Err(Status::LOAD_ERROR);
    }
    check_version(&image, kernel_name)?;
    let kernel = load_kernel(&image)?;
    let mut path = [0; PATH_MAX];
    let memory_type = MemoryType(MEMORY_TYPE_INITRD);
    let given = initrd::find();
    let initrd = match (source::initramfs(options, source, given.is_some()), given) {
        (Source::Named(name), _) => {
            let path = options::path(name, &mut path)?;
            read_file(path, memory_type)?.ok_or(Status::NOT_FOUND)?
        }
        (Source::Given, Some(owner)) => initrd::load(owner)?,
        (Source::Default, _) => read_file(arch::INITRAMFS_PATH, memory_type)?.unwrap_or(&[]),
        _ => &[],
    };
    // SAFETY: that part of the page is this structure's alone.
    unsafe {
        (initrd_ranges_phys as *mut BootRange).write(BootRange {
            phys: initrd.as_ptr() as u64,
            len: initrd.len() as u64,
        });
    }
    let rsdp_addr = find_rsdp();
    let smbios = smbios::copy()?;
    let framebuffer = screen::find();
    let firmware = firmware::find()?;

    let mut memory_map = boot::memory_map(MemoryType::LOADER_DATA).map_err(|err| err.status())?;
    memory_map.sort();
    let ranges = memory_map.entries().map(|range| EfiMemoryDescriptor {
        memory_type: range.ty.0,
        physical_start: range.phys_start,
        page_count: range.page_count,
        ..Default::default()
    });
    let tables = Tables::new(allocate_table()?, gib_blocks);
    tables
        .map_ram::<Native>(
            &mut FirmwareFrames,
            ranges.clone(),
            RAM_END,
            PHYS_OFFSET,
            Access::DATA,
        )
        .map_err(status)?;
    for segment in image.segments() {
        let segment = segment.map_err(|_| Status::LOAD_ERROR)?;
        kernel.map_segment(&tables, &segment)?;
    }
    let identity = Tables::new(arch::identity_root(tables.root)?, gib_blocks);
    identity
        .map_ram::<Native>(&mut FirmwareFrames, ranges, u64::MAX, 0, Access::STUB)
        .map_err(status)?;
    // The last map comes to memory that the firmware picks, so the kernel gets
    // a copy. It may have grown by what was allocated since.
    let room = memory_map.meta().map_size + 2 * PAGE_SIZE as usize;
    let copy = allocate_bytes(MemoryType(MEMORY_TYPE_BOOT_DATA), room)?;
    drop(memory_map);

    let memory_map = unsafe { boot::exit_boot_services(MemoryType(MEMORY_TYPE_BOOT_DATA)) };
    let meta = memory_map.meta();
    // One that does not fit has more ranges than any firmware adds here.
    let map_len = meta.map_size.min(room);
    copy[..map_len].copy_from_slice(&memory_map.buffer()[..map_len]);
    let boot_info = boot_info_page as *mut BootInfo;
    unsafe {
        boot_info.write(BootInfo {
            version: BOOT_INFO_VERSION,
            memory_map_desc_version: meta.desc_version,
            memory_map_phys: copy.as_ptr() as u64,
            memory_map_len: map_len as u64,
            memory_map_desc_size: meta.desc_size as u64,
            firmware_map_phys: copy.as_ptr() as u64,
            firmware_map_len: map_len as u64,
            phys_offset: PHYS_OFFSET,
            kernel_phys_base: kernel.phys_base,
            kernel_virt_base: kernel.virt_base,
            kernel_size: kernel.size,
            rsdp_addr,
            initrd_ranges_phys,
            initrd_ranges_count: u64::from(!initrd.is_empty()),
            cmdline_phys,
            cmdline_len: cmdline_len as u64,
            seed_phys,
            seed_len: seed_len as u64,
            smbios_phys: match smbios {
                [] => 0,
                bytes => bytes.as_ptr() as u64,
            },
            smbios_len: smbios.len() as u64,
            framebuffer,
            efi_system_table: firmware.system_table,
            efi_supported: firmware.supported.into(),
            efi_attributes_phys: match firmware.attributes {
                [] => 0,
                attributes => attributes.as_ptr() as u64,
            },
            efi_attributes_len: firmware.attributes.len() as u64,
        });
        firmware.tell_addresses(&memory_map);
    }
    core::mem::forget(memory_map);

    arch::enter_kernel(
        image.entry(),
        PHYS_OFFSET + boot_info_page,
        tables.root,
        identity.root,
    )
}

/// Copies the `options` of the boot entry to `buffer` and returns their
/// length: 0 if there are none. Fails if they do not fit.
fn read_command_line(buffer: &mut [u8]) -> Result<usize, Status> {
    let Ok(image) = boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle()) else {
        return Ok(0);
    };
    let Ok(options) = image.load_options_as_cstr16() else {
        return Ok(0);
    };
    let room = buffer.len();
    epitaph_boot::command_line(options.to_u16_slice(), buffer).ok_or_else(|| {
        println!("the options of the boot entry are longer than {room} characters");
        Status::BAD_BUFFER_SIZE
    })
}

/// The kernel in a section of the loader's own file, which the firmware has in
/// memory as a whole.
fn own_kernel() -> Option<&'static [u8]> {
    let image = boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle()).ok()?;
    let (base, size) = image.info();
    // SAFETY: the firmware put the image there, and nothing writes to the
    // section that this is for.
    let program = unsafe { slice::from_raw_parts(base.cast::<u8>(), size as usize) };
    pe::section(program, pe::KERNEL, Place::Memory)
}

/// Opens a file of the boot volume and tells its length, or `None` when the
/// file does not exist.
fn open_file(path: &CStr16) -> Result<Option<(RegularFile, usize)>, Status> {
    let mut fs = boot::get_image_file_system(boot::image_handle()).map_err(|err| err.status())?;
    let mut root = fs.open_volume().map_err(|err| err.status())?;
    let handle = match root.open(path, FileMode::Read, FileAttribute::empty()) {
        Ok(handle) => handle,
        Err(err) if err.status() == Status::NOT_FOUND => return Ok(None),
        Err(err) => return Err(err.status()),
    };
    let mut file = handle.into_regular_file().ok_or(Status::UNSUPPORTED)?;

    let mut info_buf = [0_u8; 512];
    let info = file
        .get_info::<FileInfo>(&mut info_buf)
        .map_err(|err| err.status())?;
    let len = usize::try_from(info.file_size()).map_err(|_| Status::LOAD_ERROR)?;
    Ok(Some((file, len)))
}

/// Reads a file of the boot volume into pages of `memory_type`, or `None`
/// when the file does not exist.
fn read_file(path: &CStr16, memory_type: MemoryType) -> Result<Option<&'static [u8]>, Status> {
    let Some((mut file, len)) = open_file(path)? else {
        return Ok(None);
    };
    if len == 0 {
        return Ok(Some(&[]));
    }
    let bytes = allocate_bytes(memory_type, len)?;
    read_exact(&mut file, bytes)?;
    Ok(Some(bytes))
}

/// Reads the kernel's file as far as its segments go. The debug information
/// behind them is many times their size, more than a small machine has in
/// one piece.
fn read_kernel(path: &CStr16) -> Result<&'static [u8], Status> {
    let (mut file, len) = open_file(path)?.ok_or(Status::NOT_FOUND)?;
    let mut head = [0; PAGE_SIZE as usize];
    let head = &mut head[..len.min(PAGE_SIZE as usize)];
    read_exact(&mut file, head)?;
    let end = elf::segments_end(head).unwrap_or(len);
    let bytes = allocate_bytes(MemoryType::LOADER_DATA, end.clamp(head.len(), len))?;
    let (start, rest) = bytes.split_at_mut(head.len());
    start.copy_from_slice(head);
    read_exact(&mut file, rest)?;
    Ok(bytes)
}

/// The kernel image copied into one physically contiguous allocation, laid
/// out exactly as its link addresses are.
struct LoadedKernel {
    phys_base: u64,
    virt_base: u64,
    size: u64,
}

/// Refuses a kernel of another build that takes other boot information than
/// there is. It would stop before it can say why on a screen.
fn check_version(image: &KernelImage<'_>, name: &CStr16) -> Result<(), Status> {
    match image.boot_version() {
        Some(BOOT_INFO_VERSION) => return Ok(()),
        Some(version) => println!(
            "{name} takes boot information of version {version}, but this loader has version \
             {BOOT_INFO_VERSION}"
        ),
        None => println!("{name} does not say which boot information it takes"),
    }
    println!("Install a loader and a kernel of the same build");
    Err(Status::INCOMPATIBLE_VERSION)
}

fn load_kernel(image: &KernelImage<'_>) -> Result<LoadedKernel, Status> {
    let span = image.span().map_err(|_| Status::LOAD_ERROR)?;
    let size = span.end - span.start;
    let phys_base = allocate(MemoryType(MEMORY_TYPE_KERNEL_IMAGE), page_count(size))?;
    let bytes = unsafe { slice::from_raw_parts_mut(phys_base as *mut u8, size as usize) };
    bytes.fill(0);
    for segment in image.segments() {
        let segment = segment.map_err(|_| Status::LOAD_ERROR)?;
        let offset = (segment.virtual_address() - span.start) as usize;
        let data = segment.file_data();
        bytes[offset..offset + data.len()].copy_from_slice(data);
    }
    arch::sync_code(bytes);

    Ok(LoadedKernel {
        phys_base,
        virt_base: span.start,
        size,
    })
}

impl LoadedKernel {
    fn map_segment(&self, tables: &Tables, segment: &LoadSegment<'_>) -> Result<(), Status> {
        let pages = segment.pages().map_err(|_| Status::LOAD_ERROR)?;
        let access = Access {
            writable: segment.is_writable(),
            executable: segment.is_executable(),
        };
        tables
            .map_range::<Native>(
                &mut FirmwareFrames,
                pages.start,
                self.phys_base + (pages.start - self.virt_base),
                pages.end - pages.start,
                access,
            )
            .map_err(status)
    }
}

fn status(err: tables::Error) -> Status {
    match err {
        tables::Error::OutOfMemory => Status::OUT_OF_RESOURCES,
        tables::Error::AlreadyMapped | tables::Error::Unaligned => Status::LOAD_ERROR,
    }
}

fn find_rsdp() -> u64 {
    find_table(ACPI2_GUID)
        .or_else(|| find_table(ACPI_GUID))
        .unwrap_or(0)
}

/// Where the firmware's configuration table `guid` is.
fn find_table(guid: Guid) -> Option<u64> {
    uefi::system::with_config_table(|entries| {
        let entry = entries.iter().find(|entry| entry.guid == guid)?;
        Some(entry.address as u64)
    })
}

fn allocate(memory_type: MemoryType, pages: u64) -> Result<u64, Status> {
    boot::allocate_pages(IN_REACH, memory_type, pages as usize)
        .map(|page| page.as_ptr() as u64)
        .map_err(|err| err.status())
}

fn allocate_bytes(memory_type: MemoryType, len: usize) -> Result<&'static mut [u8], Status> {
    let buffer = allocate(memory_type, page_count(len as u64))?;
    // SAFETY: the pages are this slice's alone, and nothing frees them.
    Ok(unsafe { slice::from_raw_parts_mut(buffer as *mut u8, len) })
}

fn read_exact(file: &mut RegularFile, mut buffer: &mut [u8]) -> Result<(), Status> {
    while !buffer.is_empty() {
        let read = file.read(buffer).map_err(|err| err.status())?;
        if read == 0 {
            return Err(Status::LOAD_ERROR);
        }
        buffer = &mut buffer[read..];
    }
    Ok(())
}

const fn page_count(len: u64) -> u64 {
    len.div_ceil(PAGE_SIZE)
}
