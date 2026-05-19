use core::convert::Infallible;
use core::slice;

use uefi::boot::{self, AllocateType, MemoryType};
use uefi::proto::media::file::{File, FileAttribute, FileInfo, FileMode};
use uefi::{cstr16, Status};

use crate::elf::KernelImage;

const PAGE_SIZE: usize = 4096;
const KERNEL_PATH: &uefi::CStr16 = cstr16!(r"\EFI\epitaph\kernel-x86_64.elf");

pub(crate) fn boot_x86_64() -> Result<Infallible, Status> {
    let image_handle = boot::image_handle();
    let mut fs = boot::get_image_file_system(image_handle).map_err(|err| err.status())?;
    let mut root = fs.open_volume().map_err(|err| err.status())?;
    let handle = root
        .open(KERNEL_PATH, FileMode::Read, FileAttribute::empty())
        .map_err(|err| err.status())?;
    let mut file = handle.into_regular_file().ok_or(Status::UNSUPPORTED)?;

    let mut info_buf = [0_u8; 512];
    let info = file
        .get_info::<FileInfo>(&mut info_buf)
        .map_err(file_info_status)?;
    let file_len = usize::try_from(info.file_size()).map_err(|_| Status::LOAD_ERROR)?;

    let pages = page_count(file_len).ok_or(Status::LOAD_ERROR)?;
    let file_buffer = boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages)
        .map_err(|err| err.status())?;
    let file_bytes = unsafe { slice::from_raw_parts_mut(file_buffer.as_ptr(), pages * PAGE_SIZE) };

    read_exact(&mut file, &mut file_bytes[..file_len])?;

    let image =
        KernelImage::parse_x86_64(&file_bytes[..file_len]).map_err(|_| Status::LOAD_ERROR)?;
    let entry = image.entry();

    for segment in image.segments() {
        let segment = segment.map_err(|_| Status::LOAD_ERROR)?;
        load_segment(&segment)?;
    }

    drop(file);
    drop(root);
    drop(fs);

    let _memory_map = unsafe { boot::exit_boot_services(MemoryType::LOADER_DATA) };
    let entry_fn: extern "C" fn() -> ! = unsafe { core::mem::transmute(entry as usize) };
    entry_fn()
}

fn read_exact(
    file: &mut uefi::proto::media::file::RegularFile,
    mut buffer: &mut [u8],
) -> Result<(), Status> {
    while !buffer.is_empty() {
        let read = file.read(buffer).map_err(|err| err.status())?;
        if read == 0 {
            return Err(Status::LOAD_ERROR);
        }
        let (_, rest) = buffer.split_at_mut(read);
        buffer = rest;
    }
    Ok(())
}

fn load_segment(segment: &crate::elf::LoadSegment<'_>) -> Result<(), Status> {
    let start = align_down(segment.load_address(), PAGE_SIZE as u64);
    let offset = usize::try_from(segment.load_address() - start).map_err(|_| Status::LOAD_ERROR)?;
    let total = offset
        .checked_add(segment.memory_size())
        .ok_or(Status::LOAD_ERROR)?;
    let pages = page_count(total).ok_or(Status::LOAD_ERROR)?;

    let allocation =
        boot::allocate_pages(AllocateType::Address(start), MemoryType::LOADER_DATA, pages)
            .map_err(|err| err.status())?;
    let bytes = unsafe { slice::from_raw_parts_mut(allocation.as_ptr(), pages * PAGE_SIZE) };
    let segment_bytes = &mut bytes[offset..offset + segment.memory_size()];

    let file_data = segment.file_data();
    segment_bytes[..file_data.len()].copy_from_slice(file_data);
    segment_bytes[file_data.len()..].fill(0);
    Ok(())
}

fn file_info_status(err: uefi::Error<Option<usize>>) -> Status {
    err.status()
}

fn page_count(len: usize) -> Option<usize> {
    len.checked_add(PAGE_SIZE - 1)
        .map(|value| value / PAGE_SIZE)
        .filter(|pages| *pages > 0)
}

fn align_down(value: u64, align: u64) -> u64 {
    value & !(align - 1)
}
