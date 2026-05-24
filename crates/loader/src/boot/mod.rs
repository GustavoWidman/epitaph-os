use core::convert::Infallible;
use core::mem::size_of;
use core::slice;

use epitaph_boot::{BootInfo, BOOT_INFO_VERSION};
use uefi::boot::{self, AllocateType, MemoryType};
use uefi::mem::memory_map::MemoryMap as _;
use uefi::proto::media::file::{File, FileAttribute, FileInfo, FileMode};
use uefi::Status;

use crate::{
    arch::{Arch, CurrentArch, MAX_PAGE_TABLE_REPORT_PAGES},
    elf::KernelImage,
};

const PAGE_SIZE: usize = 4096;
const PAGE_TABLE_PAGE_BYTES: usize = size_of::<u64>();

pub(crate) fn boot() -> Result<Infallible, Status> {
    let image_handle = boot::image_handle();
    let mut fs = boot::get_image_file_system(image_handle).map_err(|err| err.status())?;
    let mut root = fs.open_volume().map_err(|err| err.status())?;
    let handle = root
        .open(
            CurrentArch::kernel_path(),
            FileMode::Read,
            FileAttribute::empty(),
        )
        .map_err(|err| err.status())?;
    let mut file = handle.into_regular_file().ok_or(Status::UNSUPPORTED)?;

    let mut info_buf = [0_u8; 512];
    let info = file
        .get_info::<FileInfo>(&mut info_buf)
        .map_err(file_info_status)?;
    let file_len = usize::try_from(info.file_size()).map_err(|_| Status::LOAD_ERROR)?;

    let pages = page_count(file_len).ok_or(Status::LOAD_ERROR)?;
    let file_buffer = boot::allocate_pages(
        AllocateType::MaxAddress(CurrentArch::file_buffer_max_address()),
        MemoryType::LOADER_DATA,
        pages,
    )
    .map_err(|err| err.status())?;
    let file_bytes = unsafe { slice::from_raw_parts_mut(file_buffer.as_ptr(), pages * PAGE_SIZE) };

    read_exact(&mut file, &mut file_bytes[..file_len])?;

    let image = KernelImage::parse(&file_bytes[..file_len]).map_err(|_| Status::LOAD_ERROR)?;
    let entry = image.entry();
    let kernel_span = kernel_span(image.segments())?;
    let kernel_image_start = kernel_span.start;
    let kernel_image_end = kernel_span.end;
    let kernel_image_len =
        usize::try_from(kernel_image_end - kernel_image_start).map_err(|_| Status::LOAD_ERROR)?;
    let kernel_pages = page_count(kernel_image_len).ok_or(Status::LOAD_ERROR)?;
    let kernel_allocation = boot::allocate_pages(
        AllocateType::Address(kernel_image_start),
        MemoryType::LOADER_CODE,
        kernel_pages,
    )
    .map_err(|err| err.status())?;
    let kernel_bytes =
        unsafe { slice::from_raw_parts_mut(kernel_allocation.as_ptr(), kernel_pages * PAGE_SIZE) };
    kernel_bytes.fill(0);

    for segment in image.segments() {
        let segment = segment.map_err(|_| Status::LOAD_ERROR)?;
        load_segment(&segment, kernel_image_start, kernel_bytes)?;
    }

    drop(file);
    drop(root);
    drop(fs);

    let handoff_len = size_of::<BootInfo>()
        .checked_add(MAX_PAGE_TABLE_REPORT_PAGES * PAGE_TABLE_PAGE_BYTES)
        .ok_or(Status::LOAD_ERROR)?;
    let boot_info_allocation = boot::allocate_pages(
        AllocateType::AnyPages,
        MemoryType::LOADER_DATA,
        page_count(handoff_len).ok_or(Status::LOAD_ERROR)?,
    )
    .map_err(|err| err.status())?;

    let memory_map = unsafe { boot::exit_boot_services(MemoryType::LOADER_DATA) };
    let meta = memory_map.meta();
    let page_tables = CurrentArch::page_table_report();
    if page_tables.failed() {
        return Err(Status::LOAD_ERROR);
    }
    let page_table_pages = page_tables.pages();
    let boot_info = boot_info_allocation.as_ptr().cast::<BootInfo>();
    let page_table_pages_ptr = if page_table_pages.is_empty() {
        0
    } else {
        let pages_ptr = unsafe { boot_info.byte_add(size_of::<BootInfo>()).cast::<u64>() };
        unsafe {
            core::ptr::copy_nonoverlapping(
                page_table_pages.as_ptr(),
                pages_ptr,
                page_table_pages.len(),
            );
        }
        pages_ptr as usize
    };
    unsafe {
        boot_info.write(BootInfo {
            version: BOOT_INFO_VERSION,
            memory_map_desc_version: meta.desc_version,
            memory_map_ptr: memory_map.buffer().as_ptr() as usize,
            memory_map_len: meta.map_size,
            memory_map_desc_size: meta.desc_size,
            kernel_image_start,
            kernel_image_len,
            page_table_root: page_tables.root,
            page_table_pages_ptr,
            page_table_pages_len: page_table_pages.len(),
            page_table_page_size: page_tables.page_size,
            page_table_ownership: page_tables.ownership,
            ..BootInfo::default()
        });
    }

    CurrentArch::enter_kernel(entry, boot_info)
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

struct KernelSpan {
    start: u64,
    end: u64,
}

fn kernel_span(segments: crate::elf::ProgramHeaders<'_>) -> Result<KernelSpan, Status> {
    let mut start: Option<u64> = None;
    let mut end: Option<u64> = None;

    for segment in segments {
        let segment = segment.map_err(|_| Status::LOAD_ERROR)?;
        let segment_start = align_down(segment.load_address(), PAGE_SIZE as u64);
        let segment_len = u64::try_from(segment.memory_size()).map_err(|_| Status::LOAD_ERROR)?;
        let segment_end = segment
            .load_address()
            .checked_add(segment_len)
            .ok_or(Status::LOAD_ERROR)?;
        let segment_end = align_up(segment_end, PAGE_SIZE as u64).ok_or(Status::LOAD_ERROR)?;

        start = Some(match start {
            Some(current) => current.min(segment_start),
            None => segment_start,
        });
        end = Some(match end {
            Some(current) => current.max(segment_end),
            None => segment_end,
        });
    }

    Ok(KernelSpan {
        start: start.ok_or(Status::LOAD_ERROR)?,
        end: end.ok_or(Status::LOAD_ERROR)?,
    })
}

fn load_segment(
    segment: &crate::elf::LoadSegment<'_>,
    kernel_image_start: u64,
    kernel_bytes: &mut [u8],
) -> Result<(), Status> {
    let offset = usize::try_from(segment.load_address() - kernel_image_start)
        .map_err(|_| Status::LOAD_ERROR)?;
    let end = offset
        .checked_add(segment.memory_size())
        .ok_or(Status::LOAD_ERROR)?;
    let segment_bytes = kernel_bytes
        .get_mut(offset..end)
        .ok_or(Status::LOAD_ERROR)?;

    let file_data = segment.file_data();
    segment_bytes[..file_data.len()].copy_from_slice(file_data);
    Ok(())
}

fn file_info_status(err: uefi::Error<Option<usize>>) -> Status {
    err.status()
}

fn page_count(len: usize) -> Option<usize> {
    if len == 0 {
        return Some(0);
    }

    len.checked_add(PAGE_SIZE - 1)
        .map(|value| value / PAGE_SIZE)
}

fn align_down(value: u64, align: u64) -> u64 {
    value & !(align - 1)
}

fn align_up(value: u64, align: u64) -> Option<u64> {
    value
        .checked_add(align - 1)
        .map(|value| align_down(value, align))
}
