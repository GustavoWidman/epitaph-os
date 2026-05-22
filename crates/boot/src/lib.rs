#![no_std]

pub const BOOT_INFO_VERSION: u32 = 1;
pub const UEFI_MEMORY_DESCRIPTOR_VERSION: u32 = 1;
pub const UEFI_MEMORY_TYPE_CONVENTIONAL: u32 = 7;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BootInfo {
    pub version: u32,
    pub memory_map_desc_version: u32,
    pub memory_map_ptr: usize,
    pub memory_map_len: usize,
    pub memory_map_desc_size: usize,
    pub kernel_image_start: u64,
    pub kernel_image_len: usize,
    pub framebuffer_ptr: usize,
    pub framebuffer_len: usize,
    pub framebuffer_width: u32,
    pub framebuffer_height: u32,
    pub framebuffer_stride: u32,
    pub framebuffer_format: u32,
    pub rsdp_addr: u64,
    pub reserved: [u64; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EfiMemoryDescriptor {
    pub memory_type: u32,
    pub _pad: u32,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub page_count: u64,
    pub attributes: u64,
}
