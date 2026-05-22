use epitaph_boot::BootInfo;

pub trait BootEntry {
    fn arch_entry(boot_info: *const BootInfo) -> !;
}
