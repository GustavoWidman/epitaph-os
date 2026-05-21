use epitaph_boot::BootInfo;

pub trait BootEntry {
    fn arch_entry(boot_info: *const BootInfo) -> !;
}

pub fn arch_entry<A>(boot_info: *const BootInfo) -> !
where
    A: BootEntry,
{
    A::arch_entry(boot_info)
}
