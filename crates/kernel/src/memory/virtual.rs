use crate::memory::physical::PhysicalAddress;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct VirtualAddress(u64);

impl VirtualAddress {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn is_aligned_to(self, page_size: PageSize) -> bool {
        self.0 & (page_size.bytes() - 1) == 0
    }

    pub const fn align_down(self, page_size: PageSize) -> Self {
        Self(self.0 & !(page_size.bytes() - 1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtualPage {
    start: VirtualAddress,
    size: PageSize,
}

impl VirtualPage {
    pub const fn new(start: VirtualAddress, size: PageSize) -> Option<Self> {
        if start.is_aligned_to(size) {
            Some(Self { start, size })
        } else {
            None
        }
    }

    pub const fn start(self) -> VirtualAddress {
        self.start
    }

    pub const fn size(self) -> PageSize {
        self.size
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSize {
    Size4KiB,
}

impl PageSize {
    pub const fn bytes(self) -> u64 {
        match self {
            Self::Size4KiB => 4096,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageTableRoot {
    address: PhysicalAddress,
    page_size: PageSize,
}

impl PageTableRoot {
    pub const fn new(address: PhysicalAddress, page_size: PageSize) -> Self {
        Self { address, page_size }
    }

    pub const fn address(self) -> PhysicalAddress {
        self.address
    }

    pub const fn page_size(self) -> PageSize {
        self.page_size
    }

    pub const fn is_valid(self) -> bool {
        self.address.as_u64() != 0 && self.address.is_page_aligned()
    }
}

#[cfg(test)]
mod tests {
    use super::{PageSize, PageTableRoot, VirtualAddress, VirtualPage};
    use crate::memory::physical::PhysicalAddress;

    #[test]
    fn aligns_virtual_address_down_to_page_boundary() {
        let address = VirtualAddress::new(0x1234_5678);

        assert_eq!(
            address.align_down(PageSize::Size4KiB),
            VirtualAddress::new(0x1234_5000)
        );
    }

    #[test]
    fn rejects_unaligned_virtual_page_start() {
        assert_eq!(
            VirtualPage::new(VirtualAddress::new(0x1001), PageSize::Size4KiB),
            None
        );
    }

    #[test]
    fn accepts_aligned_virtual_page_start() {
        let page = VirtualPage::new(VirtualAddress::new(0x2000), PageSize::Size4KiB).unwrap();

        assert_eq!(page.start(), VirtualAddress::new(0x2000));
        assert_eq!(page.size(), PageSize::Size4KiB);
    }

    #[test]
    fn rejects_zero_page_table_root() {
        let root = PageTableRoot::new(PhysicalAddress::new(0), PageSize::Size4KiB);

        assert!(!root.is_valid());
    }

    #[test]
    fn accepts_page_aligned_non_zero_page_table_root() {
        let root = PageTableRoot::new(PhysicalAddress::new(0x4000), PageSize::Size4KiB);

        assert!(root.is_valid());
    }
}
