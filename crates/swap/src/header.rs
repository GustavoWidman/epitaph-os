//! The first page of a swap area, as `mkswap` writes it: version 1 of
//! Linux's layout, in either byte order.

use alloc::vec::Vec;

use abi::Errno;

/// The bytes of a page, and of a slot.
pub const PAGE: usize = 4096;

const VERSION: usize = 1024;
const LAST_PAGE: usize = 1028;
const BAD_COUNT: usize = 1032;
const UUID: usize = 1036;
const LABEL: usize = 1052;
const BAD_PAGES: usize = 1536;
const MAGIC: usize = PAGE - 10;
const SIGNATURE: &[u8; 10] = b"SWAPSPACE2";

/// The most bad pages the header has room for, which Linux takes.
pub const MAX_BAD_PAGES: usize = (MAGIC - BAD_PAGES) / 4;

/// What the header of an area says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// The slots of the area, the header's own among them.
    pub pages: u32,
    /// The slots that must not hold a page, besides the header's.
    pub bad: Vec<u32>,
    pub uuid: [u8; 16],
    /// The label, up to its first zero.
    pub label: Vec<u8>,
}

impl Header {
    /// Reads the header in `page`, of an area of `device_pages` pages; a
    /// regular file may have no bad pages. `EINVAL` for anything Linux
    /// refuses: no signature, another version, an area of no pages, longer
    /// than its device, or with a bad page outside it.
    pub fn parse(page: &[u8], device_pages: u64, is_file: bool) -> Result<Header, Errno> {
        if page.len() < PAGE || &page[MAGIC..PAGE] != SIGNATURE {
            return Err(Errno::EINVAL);
        }
        let word = |at: usize| u32::from_le_bytes(page[at..at + 4].try_into().unwrap());
        // A header written on a machine of the other byte order.
        let swapped = word(VERSION).swap_bytes() == 1;
        let word = |at: usize| match swapped {
            true => word(at).swap_bytes(),
            false => word(at),
        };
        if word(VERSION) != 1 {
            return Err(Errno::EINVAL);
        }
        let last_page = word(LAST_PAGE);
        if last_page == 0 {
            return Err(Errno::EINVAL);
        }
        let pages = u64::from(last_page) + 1;
        let pages = pages.min(u64::from(crate::SLOTS));
        if pages > device_pages {
            return Err(Errno::EINVAL);
        }
        let bad_count = word(BAD_COUNT) as usize;
        if bad_count > MAX_BAD_PAGES || bad_count > 0 && is_file {
            return Err(Errno::EINVAL);
        }
        failing::may_fail!(return Err(Errno::ENOMEM));
        let mut bad = Vec::new();
        bad.try_reserve(bad_count).map_err(|_| Errno::ENOMEM)?;
        for index in 0..bad_count {
            let slot = word(BAD_PAGES + index * 4);
            if slot == 0 || slot > last_page {
                return Err(Errno::EINVAL);
            }
            if u64::from(slot) < pages {
                bad.push(slot);
            }
        }
        bad.sort_unstable();
        bad.dedup();
        // The header's own slot does not count.
        if pages - 1 <= bad.len() as u64 {
            return Err(Errno::EINVAL);
        }
        let label = &page[LABEL..LABEL + 16];
        let label_len = label.iter().position(|&byte| byte == 0).unwrap_or(16);
        Ok(Header {
            pages: pages as u32,
            bad,
            uuid: page[UUID..UUID + 16].try_into().unwrap(),
            label: label[..label_len].to_vec(),
        })
    }

    /// The slots that can hold a page.
    pub fn good(&self) -> u32 {
        self.pages - 1 - self.bad.len() as u32
    }

    /// The header `mkswap` writes for an area of `pages` pages.
    pub fn write(pages: u32, bad: &[u32], uuid: [u8; 16], label: &[u8]) -> Vec<u8> {
        let mut page = alloc::vec![0; PAGE];
        let mut put =
            |at: usize, value: u32| page[at..at + 4].copy_from_slice(&value.to_le_bytes());
        put(VERSION, 1);
        put(LAST_PAGE, pages - 1);
        put(BAD_COUNT, bad.len() as u32);
        for (index, &slot) in bad.iter().enumerate() {
            put(BAD_PAGES + index * 4, slot);
        }
        page[UUID..UUID + 16].copy_from_slice(&uuid);
        let len = label.len().min(16);
        page[LABEL..LABEL + len].copy_from_slice(&label[..len]);
        page[MAGIC..].copy_from_slice(SIGNATURE);
        page
    }
}
