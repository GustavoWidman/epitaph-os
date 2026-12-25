//! Where the symbolic links of a tmpfs lead.

use alloc::{sync::Arc, vec::Vec};
use core::ops::Deref;

use super::Shared;
use crate::{Errno, Result, PAGE_SIZE};

/// The longest target that takes no more room than its inode, as on Linux.
const SHORT: usize = 127;

/// The target of a symbolic link. A long one counts as a page of a file.
pub struct Target {
    text: Vec<u8>,
    /// The filesystem that a long one has a page of.
    page_of: Option<Arc<Shared>>,
}

impl Target {
    /// `ENOSPC` if the filesystem has no page left for a long one.
    pub fn new(fs: &Arc<Shared>, text: &[u8]) -> Result<Target> {
        let page_of = (text.len() > SHORT).then(|| fs.clone());
        if page_of.is_some() && fs.pages.take(1) == 0 {
            return Err(Errno::ENOSPC);
        }
        let text = text.to_vec();
        Ok(Target { text, page_of })
    }

    /// The target of a link that is there already.
    pub fn left(fs: &Arc<Shared>, text: &[u8]) -> Target {
        let page_of = (text.len() > SHORT).then(|| fs.clone());
        if page_of.is_some() {
            fs.pages.add(1);
        }
        let text = text.to_vec();
        Target { text, page_of }
    }

    /// Its room in blocks of 512 bytes.
    pub fn blocks(&self) -> u64 {
        match self.page_of {
            Some(_) => PAGE_SIZE as u64 / 512,
            None => 0,
        }
    }
}

impl Deref for Target {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.text
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        if let Some(fs) = &self.page_of {
            fs.pages.give(1);
        }
    }
}
