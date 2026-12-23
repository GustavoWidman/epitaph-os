//! An image that threads share.

use std::sync::{Arc, Mutex};

use ext4::{BlockDevice, BlockSource, Error};

use super::locks::{may_read, Checked};

#[derive(Clone)]
pub struct Shared(Arc<Mutex<Vec<u8>>>);

impl Shared {
    pub fn new(image: Vec<u8>) -> Shared {
        Shared(Arc::new(Mutex::new(image)))
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.0.lock().unwrap().clone()
    }
}

impl BlockSource for Shared {
    type Bytes = Vec<u8>;
    type Locks = Checked;

    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        may_read();
        let start = offset as usize;
        let image = self.0.lock().unwrap();
        let bytes = image.get(start..start + len);
        bytes.map(<[u8]>::to_vec).ok_or(Error::Io)
    }
}

impl BlockDevice for Shared {
    fn write(&self, blocks: &[(u64, &[u8])]) -> Result<(), Error> {
        for &(offset, bytes) in blocks {
            let start = offset as usize;
            self.0.lock().unwrap()[start..start + bytes.len()].copy_from_slice(bytes);
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), Error> {
        Ok(())
    }

    /// Leaves junk in the blocks, so that one still in use shows.
    fn discard(&self, runs: &[(u64, u64)]) -> Result<(), Error> {
        for &(start, len) in runs {
            self.write(&[(start, &vec![0xDD; len as usize])])?;
        }
        Ok(())
    }
}
