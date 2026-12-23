//! An image that threads share.

use std::sync::{Arc, Mutex};

use ext4::{BlockDevice, BlockSource, Error};

use super::locks::{may_read, Checked};
use super::Event;

#[derive(Clone)]
pub struct Shared {
    image: Arc<Mutex<Vec<u8>>>,
    /// The writes and flushes since the device was made.
    events: Arc<Mutex<Vec<Event>>>,
}

impl Shared {
    pub fn new(image: Vec<u8>) -> Shared {
        Shared {
            image: Arc::new(Mutex::new(image)),
            events: Arc::default(),
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.image.lock().unwrap().clone()
    }

    pub fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    /// How many events there were.
    pub fn moment(&self) -> usize {
        self.events.lock().unwrap().len()
    }
}

impl BlockSource for Shared {
    type Bytes = Vec<u8>;
    type Locks = Checked;

    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        may_read();
        let start = offset as usize;
        let image = self.image.lock().unwrap();
        let bytes = image.get(start..start + len);
        bytes.map(<[u8]>::to_vec).ok_or(Error::Io)
    }
}

impl BlockDevice for Shared {
    fn write(&self, blocks: &[(u64, &[u8])]) -> Result<(), Error> {
        for &(offset, bytes) in blocks {
            let start = offset as usize;
            self.image.lock().unwrap()[start..start + bytes.len()].copy_from_slice(bytes);
            let event = Event::Write(offset, bytes.to_vec());
            self.events.lock().unwrap().push(event);
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), Error> {
        self.events.lock().unwrap().push(Event::Flush);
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
