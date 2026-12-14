use std::io::{self, Write};

use crate::{Entry, MAGIC_NEWC, PERMISSION_BITS, TRAILER};

/// Writes a `newc` archive. Call [`Writer::finish`] to write the trailer.
pub struct Writer<W: Write> {
    out: W,
    written: usize,
}

impl<W: Write> Writer<W> {
    pub fn new(out: W) -> Self {
        Self { out, written: 0 }
    }

    pub fn append(&mut self, entry: &Entry<'_>) -> io::Result<()> {
        if entry.name.is_empty() || entry.name.contains(&0) || entry.name == TRAILER {
            return Err(invalid(
                "entry name must be non-empty, without NUL and not the trailer",
            ));
        }
        if entry.permissions & !PERMISSION_BITS != 0 {
            return Err(invalid("permissions hold bits outside 0o7777"));
        }
        self.write_entry(entry)
    }

    pub fn finish(mut self) -> io::Result<W> {
        let trailer = Entry {
            name: TRAILER,
            file_type: crate::FileType::Regular,
            permissions: 0,
            ino: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            dev: Default::default(),
            rdev: Default::default(),
            data: &[],
        };
        self.write_entry(&trailer)?;
        self.out.flush()?;
        Ok(self.out)
    }

    fn write_entry(&mut self, entry: &Entry<'_>) -> io::Result<()> {
        let fields = [
            entry.ino,
            entry.mode(),
            entry.uid,
            entry.gid,
            entry.nlink,
            entry.mtime,
            to_u32(entry.data.len())?,
            entry.dev.major,
            entry.dev.minor,
            entry.rdev.major,
            entry.rdev.minor,
            to_u32(entry.name.len() + 1)?,
            0,
        ];
        let mut header = Vec::with_capacity(crate::HEADER_LEN);
        header.extend_from_slice(MAGIC_NEWC);
        for field in fields {
            write!(header, "{field:08X}")?;
        }
        self.put(&header)?;
        self.put(entry.name)?;
        self.put(&[0])?;
        self.pad()?;
        self.put(entry.data)?;
        self.pad()
    }

    fn put(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.out.write_all(bytes)?;
        self.written += bytes.len();
        Ok(())
    }

    fn pad(&mut self) -> io::Result<()> {
        let padding = self.written.wrapping_neg() & 3;
        self.put(&[0; 3][..padding])
    }
}

fn to_u32(len: usize) -> io::Result<u32> {
    u32::try_from(len).map_err(|_| invalid("entry is larger than 4 GiB"))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
