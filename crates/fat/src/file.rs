use crate::{put, put_long, time, BlockDevice, Error, File, Filesystem, Result};
use alloc::vec;

impl<D: BlockDevice> Filesystem<D> {
    /// Combine adjacent clusters so a large transfer needs one device
    /// operation per extent, even with 512-byte clusters.
    fn transfer(
        &self,
        file: &File,
        offset: u64,
        len: usize,
        mut visit: impl FnMut(u64, usize, usize) -> Result<()>,
    ) -> Result<()> {
        let size = self.stats.cluster_bytes as usize;
        let mut done = 0;
        while done < len {
            let at = offset as usize + done;
            let index = at / size;
            let cluster = *file.chain.get(index).ok_or(Error::Corrupt)?;
            let mut count = size - at % size;
            let mut next = index + 1;
            while count < len - done
                && file.chain.get(next) == Some(&(cluster + (next - index) as u32))
            {
                count += size;
                next += 1;
            }
            count = count.min(len - done);
            visit(self.cluster(cluster) + (at % size) as u64, done, count)?;
            done += count;
        }
        Ok(())
    }
    pub fn read(&self, file: &File, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if file.directory().is_ok() {
            return Err(Error::IsDir);
        }
        let n = buf.len().min(file.size().saturating_sub(offset) as usize);
        self.transfer(file, offset, n, |at, i, n| {
            self.device.read(at, &mut buf[i..i + n])
        })?;
        Ok(n)
    }
    /// Writes `data` over what the file has at `offset`, as far as it goes.
    /// Neither its size nor its times change.
    pub fn overwrite(&mut self, file: &File, offset: u64, data: &[u8]) -> Result<()> {
        self.check_write()?;
        if file.directory().is_ok() {
            return Err(Error::IsDir);
        }
        let n = data.len().min(file.size().saturating_sub(offset) as usize);
        self.transfer(file, offset, n, |at, i, n| {
            self.device.write(at, &data[i..i + n])
        })
    }
    fn update(&mut self, file: &File) -> Result<()> {
        self.persist()?;
        if let Some(at) = file.position {
            self.device.write(at, &file.slot)?;
        }
        Ok(())
    }
    pub fn setattr(
        &mut self,
        file: &mut File,
        atime: Option<i64>,
        mtime: Option<i64>,
        readonly: Option<bool>,
    ) -> Result<()> {
        self.check_write()?;
        if let Some(t) = atime {
            put(&mut file.slot, 18, time::encode(t).0);
        }
        if let Some(t) = mtime {
            crate::dir::timestamp(&mut file.slot, t);
        }
        if let Some(ro) = readonly {
            file.slot[11] = file.slot[11] & !1 | u8::from(ro);
        }
        self.update(file)
    }

    fn change(
        &mut self,
        file: &mut File,
        size: u64,
        offset: u64,
        data: &[u8],
        now: i64,
    ) -> Result<()> {
        if file.directory().is_ok() {
            return Err(Error::IsDir);
        }
        let size = u32::try_from(size).map_err(|_| Error::TooBig)?;
        let old = file.chain.len();
        let count = size.div_ceil(self.stats.cluster_bytes) as usize;
        self.resize(&mut file.chain, count)?;
        let result = (|| {
            if offset > file.size() {
                let gap = (offset - file.size()) as usize;
                let zero = vec![0; gap.min(65536)];
                self.transfer(file, file.size(), gap, |mut at, _, mut left| {
                    while left > 0 {
                        let n = left.min(zero.len());
                        self.device.write(at, &zero[..n])?;
                        at += n as u64;
                        left -= n;
                    }
                    Ok(())
                })?;
            }
            self.transfer(file, offset, data.len(), |at, i, n| {
                self.device.write(at, &data[i..i + n])
            })
        })();
        if let Err(error) = result {
            self.resize(&mut file.chain, old)?;
            return Err(error);
        }
        put_long(&mut file.slot, 28, size);
        self.set_first(&mut file.slot, file.chain.first().copied().unwrap_or(0));
        file.slot[11] |= 32;
        self.setattr(file, None, Some(now), None)
    }

    pub fn truncate(&mut self, file: &mut File, size: u64, now: i64) -> Result<()> {
        self.change(file, size, size, &[], now)
    }
    pub fn write(&mut self, file: &mut File, offset: u64, data: &[u8], now: i64) -> Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        self.check_write()?;
        if file.directory().is_ok() {
            return Err(Error::IsDir);
        }
        if offset >= u64::from(u32::MAX) {
            return Err(Error::TooBig);
        }
        // Include unused space in the last cluster. A gap before the
        // write consumes space too, but only allocate it if data fits.
        let clusters = file.chain.len() as u64 + u64::from(self.stats.free);
        let capacity = (clusters * u64::from(self.stats.cluster_bytes)).min(u64::from(u32::MAX));
        let n = data.len().min(capacity.saturating_sub(offset) as usize);
        if n == 0 {
            return Err(Error::NoSpace);
        }
        let end = offset + n as u64;
        self.change(file, end.max(file.size()), offset, &data[..n], now)?;
        Ok(n)
    }
}
