//! Per-boot medians for the operations used to install and sync a journal.
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::time::Instant;

const SIZE: usize = 128 * 1024;
const SAMPLES: usize = 101;

fn measure(name: &str, mut sample: impl FnMut(usize) -> io::Result<()>) -> io::Result<()> {
    let mut times = [0; SAMPLES];
    for (i, ns) in times.iter_mut().enumerate() {
        let start = Instant::now();
        sample(i)?;
        *ns = start.elapsed().as_nanos();
    }
    times.sort_unstable();
    println!("\nbench {name} {:.3} us", times[SAMPLES / 2] as f64 / 1000.);
    Ok(())
}

fn main() -> io::Result<()> {
    let dir = File::open(".")?;
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open("active")?;
    let fd = file.as_raw_fd();
    measure("fallocate", |i| {
        // SAFETY: reserve a fresh extent at the end of this file.
        if unsafe { libc::fallocate(fd, 0, (i * SIZE) as _, SIZE as _) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })?;
    assert_eq!(file.metadata()?.len(), (SIZE * SAMPLES) as u64);
    file.set_len(SIZE as u64)?;
    // SAFETY: this is a private test file with the entire range allocated.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the file stays open and at the same size until munmap.
    let bytes = unsafe { std::slice::from_raw_parts_mut(base.cast::<u8>(), SIZE) };
    bytes.fill(0xff);
    file.sync_all()?;
    dir.sync_all()?;
    for (name, len) in [("state", 1), ("batch", SIZE)] {
        measure(name, |i| {
            bytes[..len].fill(i as u8);
            file.sync_data()
        })?;
        let mut read = vec![0; len];
        file.read_exact_at(&mut read, 0)?;
        assert_eq!(read, bytes[..len]);
    }
    measure("notify-sync", |i| {
        bytes[0] = i as u8;
        file.set_len(SIZE as u64)?;
        file.sync_data()
    })?;
    measure("notify", |_| file.set_len(SIZE as u64))?;
    file.sync_all()?;
    measure("rename", |i| {
        let (from, to) = if i % 2 == 0 {
            ("active", "archive")
        } else {
            ("archive", "active")
        };
        fs::rename(from, to)?;
        dir.sync_all()
    })?;
    // SAFETY: this releases exactly the mapping above after its last use.
    if unsafe { libc::munmap(base, SIZE) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
