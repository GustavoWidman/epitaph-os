#![allow(dead_code)]

pub mod sleep;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use abi::{AtFlags, Dirent64, OpenFlags, Pod, Stat, Timespec, AT_FDCWD};
use vfs::tmpfs::Tmpfs;
use vfs::{
    Caller, Cred, Dev, Errno, FdTable, FileOps, FsContext, Host, MountNs, OpenFile, Path,
    PollEvents, Result, SpecialFiles, Vfs,
};

pub const NULL_DEV: Dev = Dev::new(1, 3);

pub struct FakeClock(AtomicI64);

impl FakeClock {
    pub fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds, Ordering::Relaxed);
    }
}

impl Host for FakeClock {
    fn now(&self) -> Timespec {
        Timespec {
            tv_sec: self.0.load(Ordering::Relaxed),
            tv_nsec: 0,
        }
    }

    fn uuid(&self) -> [u8; 16] {
        static MADE: AtomicUsize = AtomicUsize::new(1);
        let made = MADE.fetch_add(1, Ordering::Relaxed) as u128;
        (made << 64 | made).to_le_bytes()
    }
}

/// `/dev/null` at (1, 3), and FIFOs backed by one buffer per inode.
#[derive(Default)]
pub struct Special {
    pub releases: AtomicUsize,
    pipes: Mutex<Vec<(u64, Arc<Pipe>)>>,
}

pub struct Null {
    special: Arc<Special>,
}

impl FileOps for Null {
    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> Result<usize> {
        Ok(0)
    }
    fn write(&self, _file: &OpenFile, buf: &[u8]) -> Result<usize> {
        Ok(buf.len())
    }
    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT
    }
    fn release(&self, _file: &OpenFile) {
        self.special.releases.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub struct Pipe {
    data: Mutex<VecDeque<u8>>,
}

impl FileOps for Pipe {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        let mut data = self.data.lock().unwrap();
        if data.is_empty() && file.nonblocking() {
            return Err(Errno::EAGAIN);
        }
        let len = buf.len().min(data.len());
        for (slot, byte) in buf.iter_mut().zip(data.drain(..len)) {
            *slot = byte;
        }
        Ok(len)
    }
    fn write(&self, _file: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.data.lock().unwrap().extend(buf);
        Ok(buf.len())
    }
    fn poll(&self, _file: &OpenFile) -> PollEvents {
        if self.data.lock().unwrap().is_empty() {
            PollEvents::OUT
        } else {
            PollEvents::IN | PollEvents::OUT
        }
    }
}

pub struct SpecialHandle(pub Arc<Special>);

impl SpecialFiles for SpecialHandle {
    fn open_char_device(
        &self,
        _node: &Path,
        rdev: Dev,
        _flags: OpenFlags,
    ) -> Result<Arc<dyn FileOps>> {
        if rdev == NULL_DEV {
            Ok(Arc::new(Null {
                special: self.0.clone(),
            }))
        } else {
            Err(Errno::ENXIO)
        }
    }

    fn open_fifo(&self, fifo: &Path, _flags: OpenFlags) -> Result<Arc<dyn FileOps>> {
        let ino = fifo.metadata().ino;
        let mut pipes = self.0.pipes.lock().unwrap();
        if let Some((_, pipe)) = pipes.iter().find(|(key, _)| *key == ino) {
            return Ok(pipe.clone());
        }
        let pipe = Arc::new(Pipe::default());
        pipes.push((ino, pipe.clone()));
        Ok(pipe)
    }
}

/// Runs `body` with far less stack than a frame for each level of a deep tree
/// takes.
pub fn on_a_small_stack(body: fn()) {
    let thread = std::thread::Builder::new().stack_size(256 * 1024);
    thread.spawn(body).unwrap().join().unwrap();
}

/// A tmpfs root, the VFS over it, and one task's context, descriptors, and
/// credentials.
pub struct World {
    pub clock: Arc<FakeClock>,
    pub special: Arc<Special>,
    pub vfs: Vfs,
    pub mounts: Arc<MountNs>,
    pub fs: FsContext,
    pub files: FdTable,
    pub cred: Arc<Cred>,
}

pub fn flags(bits: &[OpenFlags]) -> OpenFlags {
    bits.iter()
        .fold(OpenFlags::empty(), |all, &flag| all | flag)
}

pub const RDONLY: OpenFlags = OpenFlags::O_RDONLY;
pub const WRONLY: OpenFlags = OpenFlags::O_WRONLY;
pub const RDWR: OpenFlags = OpenFlags::O_RDWR;
pub const CREAT: OpenFlags = OpenFlags::O_CREAT;

impl World {
    pub fn new() -> World {
        World::on(Dev::new(0, 1))
    }

    /// A world whose root filesystem has the number `dev`.
    pub fn on(dev: Dev) -> World {
        // Small, so that names push each other out.
        vfs::init_names(1 << 16);
        let clock = Arc::new(FakeClock(AtomicI64::new(1_000_000)));
        let special = Arc::new(Special::default());
        let root = Tmpfs::new(dev, clock.clone(), 0o755);
        let vfs = Vfs::new(root, Arc::new(SpecialHandle(special.clone())));
        let fs = FsContext::new(vfs.root());
        let mounts = vfs.mounts().clone();
        World {
            clock,
            special,
            vfs,
            mounts,
            fs,
            files: FdTable::new(vfs::DEFAULT_NOFILE),
            cred: Arc::new(Cred::root()),
        }
    }

    pub fn tmpfs(&self, minor: u32) -> Arc<Tmpfs> {
        Tmpfs::new(Dev::new(0, minor), self.clock.clone(), 0o755)
    }

    pub fn caller(&self) -> Caller<'_> {
        Caller {
            fs: &self.fs,
            files: &self.files,
            cred: &self.cred,
        }
    }

    pub fn as_user<'a>(&'a self, cred: &Cred) -> Caller<'a> {
        Caller {
            fs: &self.fs,
            files: &self.files,
            // A test makes few.
            cred: Box::leak(Box::new(Arc::new(cred.clone()))),
        }
    }

    pub fn open(&self, path: &str, flags: OpenFlags, mode: u32) -> Result<i32> {
        self.vfs
            .openat(&self.caller(), AT_FDCWD, path.as_bytes(), flags, mode)
    }

    pub fn file(&self, fd: i32) -> Arc<OpenFile> {
        self.files.get(fd).unwrap()
    }

    pub fn write_file(&self, path: &str, data: &[u8]) {
        let fd = self
            .open(path, WRONLY | CREAT | OpenFlags::O_TRUNC, 0o644)
            .unwrap();
        assert_eq!(self.file(fd).write(data), Ok(data.len()));
        self.files.close(fd).unwrap();
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let fd = self.open(path, RDONLY, 0)?;
        let data = read_to_end(&self.file(fd));
        self.files.close(fd).unwrap();
        Ok(data)
    }

    pub fn mkdir(&self, path: &str) -> Result<()> {
        self.vfs
            .mkdirat(&self.caller(), AT_FDCWD, path.as_bytes(), 0o755)
    }

    pub fn symlink(&self, target: &str, path: &str) -> Result<()> {
        self.vfs
            .symlinkat(&self.caller(), target.as_bytes(), AT_FDCWD, path.as_bytes())
    }

    pub fn lookup(&self, path: &str) -> Result<Path> {
        self.vfs
            .lookup(&self.caller(), AT_FDCWD, path.as_bytes(), AtFlags::empty())
    }

    pub fn lstat(&self, path: &str) -> Result<Stat> {
        self.vfs
            .lookup(
                &self.caller(),
                AT_FDCWD,
                path.as_bytes(),
                AtFlags::AT_SYMLINK_NOFOLLOW,
            )
            .map(|path| path.stat())
    }

    pub fn stat(&self, path: &str) -> Result<Stat> {
        self.lookup(path).map(|path| path.stat())
    }

    pub fn unlink(&self, path: &str) -> Result<()> {
        self.vfs
            .unlinkat(&self.caller(), AT_FDCWD, path.as_bytes(), AtFlags::empty())
    }

    pub fn rmdir(&self, path: &str) -> Result<()> {
        self.vfs.unlinkat(
            &self.caller(),
            AT_FDCWD,
            path.as_bytes(),
            AtFlags::AT_REMOVEDIR,
        )
    }

    pub fn rename(&self, old: &str, new: &str, flags: u32) -> Result<()> {
        self.vfs.renameat2(
            &self.caller(),
            AT_FDCWD,
            old.as_bytes(),
            AT_FDCWD,
            new.as_bytes(),
            flags,
        )
    }

    pub fn link(&self, old: &str, new: &str) -> Result<()> {
        self.vfs.linkat(
            &self.caller(),
            AT_FDCWD,
            old.as_bytes(),
            AT_FDCWD,
            new.as_bytes(),
            AtFlags::empty(),
        )
    }

    pub fn chdir(&self, path: &str) -> Result<()> {
        let to = self.lookup(path)?;
        self.fs.chdir(&self.cred, to)
    }

    /// The names a full `getdents64` listing of `path` returns.
    pub fn list(&self, path: &str) -> Vec<String> {
        let fd = self.open(path, RDONLY | OpenFlags::O_DIRECTORY, 0).unwrap();
        let file = self.file(fd);
        let mut names = Vec::new();
        loop {
            let records = getdents(&file, 4096).unwrap();
            if records.is_empty() {
                break;
            }
            names.extend(records.into_iter().map(|record| record.name));
        }
        self.files.close(fd).unwrap();
        names
    }
}

pub fn read_to_end(file: &OpenFile) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 1000];
    loop {
        let read = file.read(&mut buf).unwrap();
        if read == 0 {
            return data;
        }
        data.extend_from_slice(&buf[..read]);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub ino: u64,
    pub off: i64,
    pub file_type: u8,
    pub name: String,
}

/// Decodes the `linux_dirent64` records one `getdents64` call with a
/// `len`-byte buffer returns.
pub fn getdents(file: &OpenFile, len: usize) -> Result<Vec<Record>> {
    let mut buf = vec![0xaa; len];
    let written = file.getdents64(&mut buf)?;
    let mut records = Vec::new();
    let mut at = 0;
    while at < written {
        let head = Dirent64::read_from(&buf[at..]).unwrap();
        let reclen = head.d_reclen as usize;
        assert_eq!(reclen % 8, 0, "records are 8-byte aligned");
        let name_bytes = &buf[at + Dirent64::NAME_OFFSET..at + reclen];
        let nul = name_bytes.iter().position(|&byte| byte == 0).unwrap();
        records.push(Record {
            ino: head.d_ino,
            off: head.d_off,
            file_type: head.d_type,
            name: String::from_utf8(name_bytes[..nul].to_vec()).unwrap(),
        });
        at += reclen;
    }
    assert_eq!(at, written);
    Ok(records)
}

pub fn user(uid: u32) -> Cred {
    Cred::user(uid, uid)
}
