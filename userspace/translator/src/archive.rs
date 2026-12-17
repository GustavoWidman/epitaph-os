//! A bounded snapshot of unlinked templates, read once before guest entry.
//! The checksum detects damage. Like the translator itself, the directory
//! must be trusted to supply native machine code.
use crate::{
    access,
    mappings::Maps,
    system::{self, number},
    ABI, GUEST, HOST,
};
use abi::{
    resolve::RESOLVE_NO_SYMLINKS, AtFlags, OpenFlags as Flags, OpenHow, Pod, Sysno, AT_FDCWD,
};
use alloc::{vec, vec::Vec};
use epitaph::{call, Error};
use translate::{Features, Unit};
mod format;
pub use format::{trusted_auxv, AT_EGID, AT_EUID, AT_GID, AT_SECURE, AT_UID};

const LIMIT: usize = 8 << 20;
const BUCKETS: usize = 16384;
const DIR: u64 = AT_FDCWD as u64;
const STEM: &[u8] = if cfg!(target_arch = "aarch64") {
    b"units-arm"
} else {
    b"units-x86"
};
const NAME: &[u8] = if cfg!(target_arch = "aarch64") {
    b"units-arm\0"
} else {
    b"units-x86\0"
};

#[cfg(target_arch = "aarch64")]
type Stat = abi::aarch64::Stat;
#[cfg(target_arch = "x86_64")]
type Stat = abi::x86_64::Stat;

unsafe extern "C" {
    static translator_build_id: [u8; 20];
}

/// The sole policy for finding the cache. Returns `Some` for a matching
/// environment entry even when empty or too long, so callers stop at the
/// first occurrence as `getenv` does. Performs no filesystem I/O.
pub fn directory(entry: &[u8]) -> Option<Option<Vec<u8>>> {
    let name = entry.strip_prefix(b"EPITAPH_TRANSLATOR_CACHE=")?;
    if name.is_empty() || name.len() > 4000 {
        return Some(None);
    }
    Some(Some(name.to_vec()))
}

fn absolute(path: &[u8]) -> Option<Vec<u8>> {
    if path.is_empty() || path.contains(&0) {
        return None;
    }
    if path.starts_with(b"/") {
        return (path.len() < 4096).then(|| path.to_vec());
    }
    let mut cwd = [0u8; 4096];
    // SAFETY: getcwd has the full writable buffer for the duration of the call.
    let len = unsafe {
        call(
            number(Sysno::getcwd),
            [cwd.as_mut_ptr() as u64, cwd.len() as u64, 0, 0, 0, 0],
        )
    }
    .ok()? as usize;
    let base = cwd.get(..len.checked_sub(1)?)?;
    if !base.starts_with(b"/") || base.len() + 1 + path.len() >= 4096 {
        return None;
    }
    let mut out = Vec::with_capacity(base.len() + 1 + path.len());
    out.extend_from_slice(base);
    out.push(b'/');
    out.extend_from_slice(path);
    Some(out)
}

fn euid() -> Option<u32> {
    // SAFETY: geteuid takes no arguments and reads no user memory.
    unsafe { call(number(Sysno::geteuid), [0; 6]) }
        .ok()?
        .try_into()
        .ok()
}

fn fstat(fd: u64) -> Option<Stat> {
    let mut stat = Stat::zeroed();
    // SAFETY: stat is a valid writable buffer for the duration of fstat.
    unsafe { call(number(Sysno::fstat), [fd, &raw mut stat as u64, 0, 0, 0, 0]) }.ok()?;
    Some(stat)
}

fn write_hex(dst: &mut [u8], pos: &mut usize, value: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for shift in (0..64).step_by(4).rev() {
        dst[*pos] = HEX[((value >> shift) & 0xf) as usize];
        *pos += 1;
    }
}

struct File(u64);

impl Drop for File {
    fn drop(&mut self) {
        // SAFETY: close takes only the descriptor returned by openat/openat2.
        unsafe {
            let _ = call(number(Sysno::close), [self.0, 0, 0, 0, 0, 0]);
        }
    }
}
impl File {
    fn open_at(dir: u64, name: &[u8], mode: Flags) -> epitaph::Result<Self> {
        let flags =
            (mode | Flags::O_CLOEXEC | Flags::O_NOFOLLOW | Flags::O_NONBLOCK).encode(system::HOST);
        let perm = if mode.contains(Flags::O_CREAT) {
            0o600
        } else {
            0
        };
        // SAFETY: name is built with a trailing NUL and lives through openat.
        unsafe {
            call(
                number(Sysno::openat),
                [dir, name.as_ptr() as u64, flags.into(), perm, 0, 0],
            )
        }
        .map(Self)
    }

    fn open_dir(path: &[u8], uid: u32) -> Option<(Self, Stat)> {
        if path.is_empty() || path.len() >= 4096 || path.contains(&0) {
            return None;
        }
        let mut buf = [0u8; 4096];
        buf[..path.len()].copy_from_slice(path);
        let flags = Flags::O_RDONLY
            | Flags::O_DIRECTORY
            | Flags::O_NOFOLLOW
            | Flags::O_CLOEXEC
            | Flags::O_NONBLOCK;
        let how = OpenHow {
            flags: flags.encode(system::HOST).into(),
            mode: 0,
            resolve: RESOLVE_NO_SYMLINKS,
        };
        // SAFETY: buf is NUL-terminated and both buf and how live through openat2.
        let dir = unsafe {
            call(
                number(Sysno::openat2),
                [
                    DIR,
                    buf.as_ptr() as u64,
                    &raw const how as u64,
                    size_of::<OpenHow>() as u64,
                    0,
                    0,
                ],
            )
        }
        .ok()
        .map(Self)?;
        let stat = fstat(dir.0)?;
        if stat.st_mode & 0o170000 != 0o040000 || stat.st_uid != uid || stat.st_mode & 0o022 != 0 {
            return None;
        }
        Some((dir, stat))
    }

    fn read(dir: u64, uid: u32) -> Option<Vec<u8>> {
        let file = Self::open_at(dir, NAME, Flags::O_RDONLY).ok()?;
        let stat = fstat(file.0)?;
        if stat.st_mode & 0o170000 != 0o100000
            || stat.st_uid != uid
            || stat.st_mode & 0o022 != 0
            || stat.st_nlink != 1
        {
            return None;
        }
        let size = usize::try_from(stat.st_size).ok()?;
        if !(8..=LIMIT).contains(&size) {
            return None;
        }
        let mut bytes = Vec::<u8>::with_capacity(size);
        let mut done = 0usize;
        // SAFETY: the allocation has room for size bytes, and only a
        // complete pread loop makes any of them visible to Rust.
        unsafe {
            while done < size {
                match call(
                    number(Sysno::pread64),
                    [
                        file.0,
                        bytes.as_mut_ptr().add(done) as u64,
                        (size - done) as u64,
                        done as u64,
                        0,
                        0,
                    ],
                ) {
                    Ok(0) => return None,
                    Ok(n) => done += n as usize,
                    Err(Error(4)) => continue,
                    Err(_) => return None,
                }
            }
            bytes.set_len(size);
        }
        Some(bytes)
    }

    fn write_all(&self, data: &[u8]) -> bool {
        let mut done = 0usize;
        while done < data.len() {
            // SAFETY: write reads from the live subslice within data.
            match unsafe {
                call(
                    number(Sysno::write),
                    [
                        self.0,
                        data.as_ptr().add(done) as u64,
                        (data.len() - done) as u64,
                        0,
                        0,
                        0,
                    ],
                )
            } {
                Ok(0) => return false,
                Ok(n) => done += n as usize,
                Err(Error(4)) => continue,
                Err(_) => return false,
            }
        }
        true
    }

    fn reap_stale_temps(dir: u64, uid: u32) {
        fn is_hex16(slice: &[u8]) -> bool {
            slice.len() == 16 && slice.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }
        let mut ts = [0i64; 2];
        // SAFETY: ts is a writable 16-byte timespec for CLOCK_REALTIME (0).
        if unsafe {
            call(
                number(Sysno::clock_gettime),
                [0, ts.as_mut_ptr() as u64, 0, 0, 0, 0],
            )
        }
        .is_err()
        {
            return;
        }
        let now = ts[0];
        let mut buf = [0u8; 4096];
        let mut stale = Vec::<[u8; 48]>::new();
        loop {
            // SAFETY: buf is a writable 4096-byte buffer for getdents64.
            let n = match unsafe {
                call(
                    number(Sysno::getdents64),
                    [dir, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0],
                )
            } {
                Ok(0) | Err(_) => break,
                Ok(n) => n as usize,
            };
            let mut pos = 0usize;
            while pos + 19 < n && pos < buf.len() {
                let reclen = u16::from_le_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
                if reclen < 20 || pos + reclen > n {
                    break;
                }
                let raw = &buf[pos + 19..pos + reclen];
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                let name = &raw[..end];
                if let Some(rest) = name
                    .strip_prefix(b"units-arm.tmp.")
                    .or_else(|| name.strip_prefix(b"units-x86.tmp."))
                {
                    if rest.len() == 33
                        && rest[16] == b'.'
                        && is_hex16(&rest[..16])
                        && is_hex16(&rest[17..])
                        && name.len() == 47
                        && stale.len() < 64
                    {
                        let mut entry = [0u8; 48];
                        entry[..47].copy_from_slice(name);
                        let mut stat = Stat::zeroed();
                        // SAFETY: entry is NUL-terminated and stat is writable through newfstatat.
                        let ok = unsafe {
                            call(
                                number(Sysno::newfstatat),
                                [
                                    dir,
                                    entry.as_ptr() as u64,
                                    &raw mut stat as u64,
                                    AtFlags::AT_SYMLINK_NOFOLLOW.0.into(),
                                    0,
                                    0,
                                ],
                            )
                        }
                        .is_ok();
                        #[allow(clippy::unnecessary_cast)]
                        let mtime = stat.st_mtime as i64;
                        if ok
                            && stat.st_mode & 0o170000 == 0o100000
                            && stat.st_uid == uid
                            && now.saturating_sub(mtime) > 3600
                        {
                            stale.push(entry);
                        }
                    }
                }
                pos += reclen;
            }
            if stale.len() >= 64 {
                break;
            }
        }
        for entry in stale {
            // SAFETY: entry is a NUL-terminated filename resolved relative to dir.
            unsafe {
                let _ = call(
                    number(Sysno::unlinkat),
                    [dir, entry.as_ptr() as u64, 0, 0, 0, 0],
                );
            }
        }
    }

    fn publish(dir: u64, uid: u32, data: &[u8]) -> bool {
        Self::reap_stale_temps(dir, uid);
        // SAFETY: getpid takes no arguments and reads no user memory.
        let pid = unsafe { call(number(Sysno::getpid), [0; 6]) }.unwrap_or(0);
        for _ in 0..16 {
            let mut nonce = [0u8; 8];
            // SAFETY: nonce is a valid writable 8-byte buffer through getrandom.
            let got = unsafe {
                call(
                    number(Sysno::getrandom),
                    [nonce.as_mut_ptr() as u64, nonce.len() as u64, 0, 0, 0, 0],
                )
            };
            if got != Ok(nonce.len() as u64) {
                return false;
            }
            let mut tmp = [0u8; 64];
            let mut pos = 0usize;
            tmp[..STEM.len()].copy_from_slice(STEM);
            pos += STEM.len();
            tmp[pos..pos + 5].copy_from_slice(b".tmp.");
            pos += 5;
            write_hex(&mut tmp, &mut pos, pid);
            tmp[pos] = b'.';
            pos += 1;
            write_hex(&mut tmp, &mut pos, u64::from_le_bytes(nonce));
            tmp[pos] = 0;

            let file =
                match Self::open_at(dir, &tmp, Flags::O_WRONLY | Flags::O_CREAT | Flags::O_EXCL) {
                    Ok(file) => file,
                    Err(Error(17)) => continue,
                    Err(_) => return false,
                };
            // SAFETY: fsync takes only the open file descriptor.
            let ok = file.write_all(data)
                && unsafe { call(number(Sysno::fsync), [file.0, 0, 0, 0, 0, 0]) }.is_ok();
            drop(file);
            // SAFETY: tmp and NAME are live NUL-terminated filenames resolved
            // strictly relative to the pinned directory descriptor dir.
            unsafe {
                if ok
                    && call(
                        number(Sysno::renameat),
                        [dir, tmp.as_ptr() as u64, dir, NAME.as_ptr() as u64, 0, 0],
                    )
                    .is_ok()
                {
                    return true;
                }
                let _ = call(
                    number(Sysno::unlinkat),
                    [dir, tmp.as_ptr() as u64, 0, 0, 0, 0],
                );
            }
            return false;
        }
        false
    }
}

// Each record starts with its length and a lookup hint. The page offset
// preserves ADRP semantics. Neither this hint nor file metadata proves a hit.
fn key(pc: u64, first: u8, private: bool, hot: bool) -> u32 {
    (pc as u32 & 4095)
        | (u32::from(first) << 12)
        | (u32::from(private) << 20)
        | (u32::from(hot) << 21)
}
fn bucket(key: u32) -> usize {
    (key.wrapping_mul(0x9e3779b9) >> (32 - BUCKETS.ilog2())) as usize
}
fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

// A promoted graph depends on the current process's successor counts.
// Store offsets so the same observations can match after a slide.
pub type Observations = Vec<(u64, u64)>;

pub struct Archive {
    path: Vec<u8>,
    dev: u64,
    ino: u64,
    uid: u32,
    bytes: Vec<u8>,
    header: usize,
    start: usize,
    heads: Vec<u32>,
    chain: Vec<(u32, u32)>,
    dirty: bool,
    generated: usize,
    restored: usize,
    relocated: usize,
}

impl Archive {
    pub fn load(path: &[u8], features: Features) -> Option<Self> {
        let uid = euid()?;
        let path = absolute(path)?;
        let (dir, stat) = File::open_dir(&path, uid)?;
        // SAFETY: the linker script names the descriptor of the allocated
        // GNU build-id note produced by --build-id=sha1.
        let build = unsafe { translator_build_id };
        let header = format::header(build, GUEST, HOST, ABI as u8, features);
        let data = File::read(dir.0, uid).and_then(|data| format::verify(data, &header));
        // Keep no descriptor open across guest execution.
        drop(dir);
        let mut cache = Self {
            header: header.len(),
            start: header.len(),
            path,
            dev: stat.st_dev,
            ino: stat.st_ino,
            uid,
            bytes: header,
            heads: vec![0; BUCKETS],
            chain: Vec::new(),
            dirty: false,
            generated: 0,
            restored: 0,
            relocated: 0,
        };
        if let Some(data) = data {
            if let Some(size) = word(&data, cache.header) {
                if let Some(start) = cache
                    .header
                    .checked_add(4)
                    .and_then(|h| h.checked_add(size as usize))
                {
                    cache.start = start;
                }
            }
            if cache.start > cache.header
                && cache.start <= data.len()
                && cache.index(&data).is_some()
            {
                cache.bytes = data;
            } else {
                cache.start = cache.header;
                cache.heads.fill(0);
                cache.chain.clear();
            }
        }
        Some(cache)
    }

    fn index(&mut self, data: &[u8]) -> Option<()> {
        self.chain.reserve(data.len() / 512);
        let mut at = self.start;
        while at < data.len() {
            let len = word(data, at)? as usize;
            let head = &mut self.heads[bucket(word(data, at + 4)?)];
            if len < 9 || len > data.len() - at {
                return None;
            }
            self.chain.push((at as u32, *head));
            *head = self.chain.len() as u32;
            at += len;
        }
        Some(())
    }

    pub fn lookup(
        &mut self,
        maps: &mut Maps,
        pc: u64,
        base: usize,
        private: bool,
        hot: bool,
    ) -> Option<(Unit, Observations, bool)> {
        if self.chain.is_empty() || !maps.cacheable(pc) {
            return None;
        }
        let first = access::value::<u8>(pc)?;
        let tag = key(pc, first, private, hot);
        let mut index = self.heads[bucket(tag)];
        while index != 0 {
            let (at, next) = self.chain[index as usize - 1];
            index = next;
            let at = at as usize;
            let Some(record_tag) = word(&self.bytes, at + 4) else {
                continue;
            };
            if record_tag != tag {
                continue;
            }
            let Some(len) = word(&self.bytes, at) else {
                continue;
            };
            let Some(end) = at.checked_add(len as usize) else {
                continue;
            };
            let Some(kind) = self.bytes.get(at + 8).copied() else {
                continue;
            };
            let prefix = match kind {
                0 => &[][..],
                1 => &self.bytes[self.header + 4..self.start],
                _ => continue,
            };
            let Some(mut bytes) = self.bytes.get(at + 9..end) else {
                continue;
            };
            let mut observed = Vec::new();
            if hot {
                let Some((counts, size)) = format::decode_observations(bytes) else {
                    continue;
                };
                observed = counts;
                bytes = &bytes[size..];
            }
            let Some((mut unit, n)) = Unit::decode(bytes, LIMIT) else {
                continue;
            };
            if !unit.text.code.is_empty() || n == bytes.len() {
                continue;
            }
            let Some(total) = prefix.len().checked_add(bytes.len() - n) else {
                continue;
            };
            if total > LIMIT {
                continue;
            }
            unit.text.code.reserve_exact(total);
            unit.text.code.extend_from_slice(prefix);
            unit.text.code.extend_from_slice(&bytes[n..]);
            let Some(&(first_pc, _)) = unit.sources.first() else {
                continue;
            };
            let moved = first_pc != pc;
            if unit.guest == GUEST
                && unit.targets_in_range(epitaph::translation::START)
                && unit.relocate(HOST, pc, base).is_some()
                && unit.targets_in_range(epitaph::translation::START)
                && maps.validate(pc, &unit.sources)
            {
                return Some((unit, observed, moved));
            }
        }
        None
    }

    pub fn hit(&mut self, moved: bool) {
        self.restored += 1;
        self.relocated += usize::from(moved);
    }

    pub fn record(
        &mut self,
        maps: &Maps,
        unit: &mut Unit,
        private: bool,
        observed: Option<&Observations>,
    ) {
        let hot = observed.is_some();
        self.generated += 1;
        if !maps.eligible(&unit.sources)
            || !unit.validate(HOST)
            || !unit.targets_in_range(epitaph::translation::START)
            || observed.is_some_and(|counts| counts.len() > format::MAX_OBSERVATIONS)
        {
            return;
        }
        let (pc, source) = &unit.sources[0];
        // Each unit repeats its C entry and return sequence. Keep one
        // common copy and fall back to full text for a different prologue.
        let code = core::mem::take(&mut unit.text.code);
        if self.start == self.header {
            self.bytes
                .extend_from_slice(&(unit.entry as u32).to_le_bytes());
            self.bytes.extend_from_slice(&code[..unit.entry]);
            self.start = self.bytes.len();
        }
        if (4096..8192).contains(&self.bytes.len()) && self.bytes.capacity() < 1 << 20 {
            self.bytes.reserve_exact((1 << 20) - self.bytes.len());
        }
        let prefix = &self.bytes[self.header + 4..self.start];
        let shared = unit.entry == prefix.len() && code.starts_with(prefix);
        let skip = if shared { unit.entry } else { 0 };
        let at = self.bytes.len();
        self.bytes.extend_from_slice(&[0; 4]);
        self.bytes
            .extend_from_slice(&key(*pc, source[0], private, hot).to_le_bytes());
        self.bytes.push(u8::from(shared));
        if let Some(counts) = observed {
            format::encode_observations(counts, &mut self.bytes);
        }
        unit.encode(&mut self.bytes);
        let body = self.bytes.len();
        self.bytes.extend_from_slice(&code[skip..]);
        if unit
            .clear_bindings(HOST, skip, &mut self.bytes[body..])
            .is_none()
        {
            self.bytes.truncate(at);
            unit.text.code = code;
            return;
        }
        unit.text.code = code;
        let len = (self.bytes.len() - at) as u32;
        self.bytes[at..at + 4].copy_from_slice(&len.to_le_bytes());
        self.dirty = true;
        if self.bytes.len() + 8 > LIMIT {
            // Drop a quarter at a time to amortize compaction. Rebuild
            // the offsets because an exec attempt may return.
            let mut pos = self.start;
            while self.bytes.len() - pos > LIMIT * 3 / 4 {
                pos += word(&self.bytes, pos).unwrap() as usize;
            }
            self.bytes.drain(self.start..pos);
            self.chain.clear();
            self.heads.fill(0);
            let bytes = core::mem::take(&mut self.bytes);
            self.index(&bytes).unwrap();
            self.bytes = bytes;
        }
    }

    pub fn flush(&mut self, log: bool) {
        if self.dirty && euid() == Some(self.uid) {
            if let Some((dir, stat)) = File::open_dir(&self.path, self.uid) {
                if stat.st_dev == self.dev && stat.st_ino == self.ino {
                    format::seal(&mut self.bytes);
                    self.dirty = !File::publish(dir.0, self.uid, &self.bytes);
                    self.bytes.truncate(self.bytes.len() - 8);
                }
            }
        }
        if log {
            system::log(format_args!(
                "translator: generated={} restored={} relocated={} dirty={}\n",
                self.generated, self.restored, self.relocated, self.dirty
            ));
        }
    }
}
