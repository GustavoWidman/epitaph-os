//! A bounded snapshot of unlinked templates, read once before guest entry.
//! The checksum detects damage. Like the translator itself, the directory
//! must be trusted to supply native machine code.
use crate::{
    access,
    mappings::Maps,
    system::{self, number},
    ABI, GUEST, HOST,
};
use abi::{OpenFlags as Flags, Sysno, AT_FDCWD};
use alloc::{vec, vec::Vec};
use epitaph::call;
use translate::{Features, Unit};
mod format;

const LIMIT: usize = 8 << 20;
const BUCKETS: usize = 16384;
const DIR: u64 = AT_FDCWD as u64;
const NAME: &[u8] = if cfg!(target_arch = "aarch64") {
    b"/units-arm\0"
} else {
    b"/units-x86\0"
};

unsafe extern "C" {
    static translator_build_id: [u8; 20];
}

/// The sole policy for finding the cache. Resolve relative names before
/// the guest can change its working directory. Keep no guest descriptor.
pub fn directory(entry: &[u8]) -> Option<Vec<u8>> {
    let name = entry.strip_prefix(b"EPITAPH_TRANSLATOR_CACHE=")?;
    if name.is_empty() || name.len() > 4000 {
        return None;
    }
    if name.starts_with(b"/") {
        return Some(name.to_vec());
    }
    let mut cwd = [0u8; 4096];
    // SAFETY: getcwd has the full writable buffer for the duration of the call.
    let len = unsafe {
        call(
            number(Sysno::getcwd),
            [cwd.as_mut_ptr() as u64, 4096, 0, 0, 0, 0],
        )
    }
    .ok()? as usize;
    let mut path = cwd.get(..len.checked_sub(1)?)?.to_vec();
    path.push(b'/');
    path.extend_from_slice(name);
    Some(path)
}

struct File(u64);

impl Drop for File {
    fn drop(&mut self) {
        // SAFETY: close takes only the descriptor returned by openat.
        unsafe {
            let _ = call(number(Sysno::close), [self.0, 0, 0, 0, 0, 0]);
        }
    }
}
impl File {
    fn open(path: &[u8], mode: Flags) -> Option<Self> {
        let flags =
            (mode | Flags::O_CLOEXEC | Flags::O_NOFOLLOW | Flags::O_NONBLOCK).encode(system::HOST);
        // SAFETY: both paths are built with a trailing NUL and live through openat.
        unsafe {
            call(
                number(Sysno::openat),
                [DIR, path.as_ptr() as u64, flags.into(), 0o600, 0, 0],
            )
        }
        .ok()
        .map(Self)
    }
    fn read(path: &[u8]) -> Option<Vec<u8>> {
        let file = Self::open(path, Flags::O_RDONLY)?;
        // SAFETY: lseek takes only a descriptor, offset and whence.
        let size = unsafe { call(number(Sysno::lseek), [file.0, 0, 2, 0, 0, 0]) }.ok()? as usize;
        if !(8..=LIMIT).contains(&size) {
            return None;
        }
        let mut bytes = Vec::<u8>::with_capacity(size);
        // SAFETY: the allocation has room for size bytes, and only a
        // complete pread makes any of them visible to Rust.
        unsafe {
            let n = call(
                number(Sysno::pread64),
                [file.0, bytes.as_mut_ptr() as u64, size as u64, 0, 0, 0],
            )
            .ok()?;
            if n != size as u64 {
                return None;
            }
            bytes.set_len(size);
        }
        Some(bytes)
    }

    fn publish(path: &[u8], data: &[u8]) -> bool {
        // Bounded temporary names. A concurrent writer or a killed writer
        // can occupy a slot, but cannot truncate another writer's file.
        let mut tmp = path[..path.len() - 1].to_vec();
        tmp.extend_from_slice(b".tmp0\0");
        for slot in b'0'..=b'3' {
            tmp[path.len() + 3] = slot;
            let Some(file) = Self::open(&tmp, Flags::O_WRONLY | Flags::O_CREAT | Flags::O_EXCL)
            else {
                continue;
            };
            // SAFETY: write reads exactly the supplied slice or reports a short write.
            let n = unsafe {
                call(
                    number(Sysno::write),
                    [file.0, data.as_ptr() as u64, data.len() as u64, 0, 0, 0],
                )
            };
            drop(file);
            // SAFETY: both paths are live NUL-terminated strings. Only
            // the creator of this temporary name can publish or unlink it.
            unsafe {
                if n == Ok(data.len() as u64)
                    && call(
                        number(Sysno::renameat),
                        [DIR, tmp.as_ptr() as u64, DIR, path.as_ptr() as u64, 0, 0],
                    )
                    .is_ok()
                {
                    return true;
                }
                let _ = call(
                    number(Sysno::unlinkat),
                    [DIR, tmp.as_ptr() as u64, 0, 0, 0, 0],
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
    pub fn load(mut path: Vec<u8>, features: Features) -> Self {
        path.extend_from_slice(NAME);
        // SAFETY: the linker script names the descriptor of the allocated
        // GNU build-id note produced by --build-id=sha1.
        let build = unsafe { translator_build_id };
        let header = format::header(build, GUEST, HOST, ABI as u8, features);
        let mut cache = Self {
            header: header.len(),
            start: header.len(),
            path,
            bytes: header,
            heads: vec![0; BUCKETS],
            chain: Vec::new(),
            dirty: false,
            generated: 0,
            restored: 0,
            relocated: 0,
        };
        if let Some(data) =
            File::read(&cache.path).and_then(|data| format::verify(data, &cache.bytes))
        {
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
        cache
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
            if word(&self.bytes, at + 4)? != tag {
                continue;
            }
            let end = at + word(&self.bytes, at)? as usize;
            let prefix = match self.bytes[at + 8] {
                0 => &[][..],
                1 => &self.bytes[self.header + 4..self.start],
                _ => return None,
            };
            let mut bytes = &self.bytes[at + 9..end];
            let mut observed = Vec::new();
            if hot {
                let (counts, size) = format::decode_observations(bytes)?;
                observed = counts;
                bytes = &bytes[size..];
            }
            let (mut unit, n) = Unit::decode(bytes, LIMIT)?;
            if !unit.text.code.is_empty() || n == bytes.len() {
                return None;
            }
            let total = prefix.len().checked_add(bytes.len() - n)?;
            if total > LIMIT {
                return None;
            }
            unit.text.code.reserve_exact(total);
            unit.text.code.extend_from_slice(prefix);
            unit.text.code.extend_from_slice(&bytes[n..]);
            let moved = unit.sources.first()?.0 != pc;
            if unit.guest == GUEST
                && unit.relocate(HOST, pc, base).is_some()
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
        if self.dirty {
            format::seal(&mut self.bytes);
            self.dirty = !File::publish(&self.path, &self.bytes);
            self.bytes.truncate(self.bytes.len() - 8);
        }
        if log {
            system::log(format_args!(
                "translator: generated={} restored={} relocated={} dirty={}\n",
                self.generated, self.restored, self.relocated, self.dirty
            ));
        }
    }
}
