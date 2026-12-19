//! Account allocated blocks, including active files. Only entries with a
//! recognized archive name and a matching owner can be reclaimed.
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::fs::{self, File, Metadata};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use unit::journal::Id;

use crate::directory::{Directory, Target};
use crate::history::State;
use crate::policy::Metrics;

pub fn page_size() -> io::Result<u64> {
    // SAFETY: sysconf takes no pointers.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if !(page as u64).is_power_of_two() || !(8..=524288).contains(&page) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(page as u64)
}

pub fn filesystem(fd: &File) -> io::Result<(u64, u64)> {
    let mut stats = std::mem::MaybeUninit::uninit();
    // SAFETY: the open descriptor is live and stats has the required size.
    if unsafe { libc::fstatvfs(fd.as_raw_fd(), stats.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatvfs succeeded.
    let stats = unsafe { stats.assume_init() };
    Ok((
        stats.f_blocks.saturating_mul(stats.f_frsize),
        stats.f_bavail.saturating_mul(stats.f_bsize),
    ))
}

#[derive(Default, Debug)]
pub struct Usage {
    pub used: u64,
    pub files: u64,
    pub next_expiry: Option<u64>,
}

struct Archive {
    name: String,
    meta: Metadata,
    time: u64,
    sequence: u64,
}

fn number(text: &str) -> Option<u64> {
    (text.len() == 16 && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u64::from_str_radix(text, 16).ok())
        .flatten()
}

pub(crate) fn parse(name: &str) -> Option<([u8; 16], u64, u64)> {
    let (stem, suffix) = name.split_once('@')?;
    Target::parse(stem)?;
    if let Some(s) = suffix.strip_suffix(".journal~") {
        let (time, random) = s.split_once('-')?;
        number(random)?;
        return Some(([0; 16], 0, number(time)?));
    }
    let (id, rest) = suffix.strip_suffix(".journal")?.split_once('-')?;
    let (seq, time) = rest.split_once('-')?;
    Some((Id::parse(id)?.bytes(), number(seq)?, number(time)?))
}

fn earliest(meta: &Metadata, mut time: u64) -> u64 {
    for (sec, ns) in [
        (meta.mtime(), meta.mtime_nsec()),
        (meta.atime(), meta.atime_nsec()),
        (meta.ctime(), meta.ctime_nsec()),
    ] {
        if sec > 0 {
            time = time.min(
                (sec as u64)
                    .saturating_mul(1_000_000)
                    .saturating_add(ns as u64 / 1000),
            );
        }
    }
    time
}

pub(crate) fn charge(meta: &Metadata) -> u64 {
    meta.blocks().saturating_mul(512)
}

impl Directory {
    fn scan(&self, mut visit: impl FnMut(String, Metadata) -> io::Result<()>) -> io::Result<Usage> {
        let mut usage = Usage::default();
        for entry in fs::read_dir(self.path())? {
            let entry = entry?;
            let name = entry.file_name();
            let bytes = name.as_encoded_bytes();
            if !bytes.ends_with(b".journal") && !bytes.ends_with(b".journal~") {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                // A concurrent vacuum can remove an archive between
                // readdir and stat, including during the opening scan.
                Err(_) if name.to_str().and_then(parse).is_some() => continue,
                Err(e) => return Err(e),
            };
            if !meta.is_file() {
                continue;
            }
            usage.used = usage.used.saturating_add(charge(&meta));
            usage.files += 1;
            if let Ok(name) = name.into_string() {
                visit(name, meta)?
            }
        }
        Ok(usage)
    }

    pub fn usage(&self) -> io::Result<Usage> {
        self.scan(|_, _| Ok(()))
    }

    /// Merge sequence-ordered domains by earliest timestamp. A single
    /// pairwise comparator would be non-transitive after clock rollback.
    pub fn vacuum(
        &self,
        metrics: &Metrics,
        now: u64,
        retention: u64,
        pinned: impl Fn(&str) -> bool,
    ) -> io::Result<Usage> {
        let mut domains: BTreeMap<[u8; 16], Vec<Archive>> = BTreeMap::new();
        let mut obsolete = Vec::new();
        let mut usage = self.scan(|name, meta| {
            let Some((domain, sequence, time)) = parse(&name) else {
                return Ok(());
            };
            if pinned(&name) {
                return Ok(());
            }
            let time = earliest(&meta, time);
            // An unreadable header still counts against usage, but it
            // cannot establish that this file is safe to delete.
            let Ok(state) = self.state(&name, &meta) else {
                return Ok(());
            };
            match state {
                State::Foreign => return Ok(()),
                State::Suspect if domain != [0; 16] => return Ok(()),
                State::Closed(head)
                    if domain != [0; 16]
                        && (domain != head.domain.bytes() || sequence != head.sequence) =>
                {
                    return Ok(())
                }
                _ => {}
            }
            if state == State::Empty || (retention > 0 && now.saturating_sub(time) > retention) {
                obsolete.push((name, meta));
                return Ok(());
            }
            domains.entry(domain).or_default().push(Archive {
                name,
                meta,
                time,
                sequence,
            });
            Ok(())
        })?;
        // Reclaim expired and empty files before assessing pressure on
        // useful history, even when the wall clock has moved backwards.
        for (name, meta) in obsolete {
            self.remove(&name, &meta)?;
            usage.used = usage.used.saturating_sub(charge(&meta));
            usage.files -= 1;
        }
        let mut queue = BinaryHeap::new();
        for (&domain, files) in &mut domains {
            files.sort_unstable_by(|a, b| {
                (b.sequence, b.time, &b.name).cmp(&(a.sequence, a.time, &a.name))
            });
            queue.push(Reverse((files.last().unwrap().time, domain)));
        }
        let mut available = filesystem(&self.fd)?.1;
        while let Some(Reverse((_, domain))) = queue.pop() {
            let files = domains.get_mut(&domain).unwrap();
            let item = files.pop().unwrap();
            if let Some(next) = files.last() {
                queue.push(Reverse((next.time, domain)))
            }
            let limit = metrics.limit(usage.used, available);
            let expiry = item.time.saturating_add(retention).saturating_add(1);
            if (metrics.max_files > 0 && usage.files > metrics.max_files)
                || (limit > 0 && usage.used > limit)
            {
                self.remove(&item.name, &item.meta)?;
                usage.used = usage.used.saturating_sub(charge(&item.meta));
                usage.files -= 1;
                available = filesystem(&self.fd)?.1;
            } else if retention > 0 {
                usage.next_expiry = Some(usage.next_expiry.unwrap_or(expiry).min(expiry));
            }
        }
        Ok(usage)
    }
}
