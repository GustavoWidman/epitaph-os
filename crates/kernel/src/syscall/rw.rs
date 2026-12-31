//! Reading and writing files: the calls, and what they have in common with
//! the requests of a ring and of AIO, which read and write the same way but
//! find their file and their buffers elsewhere.

use alloc::{sync::Arc, vec::Vec};
use core::ops::Deref;

use abi::{rw::*, Errno, Iovec, OpenFlags};
use buffer::Buffer;
use vfs::{FileType, OpenFile};

use super::{between_steps, Result};
use crate::{
    cgroup::memory,
    mm::asked,
    process::{self, file_for_call, file_to_use, signal},
    sched, uaccess,
};

/// The most a `read` or `write` moves before it looks at the limits of the
/// caller's memory, or through a buffer of the kernel. A longer message goes
/// in one piece.
const IO_CHUNK: usize = 1 << 20;
/// The most one call moves, Linux's `MAX_RW_COUNT`.
pub(crate) const MAX_COUNT: usize = 0x7fff_f000;
/// `UIO_MAXIOV`.
const IOV_MAX: u64 = 1024;
/// How many vectors a call takes without an allocation.
const FEW: usize = 8;
const NOTHING: Iovec = Iovec {
    iov_base: 0,
    iov_len: 0,
};

/// How one read or write goes, where `RWF_*` flags say otherwise than the
/// file's own.
#[derive(Clone, Copy)]
pub(crate) struct Manner {
    /// The file's flags as they count for this transfer.
    pub flags: OpenFlags,
    /// Whether it fails with `EAGAIN` rather than wait.
    pub nowait: bool,
    /// Whether it is a write that a power cut leaves whole or not at all.
    pub atomic: bool,
}

impl Manner {
    /// As the file's own flags say.
    pub fn of(file: &OpenFile) -> Manner {
        Manner {
            flags: file.flags(),
            nowait: false,
            atomic: false,
        }
    }

    /// As the `RWF_*` flags in `raw` change the file's own.
    /// `EOPNOTSUPP` for a flag the kernel or the file does not know, and
    /// `EPERM` for writing over what an append-only file has.
    pub fn with_flags(file: &OpenFile, raw: u32, is_write: bool) -> Result<Manner> {
        let mut manner = Manner::of(file);
        let known =
            RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_NOWAIT | RWF_APPEND | RWF_NOAPPEND | RWF_ATOMIC;
        if raw & !known != 0 || raw & RWF_NOWAIT != 0 && !file.may_not_wait() {
            return Err(Errno::EOPNOTSUPP);
        }
        if raw & RWF_ATOMIC != 0 && !(is_write && atomic_units(file).is_some()) {
            return Err(Errno::EOPNOTSUPP);
        }
        if raw & RWF_APPEND != 0 && raw & RWF_NOAPPEND != 0 {
            return Err(Errno::EINVAL);
        }
        for (flag, means) in [
            (RWF_DSYNC, OpenFlags::O_DSYNC),
            (RWF_SYNC, OpenFlags::O_SYNC),
            (RWF_APPEND, OpenFlags::O_APPEND),
        ] {
            if raw & flag != 0 {
                manner.flags |= means;
            }
        }
        if raw & RWF_NOAPPEND != 0 && manner.flags.contains(OpenFlags::O_APPEND) {
            if is_append_only(file) {
                return Err(Errno::EPERM);
            }
            manner.flags = manner.flags & !OpenFlags::O_APPEND;
        }
        manner.nowait = raw & RWF_NOWAIT != 0;
        manner.atomic = raw & RWF_ATOMIC != 0;
        Ok(manner)
    }

    /// Runs `transfer`, which must not wait if this says so.
    pub fn run<T>(self, transfer: impl FnOnce() -> T) -> T {
        match self.nowait {
            true => sched::attempt(transfer),
            false => transfer(),
        }
    }
}

/// The least and the most bytes of a write that a power cut leaves whole, if
/// the file has such.
fn atomic_units(file: &OpenFile) -> Option<(u32, u32)> {
    let told = file.statx(vfs::flags::STATX_WRITE_ATOMIC);
    let units = (
        told.stx_atomic_write_unit_min,
        told.stx_atomic_write_unit_max,
    );
    (units.1 != 0).then_some(units)
}

/// Whether `file` can write `count` bytes at `offset` so that a power cut
/// leaves them whole or not at all. As on Linux they are a power of two, start
/// at a multiple of that, come from one buffer and go by `O_DIRECT`. One that
/// appends is refused, as nobody knows where it starts.
fn check_atomic(file: &OpenFile, offset: i64, flags: OpenFlags, count: u64) -> Result<()> {
    let (least, most) = atomic_units(file).ok_or(Errno::EOPNOTSUPP)?;
    let is_unit = count.is_power_of_two()
        && (u64::from(least)..=u64::from(most)).contains(&count)
        && (offset as u64).is_multiple_of(count);
    match () {
        () if !is_unit || flags.contains(OpenFlags::O_APPEND) => Err(Errno::EINVAL),
        () if !flags.contains(OpenFlags::O_DIRECT) => Err(Errno::EOPNOTSUPP),
        () => Ok(()),
    }
}

/// Whether nothing the file has may change, only come after it.
pub(crate) fn is_append_only(file: &OpenFile) -> bool {
    file.path()
        .is_some_and(|path| path.has_flag(vfs::flags::APPEND))
}

/// A sink for [`OpenFile::read_to`] that copies each piece to the user
/// buffer at `buf`, one after the other, up to the first byte it cannot
/// write, as Linux does.
pub(crate) fn to_user(mut buf: u64) -> impl FnMut(&[u8]) -> vfs::Result<usize> {
    move |bytes| {
        let copied = uaccess::copy_to_user_partial(buf, bytes);
        if copied == 0 && !bytes.is_empty() {
            return Err(Errno::EFAULT);
        }
        buf += copied as u64;
        Ok(copied)
    }
}

/// How many of `count` bytes go to or from `file` in one piece at most.
fn most_at_once(file: &OpenFile, count: usize) -> usize {
    match count > IO_CHUNK {
        true => file.longest_message().max(IO_CHUNK),
        false => IO_CHUNK,
    }
}

/// Reads up to `count` bytes of `file`, from `offset` on or from its own
/// position, and hands them to `sink`. A file that only comes up short at
/// its end is read to there, and any other once, as it may have no more for
/// now.
fn read_to(
    file: &OpenFile,
    offset: Option<i64>,
    count: u64,
    sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
) -> Result {
    let count = (count as usize).min(MAX_COUNT);
    let most = most_at_once(file, count);
    let mut done = 0;
    loop {
        let len = (count - done).min(most);
        let read = match offset {
            None => file.read_to(len, sink),
            Some(offset) => offset
                .checked_add(done as i64)
                .ok_or(Errno::EINVAL)
                .and_then(|at| file.pread_to(len, at, sink)),
        };
        match read {
            Ok(read) => {
                done += read;
                if read < len || done == count || !file.reads_whole() || interrupted() {
                    break;
                }
            }
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
    }
    file.accessed(done);
    Ok(done as u64)
}

/// Whether a long read or write is to end early: the caller is to end, or may
/// not have the memory to go on.
fn interrupted() -> bool {
    between_steps().is_err()
}

/// `EINVAL` for a user buffer `O_DIRECT` cannot take: one not aligned as
/// the file's disk needs.
fn check_direct(file: &OpenFile, buf: u64) -> Result<()> {
    match file.direct_alignment() {
        Some(align) if !buf.is_multiple_of(align) => Err(Errno::EINVAL),
        _ => Ok(()),
    }
}

/// [`check_direct`] for vectors, whose lengths count too.
pub(crate) fn check_direct_vectors(file: &OpenFile, vectors: &[Iovec]) -> Result<()> {
    match file.direct_alignment() {
        Some(align)
            if vectors
                .iter()
                .any(|vector| !(vector.iov_base | vector.iov_len).is_multiple_of(align)) =>
        {
            Err(Errno::EINVAL)
        }
        _ => Ok(()),
    }
}

/// Reads up to `count` bytes of `file` into the buffer at `buf`, from
/// `offset` on, or from the file's own position, which it moves.
pub(crate) fn read_buffer(file: &OpenFile, offset: Option<i64>, buf: u64, count: u64) -> Result {
    check_direct(file, buf)?;
    read_to(file, offset, count, &mut to_user(buf))
}

/// [`read_buffer`] into `vectors`, as if they were one buffer.
pub(crate) fn read_vectors(file: &OpenFile, offset: Option<i64>, vectors: &[Iovec]) -> Result {
    if let [vector] = vectors {
        return read_buffer(file, offset, vector.iov_base, vector.iov_len);
    }
    check_direct_vectors(file, vectors)?;
    read_to(file, offset, total(vectors), &mut to_vectors(vectors))
}

pub fn read(fd: i32, buf: u64, count: u64) -> Result {
    let file = file_for_call(fd)?;
    read_buffer(&file, None, buf, count)
}

pub fn pread64(fd: i32, buf: u64, count: u64, offset: i64) -> Result {
    let (file, offset) = positional(fd, offset)?;
    read_buffer(&file, offset, buf, count)
}

pub fn readv(fd: i32, iov: u64, count: u64) -> Result {
    let file = file_for_call(fd)?;
    read_vectors(&file, None, &CallVectors::read(iov, count)?)
}

pub fn preadv(fd: i32, iov: u64, count: u64, offset: i64) -> Result {
    let (file, offset) = positional(fd, offset)?;
    read_vectors(&file, offset, &CallVectors::read(iov, count)?)
}

/// `preadv2`: an offset of -1 is the file's own position.
pub fn preadv2(fd: i32, iov: u64, count: u64, offset: i64, flags: u32) -> Result {
    let (file, offset) = either(fd, offset)?;
    let vectors = CallVectors::read(iov, count)?;
    let manner = flagged(&file, flags, &vectors, false)?;
    manner.run(|| read_vectors(&file, offset, &vectors))
}

/// [`Manner::with_flags`], whose flags nobody looks at when there is nothing
/// to move.
fn flagged(file: &OpenFile, flags: u32, vectors: &[Iovec], is_write: bool) -> Result<Manner> {
    match total(vectors) {
        0 => Ok(Manner::of(file)),
        _ => Manner::with_flags(file, flags, is_write),
    }
}

/// The file `fd` is and where a transfer at `offset` goes, which is `None`
/// for a device that never looks at it, such as `/dev/null`.
fn positional(fd: i32, offset: i64) -> Result<(Arc<OpenFile>, Option<i64>)> {
    if offset < 0 {
        return Err(Errno::EINVAL);
    }
    let file = file_to_use(fd)?;
    if file.has_offsets() || file.is_path_only() {
        return Ok((file, Some(offset)));
    }
    // Said before what the descriptor may do is looked at.
    match file.ignores_offsets() {
        true => Ok((file, None)),
        false => Err(Errno::ESPIPE),
    }
}

/// The file `fd` is and where `preadv2` or `pwritev2` at `offset` goes.
fn either(fd: i32, offset: i64) -> Result<(Arc<OpenFile>, Option<i64>)> {
    match offset {
        -1 => Ok((file_to_use(fd)?, None)),
        offset => positional(fd, offset),
    }
}

/// Runs `write`, which changes the contents of `file`, and takes the
/// set-ID bits and the file capabilities away from a program on both sides
/// of it: before, so that nobody runs what it writes with them, and after,
/// for those set while it ran. `ENOMEM` if the contents would need memory
/// that the caller's control group may not have.
pub(super) fn writing<T>(file: &OpenFile, write: impl FnOnce() -> Result<T>) -> Result<T> {
    if is_regular(file) {
        memory::check()?;
    }
    shed_privileges(file)?;
    let result = write();
    shed_privileges(file)?;
    result
}

/// Whether a write to `file` goes through the page cache, which it cannot do
/// for a caller that must not wait.
pub(crate) fn writes_through_cache(file: &OpenFile) -> bool {
    is_regular(file) && file.direct_alignment().is_none()
}

fn is_regular(file: &OpenFile) -> bool {
    file.path()
        .is_some_and(|path| path.file_type() == FileType::Regular)
}

pub(super) fn shed_privileges(file: &OpenFile) -> Result<()> {
    match file.path() {
        Some(location) if file.writes_privileged() => location.shed_privileges(&process::cred()),
        _ => Ok(()),
    }
}

/// How many of `count` bytes may go to `file` at `offset`, or at its own
/// position: all, unless it is a regular file and they end past
/// `RLIMIT_FSIZE`.
pub(super) fn write_room(file: &OpenFile, offset: Option<i64>, count: u64) -> Result {
    if !process::limits_file_size() || !is_regular(file) {
        return Ok(count);
    }
    let offset = match offset {
        // The write itself refuses it.
        Some(offset) if offset < 0 => return Ok(count),
        Some(offset) => offset as u64,
        None => file.write_offset(),
    };
    process::file_size_room(offset, count)
}

/// Whether `file` is `/dev/null` open for writing, which takes any write
/// whole and never looks at its bytes.
fn discards(file: &OpenFile) -> bool {
    file.access().is_some_and(|access| access.writable()) && file.is_ops::<crate::dev::mem::Null>()
}

/// Writes the next `count` bytes of `source` to `file` as `manner` says, at
/// `offset` or at the file's own
/// position, one chunk at a time, unless the file takes less. An error after
/// some bytes went out reports those bytes. `gathered` is whether a file
/// that takes a buffer gets a chunk only if every byte of it could be read.
fn write_from(
    file: &OpenFile,
    offset: Option<i64>,
    manner: Manner,
    count: u64,
    mut source: Cursor<'_>,
) -> Result {
    if manner.nowait && writes_through_cache(file) {
        return Err(Errno::EOPNOTSUPP);
    }
    let flags = manner.flags;
    if manner.atomic {
        let Some(offset) = offset else {
            // It starts where the check says only if nobody moves the
            // position in between.
            return file.at_position(|offset| {
                let offset = i64::try_from(offset).map_err(|_| Errno::EINVAL)?;
                write_from(file, Some(offset), manner, count, source)
            });
        };
        check_atomic(file, offset, flags, count)?;
    }
    let room = write_room(file, offset, count)?;
    if manner.atomic && room < count {
        return Err(Errno::EFBIG);
    }
    let count = room.min(MAX_COUNT as u64) as usize;
    let mut piece = |done: usize, len: usize| -> Result<usize> {
        let fill = &mut |_: usize, dst: &mut [u8]| Ok(source.take(dst));
        let at = match offset {
            None => None,
            Some(offset) => Some(offset.checked_add(done as i64).ok_or(Errno::EINVAL)?),
        };
        let straight = match at {
            None => file.write_from(flags, len, fill),
            Some(at) => file.pwrite_from(flags, len, at, fill),
        };
        if let Some(written) = straight {
            return written;
        }
        memory::wait_for_room(len)?;
        let gather = &mut |buffer: &mut Buffer, len: usize| source.append(buffer, len);
        match at {
            None if done > 0 || signal::has_moved() > 0 => file.write_more(flags, len, gather),
            None => file.write_with(flags, len, gather),
            Some(at) => file.pwrite_as(flags, &vfs::gathered(len, gather)?, at),
        }
    };
    let most = most_at_once(file, count);
    let mut write = || {
        let mut done = 0;
        loop {
            let len = (count - done).min(most);
            match piece(done, len) {
                Ok(written) => {
                    done += written;
                    if written < len || done == count || interrupted() {
                        return Ok(done);
                    }
                }
                Err(err) if done == 0 => return Err(err),
                Err(_) => return Ok(done),
            }
        }
    };
    if count == 0 {
        return match offset {
            // It may take no writes, or an empty message.
            None if file.path().is_none() => file.write_as(flags, &[]).map(|_| 0),
            // Nothing for a stream, which might take it for an end.
            None if file.access().is_some_and(|access| access.writable()) => Ok(0),
            None => Err(Errno::EBADF),
            Some(_) => write().map(|_| 0),
        };
    }
    let written = writing(file, write)?;
    file.modified(written);
    Ok(written as u64)
}

/// Writes the `count` bytes at `buf` to `file` as `manner` says, at
/// `offset`, or at the file's own position, which it moves. A write to
/// `/dev/null` takes every byte without reading one, as on Linux.
pub(crate) fn write_buffer(
    file: &OpenFile,
    offset: Option<i64>,
    manner: Manner,
    buf: u64,
    count: u64,
) -> Result {
    check_direct(file, buf)?;
    if offset.is_none() && discards(file) {
        let count = count.min(MAX_COUNT as u64);
        file.modified(count as usize);
        return Ok(count);
    }
    write_from(file, offset, manner, count, Cursor::one(buf, count))
}

/// [`write_buffer`] from `vectors`. A file that takes a buffer gets them as
/// one, so that a terminal sees them in one piece, or as several when they
/// are long.
pub(crate) fn write_vectors(
    file: &OpenFile,
    offset: Option<i64>,
    manner: Manner,
    vectors: &[Iovec],
) -> Result {
    if let [vector] = vectors {
        return write_buffer(file, offset, manner, vector.iov_base, vector.iov_len);
    }
    check_direct_vectors(file, vectors)?;
    if manner.atomic {
        return Err(Errno::EINVAL);
    }
    let count = total(vectors);
    if offset.is_none() && discards(file) {
        file.modified(count as usize);
        return Ok(count);
    }
    write_from(file, offset, manner, count, Cursor::new(vectors))
}

pub fn write(fd: i32, buf: u64, count: u64) -> Result {
    let file = file_for_call(fd)?;
    write_buffer(&file, None, Manner::of(&file), buf, count)
}

pub fn pwrite64(fd: i32, buf: u64, count: u64, offset: i64) -> Result {
    let (file, offset) = positional(fd, offset)?;
    write_buffer(&file, offset, Manner::of(&file), buf, count)
}

pub fn writev(fd: i32, iov: u64, count: u64) -> Result {
    let file = file_for_call(fd)?;
    write_vectors(
        &file,
        None,
        Manner::of(&file),
        &CallVectors::read(iov, count)?,
    )
}

pub fn pwritev(fd: i32, iov: u64, count: u64, offset: i64) -> Result {
    let (file, offset) = positional(fd, offset)?;
    write_vectors(
        &file,
        offset,
        Manner::of(&file),
        &CallVectors::read(iov, count)?,
    )
}

/// `pwritev2`, as [`preadv2`].
pub fn pwritev2(fd: i32, iov: u64, count: u64, offset: i64, flags: u32) -> Result {
    let (file, offset) = either(fd, offset)?;
    let vectors = CallVectors::read(iov, count)?;
    let manner = flagged(&file, flags, &vectors, true)?;
    manner.run(|| write_vectors(&file, offset, manner, &vectors))
}

/// The buffers of a transfer, which most often are one.
pub(crate) enum Vectors {
    One([Iovec; 1]),
    Several(Vec<Iovec>),
}

impl Vectors {
    /// The one buffer of `len` bytes at `base`, cut short like those of
    /// [`iovecs`].
    pub fn one(base: u64, len: u64) -> Vectors {
        Vectors::One([Iovec {
            iov_base: base,
            iov_len: len.min(MAX_COUNT as u64),
        }])
    }

    /// Those that [`iovecs`] finds at `iov`.
    pub fn read(iov: u64, count: u64) -> Result<Vectors> {
        match count {
            1 => {
                let vector: Iovec = uaccess::read(iov)?;
                match i64::try_from(vector.iov_len) {
                    Ok(_) => Ok(Vectors::one(vector.iov_base, vector.iov_len)),
                    Err(_) => Err(Errno::EINVAL),
                }
            }
            count => iovecs(iov, count).map(Vectors::Several),
        }
    }

    /// How many bytes of the kernel's they take elsewhere.
    pub fn held(&self) -> u64 {
        match self {
            Vectors::One(_) => 0,
            Vectors::Several(several) => (several.capacity() * size_of::<Iovec>()) as u64,
        }
    }

    /// Leaves out the first `bytes` of what they name.
    pub fn advance(&mut self, mut bytes: u64) {
        let vectors = match self {
            Vectors::One(one) => &mut one[..],
            Vectors::Several(several) => &mut several[..],
        };
        for vector in vectors {
            let skipped = vector.iov_len.min(bytes);
            vector.iov_base += skipped;
            vector.iov_len -= skipped;
            bytes -= skipped;
        }
    }
}

impl Deref for Vectors {
    type Target = [Iovec];

    fn deref(&self) -> &[Iovec] {
        match self {
            Vectors::One(one) => one,
            Vectors::Several(several) => several,
        }
    }
}

/// The vectors at `iov`, cut short where they go past [`MAX_COUNT`] bytes
/// in all.
pub(crate) fn iovecs(iov: u64, count: u64) -> Result<Vec<Iovec>> {
    if count > IOV_MAX {
        return Err(Errno::EINVAL);
    }
    let mut vectors = asked::filled(NOTHING, count as usize)?;
    read_vectors_at(iov, &mut vectors)?;
    skip_moved(&mut vectors);
    Ok(vectors)
}

/// Those of one call, which are on its stack if they are few.
pub(crate) enum CallVectors {
    Few([Iovec; FEW], usize),
    Many(Vec<Iovec>),
}

impl CallVectors {
    /// Those that [`iovecs`] finds at `iov`.
    pub fn read(iov: u64, count: u64) -> Result<CallVectors> {
        if count > FEW as u64 {
            return iovecs(iov, count).map(CallVectors::Many);
        }
        let mut vectors = [NOTHING; FEW];
        let count = count as usize;
        read_vectors_at(iov, &mut vectors[..count])?;
        skip_moved(&mut vectors[..count]);
        Ok(CallVectors::Few(vectors, count))
    }
}

impl Deref for CallVectors {
    type Target = [Iovec];

    fn deref(&self) -> &[Iovec] {
        match self {
            CallVectors::Few(vectors, count) => &vectors[..*count],
            CallVectors::Many(vectors) => vectors,
        }
    }
}

fn read_vectors_at(iov: u64, vectors: &mut [Iovec]) -> Result<()> {
    uaccess::read_all(iov, vectors)?;
    let mut left = MAX_COUNT as u64;
    for vector in vectors {
        if i64::try_from(vector.iov_len).is_err() {
            return Err(Errno::EINVAL);
        }
        vector.iov_len = vector.iov_len.min(left);
        left -= vector.iov_len;
    }
    Ok(())
}

/// Leaves out of `vectors` what the call moved before a rest.
fn skip_moved(vectors: &mut [Iovec]) {
    let mut moved = signal::has_moved();
    for vector in vectors {
        if moved == 0 {
            return;
        }
        let skipped = moved.min(vector.iov_len);
        vector.iov_base = vector.iov_base.wrapping_add(skipped);
        vector.iov_len -= skipped;
        moved -= skipped;
    }
}

pub(crate) fn total(vectors: &[Iovec]) -> u64 {
    vectors.iter().map(|vector| vector.iov_len).sum()
}

/// Steps through vectors as if they were one buffer: `copy` moves up to a
/// length of bytes at an address, those from an index on, and returns how
/// many it moved, fewer at the first it could not.
pub(crate) struct Cursor<'a> {
    vectors: core::slice::Iter<'a, Iovec>,
    now: Iovec,
}

impl Cursor<'_> {
    pub fn new(vectors: &[Iovec]) -> Cursor<'_> {
        Cursor {
            vectors: vectors.iter(),
            ..Cursor::one(0, 0)
        }
    }

    /// Through the `len` bytes at `base`.
    pub fn one(base: u64, len: u64) -> Cursor<'static> {
        Cursor {
            vectors: [].iter(),
            now: Iovec {
                iov_base: base,
                iov_len: len,
            },
        }
    }

    /// Where the next bytes are, and how many are there in a row, but no more
    /// than `most`. `None` if there are no more.
    pub fn piece(&mut self, most: usize) -> Option<(u64, usize)> {
        while self.now.iov_len == 0 {
            self.now = *self.vectors.next()?;
        }
        Some((self.now.iov_base, (self.now.iov_len as usize).min(most)))
    }

    /// Leaves out the next `count` bytes.
    pub fn skip(&mut self, count: usize) {
        self.step(count, |_, _, len| len);
    }

    /// Copies the next bytes to `dst`, and returns how many it could.
    pub fn take(&mut self, dst: &mut [u8]) -> usize {
        self.step(dst.len(), |from, to, len| {
            uaccess::copy_from_user_partial(from, &mut dst[to..to + len])
        })
    }

    /// Appends the next `len` bytes to `buffer`, which has room for them, and
    /// returns how many it could.
    pub fn append(&mut self, buffer: &mut Buffer, len: usize) -> usize {
        self.step(len, |from, _, len| {
            uaccess::append_from_user(buffer, from, len)
        })
    }

    fn step(&mut self, len: usize, mut copy: impl FnMut(u64, usize, usize) -> usize) -> usize {
        let mut done = 0;
        while done < len {
            if self.now.iov_len == 0 {
                match self.vectors.next() {
                    Some(next) => self.now = *next,
                    None => break,
                }
                continue;
            }
            let take = (self.now.iov_len as usize).min(len - done);
            let copied = copy(self.now.iov_base, done, take);
            self.now.iov_base = self.now.iov_base.wrapping_add(copied as u64);
            self.now.iov_len -= copied as u64;
            done += copied;
            if copied < take {
                break;
            }
        }
        done
    }
}

/// A sink like [`to_user`]'s that fills one of `vectors` after the other.
pub(crate) fn to_vectors(vectors: &[Iovec]) -> impl FnMut(&[u8]) -> vfs::Result<usize> + '_ {
    let mut cursor = Cursor::new(vectors);
    move |bytes| {
        let done = cursor.step(bytes.len(), |to, from, len| {
            uaccess::copy_to_user_partial(to, &bytes[from..from + len])
        });
        match done {
            0 if !bytes.is_empty() => Err(Errno::EFAULT),
            done => Ok(done),
        }
    }
}
