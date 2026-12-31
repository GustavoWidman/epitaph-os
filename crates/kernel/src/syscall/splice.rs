//! `splice`, `tee`, `sendfile` and `copy_file_range`.
//!
//! A file on the reading side hands its pages' bytes straight to the
//! writing side, which copies them once, or not at all for `/dev/null`. A
//! pipe on the reading side has its bytes taken into a kernel buffer, and gets
//! those back that the other side did not take, so nothing is lost to a short
//! write; a pipe on the writing side is offered no more than it has room
//! for.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::{Errno, OpenFlags};
use vfs::{FileType, OpenFile, Whence};

use super::{
    between_steps,
    rw::{iovecs, to_vectors, total, write_room, writing, Cursor, MAX_COUNT},
    Result,
};
use crate::{
    cgroup::memory,
    inet::tcp::{packets::Packets, TcpSocket},
    mm::asked,
    pipe::{self, Claim, Parcel},
    process::{self, file, pass_gate, signal, Mm},
    uaccess,
};

/// The kernel buffer one call copies through.
const CHUNK: usize = 64 * 1024;
/// The most one read of a file that is not a pipe asks for. One that does
/// not keep its data in pages fills a buffer that large.
const FILE_CHUNK: usize = 1 << 20;

const SPLICE_F_MOVE: u32 = 1;
const SPLICE_F_NONBLOCK: u32 = 2;
const SPLICE_F_MORE: u32 = 4;
const SPLICE_F_GIFT: u32 = 8;
const SPLICE_FLAGS: u32 = SPLICE_F_MOVE | SPLICE_F_NONBLOCK | SPLICE_F_MORE | SPLICE_F_GIFT;

/// An offset a call takes by pointer: read before, written back after.
struct Offset {
    pointer: u64,
    value: i64,
}

impl Offset {
    fn read(pointer: u64) -> Result<Option<Offset>> {
        if pointer == 0 {
            return Ok(None);
        }
        let value: i64 = uaccess::read(pointer)?;
        if value < 0 {
            return Err(Errno::EINVAL);
        }
        Ok(Some(Offset { pointer, value }))
    }

    fn write_back(&self) -> Result<()> {
        uaccess::write(self.pointer, &self.value)
    }
}

fn value_of(offset: &mut Option<Offset>) -> Option<&mut i64> {
    offset.as_mut().map(|offset| &mut offset.value)
}

/// One side of a copy.
struct End<'a> {
    file: &'a OpenFile,
    pipe: bool,
    offset: Option<&'a mut i64>,
}

impl End<'_> {
    /// A file that passed on `count` bytes moves its offset past them.
    fn taken(&mut self, count: usize) {
        if let Some(offset) = &mut self.offset {
            **offset += count as i64;
        }
    }

    /// How much the writing side takes now: what a pipe has room for.
    fn room(&self, want: usize, nonblocking: bool) -> Result<usize> {
        if self.pipe {
            Ok(want.min(pipe::room(self.file, nonblocking)?))
        } else {
            Ok(want)
        }
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let written = match &mut self.offset {
            Some(offset) => {
                let written = self.file.pwrite(buf, **offset)?;
                **offset += written as i64;
                written
            }
            None => self.file.write(buf)?,
        };
        // What waited before a rest is through. The next write waits anew.
        signal::forget_left();
        Ok(written)
    }

    /// [`End::write`] of what `claim` has, which passes a pipe with the pages
    /// of programs that some of it is in.
    fn pass_on(&mut self, claim: &Claim, nonblocking: bool) -> Result<usize> {
        if !self.pipe {
            return self.write(claim.bytes());
        }
        let sent = claim.parcel()?.send(self.file, nonblocking)?;
        signal::forget_left();
        Ok(sent)
    }

    /// Whether it takes the pieces of several pages with one write: a file
    /// that is written through its pages.
    fn takes_runs(&self) -> bool {
        let direct = self.file.flags().contains(OpenFlags::O_DIRECT);
        !self.pipe && self.file.ops().is_none() && !direct
    }

    /// Writes `pieces` one after another and returns how many of their bytes
    /// the file took: with one write, which a file that is open with `O_SYNC`
    /// makes durable once. A file that became `O_DIRECT` since
    /// [`End::takes_runs`] takes them one by one.
    fn write_run(&mut self, pieces: &[&[u8]]) -> Result<usize> {
        let len = pieces.iter().map(|piece| piece.len()).sum();
        let mut fill = |done, to: &mut [u8]| Ok(vfs::copy_pieces(pieces, done, to));
        let flags = self.file.flags();
        let written = match &self.offset {
            Some(offset) => self.file.pwrite_from(flags, len, **offset, &mut fill),
            None => self.file.write_from(flags, len, &mut fill),
        };
        let Some(written) = written else {
            return self.write_each(pieces);
        };
        let written = written?;
        self.taken(written);
        Ok(written)
    }

    /// Writes `pieces` with a write for each, up to the first that is not
    /// taken whole. An error after some bytes were written reports those bytes.
    fn write_each(&mut self, pieces: &[&[u8]]) -> Result<usize> {
        let mut done = 0;
        for piece in pieces {
            match self.write(piece) {
                Ok(written) => {
                    done += written;
                    if written < piece.len() {
                        break;
                    }
                }
                Err(err) if done == 0 => return Err(err),
                Err(_) => break,
            }
        }
        Ok(done)
    }
}

/// Copies up to `len` bytes from `input` to `output`. Once some bytes
/// moved, a pipe that would block ends the copy instead. An error after
/// some bytes moved reports those bytes.
fn copy(input: &mut End, output: &mut End, len: usize, nonblocking: bool) -> Result<usize> {
    let len = len.min(MAX_COUNT);
    if !input.pipe {
        return match input.offset.is_none() && input.file.has_offsets() {
            true => copy_from_position(input.file, output, len, nonblocking),
            false => copy_from_file(input, output, len, nonblocking),
        };
    }
    // One write is one message to some files, which may be long.
    let room = len.min(CHUNK.max(output.file.longest_message()));
    memory::wait_for_room(room)?;
    let mut buf = asked::filled(0, room)?;
    let mut done = 0;
    while done < len {
        let blocking_ends = nonblocking || done > 0;
        let step = (|| {
            let want = output.room((len - done).min(buf.len()), blocking_ends)?;
            let claim = Claim::new(input.file, &mut buf[..want], blocking_ends)?;
            let read = claim.bytes().len();
            if read == 0 {
                return Ok((0, 0));
            }
            let written = output.pass_on(&claim, blocking_ends)?;
            claim.pass(written);
            Ok((read, written))
        })();
        match step {
            Ok((read, written)) => {
                done += written;
                if read == 0 || written < read || between_steps().is_err() {
                    break;
                }
            }
            Err(Errno::EAGAIN) if done > 0 => break,
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
    }
    Ok(done)
}

/// [`copy`] to what may be a program, whose privileges do not outlive a
/// change of its contents.
fn copy_to(input: &mut End, output: &mut End, len: usize, nonblocking: bool) -> Result<usize> {
    let file = output.file;
    let offset = output.offset.as_ref().map(|offset| **offset);
    let len = write_room(file, offset, len as u64)? as usize;
    writing(file, || copy(input, output, len, nonblocking))
}

/// Has the filesystem of both files copy, so that the bytes stay where they
/// are kept: `EOPNOTSUPP` or `EXDEV` if it cannot. Only one that hears of each
/// opening copies, so all others are through with the first look.
fn copy_inside(
    input: &OpenFile,
    in_offset: &mut Option<Offset>,
    output: &OpenFile,
    out_offset: &mut Option<Offset>,
    len: usize,
) -> Result<usize> {
    let (from, to) = (input.view().zip(output.inode())).ok_or(Errno::EOPNOTSUPP)?;
    let start = |offset: &Option<Offset>, file: &OpenFile| match offset {
        Some(offset) => Ok(offset.value as u64),
        None => file.seek(0, Whence::Cur),
    };
    let (offset, at) = (start(in_offset, input)?, start(out_offset, output)?);
    let len = write_room(output, Some(at as i64), len as u64)? as usize;
    let copied = writing(output, || from.copy_range(offset, &**to, at, len))?;
    for (own, file, start) in [(in_offset, input, offset), (out_offset, output, at)] {
        let end = start as i64 + copied as i64;
        match own {
            Some(own) => own.value = end,
            None => drop(file.seek(end, Whence::Set)?),
        }
    }
    Ok(copied)
}

/// Tells both watches of a copy. Only splice reports the destination first.
fn report_copy(input: &OpenFile, output: &OpenFile, moved: usize) {
    input.accessed(moved);
    output.modified(moved);
}

/// [`copy_from_file`] from the file's own position on, which is read once, and
/// moved once the copy ends: the output may wait for as long as another
/// program likes, and whoever uses the position meanwhile neither waits with
/// it nor changes what is copied.
fn copy_from_position(
    file: &OpenFile,
    output: &mut End,
    len: usize,
    nonblocking: bool,
) -> Result<usize> {
    let mut position = i64::try_from(file.position()).map_err(|_| Errno::EINVAL)?;
    let mut input = End {
        file,
        pipe: false,
        offset: Some(&mut position),
    };
    let copied = copy_from_file(&mut input, output, len, nonblocking)?;
    if copied > 0 {
        file.set_position(position as u64)?;
    }
    Ok(copied)
}

/// Copies from a file that is not a pipe: the output writes each piece
/// straight from the file's pages, with no buffer between them, and
/// `/dev/null` takes them without a copy at all. Another file takes the pieces
/// of several pages with one write, while they are held without a lock, so two
/// files may be copied to each other at the same time. Only a file that is
/// copied to itself has them go through a buffer, as a page cannot be copied
/// onto itself.
fn copy_from_file(
    input: &mut End,
    output: &mut End,
    len: usize,
    nonblocking: bool,
) -> Result<usize> {
    if let (Some(offset), Some(socket)) = (&mut input.offset, output.file.ops_as::<TcpSocket>()) {
        let sent = copy_to_tcp(input.file, **offset, &socket, output.file, len)?;
        **offset += sent as i64;
        return Ok(sent);
    }
    let to_itself = !output.pipe && input.file.shares_data_with(output.file);
    let in_runs = !to_itself && output.takes_runs();
    let mut buffer = Vec::new();
    // A file of messages gives one for each read that has room for it.
    let most = FILE_CHUNK.max(input.file.longest_message());
    let mut done = 0;
    while done < len {
        let blocking_ends = nonblocking || done > 0;
        let want = (len - done).min(most);
        let step = output.room(want, blocking_ends).and_then(|want| {
            let mut sink = |bytes: &[u8]| {
                if !to_itself {
                    return output.write(bytes);
                }
                buffer.clear();
                asked::grow(&mut buffer, bytes.len())?;
                buffer.extend_from_slice(bytes);
                output.write(&buffer)
            };
            let taken = match &input.offset {
                Some(offset) if in_runs => {
                    let mut sink = |pieces: &[&[u8]]| output.write_run(pieces);
                    input.file.pread_runs(want, **offset, &mut sink)?
                }
                Some(offset) => input.file.pread_to(want, **offset, &mut sink)?,
                None => input.file.read_to(want, &mut sink)?,
            };
            input.taken(taken);
            Ok((want, taken))
        });
        match step {
            Ok((want, taken)) => {
                done += taken;
                if taken < want || between_steps().is_err() {
                    break;
                }
            }
            Err(Errno::EAGAIN) if done > 0 => break,
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
    }
    Ok(done)
}

/// [`copy_from_file`] from `offset` on to a TCP socket, whose packets take many
/// pages each. The bytes are copied once, from the pages into the buffers that
/// the packets are made of.
fn copy_to_tcp(
    input: &OpenFile,
    offset: i64,
    socket: &TcpSocket,
    output: &OpenFile,
    len: usize,
) -> Result<usize> {
    let mut packets = Packets::new(socket, output.nonblocking(), input, offset as u64, len);
    let most = FILE_CHUNK.max(input.longest_message());
    let mut failure = None;
    while packets.gathered() < len {
        let done = packets.gathered();
        let want = (len - done).min(most);
        let at = offset.checked_add(done as i64).ok_or(Errno::EINVAL);
        match at.and_then(|at| input.pread_to(want, at, &mut |piece| Ok(packets.take(piece)))) {
            Ok(read) if read == want && between_steps().is_ok() => {}
            Ok(_) => break,
            Err(err) => {
                failure = Some(err);
                break;
            }
        }
    }
    match (packets.finish()?, failure) {
        (0, Some(err)) => Err(err),
        (sent, _) => Ok(sent),
    }
}

fn readable(file: &OpenFile) -> Result<()> {
    match file.access() {
        Some(access) if access.readable() => Ok(()),
        _ => Err(Errno::EBADF),
    }
}

fn writable(file: &OpenFile) -> Result<()> {
    match file.access() {
        Some(access) if access.writable() => Ok(()),
        _ => Err(Errno::EBADF),
    }
}

fn same_pipe(a: &OpenFile, b: &OpenFile) -> bool {
    a.stat().ino == b.stat().ino && a.stat().dev == b.stat().dev
}

pub fn splice(fd_in: i32, off_in: u64, fd_out: i32, off_out: u64, len: u64, flags: u32) -> Result {
    if len == 0 {
        return Ok(0);
    }
    pass_gate(&[fd_in, fd_out]);
    let (input, output) = (file(fd_in)?, file(fd_out)?);
    check_splice((&input, off_in != 0), (&output, off_out != 0), flags)?;
    let mut in_offset = Offset::read(off_in)?;
    let mut out_offset = Offset::read(off_out)?;
    let moved = splice_files(
        (&input, value_of(&mut in_offset)),
        (&output, value_of(&mut out_offset)),
        len,
        flags,
    )?;
    write_back(in_offset, out_offset)?;
    Ok(moved)
}

/// Whether `file`, which is no pipe, can be one side of a `splice`: not a
/// directory, a socket with a position, or an untyped file like an eventfd.
fn can_splice(file: &OpenFile, positioned: bool) -> bool {
    match file.path() {
        Some(path) => !path.is_dir(),
        None => match FileType::from_mode(file.stat().mode) {
            Some(FileType::Socket) => !positioned,
            Some(_) => true,
            None => false,
        },
    }
}

/// Checks the two files of a `splice`, each with whether it is given an
/// offset.
fn check_splice(
    (input, in_offset): (&OpenFile, bool),
    (output, out_offset): (&OpenFile, bool),
    flags: u32,
) -> Result<()> {
    if flags & !SPLICE_FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    readable(input)?;
    writable(output)?;
    let (in_pipe, out_pipe) = (pipe::is_pipe(input), pipe::is_pipe(output));
    if !in_pipe && !out_pipe {
        return Err(Errno::EINVAL);
    }
    if in_pipe && out_pipe && same_pipe(input, output) {
        return Err(Errno::EINVAL);
    }
    if (in_pipe && in_offset) || (out_pipe && out_offset) {
        return Err(Errno::ESPIPE);
    }
    if (!in_pipe && !can_splice(input, in_offset)) || (!out_pipe && !can_splice(output, out_offset))
    {
        return Err(Errno::EINVAL);
    }
    if !out_pipe && output.flags().contains(OpenFlags::O_APPEND) {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// `splice` between two open files, each from an offset that moves with the
/// bytes or from its own position.
pub(crate) fn splice_files(
    (input, in_offset): (&OpenFile, Option<&mut i64>),
    (output, out_offset): (&OpenFile, Option<&mut i64>),
    len: u64,
    flags: u32,
) -> Result {
    check_splice(
        (input, in_offset.is_some()),
        (output, out_offset.is_some()),
        flags,
    )?;
    let (in_pipe, out_pipe) = (pipe::is_pipe(input), pipe::is_pipe(output));
    let nonblocking = flags & SPLICE_F_NONBLOCK != 0
        || (in_pipe && input.nonblocking())
        || (out_pipe && output.nonblocking());
    let moved = copy_to(
        &mut End {
            file: input,
            pipe: in_pipe,
            offset: in_offset,
        },
        &mut End {
            file: output,
            pipe: out_pipe,
            offset: out_offset,
        },
        len as usize,
        nonblocking,
    )?;
    output.modified(moved);
    input.accessed(moved);
    Ok(moved as u64)
}

fn write_back(input: Option<Offset>, output: Option<Offset>) -> Result<()> {
    if let Some(offset) = input {
        offset.write_back()?;
    }
    if let Some(offset) = output {
        offset.write_back()?;
    }
    Ok(())
}

/// `tee`: copies bytes from one pipe to another without taking them from
/// the first.
pub fn tee(fd_in: i32, fd_out: i32, len: u64, flags: u32) -> Result {
    if len == 0 {
        return if flags & !SPLICE_FLAGS == 0 {
            Ok(0)
        } else {
            Err(Errno::EINVAL)
        };
    }
    tee_files(&*file(fd_in)?, &*file(fd_out)?, len, flags)
}

pub(crate) fn tee_files(input: &OpenFile, output: &OpenFile, len: u64, flags: u32) -> Result {
    if flags & !SPLICE_FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    readable(input)?;
    writable(output)?;
    if !pipe::is_pipe(input) || !pipe::is_pipe(output) || same_pipe(input, output) {
        return Err(Errno::EINVAL);
    }
    let nonblocking = flags & SPLICE_F_NONBLOCK != 0 || input.nonblocking() || output.nonblocking();
    let len = (len as usize).min(CHUNK);
    memory::wait_for_room(len)?;
    let mut buf = vec![0u8; len];
    let room = pipe::room(output, nonblocking)?;
    let parcel = Parcel::peek(input, &mut buf[..len.min(room)], nonblocking)?;
    if parcel.is_empty() {
        return Ok(0);
    }
    let moved = parcel.send(output, nonblocking)?;
    report_copy(input, output, moved);
    Ok(moved as u64)
}

/// `vmsplice`: puts the caller's pages in a pipe, where whoever reads them sees
/// what the caller stores there until then, or copies bytes from a pipe to the
/// caller's memory. It waits only for the first of them. With `SPLICE_F_GIFT`
/// the kernel could keep the pages, which it has no use for.
pub fn vmsplice(fd: i32, iov: u64, count: u64, flags: u32) -> Result {
    if flags & !SPLICE_FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    let file = file(fd)?;
    let access = file.access().ok_or(Errno::EBADF)?;
    let vectors = iovecs(iov, count)?;
    let len = total(&vectors) as usize;
    if len == 0 {
        return Ok(0);
    }
    if !pipe::is_pipe(&file) {
        return Err(Errno::EBADF);
    }
    let nonblocking = flags & SPLICE_F_NONBLOCK != 0;
    memory::wait_for_room(len.min(CHUNK))?;
    let into = access.writable();
    let mut buf = vec![0u8; if into { 0 } else { len.min(CHUNK) }];
    let mm = process::current().thread().mm();
    let mut done = 0;
    let mut source = Cursor::new(&vectors);
    let mut sink = to_vectors(&vectors);
    // How many bytes one step moves, and whether the pipe took fewer than it
    // was offered.
    let mut step = |left: usize, nonblocking: bool| -> Result<(usize, bool)> {
        if into {
            let want = left.min(pipe::room(&file, nonblocking)?);
            let parcel = lend(&mm, &mut source, want)?;
            let len = parcel.len();
            let sent = parcel.send(&file, nonblocking)?;
            return Ok((sent, sent < len));
        }
        let want = left.min(buf.len());
        let claim = Claim::new(&file, &mut buf[..want], nonblocking)?;
        let taken = sink(claim.bytes())?;
        claim.pass(taken);
        Ok((taken, false))
    };
    while done < len {
        match step(len - done, nonblocking || done > 0) {
            Ok((0, _)) => break,
            Ok((moved, is_full)) => {
                done += moved;
                if is_full || between_steps().is_err() {
                    break;
                }
            }
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
    }
    if into {
        file.modified(done);
    } else {
        file.accessed(done);
    }
    Ok(done as u64)
}

/// The next bytes of `source`, no more than `most`, as pages of the memory `mm`
/// that they are in. An error if nobody may read the first of them.
fn lend(mm: &Mm, source: &mut Cursor, most: usize) -> Result<Parcel<'static>> {
    let mut parcel = Parcel::of_lent();
    while let Some((start, len)) = source.piece(most - parcel.len()) {
        match parcel.lend(mm, start, len) {
            Ok(0) => break,
            Ok(lent) => source.skip(lent),
            Err(err) if parcel.is_empty() => return Err(err),
            Err(_) => break,
        }
    }
    Ok(parcel)
}

pub fn sendfile(out_fd: i32, in_fd: i32, offset: u64, count: u64) -> Result {
    pass_gate(&[in_fd, out_fd]);
    let (input, output) = (file(in_fd)?, file(out_fd)?);
    readable(&input)?;
    writable(&output)?;
    if output.flags().contains(OpenFlags::O_APPEND) {
        return Err(Errno::EINVAL);
    }
    if pipe::is_pipe(&input) {
        return Err(if offset == 0 {
            Errno::EINVAL
        } else {
            Errno::ESPIPE
        });
    }
    let mut in_offset = Offset::read(offset)?;
    let out_pipe = pipe::is_pipe(&output);
    let moved = copy_to(
        &mut End {
            file: &input,
            pipe: false,
            offset: value_of(&mut in_offset),
        },
        &mut End {
            file: &output,
            pipe: out_pipe,
            offset: None,
        },
        count as usize,
        out_pipe && output.nonblocking(),
    )?;
    report_copy(&input, &output, moved);
    write_back(in_offset, None)?;
    Ok(moved as u64)
}

/// Type checks precede access mode checks, including on a read-only directory.
pub(super) fn check_copy(input: &OpenFile, output: &OpenFile) -> Result<()> {
    let types = [input, output].map(|file| file.path().map(|path| path.file_type()));
    if types.contains(&Some(FileType::Directory)) {
        return Err(Errno::EISDIR);
    }
    if types != [Some(FileType::Regular); 2] {
        return Err(Errno::EINVAL);
    }
    readable(input)?;
    writable(output)?;
    if output.flags().contains(OpenFlags::O_APPEND) {
        return Err(Errno::EBADF);
    }
    Ok(())
}

pub fn copy_file_range(
    fd_in: i32,
    off_in: u64,
    fd_out: i32,
    off_out: u64,
    len: u64,
    flags: u32,
) -> Result {
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    pass_gate(&[fd_in, fd_out]);
    let (input, output) = (file(fd_in)?, file(fd_out)?);
    check_copy(&input, &output)?;
    if input.ops().is_some() || output.ops().is_some() {
        return Err(Errno::EINVAL);
    }
    let mut in_offset = Offset::read(off_in)?;
    let mut out_offset = Offset::read(off_out)?;
    let (source, destination) = input.path().zip(output.path()).ok_or(Errno::EINVAL)?;
    if !Arc::ptr_eq(source.filesystem(), destination.filesystem()) {
        return Err(Errno::EXDEV);
    }
    if destination.has_flag(vfs::flags::IMMUTABLE) {
        return Err(Errno::EPERM);
    }
    source.check_swap()?;
    destination.check_swap()?;
    let start = |offset: &Option<Offset>, file: &OpenFile| {
        offset.as_ref().map_or_else(
            || file.seek(0, Whence::Cur).map(|at| at as i64),
            |o| Ok(o.value),
        )
    };
    let (from, to) = (start(&in_offset, &input)?, start(&out_offset, &output)?);
    if [from, to]
        .iter()
        .any(|&at| (at as u64).checked_add(len).is_none())
    {
        return Err(Errno::EOVERFLOW);
    }
    let mut len = (len as usize).min(MAX_COUNT);
    if core::ptr::addr_eq(
        Arc::as_ptr(source.inode()),
        Arc::as_ptr(destination.inode()),
    ) {
        // The destination can extend the file as we copy.
        let available = input.stat().size.saturating_sub(from).max(0);
        len = len.min(available as usize);
        if from.abs_diff(to) < len as u64 {
            return Err(Errno::EINVAL);
        }
    }
    let moved = match copy_inside(&input, &mut in_offset, &output, &mut out_offset, len) {
        Err(Errno::EOPNOTSUPP | Errno::EXDEV) => copy_to(
            &mut End {
                file: &input,
                pipe: false,
                offset: value_of(&mut in_offset),
            },
            &mut End {
                file: &output,
                pipe: false,
                offset: value_of(&mut out_offset),
            },
            len,
            false,
        )?,
        copied => copied?,
    };
    report_copy(&input, &output, moved);
    write_back(in_offset, out_offset)?;
    Ok(moved as u64)
}
