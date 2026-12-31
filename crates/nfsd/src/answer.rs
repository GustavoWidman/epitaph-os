//! What the server says to a request (`COMPOUND4res`). It is put together while
//! the operations are carried out, and never gets longer than the client said
//! it can take. The bytes of files are not copied into it.

use alloc::vec::Vec;

use buffer::Bytes;
use nfs::{
    attr::{write_list, Attribute, Attributes, Bitmap, Filesystem},
    handle::{Handle, StateId},
    ops::{Listing, Operation, SessionId, Turn, Verifier},
    record,
    rpc::{self, Refusal, AUTH_NONE, AUTH_SYS},
    xdr::{padding, Place, Reader, View, Writer, UNIT},
};

use crate::{
    serve::Written,
    state::{Holder, NewClient, OpenedSession},
    Outcome, Status,
};

/// What an operation that failed takes: its number, its status, and for some
/// kinds an empty bitmap, or whose lock is in the way without the name of its
/// owner.
const FAILED: usize = 10 * UNIT;

/// The most that is said of a change that went well.
const CHANGED: usize = 80;

/// Bytes that go in between those that were written.
#[derive(Clone, Debug)]
struct Lent {
    /// How many of the written ones come before.
    at: usize,
    bytes: Bytes,
}

#[derive(Debug)]
pub struct Answer {
    writer: Writer,
    record: Place,
    lent: Vec<Lent>,
    lent_len: usize,
    /// Where the results of the request begin.
    body: usize,
    status: Place,
    count: Place,
    operations: u32,
    last: Status,
    /// How long all of it may be, with the length of the record in front.
    most: usize,
    /// What the client hears if it would be longer.
    too_long: Status,
    has_failed: bool,
    /// Whose lock is in the way of the one that this operation is about.
    holder: Option<Holder>,
}

/// Where an operation begins.
#[derive(Clone, Copy, Debug)]
pub struct Mark {
    written: usize,
    lent: usize,
}

/// What a client is told of a file and of the filesystem that it is in.
#[derive(Clone, Copy, Debug)]
pub struct Details {
    pub file: Attributes,
    pub filesystem: Filesystem,
}

impl Details {
    /// All that there is.
    pub fn has(&self) -> Bitmap {
        let (file, filesystem) = (self.file.has, self.filesystem.has);
        Bitmap::of_words(merge(file.words(), filesystem.words()))
    }
}

fn merge<const N: usize>(mut words: [u32; N], other: [u32; N]) -> [u32; N] {
    let pairs = words.iter_mut().zip(other);
    pairs.for_each(|(word, other)| *word |= other);
    words
}

impl Answer {
    /// One without any operations, for the call with this number.
    pub fn new(xid: u32, tag: View<'_>, most: usize) -> Answer {
        let mut writer = Writer::new();
        let record = record::begin(&mut writer);
        rpc::reply(&mut writer, xid, None);
        let body = writer.len();
        let status = writer.later();
        writer.length(tag.len());
        tag.slices().for_each(|slice| writer.raw(slice));
        writer.raw(zeros(tag.len()));
        let count = writer.later();
        Answer {
            writer,
            record,
            lent: Vec::new(),
            lent_len: 0,
            body,
            status,
            count,
            operations: 0,
            last: Status::OK,
            most: most.saturating_add(UNIT),
            too_long: Status::REP_TOO_BIG,
            has_failed: false,
            holder: None,
        }
    }

    /// Has it be no longer than `most` from here on, or the client hears
    /// `too_long`.
    pub fn limit(&mut self, most: usize, too_long: Status) {
        let most = most.saturating_add(UNIT);
        if most < self.most {
            self.most = most;
            self.too_long = too_long;
        }
    }

    /// Says this of the whole request, without any operation.
    pub fn refuse(&mut self, status: Status) {
        self.last = status;
    }

    fn len(&self) -> usize {
        self.writer.len().saturating_add(self.lent_len)
    }

    /// The bytes that an operation may still have, with room left for the
    /// failure of the one after it.
    pub fn room(&self) -> usize {
        let used = self.len().saturating_add(FAILED);
        self.most.saturating_sub(used)
    }

    /// Sees to it that there is room to say what comes of a change, before it is
    /// made. A client that hears nothing of one would make it again.
    pub fn keep_room(&mut self) -> Outcome<()> {
        let used = self.len().saturating_add(CHANGED).saturating_add(FAILED);
        match used > self.most {
            true => Err(self.too_long),
            false => Ok(()),
        }
    }

    /// How the last operation went.
    pub fn status(&self) -> Status {
        self.last
    }

    pub fn operations(&self) -> u32 {
        self.operations
    }

    /// Begins the result of an operation as if it had gone well.
    pub fn begin(&mut self, operation: Operation) -> Mark {
        let mark = Mark {
            written: self.writer.len(),
            lent: self.lent.len(),
        };
        self.writer.u32(operation.0);
        self.writer.u32(Status::OK.0);
        self.operations = self.operations.saturating_add(1);
        mark
    }

    /// Ends the result that began at `mark`. If it failed, or has become too
    /// long, only the status is left of it.
    pub fn end(&mut self, mark: Mark, operation: Operation, outcome: Outcome<()>) -> Status {
        let is_too_long = self.len().saturating_add(FAILED) > self.most;
        let status = match outcome {
            Err(status) => status,
            Ok(()) if is_too_long => self.too_long,
            Ok(()) => Status::OK,
        };
        if status != Status::OK {
            self.take_back(mark);
            self.writer.u32(operation.0);
            self.writer.u32(status.0);
            if operation == Operation::SETATTR {
                // Nothing was set.
                Bitmap::default().write(&mut self.writer);
            }
            if let Some(holder) = self.holder.take().filter(|_| status == Status::DENIED) {
                self.write_holder(&holder);
            }
        }
        self.last = status;
        status
    }

    /// Has the operation fail for a lock that is in the way.
    pub fn deny(&mut self, holder: Holder) -> Status {
        self.holder = Some(holder);
        Status::DENIED
    }

    fn write_holder(&mut self, holder: &Holder) {
        let range = holder.span.range;
        self.writer.u64(range.start);
        self.writer.u64(range.len);
        self.writer.u32(if holder.span.is_write { 2 } else { 1 });
        self.writer.u64(holder.client);
        let len = holder.owner.len().saturating_add(UNIT);
        let len = len.saturating_add(padding(holder.owner.len()));
        // The name is only for those who look at it.
        match self.len().saturating_add(len) > self.most {
            true => self.writer.length(0),
            false => self.writer.opaque(&holder.owner),
        }
    }

    fn take_back(&mut self, mark: Mark) {
        self.writer.truncate(mark.written);
        for lent in self.lent.drain(mark.lent.min(self.lent.len())..) {
            self.lent_len = self.lent_len.saturating_sub(lent.bytes.len());
        }
    }

    pub fn handle(&mut self, handle: &Handle) {
        handle.write(&mut self.writer);
    }

    pub fn attributes(&mut self, wanted: Bitmap, details: &Details) {
        write_list(&mut self.writer, wanted, &details.file, &details.filesystem);
    }

    /// Of what was asked for, what the server knows and what it grants.
    pub fn access(&mut self, known: u32, granted: u32) {
        self.writer.u32(known);
        self.writer.u32(granted);
    }

    pub fn link(&mut self, target: &[u8]) {
        self.writer.opaque(target);
    }

    /// Bytes of a file. They stay where they are.
    pub fn data(&mut self, is_end: bool, data: Vec<Bytes>) {
        let len = data.iter().map(|bytes| bytes.len()).sum();
        self.writer.bool(is_end);
        self.writer.length(len);
        self.has_failed |= self.lent.try_reserve(data.len()).is_err();
        if self.has_failed {
            return;
        }
        let at = self.writer.len();
        for bytes in data.into_iter().filter(|bytes| !bytes.is_empty()) {
            self.lent_len = self.lent_len.saturating_add(bytes.len());
            self.lent.push(Lent { at, bytes });
        }
        self.writer.raw(zeros(len));
    }

    /// What a directory says of its change before something was done in it and
    /// after.
    pub fn changed(&mut self, [before, after]: [u64; 2]) {
        // Others may have changed it in between.
        self.writer.bool(false);
        self.writer.u64(before);
        self.writer.u64(after);
    }

    /// Which attributes were set.
    pub fn set(&mut self, set: Bitmap) {
        set.write(&mut self.writer);
    }

    /// A file that is open. `change` is that of the directory where it was
    /// looked up or made, and `set` what it has got.
    pub fn opened(&mut self, state: StateId, change: [u64; 2], set: Bitmap) {
        state.write(&mut self.writer);
        self.changed(change);
        // Locks are as those of POSIX: an owner may lock again what it has, and
        // let go of a part of it.
        const POSIX: u32 = 4;
        self.writer.u32(POSIX);
        self.set(set);
        // No delegation.
        self.writer.u32(0);
    }

    /// Bytes of a file have come, and how safe they are.
    pub fn written(&mut self, written: &Written) {
        self.writer.u32(written.count);
        self.writer.u32(written.stable as u32);
        self.writer.fixed(&written.verifier);
    }

    pub fn committed(&mut self, verifier: &Verifier) {
        self.writer.fixed(verifier);
    }

    pub fn state(&mut self, state: StateId) {
        state.write(&mut self.writer);
    }

    /// The kinds of credentials that a file takes.
    pub fn security(&mut self, flavors: &[u32]) {
        self.writer.length(flavors.len());
        flavors.iter().for_each(|&flavor| self.writer.u32(flavor));
    }

    pub fn statuses(&mut self, count: usize, statuses: impl Iterator<Item = Status>) {
        self.writer.length(count);
        statuses.for_each(|status| self.writer.u32(status.0));
    }

    /// `slots` is how many the client may use.
    pub fn sequence(&mut self, turn: &Turn, slots: u32) {
        self.writer.fixed(&turn.session);
        self.writer.u32(turn.sequence);
        self.writer.u32(turn.slot);
        let highest = slots.saturating_sub(1);
        self.writer.u32(highest);
        self.writer.u32(highest);
        self.writer.u32(0);
    }

    /// `name` tells this server from all others, and two addresses with the
    /// same one belong to one.
    pub fn introduce(&mut self, client: &NewClient, name: &[u8]) {
        self.writer.u64(client.id);
        self.writer.u32(client.sequence);
        self.writer.u32(client.flags);
        // The state is protected by nothing but its number.
        self.writer.u32(0);
        self.writer.u64(0);
        self.writer.opaque(name);
        self.writer.opaque(name);
        // Says nothing of which program it is.
        self.writer.length(0);
    }

    pub fn session(&mut self, session: &OpenedSession) {
        self.writer.fixed(&session.id);
        self.writer.u32(session.sequence);
        self.writer.u32(session.flags);
        session.fore.write(&mut self.writer);
        session.back.write(&mut self.writer);
    }

    pub fn bound(&mut self, session: &SessionId, fore: bool, back: bool) {
        self.writer.fixed(session);
        self.writer.u32(match (fore, back) {
            (true, true) => 3,
            (false, true) => 2,
            _ => 1,
        });
        // Not over RDMA.
        self.writer.bool(false);
    }

    /// Begins the entries of a directory.
    pub fn list(&mut self, listing: &Listing) -> Outcome<List<'_>> {
        // The verifier, the end of the entries, and whether they are all.
        const AROUND: usize = 8 + 2 * UNIT;
        let most = usize::try_from(listing.most).unwrap_or(usize::MAX);
        let most = most.checked_sub(AROUND).ok_or(Status::TOOSMALL)?;
        self.writer.fixed(&Verifier::default());
        let names = usize::try_from(listing.names).unwrap_or(usize::MAX);
        let room = self.room().saturating_sub(2 * UNIT);
        Ok(List {
            left: most.min(room),
            // 0 says nothing.
            names: if names == 0 { usize::MAX } else { names },
            wanted: listing.attributes,
            answer: self,
            has_any: false,
            stopped: None,
        })
    }

    /// The results as they are, to be said again if the client asks for them.
    pub fn body(&mut self) -> Outcome<Vec<u8>> {
        self.fill();
        let len = self.len().saturating_sub(self.body);
        let mut out = Vec::new();
        out.try_reserve_exact(len).map_err(|_| Status::DELAY)?;
        let mut skip = self.body;
        for part in parts(self.writer.written(), &self.lent) {
            let start = skip.min(part.len());
            skip = skip.saturating_sub(start);
            out.extend_from_slice(part.get(start..).unwrap_or_default());
        }
        Ok(out)
    }

    fn fill(&mut self) {
        self.writer.fill(self.status, self.last.0);
        self.writer.fill(self.count, self.operations);
    }

    /// The whole record, ready to go.
    pub fn finish(mut self) -> Outcome<Vec<Bytes>> {
        self.fill();
        if self.has_failed {
            return Err(Status::DELAY);
        }
        pieces(self.writer, self.record, self.lent)
    }
}

/// What was written with what is lent in between.
fn parts<'a>(written: &'a [u8], lent: &'a [Lent]) -> impl Iterator<Item = &'a [u8]> {
    let starts = core::iter::once(0).chain(lent.iter().map(|lent| lent.at));
    let ends = lent.iter().map(|lent| lent.at).chain([written.len()]);
    let between = starts.zip(ends);
    let lent = lent
        .iter()
        .map(|lent| lent.bytes.as_slice())
        .chain([&[][..]]);
    between
        .zip(lent)
        .flat_map(|((start, end), lent)| [written.get(start..end).unwrap_or_default(), lent])
}

fn pieces(mut writer: Writer, record: Place, lent: Vec<Lent>) -> Outcome<Vec<Bytes>> {
    let lent_len: usize = lent.iter().map(|lent| lent.bytes.len()).sum();
    let len = writer.len().saturating_add(lent_len);
    writer.fill(record, record::last_fragment(len).ok_or(Status::DELAY)?);
    let written = writer.finish().map_err(|_| Status::DELAY)?.bytes;
    let count = lent.len().saturating_mul(2).saturating_add(1);
    let mut out = Vec::new();
    out.try_reserve_exact(count).map_err(|_| Status::DELAY)?;
    let written = Bytes::from_vec(written);
    let mut from = 0;
    for Lent { at, bytes } in lent {
        if at > from {
            out.push(written.slice(from..at));
        }
        out.push(bytes);
        from = at;
    }
    if from < written.len() {
        out.push(written.slice(from..written.len()));
    }
    Ok(out)
}

/// The attributes that a file has of these, as they go over the wire.
pub fn values(wanted: Bitmap, details: &Details) -> Outcome<Vec<u8>> {
    let mut writer = Writer::new();
    write_list(&mut writer, wanted, &details.file, &details.filesystem);
    let written = writer.finish().map_err(|_| Status::DELAY)?.bytes;
    let pieces = [Bytes::from_vec(written)];
    let mut reader = Reader::new(&pieces);
    let values = Bitmap::read(&mut reader).and_then(|_| reader.opaque(usize::MAX)?.to_vec());
    values.map_err(|_| Status::DELAY)
}

/// What fills the last unit of `len` bytes.
fn zeros(len: usize) -> &'static [u8] {
    const ZEROS: &[u8] = &[0; UNIT];
    ZEROS.get(..padding(len)).unwrap_or_default()
}

/// A whole record that says what was kept of an earlier answer.
pub fn repeat(xid: u32, body: &[u8]) -> Outcome<Vec<Bytes>> {
    let mut writer = Writer::new();
    let record = record::begin(&mut writer);
    rpc::reply(&mut writer, xid, None);
    writer.raw(body);
    pieces(writer, record, Vec::new())
}

/// A whole record for a call that is not carried out, or, without a refusal,
/// one that has no results.
pub fn short(xid: u32, refusal: Option<Refusal>) -> Outcome<Vec<Bytes>> {
    let mut writer = Writer::new();
    let record = record::begin(&mut writer);
    rpc::reply(&mut writer, xid, refusal);
    pieces(writer, record, Vec::new())
}

/// The kinds of credentials that the server knows.
pub const FLAVORS: [u32; 2] = [AUTH_SYS, AUTH_NONE];

/// The entries of a directory, as many as the client wants or can take.
#[derive(Debug)]
pub struct List<'a> {
    answer: &'a mut Answer,
    wanted: Bitmap,
    /// Bytes that the entries may still take.
    left: usize,
    /// Bytes of names and cookies that the client would like.
    names: usize,
    has_any: bool,
    /// Why there is no next one.
    stopped: Option<Status>,
}

/// A file in a directory.
#[derive(Debug)]
pub struct Entry<'a> {
    /// Where to go on behind it.
    pub cookie: u64,
    pub name: &'a [u8],
    pub details: Outcome<Details>,
}

impl List<'_> {
    /// Adds an entry. Returns whether there may be another one.
    pub fn add(&mut self, entry: &Entry<'_>) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        if matches!(entry.name, b"." | b"..") {
            return true;
        }
        let is_wanted = self.wanted.has(Attribute::RDATTR_ERROR);
        let (wanted, details) = match entry.details {
            Ok(details) => (self.wanted, details),
            // It went while the directory was read.
            Err(Status::NOENT) => return true,
            Err(status) if is_wanted && status != Status::DELAY => {
                let only = Bitmap::of(&[Attribute::RDATTR_ERROR]);
                (only, failed(status))
            }
            Err(status) => return self.stop(status),
        };
        let start = self.answer.writer.len();
        let writer = &mut self.answer.writer;
        writer.bool(true);
        writer.u64(entry.cookie);
        writer.opaque(entry.name);
        let names = writer.len().saturating_sub(start);
        write_list(writer, wanted, &details.file, &details.filesystem);
        let len = writer.len().saturating_sub(start);
        if len > self.left || (self.has_any && names > self.names) {
            writer.truncate(start);
            return self.stop(Status::TOOSMALL);
        }
        self.left = self.left.saturating_sub(len);
        self.names = self.names.saturating_sub(names);
        self.has_any = true;
        self.names > 0
    }

    fn stop(&mut self, status: Status) -> bool {
        self.stopped = Some(status);
        false
    }

    /// Ends the entries, with which the directory ends or not.
    pub fn finish(self, is_end: bool) -> Outcome<()> {
        match self.stopped {
            // The client gets those before, and asks again for this one.
            Some(_) if self.has_any => {}
            Some(status) => return Err(status),
            None => {}
        }
        self.answer.writer.bool(false);
        self.answer.writer.bool(is_end && self.stopped.is_none());
        Ok(())
    }
}

/// What is said of a file that nothing can be said of.
fn failed(status: Status) -> Details {
    Details {
        file: Attributes {
            has: Bitmap::of(&[Attribute::RDATTR_ERROR]),
            error: status.0,
            ..Attributes::NONE
        },
        filesystem: Filesystem::default(),
    }
}
