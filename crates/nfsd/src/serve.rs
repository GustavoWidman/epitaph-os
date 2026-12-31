//! Carries out requests. [`Host`] is where the files are, and what is known of
//! the clients.

use alloc::vec::Vec;

use buffer::Bytes;
use nfs::{
    attr::{Attribute, Bitmap, Changes, Kind},
    handle::{Handle, StateId},
    ops::{access, share, Listing, New, Operation, Turn, Verifier},
    rpc::{AUTH_NONE, AUTH_SYS},
    xdr::View,
};

use crate::{
    answer::{self, Answer, Details, Entry, FLAVORS},
    call::Call,
    connections::ConnectionId,
    limits::Limits,
    request::{
        check_comparison, Arguments, Claim, Introduction, Name, NewFile, NewSession, Opening,
        Request, NAME_MAX,
    },
    state::{is_special, Peer, Random, Shape, Started, State, Ticket, CLOSED},
    Outcome, Status,
};

/// The files of a server as one caller sees them, on one connection.
///
/// Every failure is what the client hears of it. A [`Status::DELAY`] has it ask
/// again later, so nothing here has to wait for long.
pub trait Host {
    /// A file, with the export that it was reached by.
    type File: Clone;
    /// A file that is open.
    type Open: Clone;

    /// Lets nobody else see or change the state for as long as `work` takes.
    fn with_state<T>(&self, work: impl FnOnce(&mut State<Self::Open>) -> T) -> T;

    /// Nanoseconds of a clock that nobody sets.
    fn now(&self) -> u64;

    /// Numbers that nobody can guess.
    fn random(&self) -> Random;

    /// Tells this server from all others.
    fn name(&self) -> &[u8];

    /// The top of all exports.
    fn root(&self) -> Outcome<Self::File>;

    /// The file that a client was given this handle for.
    fn find(&self, handle: &Handle) -> Outcome<Self::File>;

    fn handle(&self, file: &Self::File) -> Outcome<Handle>;

    fn kind(&self, file: &Self::File) -> Kind;

    /// Goes from a directory to what has this name in it, and on to what is
    /// mounted there if that is exported.
    fn look_up(&self, directory: &Self::File, name: &[u8]) -> Outcome<Self::File>;

    /// The directory that a directory is in. [`Status::NOENT`] at the top.
    fn parent(&self, directory: &Self::File) -> Outcome<Self::File>;

    /// The attributes that every file has.
    fn supported(&self) -> Bitmap;

    /// What there is to say of a file, at least as much of `wanted` as is
    /// supported.
    fn details(&self, file: &Self::File, wanted: Bitmap) -> Outcome<Details>;

    /// What the caller may do, of [`access`].
    fn access(&self, file: &Self::File) -> Outcome<u32>;

    fn read_link(&self, file: &Self::File) -> Outcome<Vec<u8>>;

    /// Opens a regular file for what [`share`] says.
    fn open(&self, file: &Self::File, access: u32) -> Outcome<Self::Open>;

    /// Reads up to `count` bytes. Also says whether the file ends behind them.
    fn read(&self, file: &Self::Open, offset: u64, count: u32) -> Outcome<(Vec<Bytes>, bool)>;

    /// Hands over the files of a directory behind `cookie`, until `add` says
    /// that it is enough. Returns whether that was all.
    fn list(
        &self,
        directory: &Self::File,
        cookie: u64,
        wanted: Bitmap,
        add: &mut dyn FnMut(&Entry<'_>) -> bool,
    ) -> Outcome<bool>;

    /// Makes a file that is not a regular one. Returns it, and which of the
    /// `changes` it has. If it fails there is no such file.
    fn create(
        &self,
        directory: &Self::File,
        name: &[u8],
        new: New<'_>,
        changes: &Changes,
    ) -> Outcome<(Self::File, Bitmap)>;

    /// Gives a file another name.
    fn link(&self, file: &Self::File, directory: &Self::File, name: &[u8]) -> Outcome<()>;

    /// Takes a name away, also that of an empty directory.
    fn remove(&self, directory: &Self::File, name: &[u8]) -> Outcome<()>;

    /// Moves what has the name `from` in one directory to `to` in another.
    fn rename(&self, from: (&Self::File, &[u8]), to: (&Self::File, &[u8])) -> Outcome<()>;

    /// Has a file have all of the `changes`. One with a size is a regular one,
    /// and `open` if the caller has it open to write.
    fn set(&self, file: &Self::File, open: Option<&Self::Open>, changes: &Changes) -> Outcome<()>;

    /// Whether the file may be reached with this kind of credential.
    fn takes(&self, file: &Self::File, flavor: u32) -> bool;
}

/// Bytes that tell a request from others.
const FINGERPRINT: usize = 256;

/// What a request came to.
pub struct Served {
    /// The record to send. `None` if there was no memory for one: the connection
    /// has to end then, so that the client asks again.
    pub reply: Option<Vec<Bytes>>,
    /// Its connection belongs to a session. When it ends, the state wants to
    /// [hear](State::disconnected) of it.
    pub has_session: bool,
}

/// Carries out a request.
pub fn serve<H: Host>(host: &H, peer: &Peer, connection: ConnectionId, call: Call<'_>) -> Served {
    let limits = host.with_state(|state| *state.limits());
    let answer = Answer::new(call.xid, call.request.tag, limits.message());
    let mut work = Work {
        host,
        peer,
        connection,
        limits,
        answer,
        ticket: None,
        has_session: false,
        current: None,
        saved: None,
    };
    let again = work.carry_out(&call);
    let has_session = work.has_session;
    let done = work.finish(call.xid, again);
    // Whatever this ended is closed when nobody waits for the state.
    while let Some(file) = host.with_state(State::take_gone) {
        drop(file);
    }
    Served {
        reply: done.ok(),
        has_session,
    }
}

/// A file that operations work on, and the state that one of them left.
struct Chosen<F> {
    file: F,
    handle: Handle,
    state: Option<StateId>,
}

impl<F: Clone> Clone for Chosen<F> {
    fn clone(&self) -> Chosen<F> {
        Chosen {
            file: self.file.clone(),
            ..*self
        }
    }
}

struct Work<'a, H: Host> {
    host: &'a H,
    peer: &'a Peer,
    connection: ConnectionId,
    limits: Limits,
    answer: Answer,
    /// The place of the request in its session.
    ticket: Option<Ticket>,
    /// See [`Served`].
    has_session: bool,
    current: Option<Chosen<H::File>>,
    saved: Option<Chosen<H::File>>,
}

/// What to say of a request that was carried out before.
struct Again(Vec<u8>);

impl<H: Host> Work<'_, H> {
    /// Goes through the operations up to the first that fails.
    fn carry_out(&mut self, call: &Call<'_>) -> Option<Again> {
        let mut request = call.request.clone();
        if !self.limits.speaks(request.minor) {
            self.answer.refuse(Status::MINOR_VERS_MISMATCH);
            return None;
        }
        for at in 0..request.count {
            let (operation, arguments) = request.operation();
            let is_last = at.saturating_add(1) == request.count;
            let mark = self.answer.begin(operation);
            let outcome = arguments.and_then(|arguments| {
                check_order(operation, at, request.count)?;
                if let Arguments::Sequence(turn, is_kept) = arguments {
                    return self.begin(call, &request, &turn, is_kept);
                }
                if is_change(operation) {
                    self.answer.keep_room()?;
                }
                self.operate(arguments, is_last)?;
                self.check_flavor(operation, &request, is_last)?;
                Ok(None)
            });
            let (outcome, again) = match outcome {
                Ok(again) => (Ok(()), again),
                Err(status) => (Err(status), None),
            };
            let status = self.answer.end(mark, operation, outcome);
            match again {
                Some(Some(body)) => return Some(Again(body)),
                // The operations behind it are not carried out twice.
                Some(None) => {
                    let (operation, _) = request.operation();
                    let mark = self.answer.begin(operation);
                    let outcome = Err(Status::RETRY_UNCACHED_REP);
                    self.answer.end(mark, operation, outcome);
                    return None;
                }
                None if status != Status::OK => return None,
                None => {}
            }
        }
        None
    }

    /// Gives the slot back, and puts the record together.
    fn finish(mut self, xid: u32, again: Option<Again>) -> Outcome<Vec<Bytes>> {
        if let Some(Again(body)) = again {
            return answer::repeat(xid, &body);
        }
        if let Some(ticket) = self.ticket {
            let body = match ticket.is_kept {
                true => self.answer.body().ok(),
                false => None,
            };
            let now = self.host.now();
            self.host
                .with_state(|state| state.finish(now, &ticket, body));
        }
        self.answer.finish()
    }

    /// Finds the place of the request in its session (SEQUENCE). Returns what
    /// was said to it before, if it was carried out already.
    fn begin(
        &mut self,
        call: &Call<'_>,
        rest: &Request<'_>,
        turn: &Turn,
        is_kept: bool,
    ) -> Outcome<Option<Option<Vec<u8>>>> {
        let mut start = [0; FINGERPRINT];
        let first = rest.start(FINGERPRINT);
        let start = start.get_mut(..first.len()).ok_or(Status::SERVERFAULT)?;
        first.copy_to(start);
        let shape = Shape {
            operations: call.request.count,
            len: call.len,
            who: self.peer.who,
            start,
            rest: rest.left(),
        };
        let now = self.host.now();
        let started = self
            .host
            .with_state(|state| state.start(now, self.connection, turn, is_kept, &shape))?;
        self.has_session = true;
        let ticket = match started {
            Started::New(ticket) => ticket,
            Started::Again(body, slots) => {
                self.answer.sequence(turn, slots);
                return Ok(Some(body));
            }
        };
        self.answer.sequence(turn, ticket.slots);
        let most = |len: u32| usize::try_from(len).unwrap_or(usize::MAX);
        self.answer
            .limit(most(ticket.most_reply), Status::REP_TOO_BIG);
        if is_kept {
            self.answer
                .limit(most(ticket.most_kept), Status::REP_TOO_BIG_TO_CACHE);
        }
        self.ticket = Some(ticket);
        Ok(None)
    }

    fn operate(&mut self, arguments: Arguments<'_>, is_last: bool) -> Outcome<()> {
        match arguments {
            Arguments::Refused(status) => Err(status),
            Arguments::Introduce(introduction) => self.introduce(&introduction),
            Arguments::CreateSession(new) => self.create_session(&new),
            Arguments::DestroySession(id) => {
                let ticket = self.ticket;
                self.host
                    .with_state(|state| state.destroy_session(&id, ticket.as_ref(), is_last))
            }
            Arguments::DestroyClient(id) => self.host.with_state(|state| state.leave(id)),
            Arguments::BindConnection(id, directions) => {
                let connection = self.connection;
                let bound = self
                    .host
                    .with_state(|state| state.bind(connection, &id, directions));
                let (fore, back) = bound?;
                self.has_session = true;
                self.answer.bound(&id, fore, back);
                Ok(())
            }
            _ => self.operate_in_session(arguments),
        }
    }

    fn operate_in_session(&mut self, arguments: Arguments<'_>) -> Outcome<()> {
        let ticket = self.ticket.ok_or(Status::OP_NOT_IN_SESSION)?;
        match arguments {
            Arguments::CallBackBy(program) => {
                self.host
                    .with_state(|state| state.call_back_by(&ticket, program));
                Ok(())
            }
            Arguments::ReclaimComplete {
                one_filesystem: true,
            } => self.chosen().map(drop),
            Arguments::ReclaimComplete { .. } => self
                .host
                .with_state(|state| state.complete_reclaim(ticket.client)),
            Arguments::FreeState(state) => {
                let state = self.resolve(state)?;
                self.host
                    .with_state(|known| known.free(ticket.client, &state))
            }
            Arguments::TestStates(states) => {
                // The lock is taken for each, as there may be many.
                let count = states.count;
                let host = self.host;
                let test = |state| host.with_state(|known| known.test(ticket.client, &state));
                if count.saturating_mul(4) > self.answer.room() {
                    return Err(Status::REP_TOO_BIG);
                }
                self.answer.statuses(count, states.map(test));
                Ok(())
            }
            Arguments::PutRoot => {
                let file = self.host.root()?;
                self.choose(file)
            }
            Arguments::PutHandle(handle) => {
                if handle == Handle::NONE {
                    return Err(Status::BADHANDLE);
                }
                let file = self.host.find(&handle)?;
                self.current = Some(Chosen {
                    file,
                    handle,
                    state: None,
                });
                Ok(())
            }
            Arguments::Restore => {
                let saved = self.saved.clone().ok_or(Status::NOFILEHANDLE)?;
                self.current = Some(saved);
                Ok(())
            }
            _ => self.operate_on_file(arguments, &ticket),
        }
    }

    /// Whether the file that `operation` went to may be reached with the
    /// caller's kind of credential. Not asked if nothing is done with the file,
    /// and not before operations with which a client finds out what the right
    /// kind is (RFC 8881, section 2.6.3.1).
    fn check_flavor(&self, operation: Operation, rest: &Request<'_>, is_last: bool) -> Outcome<()> {
        if is_last || !goes_to_file(operation) || finds_flavor(rest.clone().operation().0) {
            return Ok(());
        }
        let flavor = match self.peer.who {
            Some(_) => AUTH_SYS,
            None => AUTH_NONE,
        };
        let is_taken =
            (self.current.as_ref()).is_none_or(|chosen| self.host.takes(&chosen.file, flavor));
        is_taken.then_some(()).ok_or(Status::WRONGSEC)
    }

    /// The current file, which all operations from here on need.
    fn chosen(&self) -> Outcome<&Chosen<H::File>> {
        self.current.as_ref().ok_or(Status::NOFILEHANDLE)
    }

    fn choose(&mut self, file: H::File) -> Outcome<()> {
        let handle = self.host.handle(&file)?;
        self.current = Some(Chosen {
            file,
            handle,
            state: None,
        });
        Ok(())
    }

    /// The current file, if it is a directory.
    fn directory(&self) -> Outcome<H::File> {
        self.as_directory(self.chosen()?)
    }

    fn as_directory(&self, chosen: &Chosen<H::File>) -> Outcome<H::File> {
        match self.host.kind(&chosen.file) {
            Kind::Directory => Ok(chosen.file.clone()),
            Kind::Link => Err(Status::SYMLINK),
            _ => Err(Status::NOTDIR),
        }
    }

    fn saved(&self) -> Outcome<&Chosen<H::File>> {
        self.saved.as_ref().ok_or(Status::NOFILEHANDLE)
    }

    /// What tells the client whether it still knows a directory.
    fn change_of(&self, directory: &H::File) -> Outcome<u64> {
        let change = Bitmap::of(&[Attribute::CHANGE]);
        Ok(self.host.details(directory, change)?.file.change)
    }

    /// Says how a directory has changed. That is done, so nothing here fails.
    fn changed(&mut self, directory: &H::File, before: u64) {
        let after = self.change_of(directory);
        // Another one than before has the client look for itself.
        let after = after.unwrap_or(before.wrapping_add(1));
        self.answer.changed([before, after]);
    }

    fn operate_on_file(&mut self, arguments: Arguments<'_>, ticket: &Ticket) -> Outcome<()> {
        let chosen = self.chosen()?.clone();
        match arguments {
            Arguments::Save => {
                self.saved = Some(chosen);
                Ok(())
            }
            Arguments::GetHandle => {
                self.answer.handle(&chosen.handle);
                Ok(())
            }
            Arguments::GetAttributes(wanted) => self.get_attributes(&chosen.file, wanted),
            Arguments::Compare {
                wants_same,
                attributes,
                has_more,
                values,
            } => {
                check_comparison(attributes, has_more, self.host.supported())?;
                let is_same = self.is_same(&chosen, attributes, values)?;
                match (is_same, wants_same) {
                    (true, false) => Err(Status::SAME),
                    (false, true) => Err(Status::NOT_SAME),
                    _ => Ok(()),
                }
            }
            Arguments::Access(wanted) => self.access(&chosen.file, wanted),
            Arguments::LookUp(name) => {
                let file = self.look_up(&name)?;
                self.choose(file)
            }
            Arguments::LookUpParent => {
                let file = self.host.parent(&self.directory()?)?;
                self.choose(file)
            }
            Arguments::Security(name) => {
                let file = self.look_up(&name)?;
                self.security(&file)
            }
            Arguments::SecurityHere { of_parent: true } => {
                let file = self.host.parent(&self.directory()?)?;
                self.security(&file)
            }
            Arguments::SecurityHere { .. } => self.security(&chosen.file),
            Arguments::ReadLink => {
                if self.host.kind(&chosen.file) != Kind::Link {
                    return Err(Status::WRONG_TYPE);
                }
                let target = self.host.read_link(&chosen.file)?;
                self.answer.link(&target);
                Ok(())
            }
            Arguments::List(listing) => self.list(&listing),
            Arguments::Open(opening) => self.open(&opening, ticket),
            Arguments::Close(state) => self.close(state, &chosen, ticket),
            Arguments::Read {
                state,
                offset,
                count,
            } => self.read(&chosen, ticket, state, offset, count),
            Arguments::Create { new, name, changes } => self.create(new, &name, changes),
            Arguments::Link(name) => self.link(&name),
            Arguments::Remove(name) => {
                let directory = self.directory()?;
                let mut place = [0; NAME_MAX];
                let name = name.copy_to(&mut place);
                let before = self.change_of(&directory)?;
                self.host.remove(&directory, name)?;
                self.changed(&directory, before);
                Ok(())
            }
            Arguments::Rename { from, to } => self.rename(&from, &to),
            Arguments::SetAttributes { state, changes } => {
                self.set_attributes(&chosen, ticket, state, &changes)
            }
            // All others have been dealt with.
            _ => Err(Status::SERVERFAULT),
        }
    }

    fn introduce(&mut self, introduction: &Introduction<'_>) -> Outcome<()> {
        let (now, Random([random, _])) = (self.host.now(), self.host.random());
        let random = u32::try_from(random >> 32).unwrap_or(0);
        let client = self
            .host
            .with_state(|state| state.introduce(now, self.peer, introduction, random))?;
        self.answer.introduce(&client, self.host.name());
        Ok(())
    }

    fn create_session(&mut self, new: &NewSession) -> Outcome<()> {
        let mut new = *new;
        let most = u32::try_from(self.limits.message()).unwrap_or(u32::MAX);
        new.fore.most_request = new.fore.most_request.min(most);
        new.fore.most_reply = new.fore.most_reply.min(most);
        let (now, random) = (self.host.now(), self.host.random());
        let session = self.host.with_state(|state| {
            state.create_session(now, self.peer, self.connection, &new, random)
        })?;
        self.has_session = true;
        self.answer.session(&session);
        Ok(())
    }

    fn get_attributes(&mut self, file: &H::File, wanted: Bitmap) -> Outcome<()> {
        let sets = Bitmap::of(&[Attribute::TIME_ACCESS_SET, Attribute::TIME_MODIFY_SET]);
        if !wanted.and(sets).is_empty() {
            return Err(Status::INVAL);
        }
        let wanted = wanted.and(self.host.supported());
        let details = self.host.details(file, wanted)?;
        self.answer.attributes(wanted, &details);
        Ok(())
    }

    fn is_same(
        &self,
        chosen: &Chosen<H::File>,
        attributes: Bitmap,
        values: View<'_>,
    ) -> Outcome<bool> {
        let details = self.host.details(&chosen.file, attributes)?;
        let own = answer::values(attributes, &details)?;
        Ok(own.iter().eq(values.slices().flatten()))
    }

    fn access(&mut self, file: &H::File, wanted: u32) -> Outcome<()> {
        const ALL: u32 = access::READ
            | access::LOOKUP
            | access::MODIFY
            | access::EXTEND
            | access::DELETE
            | access::EXECUTE;
        // To search is for directories, and to execute for all others.
        let known = wanted
            & match self.host.kind(file) {
                Kind::Directory => ALL & !access::EXECUTE,
                _ => ALL & !(access::LOOKUP | access::DELETE),
            };
        let granted = self.host.access(file)?;
        self.answer.access(known, known & granted);
        Ok(())
    }

    fn look_up(&self, name: &Name<'_>) -> Outcome<H::File> {
        let mut place = [0; NAME_MAX];
        let name = name.copy_to(&mut place);
        self.host.look_up(&self.directory()?, name)
    }

    fn create(&mut self, new: NewFile<'_>, name: &Name<'_>, mut changes: Changes) -> Outcome<()> {
        let directory = self.directory()?;
        let mut place = [0; NAME_MAX];
        let name = name.copy_to(&mut place);
        // None of these has one that somebody chooses.
        changes.size = None;
        let target;
        let new = match new {
            NewFile::Directory => New::Directory,
            NewFile::Link(path) => {
                target = path.to_vec().map_err(|_| Status::DELAY)?;
                New::Link(&target)
            }
            NewFile::BlockDevice(major, minor) => New::BlockDevice(major, minor),
            NewFile::CharacterDevice(major, minor) => New::CharacterDevice(major, minor),
            NewFile::Socket => New::Socket,
            NewFile::Fifo => New::Fifo,
        };
        let before = self.change_of(&directory)?;
        let (file, set) = self.host.create(&directory, name, new, &changes)?;
        self.changed(&directory, before);
        self.answer.set(set);
        self.choose(file)
    }

    fn link(&mut self, name: &Name<'_>) -> Outcome<()> {
        let directory = self.directory()?;
        let file = self.saved()?.file.clone();
        if self.host.kind(&file) == Kind::Directory {
            return Err(Status::ISDIR);
        }
        let mut place = [0; NAME_MAX];
        let name = name.copy_to(&mut place);
        let before = self.change_of(&directory)?;
        self.host.link(&file, &directory, name)?;
        self.changed(&directory, before);
        Ok(())
    }

    fn rename(&mut self, from: &Name<'_>, to: &Name<'_>) -> Outcome<()> {
        let source = self.as_directory(self.saved()?)?;
        let target = self.directory()?;
        let mut places = [[0; NAME_MAX]; 2];
        let [first, second] = &mut places;
        let (from, to) = (from.copy_to(first), to.copy_to(second));
        let before = [self.change_of(&source)?, self.change_of(&target)?];
        self.host.rename((&source, from), (&target, to))?;
        let [of_source, of_target] = before;
        self.changed(&source, of_source);
        self.changed(&target, of_target);
        Ok(())
    }

    /// Another size is a write: it needs an open for that, or nobody who has
    /// one against it.
    fn set_attributes(
        &mut self,
        chosen: &Chosen<H::File>,
        ticket: &Ticket,
        state: StateId,
        changes: &Changes,
    ) -> Outcome<()> {
        let host = self.host;
        let open = match changes.size {
            None => None,
            Some(size) => {
                self.check_regular(&chosen.file)?;
                // No file is longer.
                if i64::try_from(size).is_err() {
                    return Err(Status::FBIG);
                }
                let state = self.resolve(state)?;
                let handle = &chosen.handle;
                match is_special(&state) {
                    true => {
                        let now = host.now();
                        host.with_state(|known| known.check_unopened(now, handle, share::WRITE))?;
                        None
                    }
                    false => Some(host.with_state(|known| {
                        known.file(ticket.client, &state, handle, share::WRITE)
                    })?),
                }
            }
        };
        host.set(&chosen.file, open.as_ref(), changes)?;
        self.answer.set(changes.bitmap());
        Ok(())
    }

    fn check_regular(&self, file: &H::File) -> Outcome<()> {
        match self.host.kind(file) {
            Kind::Regular => Ok(()),
            Kind::Directory => Err(Status::ISDIR),
            Kind::Link => Err(Status::SYMLINK),
            _ => Err(Status::WRONG_TYPE),
        }
    }

    /// Says with what credentials a file may be reached. There is no current
    /// file after that (RFC 8881, section 2.6.3.1.1.8).
    fn security(&mut self, file: &H::File) -> Outcome<()> {
        let mut flavors = FLAVORS;
        let mut count = 0_usize;
        let taken = FLAVORS
            .into_iter()
            .filter(|&flavor| self.host.takes(file, flavor));
        for (place, flavor) in flavors.iter_mut().zip(taken) {
            *place = flavor;
            count = count.saturating_add(1);
        }
        self.answer
            .security(flavors.get(..count).unwrap_or_default());
        self.current = None;
        Ok(())
    }

    fn list(&mut self, listing: &Listing) -> Outcome<()> {
        let directory = self.directory()?;
        let sets = Bitmap::of(&[Attribute::TIME_ACCESS_SET, Attribute::TIME_MODIFY_SET]);
        if !listing.attributes.and(sets).is_empty() {
            return Err(Status::INVAL);
        }
        // 1 and 2 are for those that are never listed.
        let is_start = listing.cookie == 0;
        if matches!(listing.cookie, 1 | 2) || (is_start && listing.verifier != Verifier::default())
        {
            return Err(Status::BAD_COOKIE);
        }
        let mut listing = *listing;
        listing.most = listing.most.min(self.limits.data);
        listing.attributes = listing.attributes.and(self.host.supported());
        let mut list = self.answer.list(&listing)?;
        let is_end = self.host.list(
            &directory,
            listing.cookie,
            listing.attributes,
            &mut |entry| list.add(entry),
        )?;
        list.finish(is_end)
    }

    /// The state that an operation means, which may be that of the one before.
    fn resolve(&self, state: StateId) -> Outcome<StateId> {
        if state != StateId::CURRENT {
            return Ok(state);
        }
        let current = self.current.as_ref().and_then(|chosen| chosen.state);
        current.ok_or(Status::BAD_STATEID)
    }

    fn open(&mut self, opening: &Opening<'_>, ticket: &Ticket) -> Outcome<()> {
        let host = self.host;
        let client = ticket.client;
        // Nothing is opened for a client that will not get it.
        if !matches!(opening.claim, Claim::Previous) {
            host.with_state(|state| state.check_reclaimed(client))?;
        }
        let (file, change) = match opening.claim {
            Claim::Name(name) => {
                let directory = self.directory()?;
                let change = self.change_of(&directory)?;
                (self.look_up(&name)?, change)
            }
            Claim::Current => (self.chosen()?.file.clone(), 0),
            // Nothing is known from before a restart.
            Claim::Previous => return Err(Status::NO_GRACE),
            Claim::Delegation(_) => return Err(Status::BAD_STATEID),
        };
        self.check_regular(&file)?;
        let handle = host.handle(&file)?;
        let access = opening.access & share::BOTH;
        let owner = opening.owner.to_vec().map_err(|_| Status::DELAY)?;
        let open = host.open(&file, access)?;
        let now = host.now();
        // If the state has no use for it, it is closed here and not in there.
        let state = host.with_state(|state| {
            let open = open.clone();
            state.open(now, client, &owner, &handle, access, opening.deny, open)
        })?;
        self.answer.opened(state, change);
        self.current = Some(Chosen {
            file,
            handle,
            state: Some(state),
        });
        Ok(())
    }

    fn close(&mut self, state: StateId, chosen: &Chosen<H::File>, ticket: &Ticket) -> Outcome<()> {
        let state = self.resolve(state)?;
        self.host
            .with_state(|known| known.close(ticket.client, &state, &chosen.handle))?;
        self.answer.state(CLOSED);
        if let Some(current) = &mut self.current {
            current.state = None;
        }
        Ok(())
    }

    fn read(
        &mut self,
        chosen: &Chosen<H::File>,
        ticket: &Ticket,
        state: StateId,
        offset: u64,
        count: u32,
    ) -> Outcome<()> {
        self.check_regular(&chosen.file)?;
        let state = self.resolve(state)?;
        let host = self.host;
        let handle = &chosen.handle;
        let file = if is_special(&state) {
            let now = host.now();
            host.with_state(|known| known.check_unopened(now, handle, share::READ))?;
            host.open(&chosen.file, share::READ)?
        } else {
            host.with_state(|known| known.file(ticket.client, &state, handle, share::READ))?
        };
        // Whether it is the end, the length, and what fills the last unit.
        const AROUND: usize = 11;
        let room = self.answer.room().saturating_sub(AROUND);
        let room = u32::try_from(room).unwrap_or(u32::MAX);
        let count = count.min(self.limits.data).min(room);
        // No file has bytes behind this.
        const LAST: u64 = i64::MAX as u64;
        if offset > LAST {
            return Err(Status::INVAL);
        }
        let (data, is_end) = host.read(&file, offset, count)?;
        self.answer.data(is_end, data);
        Ok(())
    }
}

/// Whether something is different after an operation, for others as well.
fn is_change(operation: Operation) -> bool {
    matches!(
        operation,
        Operation::CREATE
            | Operation::LINK
            | Operation::REMOVE
            | Operation::RENAME
            | Operation::SETATTR
    )
}

/// Whether an operation leaves another current file.
fn goes_to_file(operation: Operation) -> bool {
    matches!(
        operation,
        Operation::PUTFH
            | Operation::PUTPUBFH
            | Operation::PUTROOTFH
            | Operation::RESTOREFH
            | Operation::LOOKUP
            | Operation::LOOKUPP
    )
}

/// Whether an operation says what kind of credential a file takes, or leads to
/// another file, which is looked at then.
fn finds_flavor(operation: Operation) -> bool {
    goes_to_file(operation) || matches!(operation, Operation::SECINFO | Operation::SECINFO_NO_NAME)
}

/// A request begins with its place in a session, or is one alone that is about
/// sessions.
fn check_order(operation: Operation, at: u32, count: u32) -> Outcome<()> {
    let is_alone = matches!(
        operation,
        Operation::EXCHANGE_ID
            | Operation::CREATE_SESSION
            | Operation::DESTROY_SESSION
            | Operation::DESTROY_CLIENTID
            | Operation::BIND_CONN_TO_SESSION
    );
    match (operation, at) {
        (Operation::SEQUENCE, 0) => Ok(()),
        (Operation::SEQUENCE, _) => Err(Status::SEQUENCE_POS),
        (Operation::BIND_CONN_TO_SESSION, 1..) => Err(Status::NOT_ONLY_OP),
        (_, 0) if !is_alone => Err(Status::OP_NOT_IN_SESSION),
        (_, 0) if count != 1 => Err(Status::NOT_ONLY_OP),
        _ => Ok(()),
    }
}
