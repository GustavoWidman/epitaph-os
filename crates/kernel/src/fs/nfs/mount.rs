//! What the mounts of one export share: whom to ask, how, and which files are
//! known.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::Bound,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use abi::Errno;
use cred::Cred;
use handover::parts::{NfsDevice, NfsMount};
use nfs::{
    answer::{Answer, Answers},
    attr::{Attributes, Bitmap, Filesystem, Fsid},
    client::Opening,
    handle::Handle,
    opens::OpenId,
    ops::Compound,
    options::{self, Agreed, Options},
    record::Record,
    rpc::{Credential, Identity, Message},
    status::{Failure, Status},
    xdr::View,
};
use vfs::{Dev, NameLock, WriteErrors};

use super::{
    node::Node,
    server::{Body, End, Leaves, Patience, Server, Then, MOST_DATA},
    worker,
    write::Queue,
};
use crate::{
    cgroup::memory::Choice,
    fs::{
        clock::{Clock, Clocked, Files},
        next_dev,
        served::{Served, ServedFrom, Unsaved},
    },
    kexec::memory::gather,
    process::signal,
    sched,
    sync::SpinLock,
    time,
};

type Result<T> = core::result::Result<T, Errno>;

/// How many groups of a caller a request has room for. The server hears of no
/// others, as from Linux.
const MOST_GROUPS: usize = 16;
/// How many names of the path of an export are looked up at once.
const NAMES_AT_ONCE: usize = 6;
/// How many filesystems of a server are told apart. One that makes up more has
/// some of them come under two numbers.
const MOST_DEVS: usize = 1024;
/// The first and the longest pause before the server is asked again that said
/// "not now".
pub const PAUSES: (Duration, Duration) = (Duration::from_millis(100), Duration::from_secs(15));

pub struct Export {
    pub server: Arc<Server>,
    /// The server and the path, as they were given.
    pub source: Vec<u8>,
    pub options: Options,
    pub agreed: Agreed,
    pub limits: Filesystem,
    /// Of the filesystem with the directory that is mounted.
    pub dev: Dev,
    /// Of the others of the server that were come to below it.
    devs: SpinLock<BTreeMap<Fsid, Dev>>,
    pub names: NameLock,
    /// Who mounted it. What nobody asks for in particular is asked for so.
    pub owner: Arc<Cred>,
    pub unsaved: Unsaved<Node>,
    pub writes: Queue,
    /// Failed writes.
    pub lost: WriteErrors,
    patience: Patience,
    known: SpinLock<Known>,
    /// Counts the times that somebody asked for attributes.
    asks: AtomicU64,
    /// The attributes that were asked for up to this one are in doubt.
    doubted: AtomicU64,
    clock: Clock,
}

/// The files that are in memory.
#[derive(Default)]
struct Known {
    by_handle: BTreeMap<Vec<u8>, Weak<Node>>,
    by_number: BTreeMap<u64, Weak<Node>>,
    /// The number of the last one.
    last: u64,
}

/// The handle and the attributes of a file.
pub type Found = (Handle, Attributes);

/// Reads the handle and all attributes of the current file.
pub fn read_found(answers: &mut Answers<'_>) -> Answer<Found> {
    Ok((answers.handle()?, answers.attributes()?))
}

impl Export {
    /// One of `server` that nobody has asked for yet.
    pub fn new(
        server: Arc<Server>,
        options: Options,
        source: Vec<u8>,
        dev: Dev,
        owner: Arc<Cred>,
    ) -> Export {
        let patience = Patience {
            limit: options.limit(),
            error: options.recovery.error().unwrap_or(Errno::EIO),
            is_first: true,
        };
        let agreed = Agreed {
            minor: server.place.minor,
            read_size: MOST_DATA,
            write_size: MOST_DATA,
            most_name: 255,
        };
        Export {
            server,
            source,
            options,
            agreed,
            limits: Filesystem::default(),
            dev,
            devs: SpinLock::new(BTreeMap::new()),
            names: NameLock::new(),
            owner,
            unsaved: Unsaved::new(worker::wake, ServedFrom::Elsewhere),
            writes: Queue::new(),
            lost: WriteErrors::default(),
            patience,
            known: SpinLock::new(Known::default()),
            asks: AtomicU64::new(0),
            doubted: AtomicU64::new(0),
            clock: Clock::new(),
        }
    }

    /// Finds the directory that `path` names at the server.
    pub fn find(mut self, path: &[u8]) -> Result<(Arc<Export>, Arc<Node>)> {
        let found = self.walk(path)?;
        self.devs.lock().insert(found.1.fsid, self.dev);
        self.agree(&found.0)?;
        self.patience.is_first = false;
        let export = Arc::new(self);
        let asked = export.next_ask();
        let root = export.node(&found, asked)?;
        Ok((export, root))
    }

    /// Has it be as the last kernel `left` it, without its files.
    pub fn go_on(mut self, left: &NfsMount) -> Arc<Export> {
        // Without `..`, as whoever adds a field has to see to it here.
        let NfsMount {
            filesystem: _,
            mounter: _,
            net: _,
            most_name,
            supported,
            exclusive,
            devices,
            next_file,
            next_client: _,
            next_hidden: _,
            client: _,
        } = left;
        let shown = |size: Option<u32>| size.unwrap_or(MOST_DATA).min(MOST_DATA);
        self.agreed.read_size = shown(self.options.read_size);
        self.agreed.write_size = shown(self.options.write_size);
        self.agreed.most_name = *most_name;
        self.limits.supported = Bitmap::of_words(*supported);
        self.limits.exclusive = Bitmap::of_words(*exclusive);
        self.patience.is_first = false;
        for NfsDevice { id, device } in devices {
            let [major, minor] = *id;
            let dev = Dev::decode(*device);
            self.devs.lock().insert(Fsid { major, minor }, dev);
        }
        self.known.lock().last = next_file.saturating_sub(1);
        Arc::new(self)
    }

    /// The part of it that is not the server's, for the next kernel. Nobody
    /// asks for a file meanwhile.
    pub fn leave(&self, mount: &mut NfsMount) -> Result<()> {
        gather(&mut mount.devices, |take| {
            for (id, dev) in self.devs.lock().iter() {
                take(&NfsDevice {
                    id: [id.major, id.minor],
                    device: dev.encode(),
                });
            }
        })?;
        mount.most_name = self.agreed.most_name;
        mount.supported = self.limits.supported.words();
        mount.exclusive = self.limits.exclusive.words();
        mount.next_file = self.known.lock().last + 1;
        Ok(())
    }

    /// Has everybody find `node` by its number and its handle.
    pub fn keep(&self, node: &Arc<Node>) {
        let key = node.handle.as_slice().to_vec();
        let mut known = self.known.lock();
        known.by_handle.insert(key, Arc::downgrade(node));
        known.by_number.insert(node.place(), Arc::downgrade(node));
    }

    /// The number of the file with this `handle`, if somebody has it.
    pub fn number_of(&self, handle: &Handle) -> Option<u64> {
        let node = {
            let known = self.known.lock();
            known.by_handle.get(handle.as_slice())?.upgrade()
        };
        node.map(|node| node.place())
    }

    fn walk(&self, path: &[u8]) -> Result<Found> {
        let names: Vec<&[u8]> = options::names(path).collect();
        let owner = &self.owner;
        let mut at = self.ask(
            owner,
            |compound| {
                compound.put_root();
                compound.handle();
                compound.attributes(Attributes::ALL);
            },
            |answers| {
                answers.done(nfs::ops::Operation::PUTROOTFH)?;
                read_found(answers)
            },
        )?;
        for few in names.chunks(NAMES_AT_ONCE) {
            at = self.ask(
                owner,
                |compound| {
                    compound.put(&at.0);
                    few.iter().for_each(|name| compound.look_up(name));
                    compound.handle();
                    compound.attributes(Attributes::ALL);
                },
                |answers| {
                    answers.done(nfs::ops::Operation::PUTFH)?;
                    for _ in few {
                        answers.done(nfs::ops::Operation::LOOKUP)?;
                    }
                    read_found(answers)
                },
            )?;
        }
        Ok(at)
    }

    /// Learns what the filesystem of `root` can do.
    fn agree(&mut self, root: &Handle) -> Result<()> {
        let limits = self.ask(
            &self.owner,
            |compound| {
                compound.put(root);
                compound.attributes(Filesystem::LIMITS);
            },
            |answers| {
                answers.done(nfs::ops::Operation::PUTFH)?;
                answers.filesystem()
            },
        )?;
        let least = |wanted: Option<u32>, most: u64| {
            let most = if most == 0 {
                u64::from(MOST_DATA)
            } else {
                most
            };
            let wanted = wanted.unwrap_or(MOST_DATA).min(MOST_DATA);
            u64::from(wanted).min(most) as u32
        };
        self.agreed.read_size = least(self.options.read_size, limits.most_read);
        self.agreed.write_size = least(self.options.write_size, limits.most_write);
        if limits.most_name != 0 {
            self.agreed.most_name = limits.most_name;
        }
        self.limits = limits;
        Ok(())
    }

    /// Has the server carry out what `add` puts into a request in the name of
    /// `cred`, and reads the answers with `read`. Asks again as long as the
    /// server says "not now".
    pub fn ask<T>(
        &self,
        cred: &Cred,
        add: impl Fn(&mut Compound),
        read: impl FnMut(&mut Answers<'_>) -> Answer<T>,
    ) -> Result<T> {
        let answer = self.try_ask(cred, None, add, read)?;
        answer.map(|(value, _)| value).map_err(Status::errno)
    }

    /// [`Export::ask`] for a request that may open a file, whose result is what
    /// the server says if it does not carry the request out. Nothing is open
    /// then.
    pub fn try_ask<T>(
        &self,
        cred: &Cred,
        opening: Option<Opening>,
        add: impl Fn(&mut Compound),
        read: impl FnMut(&mut Answers<'_>) -> Answer<T>,
    ) -> Result<core::result::Result<(T, Option<OpenId>), Status>> {
        self.attempt(cred, opening, None, add, read)
    }

    /// [`Export::try_ask`] for a request that takes `body` along.
    pub fn try_ask_with<T>(
        &self,
        cred: &Cred,
        body: &Arc<Body>,
        add: impl Fn(&mut Compound),
        read: impl FnMut(&mut Answers<'_>) -> Answer<T>,
    ) -> Result<core::result::Result<T, Status>> {
        let answer = self.attempt(cred, None, Some(body), add, read)?;
        Ok(answer.map(|(value, _)| value))
    }

    fn attempt<T>(
        &self,
        cred: &Cred,
        opening: Option<Opening>,
        body: Option<&Arc<Body>>,
        add: impl Fn(&mut Compound),
        mut read: impl FnMut(&mut Answers<'_>) -> Answer<T>,
    ) -> Result<core::result::Result<(T, Option<OpenId>), Status>> {
        let mut pause = PAUSES.0;
        let leaves = opening.map_or(Leaves::Nothing, Leaves::Open);
        loop {
            let (answer, open) = self.ask_once(cred, leaves, body, &add, &mut read)?;
            let failure = match answer {
                Ok(value) => return Ok(Ok((value, open))),
                Err(failure) => failure,
            };
            if let Some((open, opening)) = open.zip(opening) {
                self.server.close(open, opening.access);
            }
            match failure {
                Failure::Status(Status::DELAY | Status::GRACE) => {}
                Failure::Status(status) => return Ok(Err(status)),
                Failure::Error(_) => return Err(Errno::EIO),
            }
            sleep(pause)?;
            pause = (pause * 2).min(PAUSES.1);
        }
    }

    /// Has the server carry out what `add` puts into a request, and reads the
    /// answers whatever they are, also "not now".
    pub fn ask_once<T>(
        &self,
        cred: &Cred,
        leaves: Leaves,
        body: Option<&Arc<Body>>,
        add: impl Fn(&mut Compound),
        read: impl FnMut(&mut Answers<'_>) -> Answer<T>,
    ) -> Result<(Answer<T>, Option<OpenId>)> {
        let (record, open) = self.server.ask(&self.patience, leaves, body, &|| {
            let mut compound = Compound::new(credential(cred), self.server.place.minor);
            add(&mut compound);
            compound.finish()
        })?;
        Ok((read_answers(&record, read), open))
    }

    /// Has the server carry out what `add` puts into a request, and `then`
    /// called with the end of it, maybe before this returns. Waits for nothing.
    pub fn start(&self, cred: &Cred, add: impl Fn(&mut Compound), then: Then) {
        self.start_at(0, cred, None, add, then);
    }

    /// [`Export::start`] for a request that takes `body` along, and not before
    /// the time `not_before`.
    pub fn start_at(
        &self,
        not_before: u64,
        cred: &Cred,
        body: Option<Arc<Body>>,
        add: impl Fn(&mut Compound),
        then: Then,
    ) {
        let mut compound = Compound::new(credential(cred), self.server.place.minor);
        add(&mut compound);
        match compound.finish() {
            Ok(request) => {
                let patience = &self.patience;
                self.server.order(patience, request, body, not_before, then);
            }
            Err(_) => then(End::Unsent(Errno::ENOMEM)),
        }
    }

    /// How many ns callers wait for a server that is away, if not for ever.
    pub fn limit(&self) -> Option<u64> {
        self.patience.limit
    }

    /// What callers are told when the server did not answer in time.
    pub fn late(&self) -> Errno {
        self.patience.error
    }

    /// Starts to write back whatever changed. Waits for no server.
    pub fn write_back(&self) {
        self.unsaved.each(|node| _ = node.start_write_back());
    }

    /// Writes back whatever changed, and waits for the server.
    pub fn sync(&self) -> Result<()> {
        self.unsaved.sync(|node| node.write_back(), || false)
    }

    /// Has somebody who changes pages wait while the server owes too many.
    /// The caller holds nothing that the server could need.
    pub fn wait_for_room(&self) -> Result<()> {
        self.unsaved.wait_for_room(|| self.write_back())
    }

    /// The device number of the server's filesystem `fsid`. Files of two of them
    /// may have the same number.
    pub fn dev_of(&self, fsid: Fsid) -> Dev {
        let mut devs = self.devs.lock();
        if devs.len() >= MOST_DEVS && !devs.contains_key(&fsid) {
            let dev = self.dev;
            devs.retain(|_, known| *known == dev);
        }
        *devs.entry(fsid).or_insert_with(next_dev)
    }

    /// The number of a question for attributes, for who is about to ask it. Of
    /// two answers the one to the later question is the newer one, whichever
    /// comes first.
    pub fn next_ask(&self) -> u64 {
        self.asks.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Has all attributes asked for anew before they are used, as a name turned
    /// out to lead to a file that is gone.
    pub fn doubt(&self) {
        self.doubted.store(self.next_ask(), Ordering::Release);
    }

    /// Whether the attributes that were asked for at `asked` are in doubt.
    pub fn doubts(&self, asked: u64) -> bool {
        asked < self.doubted.load(Ordering::Acquire)
    }

    /// The node of a file that the server found, which was asked at `asked`.
    pub fn node(self: &Arc<Self>, found: &Found, asked: u64) -> Result<Arc<Node>> {
        let (handle, attributes) = found;
        let find = |known: &Known| {
            let node = known.by_handle.get(handle.as_slice());
            node.and_then(Weak::upgrade)
        };
        let known = find(&self.known.lock());
        if let Some(node) = known {
            node.take(attributes, asked);
            return Ok(node);
        }
        let number = {
            let mut known = self.known.lock();
            known.last += 1;
            known.last
        };
        let node = Node::new(self, number, handle, attributes, asked)?;
        let key = handle.as_slice().to_vec();
        let mut known = self.known.lock();
        // Somebody else may have found it meanwhile.
        if let Some(other) = find(&known) {
            drop(known);
            return Ok(other);
        }
        known.by_handle.insert(key, Arc::downgrade(&node));
        known.by_number.insert(number, Arc::downgrade(&node));
        Ok(node)
    }

    /// A node went away.
    pub fn forget(&self, number: u64, handle: &Handle) {
        let mut known = self.known.lock();
        known.by_number.remove(&number);
        let node = known.by_handle.get(handle.as_slice());
        // There may be another one by now.
        if node.is_some_and(|node| node.strong_count() == 0) {
            known.by_handle.remove(handle.as_slice());
        }
    }

    /// The first file in memory after number `last`.
    fn next_node(&self, last: u64) -> Option<(u64, Arc<Node>)> {
        let known = self.known.lock();
        let mut later = known
            .by_number
            .range((Bound::Excluded(last), Bound::Unbounded));
        later.find_map(|(&number, node)| Some((number, node.upgrade()?)))
    }

    /// Calls `visit` with every file in memory, with no lock held, until it
    /// returns `false`.
    pub fn each_node(&self, mut visit: impl FnMut(&Arc<Node>) -> bool) {
        let mut last = 0;
        while let Some((number, node)) = self.next_node(last) {
            if !visit(&node) {
                return;
            }
            last = number;
        }
    }
}

impl Files for Export {
    type File = Node;

    fn next(&self, from: &mut u64, most: usize) -> (usize, Option<Arc<Node>>) {
        let mut last = from.saturating_sub(1);
        for seen in 0..most {
            // Each goes away once the lock is free, if nobody else has it.
            let Some((number, node)) = self.next_node(last) else {
                return (seen, None);
            };
            (*from, last) = (number, number);
            if node.has_pages_of(None) {
                return (seen + 1, Some(node));
            }
        }
        (most, None)
    }
}

impl Clocked for Export {
    fn drop_mapped(
        &self,
        choice: &Choice,
        want: usize,
        visits: &mut usize,
        any: bool,
    ) -> (usize, bool) {
        self.clock.drop_mapped(self, choice, want, visits, any)
    }
}

/// How the server knows `cred`: by numbers.
fn credential(cred: &Cred) -> Credential<'_> {
    Credential::Sys(Identity {
        stamp: 0,
        machine: b"",
        uid: cred.fsuid,
        gid: cred.fsgid,
        groups: &cred.groups[..cred.groups.len().min(MOST_GROUPS)],
    })
}

/// What `record` says behind the answer to SEQUENCE.
fn answers(record: &Record) -> Answer<Answers<'_>> {
    let Message::Reply(reply) = Message::read(record.reader())? else {
        return Err(Failure::Error(nfs::Error::Garbled));
    };
    let outcome = reply.outcome.map_err(|_| nfs::Error::Garbled)?;
    let mut answers = Answers::read(outcome)?;
    answers.sequence()?;
    Ok(answers)
}

/// What `read` finds in `record` behind the answer to SEQUENCE.
fn read_answers<T>(record: &Record, read: impl FnOnce(&mut Answers<'_>) -> Answer<T>) -> Answer<T> {
    read(&mut answers(record)?)
}

/// Why a request that nobody waited for came to nothing.
pub enum Why {
    /// Nobody can know whether it was carried out, or it was not.
    Again,
    Status(Status),
    /// It never left, for this.
    Unsent(Errno),
    Late,
    Garbled,
}

/// [`read_answers`] for a request that nobody waited for.
pub fn read_end<T>(
    end: End,
    read: impl FnOnce(&mut Answers<'_>) -> Answer<T>,
) -> core::result::Result<T, Why> {
    match end {
        End::Answer(record, _) => read_answers(&record, read).map_err(|failure| match failure {
            Failure::Status(status) => Why::Status(status),
            Failure::Error(_) => Why::Garbled,
        }),
        End::Again => Err(Why::Again),
        End::Refused(status) => Err(Why::Status(status)),
        End::Unsent(error) => Err(Why::Unsent(error)),
        End::Late => Err(Why::Late),
    }
}

/// `EINTR` if the caller is to end.
fn sleep(pause: Duration) -> Result<()> {
    let task = sched::current();
    let gives_up = || task.user().is_some_and(signal::gives_up);
    sched::sleep_until_woken(Some(time::now() + pause), gives_up);
    match gives_up() {
        true => Err(Errno::EINTR),
        false => Ok(()),
    }
}

/// `view` in one piece.
pub fn bytes_of(view: View<'_>) -> Vec<u8> {
    view.slices().flatten().copied().collect()
}
