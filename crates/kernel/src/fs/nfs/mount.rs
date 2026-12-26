//! What the mounts of one export share: whom to ask, how, and which files are
//! known.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::time::Duration;

use abi::Errno;
use cred::Cred;
use nfs::{
    answer::{Answer, Answers},
    attr::{Attributes, Filesystem},
    handle::Handle,
    ops::Compound,
    options::{self, Agreed, Options},
    record::Record,
    rpc::{Credential, Identity, Message},
    status::{Failure, Status},
    xdr::View,
};
use vfs::{Dev, NameLock};

use super::{
    node::Node,
    server::{Patience, Server, MOST_DATA},
};
use crate::{process::signal, sched, sync::SpinLock, time};

type Result<T> = core::result::Result<T, Errno>;

/// How many groups of a caller a request has room for. The server hears of no
/// others, as from Linux.
const MOST_GROUPS: usize = 16;
/// How many names of the path of an export are looked up at once.
const NAMES_AT_ONCE: usize = 6;
/// The first and the longest pause before the server is asked again that said
/// "not now".
const PAUSES: (Duration, Duration) = (Duration::from_millis(100), Duration::from_secs(15));

pub struct Export {
    pub server: Arc<Server>,
    pub options: Options,
    pub agreed: Agreed,
    pub limits: Filesystem,
    pub dev: Dev,
    pub names: NameLock,
    /// Who mounted it. What nobody asks for in particular is asked for so.
    pub owner: Arc<Cred>,
    patience: Patience,
    nodes: SpinLock<BTreeMap<Vec<u8>, Weak<Node>>>,
}

/// The handle and the attributes of a file.
pub type Found = (Handle, Attributes);

/// Reads the handle and all attributes of the current file.
pub fn read_found(answers: &mut Answers<'_>) -> Answer<Found> {
    Ok((answers.handle()?, answers.attributes()?))
}

impl Export {
    /// Finds the directory that `path` names at `server`.
    pub fn find(
        server: Arc<Server>,
        options: Options,
        path: &[u8],
        dev: Dev,
        owner: Arc<Cred>,
    ) -> Result<(Arc<Export>, Arc<Node>)> {
        let patience = Patience {
            limit: options.limit(),
            error: options.recovery.error().unwrap_or(Errno::EIO),
        };
        let agreed = Agreed {
            minor: server.place.minor,
            read_size: MOST_DATA,
            write_size: MOST_DATA,
            most_name: 255,
        };
        let mut export = Export {
            server,
            options,
            agreed,
            limits: Filesystem::default(),
            dev,
            names: NameLock::new(),
            owner,
            patience,
            nodes: SpinLock::new(BTreeMap::new()),
        };
        let found = export.walk(path)?;
        export.agree(&found.0)?;
        let export = Arc::new(export);
        let root = export.node(&found)?;
        Ok((export, root))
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
        read: impl Fn(&mut Answers<'_>) -> Answer<T>,
    ) -> Result<T> {
        let mut pause = PAUSES.0;
        loop {
            let record = self.server.ask(&self.patience, None, &|| {
                let mut compound = Compound::new(credential(cred), self.server.place.minor);
                add(&mut compound);
                compound.finish()
            })?;
            match answers(&record).and_then(|mut answers| read(&mut answers)) {
                Ok(value) => return Ok(value),
                Err(Failure::Status(Status::DELAY | Status::GRACE)) => {}
                Err(Failure::Status(status)) => return Err(status.errno()),
                Err(Failure::Error(_)) => return Err(Errno::EIO),
            }
            sleep(pause)?;
            pause = (pause * 2).min(PAUSES.1);
        }
    }

    /// The node of a file that the server found.
    pub fn node(self: &Arc<Self>, found: &Found) -> Result<Arc<Node>> {
        let (handle, attributes) = found;
        let known = {
            let nodes = self.nodes.lock();
            nodes.get(handle.as_slice()).and_then(Weak::upgrade)
        };
        if let Some(node) = known {
            node.take(attributes);
            return Ok(node);
        }
        let node = Node::new(self, handle, attributes)?;
        let key = handle.as_slice().to_vec();
        let mut nodes = self.nodes.lock();
        // Somebody else may have found it meanwhile.
        if let Some(other) = nodes.get(handle.as_slice()).and_then(Weak::upgrade) {
            drop(nodes);
            return Ok(other);
        }
        nodes.insert(key, Arc::downgrade(&node));
        Ok(node)
    }

    /// The node of `handle` went away.
    pub fn forget(&self, handle: &Handle) {
        let mut nodes = self.nodes.lock();
        let is_gone = nodes
            .get(handle.as_slice())
            .is_some_and(|node| node.strong_count() == 0);
        if is_gone {
            nodes.remove(handle.as_slice());
        }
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
