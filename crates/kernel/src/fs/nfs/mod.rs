//! Files that a server has, for the types `nfs4` and `nfs`: version 4.1 and 4.2
//! of the protocol, which `crates/nfs` speaks.
//!
//! Nothing that a server says is trusted, and nothing waits for it that cannot
//! be killed.

mod mount;
mod node;
mod server;

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering},
};

use abi::Errno;
use cred::Cred;
use nfs::{
    attr::Filesystem,
    ops::Operation,
    options::{self, Options, Why},
};
use vfs::{Dev, FileSystem, FsStats, InNameOf, Inode, NameLock};

use self::{
    mount::Export,
    node::Node,
    server::{Place, Server},
};
use crate::{log, namespace::Net, process};

type Result<T> = core::result::Result<T, Errno>;

/// `NFS_SUPER_MAGIC`.
const MAGIC: i64 = 0x6969;
/// The newest minor version, which a mount has that names none.
const NEWEST: u32 = 2;

/// Counts the servers, as each knows the client by a name of its own.
static SERVERS: AtomicU64 = AtomicU64::new(0);

struct NfsFs {
    export: Arc<Export>,
    root: Arc<Node>,
    name: &'static str,
    source: Vec<u8>,
}

/// Checks the text of options as `mount` takes them.
pub fn check_options(text: &[u8]) -> Result<()> {
    parse(text).map(drop)
}

fn parse(text: &[u8]) -> Result<Options> {
    Options::parse(text).map_err(|refusal| {
        let why = match refusal.why {
            Why::Unknown => "nobody knows it",
            Why::BadValue => "it does not take this value",
            Why::Unsupported => "this kernel does not do it",
            Why::Version => "this kernel does not speak that version",
        };
        log!(Warning, "nfs: option {}: {why}", refusal.option);
        refusal.errno()
    })
}

/// Mounts the directory that `source` names, as `server:/path`.
pub fn mount(
    kind: &[u8],
    source: Option<&[u8]>,
    text: &[u8],
    read_only: bool,
) -> Result<Arc<dyn FileSystem>> {
    let options = parse(text)?;
    let source = source.ok_or(Errno::EINVAL)?;
    let (_, path) = options::split_source(source).ok_or(Errno::EINVAL)?;
    let address = options.address.ok_or(Errno::EINVAL)?;
    if !read_only {
        // `mount` tries once more with `ro` then, and says so.
        return Err(Errno::EROFS);
    }
    let place = Place {
        address: SocketAddr::new(address, options.port),
        minor: options.minor.unwrap_or(NEWEST),
        is_reserved: options.reserved_port,
    };
    let number = SERVERS.fetch_add(1, Ordering::Relaxed);
    let name = format!("Epitaph {number}").into_bytes();
    let server = Server::start(place, Net::current(), name)?;
    let owner = process::cred();
    let found = Export::find(server.clone(), options, path, super::next_dev(), owner);
    let (export, root) = found.inspect_err(|_| server.leave())?;
    Ok(Arc::new(NfsFs {
        export,
        root,
        name: match kind {
            b"nfs" => "nfs",
            _ => "nfs4",
        },
        source: source.to_vec(),
    }))
}

impl Drop for NfsFs {
    fn drop(&mut self) {
        self.export.server.leave();
    }
}

impl FileSystem for NfsFs {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.export.names)
    }

    fn dev(&self) -> Dev {
        self.export.dev
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn source(&self) -> Option<Vec<u8>> {
        Some(self.source.clone())
    }

    fn options(&self) -> String {
        self.export.options.show(&self.export.agreed)
    }

    fn read_only(&self) -> bool {
        true
    }

    fn remount(&self, read_only: bool) -> Result<()> {
        match read_only {
            true => Ok(()),
            false => Err(Errno::EROFS),
        }
    }

    /// Without the server, which may take its time.
    fn stats(&self) -> Option<FsStats> {
        Some(FsStats {
            magic: MAGIC,
            block_size: u64::from(self.export.agreed.write_size),
            ..FsStats::default()
        })
    }

    fn stats_at(&self, file: &dyn Inode) -> Result<Option<FsStats>> {
        let node = Node::of(file).unwrap_or(&self.root);
        let cred: Arc<Cred> = process::cred();
        let room = self.export.ask(
            &cred,
            |compound| {
                compound.put(&node.handle);
                compound.attributes(Filesystem::ROOM);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                answers.filesystem()
            },
        )?;
        let size = u64::from(self.export.agreed.write_size);
        Ok(Some(FsStats {
            magic: MAGIC,
            block_size: size,
            transfer_size: Some(size),
            blocks: room.space_total.div_ceil(size),
            free_blocks: room.space_free.div_ceil(size),
            available_blocks: room.space_available.div_ceil(size),
            files: room.files_total,
            free_files: room.files_free,
            name_max: u64::from(self.export.agreed.most_name),
            fsid: [0; 2],
        }))
    }

    /// The server hears whose request it is.
    fn in_name_of(&self) -> Option<InNameOf> {
        Some(process::in_name_of)
    }

    fn give_up(&self) {
        self.export.server.abandon();
    }
}
