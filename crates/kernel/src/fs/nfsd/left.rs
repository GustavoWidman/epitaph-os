//! Openings of the files over which programs run the server and answer it, on
//! their way to the next kernel.

use alloc::sync::Arc;

use vfs::{FileOps, OpenFile, Path};

use super::{
    caches, channel, list,
    nodes::{self, Content},
};
use crate::{
    fs::written::{Arriving, Written},
    namespace::Net,
};

/// What `file` is an opening of, if it is one of these.
pub fn written(file: &OpenFile) -> Option<Arc<dyn Written>> {
    nodes::written(file)
        .or_else(|| list::written(file))
        .or_else(|| caches::written(file))
}

/// What an opening is of.
pub enum Of {
    Text(Arc<dyn Content>),
    Channel(Arc<dyn channel::Files>),
    List,
}

impl Of {
    /// What the last kernel had at `path`, which was that of `net`. The path of
    /// a file over which a program answers is that of a process, which may be
    /// gone while others have the file, and does not say whose it was.
    pub fn at(path: &Path, net: &Net) -> Option<Of> {
        if let Some(content) = nodes::content(path.inode()) {
            return Some(Of::Text(content));
        }
        let kind = path.filesystem().name();
        if !matches!(kind, "proc" | "rpc_pipefs") {
            return None;
        }
        let name = path.name_from(&path.filesystem_root());
        let mut parts = name.rsplit(|&byte| byte == b'/');
        let (last, directory) = (parts.next()?, parts.next()?);
        match (kind, last, directory) {
            ("proc", b"channel", topic) if parts.next() == Some(b"rpc") => {
                let all = super::of(net).caches.all();
                let mut all = all.into_iter();
                let own = all.find(|one| one.name().as_bytes() == topic);
                own.map(Of::Channel)
            }
            ("rpc_pipefs", b"cld", b"nfsd") => Some(Of::List),
            _ => None,
        }
    }

    pub fn go_on(self, arriving: Arriving<'_>) -> Arc<dyn FileOps> {
        let net = Net::clone(&arriving.net);
        match self {
            Of::Text(content) => nodes::go_on(content, arriving),
            Of::Channel(channel) => channel.open(net, arriving.unread),
            Of::List => list::go_on(&net, arriving.left.is_over),
        }
    }
}
