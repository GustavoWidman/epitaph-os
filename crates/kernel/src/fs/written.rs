//! Files that the kernel writes as somebody reads them, on their way to the
//! next kernel. That writes them itself, so only what an opening of one has
//! seen goes along, and the text that it was about to read.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use cred::Cred;
use handover::{
    parts::{self, GroupOpening, OfMemory, PressureTrigger},
    Record, Why,
};
use vfs::{places::Gone, FileOps, OpenFile, Path, PollEvents};

use super::{
    nfsd,
    text::{Reading, Text},
};
use crate::{
    cgroup,
    namespace::{CgroupNs, Namespaces, NetNs},
    procfs, psi, sysfs,
};

/// An opening of such a file.
pub trait Written: FileOps {
    /// Why the next kernel cannot go on with it, if it cannot.
    fn why_not_left(&self) -> Option<&'static str>;

    /// Whether some of what it was about to read is written only when it does,
    /// with names as the reader sees them.
    fn is_in_pieces(&self) -> bool {
        false
    }

    /// Nobody reads it meanwhile.
    fn leave(&self) -> Result<Left, Errno>;

    /// Hears that it is open again, as `file`.
    fn is_open_again(&self, _file: &OpenFile) {}
}

/// What an opening has for the next kernel.
#[derive(Default)]
pub struct Left {
    pub reading: Reading,
    /// The network namespace whose setting it is.
    pub net: Option<NetNs>,
    /// It says something else than it did, and `poll` has not told yet.
    pub has_news: bool,
    pub memory: Option<OfMemory>,
    pub of_group: Option<OfGroup>,
}

/// What an opening of a file of a control group has that others do not, or of
/// one about the pressure of the machine.
#[derive(Default)]
pub struct OfGroup {
    /// The control group namespace of who opened it, unless that is the first
    /// one.
    pub opener: Option<Arc<CgroupNs>>,
    pub peak: Option<u64>,
    pub trigger: Option<PressureTrigger>,
    /// It takes no trigger, as who opened it was handed the group.
    pub takes_none: bool,
}

/// What `file` is an opening of, if the kernel writes that.
pub fn of(file: &OpenFile) -> Option<Arc<dyn Written>> {
    let gone = file.ops_as::<GoneFile>().map(|it| it as _);
    gone.or_else(|| procfs::written::of(file))
        .or_else(|| sysfs::written(file))
        .or_else(|| cgroup::files::written(file))
        .or_else(|| psi::written(file))
        .or_else(|| nfsd::left::written(file))
}

/// An opening that the last kernel left.
pub struct Arriving<'a> {
    pub left: &'a parts::Written,
    /// The text that it was about to read.
    pub unread: Vec<u8>,
    pub opener: &'a Arc<Cred>,
    /// Those that the machine started with.
    pub namespaces: &'a Arc<Namespaces>,
    /// The control group namespace of who opened it.
    pub groups: Arc<CgroupNs>,
    /// The network namespace whose setting it is, if it is one.
    pub net: NetNs,
    /// [`OfGroup::takes_none`].
    pub takes_none: bool,
}

/// Opens the file at `path` as it was.
pub fn go_on(path: &Path, arriving: Arriving<'_>) -> Result<Arc<dyn FileOps>, Why> {
    if let Some(own) = nfsd::left::Of::at(path, &arriving.net) {
        return Ok(own.go_on(arriving));
    }
    let inode = path.inode();
    if let Some(gone) = Gone::at(inode) {
        return Ok(Arc::new(GoneFile::new(gone.error(), arriving)));
    }
    if let Some(inode) = procfs::written::inode(inode) {
        return inode.go_on(arriving);
    }
    if let Some(node) = sysfs::node(inode) {
        return Ok(node.go_on(arriving));
    }
    match cgroup::files::node(inode) {
        Some(node) => node.go_on(arriving),
        None => Err(Why::Value("a file that the kernel does not write")),
    }
}

/// Has `file` see again what the last kernel left of it as an opening of one
/// about a control group. One that is gone sees nothing.
pub fn go_on_with(file: &OpenFile, left: &GroupOpening, record: &Record) -> Result<(), Why> {
    // Without `..`, as whoever adds a field has to see to it here.
    let GroupOpening {
        file: _,
        // It was opened with these.
        namespace: _,
        takes_none: _,
        peak,
        trigger,
    } = left;
    if file.is_ops::<GoneFile>() {
        return Ok(());
    }
    if let Some(peak) = peak {
        cgroup::files::go_on_with_peak(file, *peak)?;
    }
    match trigger {
        Some(trigger) => psi::go_on_with(file, trigger, record),
        None => Ok(()),
    }
}

/// An opening of a file that is gone.
struct GoneFile {
    /// What it was about to read. Nobody writes more.
    text: Text,
    /// All that is left to read of one about the memory of a process, which
    /// has no end that a reader hears of as an error.
    of_memory: Option<OfMemory>,
    error: Errno,
}

impl GoneFile {
    fn new(error: Errno, arriving: Arriving<'_>) -> Self {
        let Arriving {
            left,
            unread,
            opener,
            namespaces: _,
            groups: _,
            net: _,
            takes_none: _,
        } = arriving;
        Self {
            text: Text::arrived(opener, left, unread),
            of_memory: left.memory.clone(),
            error,
        }
    }
}

impl Written for GoneFile {
    fn why_not_left(&self) -> Option<&'static str> {
        None
    }

    fn leave(&self) -> Result<Left, Errno> {
        Ok(Left {
            reading: self.text.leave()?,
            net: None,
            has_news: false,
            memory: self.of_memory.clone(),
            of_group: None,
        })
    }
}

impl FileOps for GoneFile {
    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> Result<usize, Errno> {
        self.read_at(0, buf)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> Result<usize, Errno> {
        self.write_at(0, &[])
    }

    fn size(&self) -> Option<u64> {
        Some(0)
    }

    fn seeks_addresses(&self) -> bool {
        self.of_memory.is_some()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let Some(OfMemory { auxv, .. }) = &self.of_memory else {
            return self.text.read_at(offset, buf, || Err(self.error));
        };
        let start = usize::try_from(offset).ok();
        let rest = start.and_then(|start| auxv.0.get(start..));
        let rest = rest.unwrap_or_default();
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        Ok(len)
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize, Errno> {
        match self.of_memory {
            Some(_) => Ok(0),
            None => Err(self.error),
        }
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let ready = PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM;
        match self.error {
            // A file of a group or of a device says that it is gone.
            Errno::ENODEV => ready | PollEvents::PRI | PollEvents::ERR,
            _ => ready,
        }
    }
}
