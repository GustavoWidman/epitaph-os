//! The open files of an overlay with a layer that hears of openings.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{any::Any, ops::Range};

use abi::{FallocFlags, OpenFlags};
use lock::Mutex;
use vfs::{
    ahead::Nearby, notify::Identity, same_object, Access, Acl, AclKind, Arrival, Cached, Change,
    Dev, DirectIo, FileType, FileUsage, Flow, Inode, Known, Metadata, Page, Refresh, Result,
    SetAttr, Shown, Tag, Told, Watcher, WriteAt,
};

use crate::node::Node;

/// One opening of a regular file. The layer that has the data opens its file
/// once for it, and the upper one another time if the file is copied up
/// meanwhile.
pub struct View {
    node: Arc<Node>,
    flags: OpenFlags,
    real: Mutex<Real>,
}

/// A file of a layer, open.
#[derive(Clone)]
struct Real {
    inode: Arc<dyn Inode>,
    /// What [`Inode::open_view`] gave for it, or the file itself.
    view: Arc<dyn Inode>,
}

impl Real {
    /// Opens `inode`, for reading alone unless it is the `upper` file.
    fn open(inode: Arc<dyn Inode>, flags: OpenFlags, upper: bool) -> Result<Real> {
        // What makes or empties a file was done by the overlay.
        let mut done =
            OpenFlags::O_CREAT | OpenFlags::O_EXCL | OpenFlags::O_NOCTTY | OpenFlags::O_TRUNC;
        if !upper {
            done |= OpenFlags::O_ACCMODE;
        }
        let view = inode.open_view(flags & !done)?;
        let view = view.unwrap_or_else(|| inode.clone());
        Ok(Real { inode, view })
    }
}

impl View {
    /// Opens `node` for a description with `flags`, or gives `None` if no
    /// layer hears of that.
    pub fn open(node: Arc<Node>, flags: OpenFlags) -> Result<Option<Arc<dyn Inode>>> {
        if node.file_type != FileType::Regular || !node.shared.asks() {
            return Ok(None);
        }
        let real = node.shared.as_mounter(|| {
            let (inode, upper) = node.data_and_layer()?;
            Real::open(inode, flags, upper)
        })?;
        let real = Mutex::new(real);
        Ok(Some(Arc::new(View { node, flags, real })))
    }

    /// What [`View::open`] gave the last kernel for `inode`, which went to the
    /// file `real` of a layer: what the layer gave for that, or the file
    /// itself. `None` if `inode` is no file that is opened so.
    pub fn again(
        inode: &Arc<dyn Inode>,
        flags: OpenFlags,
        real: &Arc<dyn Inode>,
    ) -> Option<Arc<dyn Inode>> {
        let any: Arc<dyn Any + Send + Sync> = inode.clone();
        let node = any.downcast::<Node>().ok()?;
        if node.file_type != FileType::Regular || !node.shared.asks() {
            return None;
        }
        // It is opened anew if the data were copied since.
        let real = Mutex::new(Real {
            inode: real.clone(),
            view: real.clone(),
        });
        Some(Arc::new(View { node, flags, real }))
    }

    /// The opening of the file that has the data by now.
    fn real(&self) -> Result<Arc<dyn Inode>> {
        let (inode, upper) = self.node.data_and_layer()?;
        {
            let real = self.real.lock();
            if same_object(&real.inode, &inode) {
                return Ok(real.view.clone());
            }
        }
        let new = Real::open(inode, self.flags, upper)?;
        let view = new.view.clone();
        // The old one goes once the lock is free, as others hear of that.
        let _old = core::mem::replace(&mut *self.real.lock(), new);
        Ok(view)
    }

    /// Makes `call` with what [`View::real`] gives, in the name of the
    /// mounter.
    fn with<T>(&self, call: impl FnOnce(&dyn Inode) -> Result<T>) -> Result<T> {
        let shared = &self.node.shared;
        shared.as_mounter(|| call(&*self.real()?))
    }

    /// [`View::with`] for a change of the data, which are copied up first.
    fn with_own<T>(&self, call: impl FnOnce(&dyn Inode) -> Result<T>) -> Result<T> {
        self.node.shared.as_mounter(|| {
            self.node.own_data()?;
            call(&*self.real()?)
        })
    }
}

impl Inode for View {
    // What the layer's opening has a say in.

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.with(|real| real.read_at(offset, buf))
    }

    fn read_to(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        self.with(|real| real.read_to(offset, len, sink))
    }

    fn flow(&self) -> Flow {
        self.real.lock().view.flow()
    }

    fn seek_data(&self, offset: u64, hole: bool) -> Option<Result<u64>> {
        self.with(|real| Ok(real.seek_data(offset, hole)))
            .unwrap_or_else(|err| Some(Err(err)))
    }

    fn next_data(&self, from: u64) -> Result<Option<Range<u64>>> {
        self.with(|real| real.next_data(from))
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.with_own(|real| real.write_at(at, buf))
    }

    fn write_from(
        &self,
        at: WriteAt,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Result<(usize, u64)> {
        self.with_own(|real| real.write_from(at, len, fill))
    }

    fn read_direct(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        self.with(|real| real.read_direct(offset, len, sink))
    }

    fn write_direct(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.with_own(|real| real.write_direct(at, buf))
    }

    fn direct_alignment(&self) -> Option<u64> {
        self.real.lock().view.direct_alignment()
    }

    fn copies_direct(&self) -> bool {
        self.real.lock().view.copies_direct()
    }

    fn write_direct_from(
        &self,
        at: WriteAt,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Result<(usize, u64)> {
        self.with_own(|real| real.write_direct_from(at, len, fill))
    }

    fn start_direct_read(&self, offset: u64, len: usize) -> Result<Box<dyn DirectIo>> {
        self.with(|real| real.start_direct_read(offset, len))
    }

    fn start_direct_write(
        &self,
        offset: u64,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Option<Box<dyn DirectIo>>> {
        self.with_own(|real| real.start_direct_write(offset, len, fill))
    }

    fn load_page(&self, index: u64, nearby: Nearby) -> Result<()> {
        self.with(|real| real.load_page(index, nearby))
    }

    fn will_need(&self, range: Range<u64>) {
        let _ = self.with(|real| {
            real.will_need(range);
            Ok(())
        });
    }

    fn fallocate(&self, mode: FallocFlags, offset: u64, len: u64) -> Result<()> {
        self.with_own(|real| real.fallocate(mode, offset, len))
    }

    fn fsync_told(&self, datasync: bool, told: &Told) -> Result<()> {
        let is_upper = self.node.data_and_layer().is_ok_and(|(_, upper)| upper);
        match is_upper && self.node.shared.syncs() {
            true => self.with(|real| real.fsync_told(datasync, told)),
            false => self.node.fsync_told(datasync, told),
        }
    }

    fn descriptor_closed(&self, table: u64) -> Result<()> {
        let view = self.real.lock().view.clone();
        let shared = &self.node.shared;
        shared.as_mounter(|| view.descriptor_closed(table))
    }

    /// Mappings keep what was opened, as they do the file.
    fn backing(&self) -> Option<Arc<dyn Inode>> {
        Some(self.real.lock().view.clone())
    }

    fn goes_on(&self) -> bool {
        let Real { inode, view } = &*self.real.lock();
        Arc::ptr_eq(inode, view) || view.goes_on()
    }

    // The rest is the file's.

    fn metadata(&self) -> Metadata {
        self.node.metadata()
    }

    fn metadata_to_show(&self) -> Metadata {
        self.node.metadata_to_show()
    }

    fn refresh(&self, mask: u32, how: Refresh) -> Result<Shown> {
        self.node.refresh(mask, how)
    }

    fn dev(&self) -> Option<Dev> {
        self.node.dev()
    }

    fn known(&self) -> Option<&Known> {
        self.node.known()
    }

    fn tag(&self) -> Option<&Tag> {
        self.node.tag()
    }

    fn identity(&self) -> Identity {
        self.node.identity()
    }

    fn usage(&self) -> Option<&FileUsage> {
        self.node.usage()
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.node.setattr(attr)
    }

    fn lends(&self, access: Access) -> Result<()> {
        self.node.lends(access)
    }

    fn ready_change(&self, change: Change) -> Result<()> {
        self.node.ready_change(change)
    }

    fn check_open(&self, access: Access) -> Result<()> {
        self.node.check_open(access)
    }

    fn privileged(&self) -> bool {
        self.node.privileged()
    }

    fn arrival(&self, offset: u64, watcher: &Arc<dyn Watcher>) -> Arrival {
        self.node.arrival(offset, watcher)
    }

    fn with_page(
        &self,
        index: u64,
        create: bool,
        visit: &mut dyn FnMut(Option<&Page>),
    ) -> Result<()> {
        self.node.with_page(index, create, visit)
    }

    fn with_pages(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) -> Result<()> {
        self.node.with_pages(range, visit)
    }

    fn map_writable(&self) -> Result<()> {
        self.node.map_writable()
    }

    fn unmap_writable(&self) {
        self.node.unmap_writable();
    }

    fn writer_closed(&self) {
        self.node.writer_closed();
    }

    fn told(&self) -> Told {
        self.node.told()
    }

    fn wont_need(&self, range: Range<u64>) {
        self.node.wont_need(range);
    }

    fn cached(&self, range: Range<u64>) -> Result<Cached> {
        self.node.cached(range)
    }

    fn acl(&self, kind: AclKind) -> Result<Option<Arc<Acl>>> {
        self.node.acl(kind)
    }

    fn set_acl(&self, kind: AclKind, acl: Option<Arc<Acl>>, keeps_group_id: bool) -> Result<()> {
        self.node.set_acl(kind, acl, keeps_group_id)
    }

    fn getxattr(&self, name: &[u8]) -> Result<Vec<u8>> {
        self.node.getxattr(name)
    }

    fn listxattr(&self) -> Result<Vec<u8>> {
        self.node.listxattr()
    }

    fn setxattr(&self, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        self.node.setxattr(name, value, flags)
    }

    fn removexattr(&self, name: &[u8]) -> Result<()> {
        self.node.removexattr(name)
    }
}
