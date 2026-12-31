//! Overlays on their way to the next kernel. What they show is in the
//! filesystems of their layers, which go along on their own, so the record has
//! which files of those each file of an overlay stands for.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{any::Any, mem};

use abi::{Errno, OpenFlags};
use cred::Cred;
use handover::{
    parts::{self, KernelFilesystem, OverlayFiles},
    sort_by_key, Record, Why,
};
use overlay::{node::Node, Around, Overlay, View};
use vfs::{
    places::{Held, HeldFiles, Mounts, NO_FILESYSTEM},
    Dev, FileSystem, Inode, OpenFile, Path,
};

use super::{fuse::FuseFs, nfs::NfsFs, Kernel};
use crate::{
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    sched::reschedule_if_needed,
};

/// Has the credentials in the record, and says which number they have there.
pub type Credentials<'a> = dyn FnMut(&Arc<Cred>, &mut Record) -> Result<u32, Errno> + 'a;

/// Whether a server has the files of a layer of `filesystem`.
pub fn has_served_layer(filesystem: &Arc<dyn FileSystem>) -> bool {
    let layers = (0..).map_while(|at| filesystem.layer(at));
    layers.map(Path::filesystem).any(is_served)
}

fn is_served(filesystem: &Arc<dyn FileSystem>) -> bool {
    let any: &dyn Any = &**filesystem;
    any.is::<NfsFs>()
}

fn is_of_program(filesystem: &Arc<dyn FileSystem>) -> bool {
    let any: &dyn Any = &**filesystem;
    any.is::<FuseFs>()
}

/// The filesystem without layers that has `held`, the pages of the file at
/// `path`.
pub fn filesystem_with(path: &Path, held: &Arc<dyn Inode>) -> Arc<dyn FileSystem> {
    let (mut inode, mut filesystem) = (path.inode().clone(), path.filesystem().clone());
    loop {
        let any: &dyn Any = &*inode;
        let node = any.downcast_ref::<Node>();
        let Some((below, root)) = node.and_then(|node| node.layer_with(held)) else {
            return filesystem;
        };
        (inode, filesystem) = (below, root.filesystem().clone());
    }
}

/// What keeps the next kernel from having `overlay` while it can have each of
/// its layers.
pub fn why_not_left(overlay: &Overlay) -> Option<&'static str> {
    if overlay
        .upper()
        .is_some_and(|upper| is_served(upper.filesystem()))
    {
        return Some("an overlay whose upper layer another machine has");
    }
    let layers = || overlay.layers().map(Path::filesystem);
    if layers().any(is_of_program) {
        return Some("an overlay with a layer whose files a program has");
    }
    let is_deep = layers().any(has_served_layer);
    is_deep.then_some("an overlay on one with a layer whose files another machine has")
}

/// Has `file`, which goes on with these `flags`, go through what its filesystem
/// had for it alone: `served` if a server has it open, and what an overlay with
/// such a layer had.
pub fn through(file: OpenFile, flags: OpenFlags, served: Option<Arc<dyn Inode>>) -> OpenFile {
    let real = served.as_ref().or(file.backing());
    let of_overlay = file.path().zip(real);
    let of_overlay = of_overlay.and_then(|(path, real)| View::again(path.inode(), flags, real));
    match of_overlay.or(served) {
        Some(view) => file.through(view),
        None => file,
    }
}

/// Files of filesystems without layers.
pub struct Below {
    /// Those without a name.
    pub nameless: HeldFiles,
    /// Those that servers have.
    pub elsewhere: HeldFiles,
}

/// Adds `overlays`, each with its number, which rise, to `record`, which has all
/// mounts. The files that somebody has of them are among the `held`. Returns
/// those of all other filesystems, with what only a file of an overlay stands
/// for. `is_served` knows the filesystems of servers by their numbers.
pub fn leave_all(
    overlays: &[(u32, Arc<Overlay>)],
    held: Held,
    is_served: impl Fn(u32) -> bool,
    record: &mut Record,
    credentials: &mut Credentials<'_>,
) -> Result<Below, Errno> {
    let Held {
        mut nameless,
        mut elsewhere,
        mut layered,
        in_layers,
    } = held;
    sort_by_key(&mut layered, |(number, _)| *number);
    let place_of = |number: u32| overlays.binary_search_by_key(&number, |(own, _)| *own);
    // Of each overlay.
    let mut files: Vec<Vec<Arc<dyn Inode>>> = list_of(overlays.len())?;
    files.resize_with(overlays.len(), Vec::new);
    for (of, inode) in in_layers {
        if let Ok(at) = place_of(of) {
            push(&mut files[at], inode)?;
        }
    }
    // One stands for files of those below, which have lower numbers.
    for (at, (number, overlay)) in overlays.iter().enumerate().rev() {
        let dev = overlay.dev();
        let failed = |why| match why {
            Why::NoMemory => Errno::ENOMEM,
            why => refused(&format_args!("overlay {}:{}: {why}", dev.major, dev.minor)),
        };
        let mounts = layered.get(at).filter(|(own, _)| own == number);
        let mounts = mounts.map_or(&[][..], |(_, mounts)| mounts);
        let mut filesystems = list_of(mounts.len())?;
        for mount in mounts {
            filesystems.push(filesystem_of(record, *mount).map_err(failed)?);
        }
        let own = mem::take(&mut files[at]);
        let mut needs = |layer: usize, inode: &Arc<dyn Inode>| {
            let below = *filesystems.get(layer).ok_or(Why::Value(NO_FILESYSTEM))?;
            let list = match place_of(below) {
                Ok(at) => {
                    let added = push(&mut files[at], inode.clone());
                    return added.map_err(|_| Why::NoMemory);
                }
                Err(_) if is_served(below) => &mut elsewhere,
                Err(_) if inode.metadata().nlink == 0 => &mut nameless,
                Err(_) => return Ok(()),
            };
            push(list, (below, inode.clone())).map_err(|_| Why::NoMemory)
        };
        let sections = overlay.leave_files(*number, own.iter(), &mut needs);
        for section in sections.map_err(failed)?.into_iter().rev() {
            push(&mut record.overlay_files, section)?;
        }
        let mounter = credentials(overlay.mounter(), record)?;
        let part = overlay.leave(*number, mounter, mounts).map_err(failed)?;
        push(&mut record.overlays, part)?;
        reschedule_if_needed();
    }
    record.overlay_files.reverse();
    record.overlays.reverse();
    Ok(Below {
        nameless,
        elsewhere,
    })
}

/// The number of the filesystem that `mount` of `record` shows.
fn filesystem_of(record: &Record, mount: u32) -> Result<u32, Why> {
    let mounts = &record.mounts;
    let at = mounts.binary_search_by_key(&mount, |own| own.number);
    let shown = mounts[at.map_err(|_| Why::Value("no such mount"))?].mounted;
    let mounted = &record.mounted_filesystems;
    let at = mounted.binary_search_by_key(&shown, |own| own.number);
    Ok(mounted[at.map_err(|_| Why::Value(NO_FILESYSTEM))?].filesystem)
}

/// The overlays of the last kernel, each of which is made once there are the
/// mounts of its layers.
#[derive(Default)]
pub struct Arrived(
    /// The numbers rise.
    Vec<One>,
);

struct One {
    number: u32,
    /// The filesystem of each layer.
    layers: Vec<u32>,
    left: Option<Left>,
    made: Option<overlay::Arrived>,
}

/// What an overlay is made of.
pub struct Left {
    dev: Dev,
    options: String,
    mounter: Arc<Cred>,
    part: parts::Overlay,
    files: Vec<OverlayFiles>,
    layers: Vec<u32>,
}

impl Arrived {
    /// Takes those out of `record`, whose filesystems are `kinds`. `credentials`
    /// finds who mounted one.
    pub fn of(
        record: &mut Record,
        kinds: &[KernelFilesystem],
        credentials: impl Fn(&Record, u32) -> Result<Arc<Cred>, Why>,
    ) -> Result<Self, Why> {
        let mut files = mem::take(&mut record.overlay_files).into_iter().peekable();
        let mut all = Vec::new();
        for part in mem::take(&mut record.overlays) {
            let number = part.filesystem;
            let at = kinds.binary_search_by_key(&number, |own| own.number);
            let own = &kinds[at.map_err(|_| Why::Value(NO_FILESYSTEM))?];
            let options = String::from_utf8_lossy(&own.options.0);
            let layers = part.layers.iter();
            let layers = layers.map(|layer| filesystem_of(record, layer.mount));
            let layers: Vec<u32> = layers.collect::<Result<_, _>>()?;
            let left = Left {
                dev: Dev::decode(own.device),
                // With a comma before each.
                options: match options.is_empty() {
                    true => String::new(),
                    false => format!(",{options}"),
                },
                mounter: credentials(record, part.mounter)?,
                layers: layers.clone(),
                files: core::iter::from_fn(|| files.next_if(|own| own.filesystem == number))
                    .collect(),
                part,
            };
            let one = One {
                number,
                layers,
                left: Some(left),
                made: None,
            };
            push(&mut all, one).map_err(|_| Why::NoMemory)?;
        }
        Ok(Self(all))
    }

    fn with_number(&self, number: u32) -> Option<&One> {
        let at = self.0.binary_search_by_key(&number, |own| own.number);
        Some(&self.0[at.ok()?])
    }

    /// Whether the filesystem `number` is one that is made already.
    pub fn made(&self, number: u32) -> Option<Arc<dyn FileSystem>> {
        let made = self.with_number(number)?.made.as_ref()?;
        Some(made.overlay().clone())
    }

    /// What the overlay `number` is made of, once.
    pub fn take(&mut self, number: u32) -> Option<Left> {
        let at = self.0.binary_search_by_key(&number, |own| own.number);
        self.0[at.ok()?].left.take()
    }

    /// Has the overlay `number` for whoever asks later.
    pub fn put(&mut self, number: u32, made: overlay::Arrived) {
        let at = self.0.binary_search_by_key(&number, |own| own.number);
        if let Ok(at) = at {
            self.0[at].made = Some(made);
        }
    }

    /// Whether the filesystem `number` is an overlay with a layer that is one
    /// of `those`.
    pub fn has_layer(&self, number: u32, those: impl Fn(u32) -> bool) -> bool {
        let own = self.with_number(number);
        own.is_some_and(|own| own.layers.iter().any(|layer| those(*layer)))
    }

    /// The file with this number in the overlay with that one.
    pub fn inode(&self, number: u32, inode: u64) -> Option<Arc<dyn Inode>> {
        self.with_number(number)?.made.as_ref()?.file(inode)
    }
}

impl Left {
    /// Makes the overlay on layers that are among the `mounts`. `find` has the
    /// files of their filesystems by their numbers.
    pub fn build(
        self,
        mounts: &Mounts<'_>,
        find: impl Fn(u32, u64) -> Option<Arc<dyn Inode>>,
    ) -> Result<overlay::Arrived, Why> {
        let roots = self.part.layers.iter();
        let roots = roots.map(|layer| mounts.root(layer.mount));
        let roots: Option<Vec<_>> = roots.collect();
        let around = Around {
            dev: self.dev,
            options: self.options,
            mounter: self.mounter,
            host: Arc::new(Kernel),
            layers: roots.ok_or(Why::Value("no such mount"))?,
        };
        let find = |layer: usize, inode| find(*self.layers.get(layer)?, inode);
        overlay::Arrived::build(&self.part, &self.files, around, &find)
    }
}
