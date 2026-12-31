//! An overlay on its way to another kernel: its layers, what its options
//! settled at, and those of its files that somebody has.
//!
//! Nothing changes the overlay meanwhile. A lock that somebody holds shows a
//! change that is under way, and refuses all of it.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{any::Any, sync::atomic::Ordering};

use handover::{
    parts::{
        self, CameFrom, LayerFile, OverlayConfig, OverlayDurable, OverlayFile, OverlayFiles,
        OverlayLayer, OverlayNumbers, OverlayRedirect, OverlaySource, OverlayUuid, OverlayVerity,
        OverlayXino,
    },
    Batches, Bytes, Why,
};
use vfs::{Cred, Inode, Path};

use crate::{
    layer::{Layer, Real},
    node::{Body, Came, Node},
    options::{Config, Durable, Redirect, Uuid, Verity, Xino},
    shared::{Numbers, Shared, Source},
    Overlay,
};

const BUSY: Why = Why::Value("an overlay that somebody is changing");

/// Hears of a file of the layer with this place, counted from 0, that the next
/// kernel looks for by its number.
pub type Needs<'a> = dyn FnMut(usize, &Arc<dyn Inode>) -> Result<(), Why> + 'a;

impl Shared {
    /// All layers, in the order that a record has them.
    pub(crate) fn layers(&self) -> impl Iterator<Item = &Arc<Layer>> {
        let tops = self.tops.iter().map(|top| &top.layer);
        self.upper.iter().chain(tops).chain(&self.data)
    }

    /// The place of `layer` among them.
    fn place_of(&self, layer: &Layer) -> usize {
        layer.at - usize::from(self.upper.is_none())
    }
}

impl Overlay {
    /// The roots of its layers, each in a mount that only the overlay has.
    pub fn layers(&self) -> impl Iterator<Item = &Path> {
        self.shared.layers().map(|layer| &layer.root)
    }

    /// The root of the layer that changes go to, if there is one.
    pub fn upper(&self) -> Option<&Path> {
        self.shared.upper.as_ref().map(|layer| &layer.root)
    }

    /// Who mounted it, with whose rights the layers are used.
    pub fn mounter(&self) -> &Arc<Cred> {
        self.shared.mounter.cred()
    }

    /// The overlay itself, whose filesystem has this number, its mounter that
    /// one, and the mounts of its [layers](Overlay::layers) `mounts`.
    pub fn leave(
        &self,
        filesystem: u32,
        mounter: u32,
        mounts: &[u32],
    ) -> Result<parts::Overlay, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Overlay {
            shared,
            // The first of its files.
            root: _,
            // Of every filesystem.
            options: _,
            uuid,
            // These follow from the layers.
            depth: _,
            work_base,
            _claims: _,
        } = self;
        let Shared {
            config,
            synchrony,
            // Of every filesystem.
            dev: _,
            upper,
            // `layers` has them.
            tops: _,
            data,
            // Follows from the layers.
            roots: _,
            sources,
            numbers,
            // This one has it already.
            mounter: _,
            // Follows from the layers.
            in_name_of: _,
            // Of this kernel.
            host: _,
            owner,
            // These three follow from the mounter and the options.
            ns: _,
            trusted: _,
            prefix: _,
            work,
            index,
            marks,
            read_only,
            remembers,
            // Nobody holds them.
            name_lock: _,
            changes,
            // Those that somebody has are in the record.
            nodes: _,
            next_number,
            next_temporary,
            seed,
        } = &**shared;
        let _changes = changes.try_lock().ok_or(BUSY)?;
        let mut layers = room(mounts.len())?;
        layers.extend(shared.layers().zip(mounts).map(|(layer, mount)| {
            // Without `..`, as above.
            let Layer {
                root: _,
                at: _,
                fs,
                marked,
            } = &**layer;
            OverlayLayer {
                mount: *mount,
                source: *fs as u32,
                is_marked: marked.load(Ordering::Relaxed),
            }
        }));
        if shared.layers().count() != mounts.len() {
            return Err(Why::Value("an overlay without the mounts of its layers"));
        }
        let mut from = room(sources.len())?;
        from.extend(sources.iter().map(|source| {
            // Without `..`, as above.
            let Source {
                // These two follow from the layers.
                fs: _,
                is_lower: _,
                dev,
                uuid,
            } = source;
            OverlaySource {
                device: dev.encode(),
                uuid: *uuid,
            }
        }));
        let number = |real: &Option<Real>| real.as_ref().map(|real| real.inode.kept_number());
        Ok(parts::Overlay {
            filesystem,
            mounter,
            config: config_of(config),
            numbers: match *numbers {
                Numbers::Same => OverlayNumbers::Same,
                Numbers::Tagged(bits) => OverlayNumbers::Tagged(bits),
                Numbers::Apart => OverlayNumbers::Apart,
            },
            sources: from,
            layers,
            has_upper: upper.is_some(),
            data_only: data.len() as u32,
            work_base: number(work_base),
            work: number(work),
            index: number(index),
            owner: [owner.0, owner.1],
            has_marks: *marks,
            is_read_only: read_only.load(Ordering::Relaxed),
            is_unmounted: !remembers.load(Ordering::Relaxed),
            synchrony: synchrony.get(),
            uuid: *uuid,
            next_file: next_number.load(Ordering::Relaxed),
            next_temporary: next_temporary.load(Ordering::Relaxed),
            seed: [seed.0, seed.1],
        })
    }

    /// Those of its files that are `held`, the directories above them, and the
    /// root. `needs` hears of all files of the layers that they stand for.
    pub fn leave_files<'a>(
        &self,
        filesystem: u32,
        held: impl Iterator<Item = &'a Arc<dyn Inode>>,
        needs: &mut Needs<'_>,
    ) -> Result<Vec<OverlayFiles>, Why> {
        let shared = &self.shared;
        let own = [&self.work_base, &shared.work, &shared.index];
        for real in own.into_iter().flatten() {
            needs(shared.place_of(&real.layer), &real.inode)?;
        }
        let mut nodes = Nodes(BTreeMap::new());
        nodes.add(&self.root)?;
        for inode in held {
            let inode: Arc<dyn Any + Send + Sync> = inode.clone();
            let node = inode.downcast::<Node>();
            let node = node.ok().filter(|node| Arc::ptr_eq(&node.shared, shared));
            nodes.add(&node.ok_or(Why::Value("a file of another overlay"))?)?;
        }
        let mut files = Batches::default();
        for node in nodes.0.values() {
            let file = node.leave(needs)?;
            let of_names = [&file.data_at, &file.redirect].map(|name| match name {
                Some(name) => name.0.len(),
                None => 0,
            });
            let of_layers = file.lower.len() * size_of::<LayerFile>();
            let len = file.name.0.len() + of_names[0] + of_names[1] + of_layers;
            files.add(len, file)?;
        }
        let files = files.finish();
        let mut sections = room(files.len())?;
        let section = |files| OverlayFiles { filesystem, files };
        sections.extend(files.into_iter().map(section));
        Ok(sections)
    }
}

/// Files of an overlay, by their numbers.
struct Nodes(BTreeMap<u64, Arc<Node>>);

impl Nodes {
    /// For how many it asks for memory at once.
    const COUNT: usize = 256;
    /// More than one of them takes, with the tree at its emptiest.
    const EACH: usize = 64;

    /// Adds `node` and the directories above it.
    fn add(&mut self, node: &Arc<Node>) -> Result<(), Why> {
        let mut next = Some(node.clone());
        while let Some(node) = next {
            if self.0.contains_key(&node.kept_number()) {
                break;
            }
            if self.0.len().is_multiple_of(Self::COUNT) {
                vfs::room_for(Self::COUNT * Self::EACH).map_err(|_| Why::NoMemory)?;
            }
            next = node.place().map(|place| place.dir);
            self.0.insert(node.kept_number(), node);
        }
        Ok(())
    }
}

impl Node {
    fn leave(&self, needs: &mut Needs<'_>) -> Result<OverlayFile, Why> {
        let _raising = self.raising.try_lock().ok_or(BUSY)?;
        let shared = &self.shared;
        // Without `..`, as whoever adds a field has to see to it here.
        let Body {
            upper,
            lower,
            whole,
            lazy,
            came,
            redirect,
            opaque,
            impure,
            marked,
            indexed,
            gone,
            covered,
        } = &*self.body();
        for real in upper.iter().chain(&**lower) {
            needs(shared.place_of(&real.layer), &real.inode)?;
        }
        let mut below = room(lower.len())?;
        below.extend(lower.iter().map(|real| LayerFile {
            layer: shared.place_of(&real.layer) as u32,
            inode: real.inode.kept_number(),
        }));
        let place = self.place();
        let (directory, name) = match &place {
            Some(place) => (place.dir.kept_number(), bytes_of(&place.name)?),
            None => (0, Bytes::default()),
        };
        let copy = |bytes: &Option<Vec<u8>>| bytes.as_deref().map(bytes_of).transpose();
        Ok(OverlayFile {
            number: self.kept_number(),
            kind: self.file_type.mode_bits() >> 12,
            directory,
            name,
            upper: upper.as_ref().map(|real| real.inode.kept_number()),
            lower: below,
            is_whole: *whole,
            data_at: copy(lazy)?,
            came: came.map(|Came { fs, ino }| CameFrom {
                source: fs as u32,
                inode: ino,
            }),
            redirect: copy(redirect)?,
            is_opaque: *opaque,
            is_impure: *impure,
            is_marked: *marked,
            links: *indexed,
            is_removed: *gone,
            is_covered: *covered,
        })
    }
}

fn config_of(config: &Config) -> OverlayConfig {
    // Without `..`, as whoever adds a field has to see to it here.
    let Config {
        default_permissions,
        redirect,
        // Whether there is one.
        index: _,
        uuid,
        xino,
        metacopy,
        durable,
        userxattr,
        verity,
    } = *config;
    OverlayConfig {
        default_permissions,
        redirect: match redirect {
            Redirect::On => OverlayRedirect::On,
            Redirect::Follow => OverlayRedirect::Follow,
            Redirect::NoFollow => OverlayRedirect::NoFollow,
        },
        uuid: match uuid {
            Uuid::Off => OverlayUuid::Off,
            Uuid::Null => OverlayUuid::Null,
            Uuid::Auto => OverlayUuid::Auto,
            Uuid::On => OverlayUuid::On,
        },
        xino: match xino {
            Xino::Off => OverlayXino::Off,
            Xino::Auto => OverlayXino::Auto,
            Xino::On => OverlayXino::On,
        },
        metacopy,
        durable: match durable {
            Durable::Volatile => OverlayDurable::Volatile,
            Durable::Auto => OverlayDurable::Auto,
            Durable::Strict => OverlayDurable::Strict,
        },
        userxattr,
        verity: match verity {
            Verity::Off => OverlayVerity::Off,
            Verity::On => OverlayVerity::On,
            Verity::Require => OverlayVerity::Require,
        },
    }
}

pub(crate) fn room<T>(count: usize) -> Result<Vec<T>, Why> {
    vfs::room(count).map_err(|_| Why::NoMemory)
}

fn bytes_of(bytes: &[u8]) -> Result<Bytes, Why> {
    let mut copy = room(bytes.len())?;
    copy.extend_from_slice(bytes);
    Ok(Bytes(copy))
}
