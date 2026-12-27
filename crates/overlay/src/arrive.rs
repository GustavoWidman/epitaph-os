//! An overlay that the last kernel had, made again on the same layers.
//!
//! Nothing is asked of the layers that the last kernel settled: they may have
//! changed since the mount, and would say something else by now.

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};

use cred::{Capability, Cred};
use handover::{
    parts::{
        self, LayerFile, OverlayConfig, OverlayDurable, OverlayFile, OverlayFiles, OverlayNumbers,
        OverlayRedirect, OverlayUuid, OverlayVerity, OverlayXino, OVERLAY_ROOT,
    },
    Bytes, Why,
};
use lock::Mutex;
use vfs::{Dev, FileType, Host, Inode, NameLock, Path, SleepyMutex, Synchrony};

use crate::{
    layer::{Layer, Real},
    leave::room,
    marks::Prefix,
    mount::Claims,
    node::{Body, Came, Node, Place},
    options::{Config, Durable, Redirect, Uuid, Verity, Xino},
    rights::Mounter,
    shared::{Numbers, Shared, Source},
    Overlay,
};

/// What of an overlay the kernel has already.
pub struct Around {
    pub dev: Dev,
    pub options: String,
    pub mounter: Arc<Cred>,
    pub host: Arc<dyn Host>,
    /// The roots of the layers, in the order of the record.
    pub layers: Vec<Path>,
}

/// The file with this number in the filesystem of the layer with that place.
pub type Find<'a> = dyn Fn(usize, u64) -> Option<Arc<dyn Inode>> + 'a;

/// An overlay with those of its files that somebody has, for as long as this
/// is there.
pub struct Arrived {
    overlay: Arc<Overlay>,
    /// By their numbers.
    files: Vec<(u64, Arc<Node>)>,
}

impl Arrived {
    /// Makes the overlay `part` of a record that passed its checks, with these
    /// `files`.
    pub fn build(
        part: &parts::Overlay,
        files: &[OverlayFiles],
        around: Around,
        find: &Find<'_>,
    ) -> Result<Self, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Overlay {
            filesystem: _,
            mounter: _,
            config,
            numbers,
            sources,
            layers,
            has_upper,
            data_only,
            work_base,
            work,
            index,
            owner,
            has_marks,
            is_read_only,
            is_unmounted,
            synchrony,
            uuid,
            next_file,
            next_temporary,
            seed,
        } = part;
        let Around {
            dev,
            options,
            mounter,
            host,
            layers: roots,
        } = around;
        if roots.len() != layers.len() {
            return Err(Why::Value("no such layer"));
        }
        let first = usize::from(!has_upper);
        let mut made = room(layers.len())?;
        for (at, (layer, root)) in layers.iter().zip(roots).enumerate() {
            if !root.inode().metadata().is_dir() {
                return Err(Why::Value("a layer that is no directory"));
            }
            made.push(Arc::new(Layer {
                root,
                at: at + first,
                fs: layer.source as usize,
                marked: AtomicBool::new(layer.is_marked),
            }));
        }
        let mut from = room(sources.len())?;
        from.extend(sources.iter().map(|source| Source {
            fs: None,
            is_lower: false,
            dev: Dev::decode(source.device),
            uuid: source.uuid,
        }));
        let below = usize::from(*has_upper);
        let merged = made.len() - *data_only as usize;
        for layer in &made[..merged] {
            let source = from.get_mut(layer.fs);
            let source = source.ok_or(Why::Value("no such source"))?;
            source.fs = Some(layer.root.filesystem().clone());
            source.is_lower |= layer.at != 0;
        }
        let upper = made.first().filter(|_| *has_upper).cloned();
        let of_upper = |number: &Option<u64>| {
            let real = number.zip(upper.as_ref()).map(|(number, upper)| {
                let inode = find(0, number).filter(|inode| inode.metadata().is_dir());
                let inode = inode.ok_or(Why::Value("a directory that is not there"));
                Ok(Real::root(upper).at(inode?))
            });
            real.transpose()
        };
        let (work_base, work) = (of_upper(work_base)?, of_upper(work)?);
        let index = of_upper(index)?;
        let mut claims = Claims::default();
        let claimed = upper.as_ref().map(Real::root);
        for real in claimed.iter().chain(&work_base) {
            // The last kernel let it be mounted.
            let _ = claims.claim(real, false);
        }
        let mut tops = room(merged - below)?;
        tops.extend(made[below..merged].iter().map(Real::root));
        let own = [&work_base, &work].into_iter().flatten();
        let roots = made.iter().map(Real::root);
        let roots = roots.map(|root| root.address());
        let mut addresses = room(made.len() + 2)?;
        addresses.extend(roots.chain(own.map(Real::address)));
        let depth = made.iter().map(|layer| layer.root.filesystem().depth());
        let depth = 1 + depth.max().unwrap_or(0);
        let filesystems = from.iter().filter_map(|source| source.fs.as_ref());
        let in_name_of = filesystems.filter_map(|fs| fs.in_name_of()).next();
        let synchronous = Synchrony::default();
        synchronous.mounted(*synchrony);
        let config = Config {
            index: index.is_some(),
            ..config_of(config)
        };
        let shared = Arc::new(Shared {
            config,
            synchrony: synchronous,
            dev,
            upper: upper.clone(),
            tops: tops.into(),
            data: made[merged..].to_vec(),
            roots: addresses,
            sources: from,
            numbers: match *numbers {
                OverlayNumbers::Same => Numbers::Same,
                OverlayNumbers::Tagged(bits) => Numbers::Tagged(bits),
                OverlayNumbers::Apart => Numbers::Apart,
            },
            in_name_of,
            host,
            owner: (owner[0], owner[1]),
            ns: mounter.user_ns.clone(),
            trusted: mounter.capable(Capability::SysAdmin),
            mounter: Mounter::new(&mounter),
            work,
            index,
            prefix: Prefix::of(&config),
            marks: *has_marks,
            read_only: AtomicBool::new(*is_read_only),
            remembers: AtomicBool::new(!is_unmounted),
            name_lock: NameLock::new(),
            changes: SleepyMutex::new(()),
            nodes: Mutex::new(BTreeMap::new()),
            next_number: AtomicU64::new(*next_file),
            next_temporary: AtomicU32::new(*next_temporary),
            seed: (seed[0], seed[1]),
        });
        let files = nodes(&shared, &made, files, find)?;
        let root = files.first().filter(|(number, _)| *number == OVERLAY_ROOT);
        let (_, root) = root.ok_or(Why::Value("no root directory"))?;
        let overlay = Overlay {
            root: root.clone(),
            shared,
            options,
            uuid: *uuid,
            depth,
            work_base,
            _claims: claims,
        };
        Ok(Self {
            overlay: Arc::new(overlay),
            files,
        })
    }

    pub fn overlay(&self) -> &Arc<Overlay> {
        &self.overlay
    }

    /// The file with this number in the record.
    pub fn file(&self, number: u64) -> Option<Arc<dyn Inode>> {
        Some(at(&self.files, number)?.clone())
    }
}

fn at(files: &[(u64, Arc<Node>)], number: u64) -> Option<&Arc<Node>> {
    let place = files.binary_search_by_key(&number, |(number, _)| *number);
    Some(&files[place.ok()?].1)
}

/// The nodes of all `files`, which is where whoever looks for one of their
/// names or files finds them.
fn nodes(
    shared: &Arc<Shared>,
    layers: &[Arc<Layer>],
    files: &[OverlayFiles],
    find: &Find<'_>,
) -> Result<Vec<(u64, Arc<Node>)>, Why> {
    let files = || files.iter().flat_map(|section| &section.files);
    let mut nodes = room(files().count())?;
    for file in files() {
        let body = body_of(layers, file, find)?;
        nodes.push((file.number, Node::numbered(shared, body, file.number)));
    }
    for (file, (_, node)) in files().zip(&nodes) {
        shared.found_by(node);
        if file.directory != 0 {
            let dir = at(&nodes, file.directory).ok_or(Why::Value("no such directory"))?;
            node.arrived_in(Place {
                dir: dir.clone(),
                name: file.name.0[..].into(),
            });
        }
    }
    Ok(nodes)
}

fn body_of(layers: &[Arc<Layer>], file: &OverlayFile, find: &Find<'_>) -> Result<Body, Why> {
    // Without `..`, as whoever adds a field has to see to it here.
    let OverlayFile {
        number: _,
        kind,
        directory: _,
        name: _,
        upper,
        lower,
        is_whole,
        data_at,
        came,
        redirect,
        is_opaque,
        is_impure,
        is_marked,
        links,
        is_removed,
        is_covered,
    } = file;
    let kind = FileType::from_mode(kind << 12).ok_or(Why::Value("no such type"))?;
    let real = |at: usize, inode: u64| {
        let layer = layers.get(at).ok_or(Why::Value("no such layer"))?;
        let inode = find(at, inode).ok_or(Why::Value("a file of a layer that is not there"))?;
        match inode.metadata().file_type == kind {
            true => Ok(Real::root(layer).at(inode)),
            false => Err(Why::Value("a file of a layer that is of another type")),
        }
    };
    let mut below = room(lower.len())?;
    for LayerFile { layer, inode } in lower {
        below.push(real(*layer as usize, *inode)?);
    }
    let copy = |bytes: &Option<Bytes>| {
        let copy = bytes.as_ref().map(|bytes| {
            let mut copy = room(bytes.0.len())?;
            copy.extend_from_slice(&bytes.0);
            Ok(copy)
        });
        copy.transpose()
    };
    Ok(Body {
        upper: upper.map(|inode| real(0, inode)).transpose()?,
        lower: below.into(),
        whole: *is_whole,
        lazy: copy(data_at)?,
        came: came.as_ref().map(|came| Came {
            fs: came.source as usize,
            ino: came.inode,
        }),
        redirect: copy(redirect)?,
        opaque: *is_opaque,
        impure: *is_impure,
        marked: *is_marked,
        indexed: *links,
        gone: *is_removed,
        covered: *is_covered,
    })
}

fn config_of(config: &OverlayConfig) -> Config {
    // Without `..`, as whoever adds a field has to see to it here.
    let OverlayConfig {
        default_permissions,
        redirect,
        uuid,
        xino,
        metacopy,
        durable,
        userxattr,
        verity,
    } = config;
    Config {
        default_permissions: *default_permissions,
        redirect: match redirect {
            OverlayRedirect::On => Redirect::On,
            OverlayRedirect::Follow => Redirect::Follow,
            OverlayRedirect::NoFollow => Redirect::NoFollow,
        },
        index: false,
        uuid: match uuid {
            OverlayUuid::Off => Uuid::Off,
            OverlayUuid::Null => Uuid::Null,
            OverlayUuid::Auto => Uuid::Auto,
            OverlayUuid::On => Uuid::On,
        },
        xino: match xino {
            OverlayXino::Off => Xino::Off,
            OverlayXino::Auto => Xino::Auto,
            OverlayXino::On => Xino::On,
        },
        metacopy: *metacopy,
        durable: match durable {
            OverlayDurable::Volatile => Durable::Volatile,
            OverlayDurable::Auto => Durable::Auto,
            OverlayDurable::Strict => Durable::Strict,
        },
        userxattr: *userxattr,
        verity: match verity {
            OverlayVerity::Off => Verity::Off,
            OverlayVerity::On => Verity::On,
            OverlayVerity::Require => Verity::Require,
        },
    }
}
