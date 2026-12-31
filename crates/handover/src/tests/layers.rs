//! An overlay for a sample whose layer is a directory of a server.

use alloc::{vec, vec::Vec};

use crate::{parts::*, Bytes, Record};

/// The overlay with its mounts: that of the layer, and its own.
const OVERLAY: u32 = 41;
const LAYER: u32 = 41;

/// What the checks say of one that a layer of a server takes changes for, and
/// of one on another.
pub const TAKES_CHANGES: &str = "overlay: changes that go to a server";
pub const IS_DEEP: &str = "overlay: an overlay on one with a layer of a server";

/// What an overlay is on.
pub struct Below {
    pub mount: u32,
    /// The numbers of the directory that is the layer, and of a file in it.
    pub root: u64,
    pub data: u64,
    /// An open file of that mount.
    pub opened: u32,
}

/// Adds an overlay to `record`, and a file of it that is open like the one
/// `below`, whose number this returns.
pub fn add(record: &mut Record, below: &Below) -> u32 {
    let mut kind = record.kernel_filesystems.last().unwrap().clone();
    (kind.number, kind.kind) = (OVERLAY, Bytes(b"overlay".to_vec()));
    record.kernel_filesystems.push(kind);
    let mut mounted = record.mounted_filesystems.last().unwrap().clone();
    (mounted.number, mounted.filesystem) = (OVERLAY, OVERLAY);
    record.mounted_filesystems.push(mounted);
    let first = record.named_files.last().unwrap().number + 1;
    let named = |number, directory, name: &[u8], inode| NamedFile {
        number,
        mounted: OVERLAY,
        directory,
        name: Bytes(name.to_vec()),
        inode: Some(inode),
        made: None,
        is_gone: false,
    };
    record.named_files.extend([
        named(first, 0, b"", OVERLAY_ROOT),
        named(first + 1, first, b"data", 2),
    ]);
    let next = record.next_numbers.as_mut().unwrap();
    next.mount += 2;
    let mut all = record.mounts.iter();
    let served = all.find(|mount| mount.number == below.mount).unwrap();
    let model = Mount {
        is_internal: true,
        id: next.mount - 2,
        number: LAYER,
        ..served.clone()
    };
    let own = Mount {
        is_internal: false,
        id: next.mount - 1,
        number: LAYER + 1,
        mounted: OVERLAY,
        root: first,
        ..model.clone()
    };
    record.mounts.extend([model, own]);

    let layer = |mount| OverlayLayer {
        mount,
        source: 1,
        is_marked: false,
    };
    record.overlays.push(Overlay {
        filesystem: OVERLAY,
        layers: vec![layer(LAYER)],
        has_upper: false,
        data_only: 0,
        work_base: None,
        work: None,
        index: None,
        ..record.overlays[0].clone()
    });
    let mut root = record.overlay_files[0].files[0].clone();
    root.upper = None;
    root.lower = vec![LayerFile {
        layer: 0,
        inode: below.root,
    }];
    let mut data = root.clone();
    (data.number, data.kind) = (2, 0o10);
    (data.directory, data.name) = (OVERLAY_ROOT, Bytes(b"data".to_vec()));
    data.lower[0].inode = below.data;
    record.overlay_files.push(OverlayFiles {
        filesystem: OVERLAY,
        files: vec![root, data],
    });

    let mut all = record.files.iter();
    let opened = all.find(|file| file.number == below.opened).unwrap();
    let mut file = opened.clone();
    file.number = record.files.last().unwrap().number + 1;
    let number = file.number;
    node(&mut file).place = Place {
        mount: LAYER + 1,
        file: first + 1,
    };
    record.files.push(file);
    number
}

fn node(file: &mut File) -> &mut Node {
    match &mut file.to {
        To::Node(node) => node,
        _ => unreachable!(),
    }
}

/// The files of the overlay: its root and one more.
pub fn files(record: &mut Record) -> &mut Vec<OverlayFile> {
    &mut record.overlay_files.last_mut().unwrap().files
}

/// Has the last file, which is of the overlay, lead to its root.
pub fn open_the_root(record: &mut Record) {
    let place = &mut node(record.files.last_mut().unwrap()).place;
    place.file -= 1;
}

/// Has changes go to the layer.
pub fn take_changes(record: &mut Record) {
    let own = record.overlays.last_mut().unwrap();
    (own.has_upper, own.work_base) = (true, Some(1));
    let layer = own.layers[0].clone();
    own.layers.push(layer);
}

/// Adds another overlay whose layer is this one.
pub fn add_another(record: &mut Record) {
    let next = record.next_numbers.as_mut().unwrap();
    next.mount += 1;
    let mount = Mount {
        number: LAYER + 2,
        id: next.mount - 1,
        is_internal: true,
        ..record.mounts.last().unwrap().clone()
    };
    let mut kind = record.kernel_filesystems.last().unwrap().clone();
    kind.number = OVERLAY + 1;
    record.kernel_filesystems.push(kind);
    let mut own = record.overlays.last().unwrap().clone();
    (own.filesystem, own.layers[0].mount) = (OVERLAY + 1, mount.number);
    record.mounts.push(mount);
    record.overlays.push(own);
}
