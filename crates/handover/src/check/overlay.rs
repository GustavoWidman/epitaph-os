//! Whether overlays are whole: each has its layers, and each of its files that
//! somebody has stands for files of those and is in a directory below the root.

use alloc::vec::Vec;

use super::{
    check_synchrony, each, find, list_of,
    mounts::{filesystem_of, inode_at, keeps_numbers},
    rising,
    tmpfs::LONGEST_NAME,
    Checked, NO_FILE,
};
use crate::{
    order::sort_by_key,
    parts::{
        File, KernelFilesystem, LayerFile, NamedFile, Overlay, OverlayFile, OverlayFiles,
        OverlayLayer, OverlayNumbers, Place, To, Watches, OVERLAY, OVERLAY_ROOT,
    },
    section::Section,
    Error, Record, Why,
};

/// How many overlays may be on top of each other.
const DEEPEST: usize = 2;
const DIRECTORY: u32 = 0o4;
const REGULAR: u32 = 0o10;
/// A FIFO, both kinds of devices, a directory, a file, a link and a socket.
const KINDS: [u32; 7] = [0o1, 0o2, DIRECTORY, 0o6, REGULAR, 0o12, 0o14];

const NO_FILESYSTEM: &str = "no such filesystem";
const NO_SOURCE: &str = "no such source";
const NO_LAYER: &str = "no such layer";
const NO_DIRECTORY: &str = "no such directory";

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.overlays, |own| own.filesystem)?;
    each(&record.kernel_filesystems, |at| {
        match is_overlay(at) && find_overlay(record, at.number).is_none() {
            true => Err("an overlay without its state"),
            false => Ok(()),
        }
    })?;
    each(&record.overlays, |own| check_overlay(record, own))?;
    for own in &record.overlays {
        check_sources(record, own).map_err(|why| why.of(Overlay::NAME))?;
    }
    let files = Files::of(record).map_err(|why| why.of(OverlayFiles::NAME))?;
    files.check().map_err(|why| why.of(OverlayFiles::NAME))?;
    // Whoever has a file of an overlay finds it among them.
    let is_there = |filesystem: u32, number: Option<u64>| {
        let is_known = |number| files.find(filesystem, number).is_some();
        match find_overlay(record, filesystem).is_none() || number.is_some_and(is_known) {
            true => Ok(()),
            false => Err("no such file of an overlay"),
        }
    };
    each(&record.named_files, |file: &NamedFile| {
        is_there(filesystem_of(record, file.mounted)?, file.inode)
    })?;
    each(&record.watches, |own: &Watches| {
        let mut watches = own.watches.iter();
        watches.try_for_each(|watch| is_there(watch.filesystem, Some(watch.inode)))
    })?;
    each(&record.files, |file: &File| {
        check_opened(record, &files, file)
    })
}

/// Whether a file that is open on the one of a layer below was copied from
/// there.
fn check_opened(record: &Record, files: &Files<'_>, file: &File) -> Checked {
    let (node, may_be) = match &file.to {
        To::Node(node) => (node, true),
        To::Line(line) => (&line.node, false),
        To::Master(master) => (&master.node, false),
        To::Written(written) => (&written.node, false),
        To::Fifo(fifo) => (&fifo.node, false),
        To::Queue(own) => (&own.node, false),
        To::Tun(opening) => (&opening.node, false),
        To::Pipe(_)
        | To::EventFd(_)
        | To::TimerFd(_)
        | To::Signals(_)
        | To::TcpSocket(_)
        | To::UdpSocket(_)
        | To::RawSocket(_)
        | To::PacketSocket(_)
        | To::NetlinkSocket(_)
        | To::Epoll(_)
        | To::NativeQueue(_)
        | To::IoRing(_)
        | To::PidFd(_)
        | To::Unix(_)
        | To::Watcher(_)
        | To::BpfProgram(_)
        | To::BpfMap(_)
        | To::Namespace(_) => return Ok(()),
    };
    if !node.is_from_below {
        return Ok(());
    }
    let own = match may_be {
        true => {
            let (filesystem, inode) = inode_at(record, &node.place)?;
            files.find(filesystem, inode)
        }
        false => None,
    };
    let is_copied = |file: &&OverlayFile| {
        file.kind == REGULAR && file.upper.is_some() && file.is_whole && !file.lower.is_empty()
    };
    match own.filter(is_copied).filter(|own| own.data_at.is_none()) {
        Some(_) => Ok(()),
        None => Err("open on a file below that nobody copied"),
    }
}

pub fn is_overlay(at: &KernelFilesystem) -> bool {
    at.kind.0 == OVERLAY
}

fn find_overlay(record: &Record, number: u32) -> Option<&Overlay> {
    find(&record.overlays, |own| own.filesystem, number)
}

fn check_overlay(record: &Record, own: &Overlay) -> Checked {
    let at = find(&record.kernel_filesystems, |at| at.number, own.filesystem);
    at.filter(|at| is_overlay(at)).ok_or(NO_FILESYSTEM)?;
    let mounter = find(&record.credentials, |at| at.number, own.mounter);
    let mounter = mounter.ok_or("no such credentials")?;
    if mounter.domain != 0 {
        return Err("one that somebody within a domain mounted");
    }
    check_synchrony(own.synchrony)?;
    check_numbers(own)?;
    let layers = own.layers.len();
    if own.data_only as usize + usize::from(own.has_upper) >= layers {
        return Err("no layer below");
    }
    let mut depth = 1;
    for (at, layer) in own.layers.iter().enumerate() {
        let filesystem = check_layer(record, layer)?;
        if own.has_upper && at == 0 && is_served(record, filesystem) {
            return Err("changes that go to a server");
        }
        if has_served_layer(record, filesystem)? {
            return Err("an overlay on one with a layer of a server");
        }
        if filesystem >= own.filesystem {
            return Err("an overlay before its layers");
        }
        depth = depth.max(1 + depth_of(record, filesystem)?);
    }
    match depth > DEEPEST {
        true => Err("too many overlays on top of each other"),
        false => Ok(()),
    }
}

/// The number of the filesystem that `layer` is on, whose files are found
/// again.
pub fn check_layer(record: &Record, layer: &OverlayLayer) -> Result<u32, &'static str> {
    let mount = find(&record.mounts, |mount| mount.number, layer.mount);
    let mount = mount.ok_or("no such mount")?;
    if !mount.is_internal {
        return Err("a layer that others see");
    }
    let filesystem = filesystem_of(record, mount.mounted)?;
    match keeps_numbers(record, filesystem) || is_served(record, filesystem) {
        true => Ok(filesystem),
        false => Err("a layer whose files are not found again"),
    }
}

fn is_served(record: &Record, number: u32) -> bool {
    find(&record.nfs_mounts, |own| own.filesystem, number).is_some()
}

/// Whether the filesystem `number` is an overlay with a layer on NFS.
fn has_served_layer(record: &Record, number: u32) -> Result<bool, &'static str> {
    if record.nfs_mounts.is_empty() {
        return Ok(false);
    }
    for layer in find_overlay(record, number)
        .iter()
        .flat_map(|own| &own.layers)
    {
        if is_served(record, check_layer(record, layer)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The filesystem and the number of what holds the data of the file at `place`,
/// or held them before they were copied if it `is_from_below`. That of an
/// overlay is in one of its layers.
pub fn data_at(
    record: &Record,
    place: &Place,
    is_from_below: bool,
) -> Result<(u32, u64), &'static str> {
    let (mut filesystem, mut inode) = inode_at(record, place)?;
    let mut is_from_below = is_from_below;
    for _ in 0..=DEEPEST {
        let Some(own) = find_overlay(record, filesystem) else {
            return Ok((filesystem, inode));
        };
        let file = file_of(record, filesystem, inode).ok_or(NO_FILE)?;
        let copy = file.upper.filter(|_| file.is_whole && !is_from_below);
        let below = file.lower.last();
        let (layer, number) = copy
            .map(|copy| (0, copy))
            .or(below.map(|below| (below.layer, below.inode)))
            .ok_or("a file of no layer")?;
        let layer = own.layers.get(layer as usize).ok_or(NO_LAYER)?;
        // The next kernel asks as well, once it has taken the filesystems in
        // memory out of the record.
        let mount = find(&record.mounts, |mount| mount.number, layer.mount);
        let mount = mount.ok_or("no such mount")?;
        (filesystem, inode) = (filesystem_of(record, mount.mounted)?, number);
        is_from_below = false;
    }
    Err("too many overlays on top of each other")
}

/// The file `number` of the overlay `filesystem`.
fn file_of(record: &Record, filesystem: u32, number: u64) -> Option<&OverlayFile> {
    let sections = &record.overlay_files;
    let is_before = |section: &OverlayFiles| {
        let first = section.files.first();
        first.is_none_or(|first| (section.filesystem, first.number) <= (filesystem, number))
    };
    let at = sections.partition_point(is_before).checked_sub(1)?;
    let section = Some(&sections[at]).filter(|own| own.filesystem == filesystem)?;
    find(&section.files, |file| file.number, number)
}

/// Whether each source is one filesystem.
fn check_sources(record: &Record, own: &Overlay) -> Result<(), Why> {
    let merged = own.layers.len() - own.data_only as usize;
    // No filesystem has the number 0.
    let mut filesystems: Vec<u32> = list_of(own.sources.len())?;
    filesystems.resize(own.sources.len(), 0);
    for (at, layer) in own.layers.iter().enumerate() {
        let source = layer.source as usize;
        let is_known = match at {
            0 if own.has_upper => source == 0,
            at if at >= merged => source == own.sources.len(),
            _ => source < own.sources.len() && (own.has_upper || source != 0),
        };
        is_known.then_some(()).ok_or(Why::Value(NO_SOURCE))?;
        if let Some(known) = filesystems.get_mut(source) {
            let filesystem = check_layer(record, layer).map_err(Why::Value)?;
            if *known != 0 && *known != filesystem {
                return Err(Why::Value("a source of two filesystems"));
            }
            *known = filesystem;
        }
    }
    sort_by_key(&mut filesystems, |filesystem| *filesystem);
    let first = usize::from(!own.has_upper);
    let known = filesystems.get(first..).unwrap_or_default();
    match known.is_sorted_by(|one, next| one < next) && known.first() != Some(&0) {
        true => Ok(()),
        false => Err(Why::Value("a source of no filesystem of its own")),
    }
}

/// How many overlays are on top of each other in the filesystem `number`, which
/// was looked at before.
fn depth_of(record: &Record, number: u32) -> Result<usize, &'static str> {
    let Some(own) = find_overlay(record, number) else {
        return Ok(0);
    };
    for layer in &own.layers {
        let below = check_layer(record, layer)?;
        if find_overlay(record, below).is_some() {
            return Ok(2);
        }
    }
    Ok(1)
}

fn check_numbers(own: &Overlay) -> Checked {
    if let OverlayNumbers::Tagged(bits) = own.numbers {
        // One of the bits says whose number it is, and the others which
        // filesystem.
        if !(2..=32).contains(&bits) || own.sources.len() > 1 << (bits - 1) {
            return Err("no such bits of a number");
        }
    }
    let works = own.work_base.is_some();
    if works != own.has_upper || (!works && own.work.is_some()) {
        return Err("a work directory for no changes, or none");
    }
    if own.index.is_some() && own.work.is_none() {
        return Err("an index without a work directory");
    }
    match own.next_file > OVERLAY_ROOT {
        true => Ok(()),
        false => Err("a number that is taken"),
    }
}

/// All files that somebody has, after the overlay of each.
struct Files<'a> {
    record: &'a Record,
    files: Vec<(u32, &'a OverlayFile)>,
}

/// What is known of the way from a directory up to the root, or to one that is
/// in none.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Unknown,
    /// The search is on it.
    Searched,
    Ends,
}

impl<'a> Files<'a> {
    fn of(record: &'a Record) -> Result<Self, Why> {
        let sections = &record.overlay_files;
        let count = sections.iter().map(|section| section.files.len()).sum();
        let mut files = list_of(count)?;
        for section in sections {
            files.extend(section.files.iter().map(|file| (section.filesystem, file)));
        }
        Ok(Self { record, files })
    }

    fn place_of(&self, filesystem: u32, number: u64) -> Option<usize> {
        let place = |(filesystem, file): &(u32, &OverlayFile)| (*filesystem, file.number);
        let wanted = (filesystem, number);
        self.files.binary_search_by_key(&wanted, place).ok()
    }

    fn find(&self, filesystem: u32, number: u64) -> Option<&'a OverlayFile> {
        let at = self.place_of(filesystem, number)?;
        Some(self.files[at].1)
    }

    fn check(&self) -> Result<(), Why> {
        let number = |(filesystem, file): &(u32, &OverlayFile)| (*filesystem, file.number);
        let rise = |one: &_, next: &_| number(one) < number(next);
        if !self.files.is_sorted_by(rise) {
            return Err(Why::Value("files out of order"));
        }
        for (filesystem, file) in &self.files {
            self.check_file(*filesystem, file).map_err(Why::Value)?;
        }
        for own in &self.record.overlays {
            let root = self.find(own.filesystem, OVERLAY_ROOT);
            root.ok_or(Why::Value("no root directory"))?;
        }
        self.check_once()?;
        self.check_ways()
    }

    fn check_file(&self, filesystem: u32, file: &OverlayFile) -> Checked {
        let own = find_overlay(self.record, filesystem).ok_or(NO_FILESYSTEM)?;
        if !(OVERLAY_ROOT..own.next_file).contains(&file.number) {
            return Err("a number that is still free");
        }
        if !KINDS.contains(&file.kind) {
            return Err("no such type");
        }
        check_body(own, file)?;
        let name = &file.name.0[..];
        if file.number == OVERLAY_ROOT {
            let is_root = file.kind == DIRECTORY && file.directory == 0 && !file.is_removed;
            is_root.then_some(()).ok_or("no root directory")?;
        }
        if file.directory == 0 {
            return match name.is_empty() {
                true => Ok(()),
                false => Err("a name without a directory"),
            };
        }
        let is_none = matches!(name, b"" | b"." | b"..") || name.len() > LONGEST_NAME;
        if is_none || name.iter().any(|byte| matches!(byte, b'/' | 0)) {
            return Err("no such name");
        }
        if file.is_removed || file.is_covered {
            return Err("a name of a file that has none");
        }
        let directory = self.find(filesystem, file.directory);
        let directory = directory.filter(|directory| directory.kind == DIRECTORY);
        match directory.ok_or(NO_DIRECTORY)?.is_removed {
            true => Err("a name in a removed directory"),
            false => Ok(()),
        }
    }

    /// Whether no two have one name, or one file of the layer for changes.
    fn check_once(&self) -> Result<(), Why> {
        let mut names = list_of(self.files.len())?;
        let named = self.files.iter().filter(|(_, file)| file.directory != 0);
        names.extend(
            named.map(|(filesystem, file)| (*filesystem, file.directory, &file.name.0[..])),
        );
        sort_by_key(&mut names, |name| *name);
        if !names.is_sorted_by(|one, next| one < next) {
            return Err(Why::Value("a name that is there twice"));
        }
        let mut copies = list_of(self.files.len())?;
        let own = self.files.iter();
        copies.extend(own.filter_map(|(filesystem, file)| Some((*filesystem, file.upper?))));
        sort_by_key(&mut copies, |copy| *copy);
        match copies.is_sorted_by(|one, next| one < next) {
            true => Ok(()),
            false => Err(Why::Value("two files with one copy")),
        }
    }

    /// Whether no directory is below itself.
    fn check_ways(&self) -> Result<(), Why> {
        let mut ways = list_of(self.files.len())?;
        ways.resize(self.files.len(), Way::Unknown);
        let above = |at: usize| {
            let (filesystem, file) = self.files[at];
            self.place_of(filesystem, file.directory)
        };
        for start in 0..self.files.len() {
            let mut next = Some(start);
            while let Some(at) = next {
                match ways[at] {
                    Way::Unknown => ways[at] = Way::Searched,
                    Way::Searched => return Err(Why::Value("a directory below itself")),
                    Way::Ends => break,
                }
                next = above(at);
            }
            let mut next = Some(start);
            while let Some(at) = next.filter(|&at| ways[at] == Way::Searched) {
                ways[at] = Way::Ends;
                next = above(at);
            }
        }
        Ok(())
    }
}

/// Whether there are files for `file` to stand for.
fn check_body(own: &Overlay, file: &OverlayFile) -> Checked {
    if file.upper.is_none() && file.lower.is_empty() {
        return Err("a file of no layer");
    }
    if file.upper.is_some() && !own.has_upper {
        return Err("a copy where nothing changes");
    }
    let first = usize::from(own.has_upper);
    let rise = |one: &LayerFile, next: &LayerFile| one.layer < next.layer;
    if !file.lower.is_sorted_by(rise) {
        return Err("layers out of order");
    }
    let merged = own.layers.len() - own.data_only as usize;
    for (at, lower) in file.lower.iter().enumerate() {
        let layer = lower.layer as usize;
        if !(first..own.layers.len()).contains(&layer) {
            return Err(NO_LAYER);
        }
        let is_data = file.kind == REGULAR && at > 0 && at == file.lower.len() - 1;
        if layer >= merged && !is_data {
            return Err("a file of a layer that only has data");
        }
    }
    let has_data = file.upper.is_none() || file.is_whole || !file.lower.is_empty();
    if !has_data || (file.kind != REGULAR && file.data_at.is_some()) {
        return Err("a file without its data");
    }
    if let Some(came) = &file.came {
        let source = came.source as usize;
        let is_there = (1 - first..own.sources.len()).contains(&source);
        is_there.then_some(()).ok_or(NO_SOURCE)?;
    }
    let is_directory = file.kind == DIRECTORY;
    if file.links.is_some() && (is_directory || own.index.is_none()) {
        return Err("names that nobody counts");
    }
    match (file.is_removed && !is_directory) || (file.is_covered && is_directory) {
        true => Err("a file that is gone in another way"),
        false => Ok(()),
    }
}
