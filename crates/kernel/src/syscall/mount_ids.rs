//! `statmount` and `listmount`, which name a mount by an id no other mount
//! ever has.
//!
//! The ids `/proc/<pid>/mountinfo` shows are such ids here already, so the
//! unique one is that plus [`UNIQUE`], as Linux keeps the two apart.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::mem::size_of;

use abi::{Errno, Pod, Statx};
use cred::{Capability, IdKind, UserNs};
use vfs::{MountNs, Path, Synchrony};

use super::{attr, Result};
use crate::{
    fs::nsfs::NsFile,
    mm::PAGE_SIZE,
    namespace::Namespace,
    process::{self, current},
    procfs::mounts as tables,
    uaccess,
};

/// Every unique id is above it.
const UNIQUE: u64 = 1 << 31;

const STATX_MNT_ID: u32 = 0x1000;
const STATX_MNT_ID_UNIQUE: u32 = 0x4000;

const SB_BASIC: u64 = 1;
const MNT_BASIC: u64 = 2;
const PROPAGATE_FROM: u64 = 4;
const MNT_ROOT: u64 = 8;
const MNT_POINT: u64 = 0x10;
const FS_TYPE: u64 = 0x20;
const MNT_NS_ID: u64 = 0x40;
const MNT_OPTS: u64 = 0x80;
const FS_SUBTYPE: u64 = 0x100;
const SB_SOURCE: u64 = 0x200;
const OPT_ARRAY: u64 = 0x400;
const OPT_SEC_ARRAY: u64 = 0x800;
const SUPPORTED_MASK: u64 = 0x1000;
const MNT_UIDMAP: u64 = 0x2000;
const MNT_GIDMAP: u64 = 0x4000;
const SUPPORTED: u64 = 0x7fff;

const MS_RDONLY: u32 = 1;
const MS_SYNCHRONOUS: u32 = 16;
const MS_DIRSYNC: u32 = 128;
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;

/// What `listmount` takes for the root of the tree.
const ROOT: u64 = u64::MAX;
const LISTMOUNT_REVERSE: u32 = 1;
const LISTMOUNT_MAX: u64 = 1_000_000;
/// How many ids it tells at a time.
const AT_ONCE: usize = 128;

/// `struct statmount` without the texts behind it. A field of a text holds
/// its place among them.
#[repr(C)]
#[derive(Clone, Copy)]
struct Statmount {
    size: u32,
    mnt_opts: u32,
    mask: u64,
    sb_dev_major: u32,
    sb_dev_minor: u32,
    sb_magic: u64,
    sb_flags: u32,
    fs_type: u32,
    mnt_id: u64,
    mnt_parent_id: u64,
    mnt_id_old: u32,
    mnt_parent_id_old: u32,
    mnt_attr: u64,
    mnt_propagation: u64,
    mnt_peer_group: u64,
    mnt_master: u64,
    propagate_from: u64,
    mnt_root: u32,
    mnt_point: u32,
    mnt_ns_id: u64,
    fs_subtype: u32,
    sb_source: u32,
    opt_num: u32,
    opt_array: u32,
    opt_sec_num: u32,
    opt_sec_array: u32,
    supported_mask: u64,
    mnt_uidmap_num: u32,
    mnt_uidmap: u32,
    mnt_gidmap_num: u32,
    mnt_gidmap: u32,
    spare: [u64; 43],
}

// SAFETY: integers without padding between them.
unsafe impl Pod for Statmount {}

const _: () = assert!(size_of::<Statmount>() == 512);

/// `struct mnt_id_req` as it first was, and with the id of a namespace.
const REQUEST_SIZES: [u64; 2] = [24, 32];

struct Request {
    id: u64,
    param: u64,
    /// The namespace it is about, by a descriptor of it or by its id, or
    /// neither for the caller's.
    ns_fd: u32,
    ns: u64,
}

impl Request {
    fn read(address: u64) -> Result<Request> {
        let size = u64::from(uaccess::read::<u32>(address)?);
        if size > PAGE_SIZE as u64 {
            return Err(Errno::E2BIG);
        }
        if size < REQUEST_SIZES[0] {
            return Err(Errno::EINVAL);
        }
        let mut given = uaccess::read_vec(address, size as usize)?;
        let newer = given.iter().skip(REQUEST_SIZES[1] as usize);
        if newer.into_iter().any(|&byte| byte != 0) {
            return Err(Errno::E2BIG);
        }
        given.resize(REQUEST_SIZES[1] as usize, 0);
        let word = |index: usize| {
            let bytes = given[index * 8..index * 8 + 8].try_into();
            u64::from_le_bytes(bytes.expect("eight bytes"))
        };
        let (id, param, ns) = (word(1), word(2), word(3));
        let ns_fd = (word(0) >> 32) as u32;
        if id <= UNIQUE || (ns_fd != 0 && ns != 0) {
            return Err(Errno::EINVAL);
        }
        Ok(Request {
            id,
            param,
            ns_fd,
            ns,
        })
    }

    /// The namespace it asks about, and where the caller sees that from.
    /// `refused` for who has no say in another one.
    fn namespace(&self, refused: Errno) -> Result<(Arc<MountNs>, Path)> {
        let current = current();
        let thread = current.thread();
        let own = thread.namespaces().mounts.clone();
        let ns = match (self.ns_fd, self.ns) {
            (0, 0) => own.clone(),
            (0, id) => own.family_member(id).ok_or(Errno::ENOENT)?,
            (fd, _) => {
                let file = thread.files().get(fd as i32)?;
                let file = file.ops_as::<NsFile>().ok_or(Errno::EINVAL)?;
                match file.namespace() {
                    Namespace::Mount(ns) => ns.clone(),
                    _ => return Err(Errno::EINVAL),
                }
            }
        };
        if Arc::ptr_eq(&ns, &own) {
            return Ok((own, thread.fs().root()));
        }
        if !administers(&ns) {
            return Err(refused);
        }
        let root = ns.root();
        Ok((ns, root))
    }
}

fn administers(ns: &MountNs) -> bool {
    process::cred().capable_in(ns.owner(), Capability::SysAdmin)
}

/// The id that no other mount ever has, of the mount that others may know by
/// `id`.
pub(super) fn unique(id: u64) -> u64 {
    id + UNIQUE
}

/// Gives a `statx` result whose caller asked for `mask` the unique id.
pub(super) fn show_unique(statx: &mut Statx, mask: u32) {
    if mask & STATX_MNT_ID_UNIQUE != 0 && statx.stx_mask & STATX_MNT_ID != 0 {
        statx.stx_mnt_id = unique(statx.stx_mnt_id);
        statx.stx_mask = statx.stx_mask & !STATX_MNT_ID | STATX_MNT_ID_UNIQUE;
    }
}

/// The mount `id` of `ns`, for who sees it from `root` or has a say there.
fn mount_in(ns: &MountNs, root: &Path, id: u64) -> Result<Path> {
    let found = id.checked_sub(UNIQUE).and_then(|id| ns.listed_root(id));
    let found = found.ok_or(Errno::ENOENT)?;
    if found.is_under(root) || administers(ns) {
        Ok(found)
    } else {
        Err(Errno::EPERM)
    }
}

/// The texts of a `struct statmount`, and which there are.
struct Texts {
    asked: u64,
    there: u64,
    bytes: Vec<u8>,
}

impl Texts {
    /// Puts down what `text` gives, if `kind` was asked for and there is
    /// any, and says where.
    fn put(&mut self, kind: u64, text: impl FnOnce() -> Vec<u8>) -> u32 {
        if self.asked & kind == 0 {
            return 0;
        }
        // What has no text finds an empty one at 0.
        if self.bytes.is_empty() {
            self.bytes.push(0);
        }
        let text = text();
        if text.is_empty() {
            return 0;
        }
        self.there |= kind;
        let at = self.bytes.len() as u32;
        self.bytes.extend(text);
        self.bytes.push(0);
        at
    }
}

/// `statmount`: tells what `struct statmount` has of a mount, as far as the
/// mask in the request asks for it.
pub fn statmount(request: u64, buf: u64, size: u64, flags: u32) -> Result {
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    let request = Request::read(request)?;
    let (ns, root) = request.namespace(Errno::EPERM)?;
    let mount = mount_in(&ns, &root, request.id)?;
    let (head, texts) = describe(&mount, &ns, &root, request.param);
    // An unmount waits for this, but not for the program's memory.
    drop(mount);
    let fixed = size_of::<Statmount>() as u64;
    if !texts.is_empty() && fixed + texts.len() as u64 > size {
        return Err(Errno::EOVERFLOW);
    }
    let shown = fixed.min(size);
    uaccess::copy_to_user(buf, &head.as_bytes()[..shown as usize])?;
    uaccess::copy_to_user(buf + shown, &texts)?;
    Ok(0)
}

fn describe(mount: &Path, ns: &MountNs, root: &Path, asked: u64) -> (Statmount, Vec<u8>) {
    let mut out = <Statmount as Pod>::zeroed();
    if asked & SB_BASIC != 0 {
        let dev = mount.filesystem().dev();
        out.mask |= SB_BASIC;
        (out.sb_dev_major, out.sb_dev_minor) = (dev.major, dev.minor);
        out.sb_magic = attr::magic_of(mount) as u64;
        let synchrony = mount.filesystem().synchrony().map_or(0, Synchrony::get);
        let flags = [
            (mount.filesystem_read_only(), MS_RDONLY),
            (synchrony & vfs::flags::SYNC != 0, MS_SYNCHRONOUS),
            (synchrony & vfs::flags::DIRSYNC != 0, MS_DIRSYNC),
        ];
        let set = flags.iter().filter(|(is_set, _)| *is_set);
        out.sb_flags = set.map(|(_, flag)| flag).sum();
    }
    let groups = mount.peer_groups(root);
    if asked & MNT_BASIC != 0 {
        out.mask |= MNT_BASIC;
        let (id, parent) = (mount.mount_id(), mount.parent_mount_id());
        (out.mnt_id, out.mnt_parent_id) = (unique(id), unique(parent));
        (out.mnt_id_old, out.mnt_parent_id_old) = (id as u32, parent as u32);
        out.mnt_attr = super::mount::shown_attributes(mount);
        out.mnt_peer_group = groups.shared.map_or(0, u64::from);
        out.mnt_master = groups.master.map_or(0, u64::from);
        let kinds = [
            (groups.shared.is_some(), MS_SHARED),
            (groups.master.is_some(), MS_SLAVE),
            (groups.unbindable, MS_UNBINDABLE),
        ];
        let is = kinds.iter().filter(|(is, _)| *is).map(|(_, kind)| kind);
        out.mnt_propagation = match is.sum() {
            0 => MS_PRIVATE,
            kinds => kinds,
        };
    }
    if asked & PROPAGATE_FROM != 0 {
        out.mask |= PROPAGATE_FROM;
        out.propagate_from = groups.seen_master.map_or(0, u64::from);
    }
    if asked & MNT_NS_ID != 0 {
        out.mask |= MNT_NS_ID;
        out.mnt_ns_id = cred::namespace_id(ns.inode());
    }
    if asked & SUPPORTED_MASK != 0 {
        out.mask |= SUPPORTED_MASK;
        out.supported_mask = SUPPORTED;
    }
    // The table has each option after a comma.
    let options = || {
        let options = mount.filesystem().options();
        String::from(options.strip_prefix(',').unwrap_or(&options))
    };
    let mut texts = Texts {
        asked,
        there: 0,
        bytes: Vec::new(),
    };
    out.fs_type = texts.put(FS_TYPE, || mount.filesystem_name().into());
    out.mnt_root = texts.put(MNT_ROOT, || tables::shown_part(mount));
    out.mnt_point = texts.put(MNT_POINT, || mount.name_within(root).unwrap_or_default());
    out.mnt_opts = texts.put(MNT_OPTS, || options().into());
    out.opt_array = texts.put(OPT_ARRAY, || options().replace(',', "\0").into());
    out.opt_sec_array = texts.put(OPT_SEC_ARRAY, Vec::new);
    out.fs_subtype = texts.put(FS_SUBTYPE, || {
        mount.filesystem().subtype().unwrap_or_default().into()
    });
    out.sb_source = texts.put(SB_SOURCE, || mount.filesystem_source());
    if out.opt_array != 0 {
        out.opt_num = options().split(',').count() as u32;
    }
    let (text, count) = owners(mount, IdKind::User);
    (out.mnt_uidmap, out.mnt_uidmap_num) = (texts.put(MNT_UIDMAP, || text), count);
    let (text, count) = owners(mount, IdKind::Group);
    (out.mnt_gidmap, out.mnt_gidmap_num) = (texts.put(MNT_GIDMAP, || text), count);
    if mount.owners().is_some() {
        out.mask |= asked & (MNT_UIDMAP | MNT_GIDMAP);
    }
    out.mask |= texts.there;
    out.size = (size_of::<Statmount>() + texts.bytes.len()) as u32;
    (out, texts.bytes)
}

/// The map of an ID-mapped mount, each extent of those the caller has names
/// for with a NUL between them, and how many there are.
fn owners(mount: &Path, kind: IdKind) -> (Vec<u8>, u32) {
    let reader = process::user_ns();
    let map = mount
        .owners()
        .map(|owners| owners.shown_map(kind, &UserNs::INITIAL));
    let lines: Vec<String> = map
        .unwrap_or_default()
        .iter()
        .filter_map(|extent| {
            let outside = reader.local(kind, extent.outside)?;
            Some(format!("{} {outside} {}", extent.inside, extent.count))
        })
        .collect();
    (lines.join("\0").into(), lines.len() as u32)
}

/// `listmount`: the ids of the mounts below one, or of all that the caller
/// sees, after the one the request names last.
pub fn listmount(request: u64, ids: u64, room: u64, flags: u32) -> Result {
    if flags & !LISTMOUNT_REVERSE != 0 {
        return Err(Errno::EINVAL);
    }
    if room > LISTMOUNT_MAX {
        return Err(Errno::EOVERFLOW);
    }
    let request = Request::read(request)?;
    let after = request.param;
    if after != 0 && after <= UNIQUE {
        return Err(Errno::EINVAL);
    }
    let (ns, root) = request.namespace(Errno::ENOENT)?;
    // Looked up anew for each piece, since an unmount waits for this but not
    // for the program's memory.
    let top = || match request.id {
        ROOT => Ok(root.clone()),
        id => mount_in(&ns, &root, id),
    };
    let back = flags & LISTMOUNT_REVERSE != 0;
    let mut next = match after.checked_sub(UNIQUE) {
        Some(after) if back => after - 1,
        Some(after) => after + 1,
        None if back => u64::MAX,
        None => 0,
    };
    let mut told = 0;
    let mut some = Vec::with_capacity(AT_ONCE.min(room as usize) * size_of::<u64>());
    while told < room {
        let most = AT_ONCE.min((room - told) as usize);
        some.clear();
        let from = next;
        let top = match top() {
            // It was there for what the program has already.
            Err(_) if told != 0 => break,
            top => top?,
        };
        let look = |mount: &Path| {
            let id = mount.mount_id();
            if unique(id) != request.id && mount.is_under(&top) {
                some.extend(unique(id).to_le_bytes());
                next = if back { id - 1 } else { id + 1 };
            }
            some.len() < most * size_of::<u64>()
        };
        match back {
            true => ns.visit_roots_back_from(from, look),
            false => ns.visit_roots_from(from, look),
        }
        drop(top);
        uaccess::copy_to_user(ids.wrapping_add(told * size_of::<u64>() as u64), &some)?;
        let count = some.len() / size_of::<u64>();
        told += count as u64;
        if count < most {
            break;
        }
    }
    Ok(told)
}
