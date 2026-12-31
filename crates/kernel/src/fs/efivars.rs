//! `efivarfs`: the firmware's variables as files, which are named after a
//! variable and whose it is, and hold its attributes in four bytes before its
//! contents. The firmware is asked for the names once, when the filesystem is
//! mounted, or when somebody first looks at it after a hot restart, and for
//! the contents at every read.

use alloc::{
    collections::BTreeMap,
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    str,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use abi::{Errno, WatchMask};
use efi::{
    table::Supported,
    variable::{self, Variable, ATTRIBUTES, BOOT_ACCESS, NON_VOLATILE, RUNTIME_ACCESS},
    Guid, Status,
};
use handover::parts::VariableFile;
use klog::RateLimit;
use vfs::{
    flags::IMMUTABLE,
    notify::{self, Happened},
    Cred, Dev, DirEntry, FileOps, FileSystem, FileType, FsStats, Inode, Metadata, NameLock,
    NewNode, NodeKind, OpenFile, PollEvents, RenameMode, Result, SetAttr,
};

use super::{attributes::Attributes, next_dev};
use crate::{
    firmware,
    kexec::memory::{bytes_of, gather, push},
    log, process, sched,
    sync::{IrqSpinLock, Mutex},
    time,
};

const MAGIC: i64 = 0xde5e_81e4;
const ROOT_INO: u64 = 1;
/// The bytes of the attributes that every file starts with.
const HEAD: usize = 4;

/// The one that is mounted. Whoever mounts it again gets the same.
static MOUNTED: Mutex<Weak<Variables>> = Mutex::new(Weak::new());
/// Held from a change of a variable until its size is known.
static CHANGING: Mutex<()> = Mutex::new(());

/// The files of the variables.
struct Variables {
    dev: Dev,
    options: Options,
    root: Arc<Root>,
    name_lock: NameLock,
    /// By [`variable::key`].
    files: IrqSpinLock<BTreeMap<Vec<u8>, Arc<File>>>,
    next_ino: AtomicU64,
    /// What the last kernel had changed of the files, until somebody looks at
    /// them. A call per name takes too long for the pause of a hot restart.
    unseen: Mutex<Option<Vec<VariableFile>>>,
}

/// Whose the files are.
#[derive(Clone, Copy, Default)]
struct Options {
    uid: u32,
    gid: u32,
}

impl Options {
    fn parse(text: &[u8], cred: &Cred) -> Result<Options> {
        let mut options = Options::default();
        let text = str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
        for item in text.split(',').filter(|item| !item.is_empty()) {
            let (key, value) = item.split_once('=').ok_or(Errno::EINVAL)?;
            let id = value.parse().map_err(|_| Errno::EINVAL)?;
            match key {
                "uid" => options.uid = cred.user_ns.global_uid(id).ok_or(Errno::EINVAL)?,
                "gid" => options.gid = cred.user_ns.global_gid(id).ok_or(Errno::EINVAL)?,
                _ => return Err(Errno::EINVAL),
            }
        }
        Ok(options)
    }
}

pub fn check_options(text: &[u8], cred: &Cred) -> Result<()> {
    Options::parse(text, cred).map(drop)
}

pub fn mount(options: &[u8], cred: &Cred) -> Result<Arc<dyn FileSystem>> {
    let needed = [Supported::GET_VARIABLE, Supported::GET_NEXT_VARIABLE_NAME];
    if !needed.into_iter().all(firmware::supports) {
        return Err(Errno::EOPNOTSUPP);
    }
    let options = Options::parse(options, cred)?;
    let mut mounted = MOUNTED.lock();
    if let Some(variables) = mounted.upgrade() {
        return Ok(variables);
    }
    let variables = Variables::new(next_dev(), options);
    variables.find()?;
    *mounted = Arc::downgrade(&variables);
    Ok(variables)
}

/// The one that the last kernel had mounted with the number `dev`, with those
/// `changed` that are still there once somebody looks.
pub fn arrived<'a>(
    options: &[u8],
    dev: Dev,
    changed: impl Iterator<Item = &'a VariableFile>,
) -> Result<Arc<dyn FileSystem>> {
    let variables = Variables::new(dev, Options::parse(options, &Cred::root())?);
    let mut unseen = Vec::new();
    for left in changed {
        if left.name.0.is_empty() {
            let directory = &variables.root.attributes;
            directory.reset(left.mode, left.user, left.group);
        } else {
            push(&mut unseen, again(left, left.filesystem)?)?;
        }
    }
    *variables.unseen.lock() = Some(unseen);
    *MOUNTED.lock() = Arc::downgrade(&variables);
    Ok(variables)
}

/// Adds what somebody changed of the one that is mounted to `files`, which has
/// the number `filesystem` there.
pub fn leave(filesystem: u32, files: &mut Vec<VariableFile>) -> Result<()> {
    let variables = MOUNTED.lock().upgrade().ok_or(Errno::EIO)?;
    let Options { uid, gid } = variables.options;
    let directory = &variables.root.attributes;
    if !directory.are_new(0o755, uid, gid) {
        push(files, recorded(filesystem, &[], directory, false)?)?;
    }
    if let Some(unseen) = &*variables.unseen.lock() {
        for left in unseen {
            push(files, again(left, filesystem)?)?;
        }
        return Ok(());
    }
    let mut changed: Vec<Arc<File>> = Vec::new();
    gather(&mut changed, |take| {
        let all = variables.files.lock();
        let changed = all.values().filter(|file| {
            !file.attributes.are_new(0o644, uid, gid)
                || file.is_immutable.load(Ordering::Relaxed) == file.variable.is_removable()
        });
        changed.for_each(take);
    })?;
    changed.sort_unstable_by(|one, next| one.name.cmp(&next.name));
    for file in &changed {
        let is_immutable = file.is_immutable.load(Ordering::Relaxed);
        let file = recorded(filesystem, &file.name, &file.attributes, is_immutable);
        push(files, file?)?;
    }
    Ok(())
}

fn again(left: &VariableFile, filesystem: u32) -> Result<VariableFile> {
    let name = bytes_of(&left.name.0)?;
    Ok(VariableFile {
        filesystem,
        name,
        ..*left
    })
}

fn recorded(
    filesystem: u32,
    name: &[u8],
    attributes: &Attributes,
    is_immutable: bool,
) -> Result<VariableFile> {
    let Metadata { perm, uid, gid, .. } =
        attributes.metadata(ROOT_INO, FileType::Regular, Dev::default());
    Ok(VariableFile {
        filesystem,
        name: bytes_of(name)?,
        mode: perm,
        user: uid,
        group: gid,
        is_immutable,
    })
}

impl Variables {
    fn new(dev: Dev, options: Options) -> Arc<Self> {
        Arc::new_cyclic(|this| Variables {
            dev,
            options,
            root: Arc::new(Root {
                variables: this.clone(),
                attributes: Attributes::new(0o755, options.uid, options.gid),
            }),
            name_lock: NameLock::new(),
            files: IrqSpinLock::new(BTreeMap::new()),
            next_ino: AtomicU64::new(ROOT_INO + 1),
            unseen: Mutex::new(None),
        })
    }

    /// Finds the files that a hot restart left for whoever looks first.
    /// Without the firmware's help there are none.
    fn look(self: &Arc<Self>) {
        let mut unseen = self.unseen.lock();
        let Some(changed) = unseen.take() else {
            return;
        };
        if let Err(why) = self.find() {
            log!(Error, "efivars: the firmware names no variables: {why:?}");
        }
        for left in changed {
            // Without `..`, as whoever adds a field has to see to it here.
            let VariableFile {
                filesystem: _,
                name,
                mode,
                user,
                group,
                is_immutable,
            } = left;
            let file = self.files.lock().get(&variable::key(&name.0)).cloned();
            if let Some(file) = file {
                file.attributes.reset(mode, user, group);
                file.is_immutable.store(is_immutable, Ordering::Relaxed);
            }
        }
    }

    /// Makes a file of every variable that the firmware names.
    fn find(self: &Arc<Self>) -> Result<()> {
        let mut variable = Variable {
            name: [0].into(),
            vendor: Guid::default(),
        };
        loop {
            match firmware::next_variable(&mut variable) {
                Ok(()) => {}
                Err(Status::NOT_FOUND) => return Ok(()),
                Err(Status::UNSUPPORTED) => return Err(Errno::EOPNOTSUPP),
                Err(status) => {
                    log!(Warning, "efivars: no more names: {status:?}");
                    return Ok(());
                }
            }
            // The seed is for the kernel alone.
            if variable.vendor == Guid::LINUX_RANDOM_SEED {
                continue;
            }
            let data = firmware::variable_size(&variable).unwrap_or(0);
            let name = variable.file_name();
            if self
                .add(&name, variable.clone(), 0o644, data + HEAD)
                .is_err()
            {
                // Some firmware goes round in circles.
                let name = variable::text(&variable.name);
                log!(
                    Warning,
                    "efivars: duplicate variable: {name}-{}",
                    variable.vendor
                );
                return Ok(());
            }
        }
    }

    fn add(
        self: &Arc<Self>,
        name: &[u8],
        variable: Variable,
        perm: u32,
        size: usize,
    ) -> Result<Arc<File>> {
        let Options { uid, gid } = self.options;
        let mut files = self.files.lock();
        let key = variable::key(name);
        if files.contains_key(&key) {
            return Err(Errno::EEXIST);
        }
        let file = Arc::new_cyclic(|this| File {
            this: this.clone(),
            variables: Arc::downgrade(self),
            ino: self.next_ino.fetch_add(1, Ordering::Relaxed),
            name: name.to_vec(),
            is_immutable: AtomicBool::new(!variable.is_removable()),
            variable,
            attributes: Attributes::new(perm, uid, gid),
            state: IrqSpinLock::new(State {
                size,
                opened: 0,
                is_gone: false,
                has_name: true,
            }),
        });
        files.insert(key, file.clone());
        Ok(file)
    }

    /// Removes the name of `file`, unless another has it.
    fn forget(&self, file: &File) {
        let key = variable::key(&file.name);
        let mut files = self.files.lock();
        if files.get(&key).is_some_and(|known| known.ino == file.ino) {
            files.remove(&key);
        }
        drop(files);
        file.state.lock().has_name = false;
        self.root.attributes.modified();
    }
}

impl FileSystem for Variables {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.name_lock)
    }

    fn dev(&self) -> Dev {
        self.dev
    }

    fn name(&self) -> &'static str {
        "efivarfs"
    }

    fn read_only(&self) -> bool {
        !firmware::supports(Supported::SET_VARIABLE)
    }

    /// In bytes, as the firmware tells them. What only the kernel's reserve
    /// has left is free but not available.
    fn stats(&self) -> Option<FsStats> {
        let kept = NON_VOLATILE | BOOT_ACCESS | RUNTIME_ACCESS;
        let (total, left) =
            firmware::variable_room(kept).map_or((0, 0), |room| (room.total, room.left));
        let dev = self.dev.encode();
        Some(FsStats {
            magic: MAGIC,
            block_size: 1,
            transfer_size: None,
            blocks: total,
            free_blocks: left,
            available_blocks: left.saturating_sub(firmware::variable_reserve()),
            files: 0,
            free_files: 0,
            name_max: vfs::NAME_MAX as u64,
            fsid: [dev as i32, (dev >> 32) as i32],
        })
    }

    fn remount(&self, read_only: bool) -> Result<()> {
        match !read_only && self.read_only() {
            true => Err(Errno::EINVAL),
            false => Ok(()),
        }
    }

    fn options(&self) -> String {
        let mut text = String::new();
        for (key, id) in [("uid", self.options.uid), ("gid", self.options.gid)] {
            if id != 0 {
                text.push_str(&format!(",{key}={id}"));
            }
        }
        text
    }

    fn reconfigure(&self, options: &[u8], cred: &Cred) -> Result<()> {
        check_options(options, cred)
    }
}

/// The directory.
struct Root {
    variables: Weak<Variables>,
    attributes: Attributes,
}

impl Root {
    /// With all files.
    fn variables(&self) -> Result<Arc<Variables>> {
        let variables = self.variables.upgrade().ok_or(Errno::ENOENT)?;
        variables.look();
        Ok(variables)
    }

    fn file(&self, name: &[u8]) -> Result<Arc<File>> {
        let file = self
            .variables()?
            .files
            .lock()
            .get(&variable::key(name))
            .cloned();
        file.ok_or(Errno::ENOENT)
    }
}

impl Inode for Root {
    fn metadata(&self) -> Metadata {
        self.attributes
            .metadata(ROOT_INO, FileType::Directory, Dev::default())
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.attributes.set(attr)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        Ok(self.file(name)?)
    }

    /// The firmware has the variable once something is written to the file.
    fn create(&self, name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        if node.kind != NodeKind::Regular {
            return Err(Errno::EPERM);
        }
        let variable = Variable::of_file(name).ok_or(Errno::EINVAL)?;
        if variable.vendor == Guid::LINUX_RANDOM_SEED {
            return Err(Errno::EPERM);
        }
        let file = self.variables()?.add(name, variable, node.perm, 0)?;
        self.attributes.modified();
        Ok(file)
    }

    fn link(&self, _name: &[u8], _inode: &Arc<dyn Inode>) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn unlink(&self, name: &[u8]) -> Result<()> {
        let file = self.file(name)?;
        let _changing = CHANGING.lock();
        match firmware::set_variable(&file.variable, 0, &[]) {
            Ok(()) | Err(Status::NOT_FOUND) => {}
            Err(_) => return Err(Errno::EINVAL),
        }
        self.variables()?.forget(&file);
        Ok(())
    }

    fn rmdir(&self, _name: &[u8]) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn rename(
        &self,
        _old_name: &[u8],
        _new_dir: &Arc<dyn Inode>,
        _new_name: &[u8],
        _mode: RenameMode,
    ) -> Result<()> {
        Err(Errno::EPERM)
    }

    /// A cookie is the inode number after the last entry's, which goes up
    /// with every file.
    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        let mut files: Vec<Arc<File>> = {
            let variables = self.variables()?;
            let files = variables.files.lock();
            files
                .values()
                .filter(|file| file.ino >= cookie)
                .cloned()
                .collect()
        };
        files.sort_unstable_by_key(|file| file.ino);
        for file in files {
            let entry = DirEntry {
                ino: file.ino,
                file_type: Some(FileType::Regular),
                name: &file.name,
                next: file.ino + 1,
            };
            if !emit(entry) {
                break;
            }
        }
        Ok(())
    }
}

struct File {
    this: Weak<File>,
    variables: Weak<Variables>,
    ino: u64,
    /// As it was found or made. The digits of the GUID may be looked up in
    /// either case.
    name: Vec<u8>,
    variable: Variable,
    attributes: Attributes,
    is_immutable: AtomicBool,
    state: IrqSpinLock<State>,
}

struct State {
    /// That of the variable with its attributes, or 0 while the firmware has
    /// none.
    size: usize,
    opened: usize,
    /// Whether the file went away with its last descriptor, for want of a
    /// variable.
    is_gone: bool,
    has_name: bool,
}

impl Inode for File {
    fn metadata(&self) -> Metadata {
        let (size, has_name) = {
            let state = self.state.lock();
            (state.size, state.has_name)
        };
        Metadata {
            nlink: has_name.into(),
            size: size as u64,
            ..self
                .attributes
                .metadata(self.ino, FileType::Regular, Dev::default())
        }
    }

    /// Takes the truncation of an opening to write, which changes nothing.
    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.attributes.set(&SetAttr {
            size: None,
            ..*attr
        })
    }

    fn file_flags(&self) -> Option<u32> {
        Some(match self.is_immutable.load(Ordering::Relaxed) {
            true => IMMUTABLE,
            false => 0,
        })
    }

    fn set_file_flags(&self, flags: u32) -> Result<()> {
        if flags & !IMMUTABLE != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        self.is_immutable.store(flags != 0, Ordering::Relaxed);
        Ok(())
    }

    fn open(&self, _cred: &Cred) -> Result<Option<Arc<dyn FileOps>>> {
        let file = self.this.upgrade().expect("somebody opens it");
        file.state.lock().opened += 1;
        Ok(Some(Arc::new(Opened(file))))
    }
}

/// An open file, which goes away with its last descriptor if there is no
/// variable then.
struct Opened(Arc<File>);

impl Drop for Opened {
    fn drop(&mut self) {
        let file = &self.0;
        {
            let mut state = file.state.lock();
            state.opened -= 1;
            state.is_gone = state.opened == 0 && state.size == 0;
            if !state.is_gone || !state.has_name {
                return;
            }
        }
        if let Some(variables) = file.variables.upgrade() {
            variables.forget(file);
            notify::tell(WatchMask::IN_DELETE, || {
                Happened::in_directory(&*variables.root, &file.name[..])
            });
        }
    }
}

impl FileOps for Opened {
    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.write_at(0, buf)
    }

    fn size(&self) -> Option<u64> {
        Some(self.0.state.lock().size as u64)
    }

    fn is_seekable(&self) -> bool {
        false
    }

    /// The end of the file, while the firmware has no such variable.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        wait_for_turn();
        let (attributes, data) = match firmware::variable(&self.0.variable) {
            Err(Status::NOT_FOUND) => return Ok(0),
            found => found.map_err(errno)?,
        };
        let head = attributes.to_le_bytes();
        let bytes = head.iter().chain(&data);
        let rest = bytes.skip(usize::try_from(offset).unwrap_or(usize::MAX));
        let mut read = 0;
        for (to, from) in buf.iter_mut().zip(rest) {
            *to = *from;
            read += 1;
        }
        Ok(read)
    }

    /// Takes the whole variable at once, wherever the last write ended.
    fn write_at(&self, _offset: u64, buf: &[u8]) -> Result<usize> {
        let (head, data) = buf.split_first_chunk::<HEAD>().ok_or(Errno::EINVAL)?;
        let attributes = u32::from_le_bytes(*head);
        if attributes & !ATTRIBUTES != 0 {
            return Err(Errno::EINVAL);
        }
        let file = &self.0;
        let _changing = CHANGING.lock();
        if file.state.lock().is_gone {
            return Err(Errno::EIO);
        }
        if !file.variable.takes(data) {
            return Err(Errno::EINVAL);
        }
        firmware::store_variable(&file.variable, attributes, data).map_err(
            |status| match errno(status) {
                Errno::ENOENT => Errno::EIO,
                err => err,
            },
        )?;
        // It may have been appended to, or deleted.
        match firmware::variable_size(&file.variable) {
            Err(Status::NOT_FOUND) => file.state.lock().size = 0,
            size => {
                file.state.lock().size = size.unwrap_or(0) + HEAD;
                file.attributes.modified();
            }
        }
        Ok(buf.len())
    }

    fn advances_on_write(&self) -> bool {
        false
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::RDNORM | PollEvents::OUT | PollEvents::WRNORM
    }
}

fn errno(status: Status) -> Errno {
    status.result().err().unwrap_or(Errno::EIO)
}

/// Has a user other than root who reads more than a hundred times in a second
/// wait: a call may stop all of the machine, where the firmware does its work
/// in a mode of the CPU that nothing interrupts.
fn wait_for_turn() {
    const PERIOD: Duration = Duration::from_secs(1);
    const MOST: u32 = 100;
    const PAUSE: Duration = Duration::from_millis(50);
    static READERS: IrqSpinLock<BTreeMap<u32, RateLimit>> = IrqSpinLock::new(BTreeMap::new());
    let uid = process::cred().uid;
    if uid == 0 {
        return;
    }
    let is_early = || {
        let now = time::now().as_nanos();
        let mut readers = READERS.lock();
        let limit = readers.entry(uid).or_default();
        !limit.admits(now, PERIOD.as_nanos() as u64, MOST)
    };
    while is_early() {
        sched::sleep(PAUSE);
    }
}
