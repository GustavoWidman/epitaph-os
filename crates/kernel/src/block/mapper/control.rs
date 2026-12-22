//! `/dev/mapper/control`: the ioctls that `dmsetup` and `cryptsetup` make.
//!
//! All of them take `CAP_SYS_ADMIN`, as they hand out keys. What a program
//! gives and what it gets is zeroed in the kernel's memory afterwards.

use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{mem::offset_of, sync::atomic::Ordering};

use ::mapper::{message, name_in, new_name, tables, Listed, Reply, DATA, TARGETS, VERSION};
use abi::{device_mapper::*, Errno, Pod};
use aes::Secret;
use cred::Capability;
use uevent::Action;
use vfs::{Dev, FileOps, OpenFile, PollEvents, Result};

use super::{table::Table, Mapped, Slot, DISKS, MAJOR, MINORS};
use crate::{
    process::{
        self,
        signal::{self, Restart},
    },
    uaccess,
};

/// The data of an answer without any, the end of what a program gives at
/// least.
const HEADER: usize = offset_of!(DmIoctl, data);
/// The most that a program may give, more than any table takes.
const MOST: usize = 16 << 20;
/// The flags that only answers have.
const ANSWERS: u32 =
    DM_BUFFER_FULL_FLAG | DM_UEVENT_GENERATED_FLAG | DM_SECURE_DATA_FLAG | DM_DATA_OUT_FLAG;
/// The flags that say how a disk is.
const STATE: u32 = DM_READONLY_FLAG
    | DM_SUSPEND_FLAG
    | DM_ACTIVE_PRESENT_FLAG
    | DM_INACTIVE_PRESENT_FLAG
    | DM_INTERNAL_SUSPEND_FLAG
    | DM_DEFERRED_REMOVE;

/// The character device.
pub struct Control;

impl FileOps for Control {
    fn read(&self, _: &OpenFile, _: &mut [u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _: &OpenFile, _: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _: &OpenFile) -> PollEvents {
        crate::dev::mem::ALWAYS_READY
    }

    fn ioctl(&self, _: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        if !process::capable(Capability::SysAdmin) {
            return Err(Errno::EACCES);
        }
        if cmd >> 8 & 0xff != DM_IOCTL {
            return Err(Errno::ENOTTY);
        }
        serve(cmd & 0xff, arg).map(|()| 0)
    }
}

/// The number of a command, which alone tells them apart: programs built for
/// another version may have another size in the rest.
const fn number(command: u32) -> u32 {
    command & 0xff
}

fn serve(cmd: u32, arg: u64) -> Result<()> {
    check_version(arg)?;
    if cmd == number(DM_VERSION) {
        return Ok(());
    }
    if cmd > number(DM_GET_TARGET_VERSION) {
        return Err(Errno::ENOTTY);
    }
    let mut call = Call::read(arg)?;
    call.answer(cmd)?;
    call.write(arg)
}

/// Tells the program which version there is: `EINVAL` if it needs another.
fn check_version(arg: u64) -> Result<()> {
    let [major, minor, _]: [u32; 3] = uaccess::read(arg)?;
    uaccess::write(arg, &VERSION)?;
    match major == VERSION[0] && minor <= VERSION[1] {
        true => Ok(()),
        false => Err(Errno::EINVAL),
    }
}

/// One ioctl.
struct Call {
    header: DmIoctl,
    /// All that the program gave, header included.
    buffer: Secret,
    reply: Reply,
}

impl Call {
    fn read(arg: u64) -> Result<Call> {
        let size: u32 = uaccess::read(arg + offset_of!(DmIoctl, data_size) as u64)?;
        let size = size as usize;
        if size < HEADER {
            return Err(Errno::EINVAL);
        }
        if size > MOST {
            return Err(Errno::ENOMEM);
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(|_| Errno::ENOMEM)?;
        bytes.resize(size, 0);
        let copied = uaccess::copy_from_user(arg, &mut bytes);
        let buffer = Secret::new(bytes);
        copied?;
        let mut first = [0; DATA];
        let known = size.min(DATA);
        first[..known].copy_from_slice(&buffer[..known]);
        let mut header = DmIoctl::read_from(&first).ok_or(Errno::EINVAL)?;
        aes::wipe(&mut first);
        if header.flags & DM_SECURE_DATA_FLAG != 0 {
            let zeroes = [0; 512];
            for at in (0..size).step_by(zeroes.len()) {
                let len = zeroes.len().min(size - at);
                uaccess::copy_to_user(arg + at as u64, &zeroes[..len])?;
            }
        }
        header.version = VERSION;
        header.flags &= !ANSWERS;
        header.data = [0; 7];
        Ok(Call {
            header,
            buffer,
            reply: Reply::new(size.saturating_sub(DATA))?,
        })
    }

    fn write(mut self, arg: u64) -> Result<()> {
        let data = self.reply.bytes();
        let used = match data.len() {
            0 => HEADER,
            len => DATA + len,
        };
        if self.reply.is_full() {
            self.header.flags |= DM_BUFFER_FULL_FLAG;
        }
        self.header.data_start = DATA as u32;
        self.header.data_size = used as u32;
        uaccess::copy_to_user(arg + DATA as u64, data)?;
        uaccess::copy_to_user(arg, &self.header.as_bytes()[..HEADER])
    }

    fn has(&self, flag: u32) -> bool {
        self.header.flags & flag != 0
    }

    fn answer(&mut self, cmd: u32) -> Result<()> {
        const REMOVE_ALL: u32 = number(DM_REMOVE_ALL);
        const LIST_DEVICES: u32 = number(DM_LIST_DEVICES);
        const DEV_CREATE: u32 = number(DM_DEV_CREATE);
        const DEV_REMOVE: u32 = number(DM_DEV_REMOVE);
        const DEV_RENAME: u32 = number(DM_DEV_RENAME);
        const DEV_SUSPEND: u32 = number(DM_DEV_SUSPEND);
        const DEV_STATUS: u32 = number(DM_DEV_STATUS);
        const DEV_WAIT: u32 = number(DM_DEV_WAIT);
        const TABLE_LOAD: u32 = number(DM_TABLE_LOAD);
        const TABLE_CLEAR: u32 = number(DM_TABLE_CLEAR);
        const TABLE_DEPS: u32 = number(DM_TABLE_DEPS);
        const TABLE_STATUS: u32 = number(DM_TABLE_STATUS);
        const LIST_VERSIONS: u32 = number(DM_LIST_VERSIONS);
        const TARGET_MSG: u32 = number(DM_TARGET_MSG);
        const GET_TARGET_VERSION: u32 = number(DM_GET_TARGET_VERSION);
        match cmd {
            REMOVE_ALL => self.remove_all(),
            LIST_DEVICES => self.list(),
            LIST_VERSIONS => {
                for (name, version) in TARGETS {
                    self.reply.target(name, version);
                }
            }
            GET_TARGET_VERSION => {
                let name = name_in(&self.header.name)?;
                let mut targets = TARGETS.iter();
                let found = targets.find(|(kind, _)| *kind == name);
                let (name, version) = found.ok_or(Errno::EINVAL)?;
                self.reply.target(name, *version);
            }
            DEV_CREATE => {
                let disk = self.create()?;
                self.status(&disk);
            }
            DEV_REMOVE => self.remove()?,
            DEV_RENAME => self.rename()?,
            DEV_SUSPEND => self.suspend()?,
            DEV_STATUS => {
                let disk = self.find()?;
                self.status(&disk);
            }
            DEV_WAIT => {
                let disk = self.find()?;
                let seen = self.header.event_nr;
                let news = || (disk.events.load(Ordering::Acquire) != seen).then_some(());
                signal::wait(&disk.event, None, Restart::Sys, news)?;
                self.table(&disk);
            }
            TABLE_LOAD => self.load()?,
            TABLE_CLEAR => {
                let disk = self.find()?;
                let old = disk.flow.lock().next.take();
                drop(old);
                self.status(&disk);
            }
            TABLE_DEPS => {
                let disk = self.find()?;
                self.status(&disk);
                if let Some(table) = self.wanted(&disk) {
                    let numbers = table.lowers().iter().map(|lower| lower.dev.encode());
                    let numbers: Vec<_> = numbers.collect();
                    self.reply.devices(&numbers);
                }
            }
            TABLE_STATUS => {
                let disk = self.find()?;
                self.table(&disk);
            }
            TARGET_MSG => self.message()?,
            _ => return Err(Errno::ENOTTY),
        }
        Ok(())
    }

    /// The disk that the header names by UUID, name or number, whose names
    /// it has from then on.
    fn find(&mut self) -> Result<Arc<Mapped>> {
        let name = name_in(&self.header.name)?;
        let uuid = name_in(&self.header.uuid)?;
        if !name.is_empty() && !uuid.is_empty() {
            return Err(Errno::EINVAL);
        }
        let disks = DISKS.lock();
        let slot = if !uuid.is_empty() {
            disks.values().find(|slot| slot.uuid == uuid)
        } else if !name.is_empty() {
            disks.values().find(|slot| slot.name == name)
        } else {
            let dev = Dev::decode(self.header.dev);
            let own = dev.major == MAJOR;
            own.then(|| disks.get(&dev.minor)).flatten()
        };
        let slot = slot.ok_or(Errno::ENXIO)?;
        put(&mut self.header.name, &slot.name);
        put(&mut self.header.uuid, &slot.uuid);
        Ok(slot.disk.clone())
    }

    /// The table that the program asks about.
    fn wanted(&self, disk: &Mapped) -> Option<Arc<Table>> {
        match self.has(DM_QUERY_INACTIVE_TABLE_FLAG) {
            true => disk.next(),
            false => disk.table(),
        }
    }

    /// Says how `disk` is.
    fn status(&mut self, disk: &Mapped) {
        let users = Mapped::users(&disk.setup.lock());
        let (table, next) = (disk.table(), disk.next());
        let mut flags = self.header.flags & !STATE;
        let mut set = |flag, on| flags |= if on { flag } else { 0 };
        set(DM_SUSPEND_FLAG, disk.is_suspended());
        set(DM_ACTIVE_PRESENT_FLAG, table.is_some());
        set(DM_INACTIVE_PRESENT_FLAG, next.is_some());
        let marked = disk.remove_on_close.load(Ordering::Acquire);
        set(DM_DEFERRED_REMOVE, marked);
        let wanted = match flags & DM_QUERY_INACTIVE_TABLE_FLAG != 0 {
            true => next,
            false => table,
        };
        if wanted.as_ref().is_some_and(|table| table.read_only) {
            flags |= DM_READONLY_FLAG;
        }
        self.header.flags = flags;
        self.header.dev = Dev::new(MAJOR, disk.minor).encode();
        self.header.open_count = users as i32;
        self.header.event_nr = disk.events.load(Ordering::Acquire);
        self.header.target_count = wanted.map_or(0, |table| table.len() as u32);
    }

    /// Says how `disk` is and writes its table or the state of each target.
    fn table(&mut self, disk: &Mapped) {
        self.status(disk);
        if let Some(table) = self.wanted(disk) {
            let lines = self.has(DM_STATUS_TABLE_FLAG);
            table.write(&mut self.reply, lines);
        }
    }

    fn list(&mut self) {
        let mut disks: Vec<_> = {
            let disks = DISKS.lock();
            let names = disks.values().map(|slot| {
                let events = slot.disk.events.load(Ordering::Acquire);
                (
                    slot.name.clone(),
                    slot.uuid.clone(),
                    slot.disk.minor,
                    events,
                )
            });
            names.collect()
        };
        disks.sort();
        if disks.is_empty() {
            self.reply.no_devices();
        }
        for (name, uuid, minor, events) in &disks {
            self.reply.device(&Listed {
                dev: Dev::new(MAJOR, *minor).encode(),
                name,
                uuid,
                events: *events,
            });
        }
    }

    fn create(&mut self) -> Result<Arc<Mapped>> {
        let name = name_in(&self.header.name)?;
        let uuid = name_in(&self.header.uuid)?;
        check_name(name)?;
        let chosen = match self.has(DM_PERSISTENT_DEV_FLAG) {
            true => Some(Dev::decode(self.header.dev).minor),
            false => None,
        };
        let mut disks = DISKS.lock();
        let taken = |slot: &Slot| slot.name == name || !uuid.is_empty() && slot.uuid == uuid;
        if disks.values().any(taken) {
            return Err(Errno::EBUSY);
        }
        let minor = match chosen {
            Some(minor) if minor >= MINORS => return Err(Errno::EINVAL),
            Some(minor) if disks.contains_key(&minor) => return Err(Errno::EBUSY),
            Some(minor) => minor,
            None => (0..MINORS)
                .find(|minor| !disks.contains_key(minor))
                .ok_or(Errno::EBUSY)?,
        };
        let disk = Mapped::new(minor);
        let slot = Slot {
            disk: disk.clone(),
            name: name.to_string(),
            uuid: uuid.to_string(),
        };
        disks.insert(minor, slot);
        Ok(disk)
    }

    /// The key that lets udev's rules tell the program that they are done.
    fn cookie(&self) -> Option<String> {
        let cookie = self.header.event_nr;
        (cookie != 0).then(|| format!("DM_COOKIE={cookie}"))
    }

    fn told(&mut self, told: bool) {
        if told {
            self.header.flags |= DM_UEVENT_GENERATED_FLAG;
        }
    }

    fn remove(&mut self) -> Result<()> {
        let disk = self.find()?;
        let cookie = self.cookie();
        match disk.remove(cookie.as_slice(), false) {
            Ok(told) => {
                self.header.flags &= !DM_DEFERRED_REMOVE;
                self.told(told);
                Ok(())
            }
            Err(Errno::EBUSY) if self.has(DM_DEFERRED_REMOVE) => {
                disk.remove_on_close.store(true, Ordering::Release);
                // The last user may have gone just before.
                let _ = disk.remove(&[], true);
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn remove_all(&mut self) {
        let deferred = self.has(DM_DEFERRED_REMOVE);
        // Each round may free what the ones before were made of.
        loop {
            let slots = DISKS.lock();
            let disks: Vec<_> = slots.values().map(|slot| slot.disk.clone()).collect();
            drop(slots);
            let mut removed = false;
            for disk in disks {
                match disk.remove(&[], false) {
                    Ok(_) => removed = true,
                    Err(_) if deferred => disk.remove_on_close.store(true, Ordering::Release),
                    Err(_) => {}
                }
            }
            if !removed {
                break;
            }
        }
    }

    /// Changes the name, or gives a UUID to a disk without one.
    fn rename(&mut self) -> Result<()> {
        let of_uuid = self.has(DM_UUID_FLAG);
        let new = new_name(&self.buffer, self.header.data_start, of_uuid)?.to_string();
        if !of_uuid {
            check_name(&new)?;
        }
        if name_in(&self.header.name)?.is_empty() {
            return Err(Errno::EINVAL);
        }
        let disk = self.find()?;
        // Its lock keeps a removal out until the event is sent.
        let setup = disk.setup.lock();
        {
            let mut disks = DISKS.lock();
            let taken = |slot: &Slot| match of_uuid {
                true => slot.uuid == new,
                false => slot.name == new,
            };
            if disks.values().any(taken) {
                return Err(Errno::EBUSY);
            }
            let slot = disks.get_mut(&disk.minor).ok_or(Errno::ENXIO)?;
            match of_uuid {
                true if !slot.uuid.is_empty() => return Err(Errno::EINVAL),
                true => slot.uuid = new,
                false => slot.name = new,
            }
        }
        disk.happened();
        let cookie = self.cookie();
        let told = setup
            .entry
            .as_ref()
            .is_some_and(|entry| entry.announce(Action::Change, cookie.as_slice()).is_ok());
        drop(setup);
        self.status(&disk);
        self.told(told);
        Ok(())
    }

    /// Suspends or resumes, as the flag says.
    fn suspend(&mut self) -> Result<()> {
        let disk = self.find()?;
        let cookie = self.cookie();
        let mut told = false;
        {
            let mut setup = disk.setup.lock();
            if setup.removed {
                return Err(Errno::ENXIO);
            }
            if !self.has(DM_SUSPEND_FLAG) {
                told = disk.resume(&mut setup, cookie.as_slice())?;
            } else if !disk.is_suspended() {
                disk.suspend(true)?;
            }
        }
        self.status(&disk);
        self.told(told);
        Ok(())
    }

    fn load(&mut self) -> Result<()> {
        let disk = self.find()?;
        let lines = tables(
            &self.buffer,
            self.header.data_start,
            self.header.target_count,
        );
        disk.load(Table::new(lines, self.has(DM_READONLY_FLAG))?)?;
        self.status(&disk);
        Ok(())
    }

    fn message(&mut self) -> Result<()> {
        let disk = self.find()?;
        let (sector, words) = message(&self.buffer, self.header.data_start)?;
        if words.starts_with('@') {
            if words != "@cancel_deferred_remove" {
                return Err(Errno::EINVAL);
            }
            disk.remove_on_close.store(false, Ordering::Release);
        } else {
            disk.message(sector, words)?;
        }
        self.status(&disk);
        Ok(())
    }
}

/// `EINVAL` for a name that cannot be one in `/dev/mapper`.
fn check_name(name: &str) -> Result<()> {
    match matches!(name, "" | "." | ".." | "control") || name.contains('/') {
        true => Err(Errno::EINVAL),
        false => Ok(()),
    }
}

/// Fills a field of the header with `text` and zeroes.
fn put(field: &mut [u8], text: &str) {
    field.fill(0);
    field[..text.len()].copy_from_slice(text.as_bytes());
}
