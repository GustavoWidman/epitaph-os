//! Input devices and evdev. Every open has its own clock and frame queue.
#![forbid(unsafe_code)]
use crate::{
    device::{self, What},
    poll::Head,
    process::signal::Restart,
    sync::IrqSpinLock,
    terminal::vt,
    time::{self, Instant},
    uaccess,
};

use abi::Errno;
use alloc::{
    collections::{BTreeMap, VecDeque},
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};
use vfs::{Dev, FileOps, OpenFile, PollEvents, PollHead, Result};

// Fixed-size evdev ioctls include the direction and object size.
const EVIOCGVERSION: u32 = 0x80044501;
const EVIOCGID: u32 = 0x80084502;
const EVIOCGREP: u32 = 0x80084503;
const EVIOCSREP: u32 = 0x40084503;
const EVIOCGRAB: u32 = 0x40044590;
const EVIOCREVOKE: u32 = 0x40044591;
const EVIOCSCLOCKID: u32 = 0x400445a0;

// For variable-length reads the size comes from the caller.
const EVIOCGNAME: u8 = 0x06;
const EVIOCGPHYS: u8 = 0x07;
const EVIOCGUNIQ: u8 = 0x08;
const EVIOCGPROP: u8 = 0x09;
const EVIOCGKEY: u8 = 0x18;
const EVIOCGLED: u8 = 0x19;
const EVIOCGSW: u8 = 0x1b;
const EVIOCGBIT: u8 = 0x20;
const EVIOCGBIT_LAST: u8 = 0x3f;
const EVIOCGABS: u8 = 0x40;
const EVIOCGABS_LAST: u8 = 0x7f;

const EV_SYN: u16 = 0;
/// Key and button state.
pub(crate) const EV_KEY: u16 = 1;
/// Relative movement in device units.
pub(crate) const EV_REL: u16 = 2;
const EV_ABS: u16 = 3;
/// Keyboard lamp state.
pub(crate) const EV_LED: u16 = 17;
const EV_REP: u16 = 20;
type Event = (u16, u16, i32);
const RECORD: usize = 24;
const SYN_DROPPED: Event = (EV_SYN, 3, 0);
const SYN_REPORT: Event = (EV_SYN, 0, 0);
static NEXT: AtomicU32 = AtomicU32::new(0);

/// Linux key values 1, 0 and 2 denote press, release and repeat.
fn console_key(code: u16, value: i32) {
    crate::terminal::vt::keyboard::key(code as u8, value);
}

struct Queue {
    events: VecDeque<[u8; RECORD]>,
    clock: i32,
    revoked: bool,
}

struct Client {
    queue: IrqSpinLock<Queue>,
    head: Arc<Head>,
}

struct File {
    client: Arc<Client>,
    input: Arc<Input>,
}

struct State {
    clients: Vec<Weak<Client>>,
    grab: Option<Weak<Client>>,
    gone: bool,
    keys: BTreeMap<u8, Vec<u16>>,
    leds: u8,
    repeat: [u32; 2],
    next: Option<(u16, Instant)>,
    axes: [i32; 64],
}

/// An evdev node, retained by open files after unplug.
pub struct Input {
    changed: fn(),
    /// Character device number.
    pub dev: Dev,
    /// Name under /dev.
    pub path: String,
    name: String,
    phys: String,
    serial: String,
    id: [u16; 4],
    caps: BTreeMap<u16, Vec<u8>>,
    ranges: BTreeMap<u16, (i32, i32)>,
    state: IrqSpinLock<State>,
}

fn bit(bytes: &mut [u8], code: u16) {
    bytes[code as usize / 8] |= 1 << (code % 8);
}

fn supports(bytes: &[u8], code: u16) -> bool {
    bytes
        .get(code as usize / 8)
        .is_some_and(|byte| byte & (1 << (code % 8)) != 0)
}

fn bitmap_len(kind: u16) -> usize {
    if kind == EV_KEY {
        96
    } else {
        8
    }
}

/// Strings and bus, vendor, product and version reported by EVIOCGID.
pub struct Identity {
    /// Product name.
    pub name: String,
    /// Physical connection.
    pub phys: String,
    /// Unique identifier, empty when absent.
    pub serial: String,
    /// Linux input_id in field order.
    pub id: [u16; 4],
}

/// Event types and codes the device can produce.
#[derive(Default)]
pub struct Capabilities {
    codes: BTreeMap<u16, Vec<u8>>,
    /// Minimum and maximum for each absolute axis.
    pub ranges: BTreeMap<u16, (i32, i32)>,
}

/// The driver's end of an input device.
pub struct Registration {
    entry: Arc<device::Device>,
    input: Arc<Input>,
}

impl Capabilities {
    /// Advertise one event code of a type.
    pub fn enable(&mut self, kind: u16, code: u16) {
        let bytes = self
            .codes
            .entry(kind)
            .or_insert_with(|| alloc::vec![0;bitmap_len(kind)]);
        bit(bytes, code);
    }

    /// Publish the event node. Wake the driver with changed when settings change.
    pub fn register(
        self,
        parent: Option<&Arc<device::Device>>,
        identity: Identity,
        changed: fn(),
    ) -> Option<Registration> {
        let Identity {
            name,
            phys,
            serial,
            id,
        } = identity;
        let mut caps = self.codes;
        if !caps.contains_key(&EV_KEY) && !caps.contains_key(&EV_REL) && !caps.contains_key(&EV_ABS)
        {
            return None;
        }
        if caps
            .get(&EV_KEY)
            .is_some_and(|keys| keys[..32].iter().any(|byte| *byte != 0))
        {
            caps.insert(EV_REP, Vec::new());
        }
        let mut types = alloc::vec![0;8];
        bit(&mut types, EV_SYN);
        for &kind in caps.keys() {
            bit(&mut types, kind);
        }
        caps.insert(EV_SYN, types);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let input = Arc::new(Input {
            dev: Dev::new(
                13,
                if number < 32 {
                    64 + number
                } else {
                    256 + number - 32
                },
            ),
            path: format!("input/event{number}"),
            name,
            phys,
            serial,
            id,
            changed,
            caps,
            ranges: self.ranges,
            state: IrqSpinLock::new(State {
                clients: Vec::new(),
                grab: None,
                gone: false,
                keys: BTreeMap::new(),
                leds: to_evdev(vt::record::lamps()),
                repeat: vt::keyboard::repeat(),
                next: None,
                axes: [0; 64],
            }),
        });
        let entry = device::add(parent, format!("event{number}"), What::Input(input.clone()));
        Some(Registration { entry, input })
    }
}

impl Registration {
    /// Report the held keys of one group and the relative or absolute axis values.
    pub fn sample(&self, group: u8, keys: Vec<u16>, axes: Vec<(bool, u16, i32)>) {
        self.input.sample(group, keys, axes);
    }

    /// Return the next repeat deadline, evdev LED mask and [delay, period] in ms.
    pub fn service(&self) -> (Instant, u8, [u32; 2]) {
        self.input.repeat()
    }

    /// Revoke clients before withdrawing the device.
    pub fn unregister(self) {
        let (clients, held) = {
            let mut state = self.input.state.lock();
            state.gone = true;
            let held = core::mem::take(&mut state.keys);
            (core::mem::take(&mut state.clients), held)
        };
        // There will be no release report for modifiers held at unplug.
        release_keys(held.into_values().flatten());
        for client in clients.into_iter().filter_map(|weak| weak.upgrade()) {
            client.revoke();
        }
        device::remove(&self.entry);
    }
}

impl Input {
    /// Subscribe a new evdev file to future input frames.
    pub(crate) fn open(self: &Arc<Self>) -> Result<Arc<dyn FileOps>> {
        let mut state = self.state.lock();
        if state.gone {
            return Err(Errno::ENODEV);
        }
        let client = Arc::new(Client {
            head: Arc::new(Head::new()),
            queue: IrqSpinLock::new(Queue {
                events: VecDeque::new(),
                clock: 0,
                revoked: false,
            }),
        });
        state.clients.retain(|client| client.strong_count() != 0);
        state.clients.push(Arc::downgrade(&client));
        Ok(Arc::new(File {
            client,
            input: self.clone(),
        }))
    }

    fn sample(&self, group: u8, keys: Vec<u16>, axes: Vec<(bool, u16, i32)>) {
        let mut events = Vec::new();
        {
            let mut state = self.state.lock();
            let old = state.keys.remove(&group).unwrap_or_default();
            for key in old.iter().filter(|code| !keys.contains(code)) {
                if state.next.is_some_and(|pending| pending.0 == *key) {
                    state.next = None;
                }
                events.push((EV_KEY, *key, 0));
            }
            for &key in keys.iter().filter(|code| !old.contains(code)) {
                if key < 256 && state.repeat[0] != 0 && state.repeat[1] != 0 {
                    state.next = Some((
                        key,
                        time::now() + Duration::from_millis(state.repeat[0].into()),
                    ));
                }
                events.push((EV_KEY, key, 1));
            }
            state.keys.insert(group, keys);
            for (relative, axis, value) in axes {
                if relative {
                    events.push((EV_REL, axis, value));
                } else if core::mem::replace(&mut state.axes[axis as usize], value) != value {
                    events.push((EV_ABS, axis, value));
                }
            }
        }
        self.deliver(&events)
    }

    fn repeat(&self) -> (Instant, u8, [u32; 2]) {
        let mut state = self.state.lock();
        let now = time::now();
        let mut key = None;
        if let Some((code, at)) = state.next {
            if at <= now {
                key = Some(code);
                state.next = Some((code, now + Duration::from_millis(state.repeat[1].into())));
            }
        }
        let next = state.next.map_or(Instant::NEVER, |pending| pending.1);
        let leds = state.leds;
        let repeat = state.repeat;
        drop(state);
        if let Some(key) = key {
            self.deliver(&[(EV_KEY, key, 2)]);
        }
        (next, leds, repeat)
    }

    fn deliver(&self, events: &[Event]) {
        if events.is_empty() {
            return;
        }
        let (clients, grabbed) = {
            let state = self.state.lock();
            if let Some(only) = state.grab.as_ref().and_then(Weak::upgrade) {
                (alloc::vec![only], true)
            } else {
                (
                    state
                        .clients
                        .iter()
                        .filter_map(Weak::upgrade)
                        .collect::<Vec<_>>(),
                    false,
                )
            }
        };
        if !grabbed {
            for &(kind, code, value) in events {
                if kind == EV_KEY && code < 256 {
                    console_key(code, value);
                }
            }
        }
        for client in clients {
            client.deliver(events);
        }
    }
}

impl Client {
    fn revoke(&self) {
        self.queue.lock().revoked = true;
        self.head
            .notify(PollEvents::ERR | PollEvents::HUP | PollEvents::IN);
    }

    fn deliver(&self, events: &[Event]) {
        let mut queue = self.queue.lock();
        if queue.revoked {
            return;
        }
        let now = if queue.clock == 0 {
            time::realtime()
        } else {
            Duration::from_nanos(time::now().as_nanos())
        };
        let encode = |(kind, code, value): Event| {
            let mut record = [0; RECORD];
            record[..8].copy_from_slice(&now.as_secs().to_ne_bytes());
            record[8..16].copy_from_slice(&u64::from(now.subsec_micros()).to_ne_bytes());
            record[16..18].copy_from_slice(&kind.to_ne_bytes());
            record[18..20].copy_from_slice(&code.to_ne_bytes());
            record[20..].copy_from_slice(&value.to_ne_bytes());
            record
        };
        for event in events.iter().copied().chain([SYN_REPORT]) {
            if queue.events.len() >= 256 {
                queue.events.clear();
                queue.events.push_back(encode(SYN_DROPPED));
            }
            queue.events.push_back(encode(event));
        }
        drop(queue);
        self.head.notify(PollEvents::IN);
    }
}

/// Hands out the number of each key that the consoles know to be down.
pub(crate) fn each_held(take: &mut dyn FnMut(&u8)) {
    for entry in device::all().iter() {
        let What::Input(input) = &entry.what else {
            continue;
        };
        let state = input.state.lock();
        if state.grab.as_ref().is_some_and(|by| by.strong_count() != 0) {
            continue;
        }
        let codes = state.keys.values().flatten();
        let codes = codes.filter_map(|&code| u8::try_from(code).ok());
        codes.for_each(|code| take(&code));
    }
}

fn release_keys(held: impl Iterator<Item = u16>) {
    for code in held.filter(|&code| code < 256) {
        console_key(code, 0);
    }
}

impl File {
    fn grab(&self, on: bool) -> Result<()> {
        let mut state = self.input.state.lock();
        let current = state.grab.as_ref().and_then(Weak::upgrade);
        if on {
            if current.is_some() {
                return Err(Errno::EBUSY);
            }
            state.grab = Some(Arc::downgrade(&self.client));
            let held = state.keys.values().flatten().copied().collect::<Vec<_>>();
            drop(state);
            release_keys(held.into_iter());
        } else {
            if !current.is_some_and(|client| Arc::ptr_eq(&client, &self.client)) {
                return Err(Errno::EINVAL);
            }
            state.grab = None;
        }
        Ok(())
    }
}

impl FileOps for File {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if buf.len() < RECORD {
            return Err(Errno::EINVAL);
        }
        let mut take = || {
            let mut queue = self.client.queue.lock();
            if queue.revoked {
                return Some(Err(Errno::ENODEV));
            }
            if queue.events.is_empty() {
                return None;
            }
            let count = queue.events.len().min(buf.len() / RECORD);
            for out in buf[..count * RECORD].as_chunks_mut::<RECORD>().0 {
                out.copy_from_slice(&queue.events.pop_front().unwrap());
            }
            Some(Ok(count * RECORD))
        };
        if let Some(result) = take() {
            return result;
        }
        if file.nonblocking() {
            return Err(Errno::EAGAIN);
        }
        self.client
            .head
            .wait(PollEvents::IN, None, Restart::Sys, take)?
            .unwrap_or(Err(Errno::EAGAIN))
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> Result<usize> {
        if self.client.queue.lock().revoked {
            return Err(Errno::ENODEV);
        }
        if !buf.is_empty() && buf.len() < RECORD {
            return Err(Errno::EINVAL);
        }
        for record in buf.as_chunks::<RECORD>().0 {
            let kind = u16::from_ne_bytes([record[16], record[17]]);
            let code = u16::from_ne_bytes([record[18], record[19]]);
            let value = i32::from_ne_bytes(record[20..24].try_into().unwrap());
            if kind == EV_LED
                && self
                    .input
                    .caps
                    .get(&EV_LED)
                    .is_some_and(|bits| supports(bits, code))
            {
                let mut state = self.input.state.lock();
                let old = state.leds;
                if value != 0 {
                    state.leds |= 1 << code;
                } else {
                    state.leds &= !(1 << code);
                }
                if old != state.leds {
                    drop(state);
                    self.input.deliver(&[(EV_LED, code, i32::from(value != 0))]);
                    (self.input.changed)();
                }
            }
        }
        Ok(buf.len() / RECORD * RECORD)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let queue = self.client.queue.lock();
        if queue.revoked {
            return PollEvents::ERR | PollEvents::HUP;
        }
        if queue.events.is_empty() {
            PollEvents::OUT
        } else {
            PollEvents::OUT | PollEvents::IN
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.client.head.clone())
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        if self.client.queue.lock().revoked {
            return Err(Errno::ENODEV);
        }
        if cmd >> 8 & 255 != b'E' as u32 {
            return Err(Errno::ENOTTY);
        }
        let size = (cmd >> 16 & 0x3fff) as usize;
        let copy = |bytes: &[u8]| -> Result<u64> {
            let count = bytes.len().min(size);
            uaccess::copy_to_user(arg, &bytes[..count])?;
            Ok(count as u64)
        };
        let input = &self.input;
        match cmd {
            EVIOCGVERSION => uaccess::write(arg, &0x010001u32)?,
            EVIOCGID => uaccess::write(arg, &input.id)?,
            EVIOCGREP => {
                let repeat = input.state.lock().repeat;
                uaccess::write(arg, &repeat)?;
            }
            EVIOCSREP => {
                if !input.caps.contains_key(&EV_REP) {
                    return Err(Errno::ENOSYS);
                }
                let repeat = uaccess::read::<[u32; 2]>(arg)?;
                let mut state = input.state.lock();
                state.repeat = repeat;
                if repeat.contains(&0) {
                    state.next = None;
                }
                drop(state);
                (input.changed)();
            }
            EVIOCGRAB => self.grab(arg != 0)?,
            EVIOCREVOKE => {
                if arg != 0 {
                    return Err(Errno::EINVAL);
                }
                let _ = self.grab(false);
                self.client.revoke();
            }
            EVIOCSCLOCKID => {
                let id = uaccess::read::<i32>(arg)?;
                if !matches!(id, 0 | 1 | 7) {
                    return Err(Errno::EINVAL);
                }
                let mut queue = self.client.queue.lock();
                let changed = queue.clock != id && !queue.events.is_empty();
                queue.clock = id;
                if changed {
                    queue.events.clear();
                    drop(queue);
                    self.client.deliver(&[SYN_DROPPED]);
                }
            }
            _ if cmd >> 30 == 2 => match cmd as u8 {
                request @ EVIOCGNAME..=EVIOCGUNIQ => {
                    let text = match request {
                        EVIOCGNAME => &input.name,
                        EVIOCGPHYS => &input.phys,
                        _ => &input.serial,
                    };
                    if text.is_empty() {
                        return Err(Errno::ENOENT);
                    }
                    return copy(format!("{text}\0").as_bytes());
                }
                EVIOCGPROP | EVIOCGSW => return copy(&[0; 8]),
                EVIOCGKEY => {
                    let mut keys = [0; 96];
                    for &key in input.state.lock().keys.values().flatten() {
                        bit(&mut keys, key);
                    }
                    return copy(&keys);
                }
                EVIOCGLED => {
                    let mut leds = [0; 8];
                    leds[0] = input.state.lock().leds;
                    return copy(&leds);
                }
                request @ EVIOCGBIT..=EVIOCGBIT_LAST => {
                    let kind = u16::from(request - EVIOCGBIT);
                    return copy(
                        input
                            .caps
                            .get(&kind)
                            .map_or(&[0; 96][..bitmap_len(kind)], Vec::as_slice),
                    );
                }
                request @ EVIOCGABS..=EVIOCGABS_LAST => {
                    let code = request - EVIOCGABS;
                    let &(min, max) = input.ranges.get(&u16::from(code)).ok_or(Errno::EINVAL)?;
                    let value = input.state.lock().axes[code as usize];
                    let info = [value, min, max, 0, 0, 0];
                    copy(
                        &info
                            .into_iter()
                            .flat_map(i32::to_ne_bytes)
                            .collect::<Vec<_>>(),
                    )?;
                }
                _ => return Err(Errno::EINVAL),
            },
            _ => return Err(Errno::EINVAL),
        }
        Ok(0)
    }
}

/// The evdev mask of a KD lamp mask. KD numbers Scroll, Num, Caps. evdev
/// numbers Num, Caps, Scroll.
fn to_evdev(leds: u8) -> u8 {
    (leds & 1) << 2 | (leds >> 1 & 3)
}

/// Set the KD lamp mask or [delay, period] in milliseconds on every keyboard.
pub(crate) fn configure(leds: Option<u8>, repeat: Option<[u32; 2]>) {
    for device in device::all().iter() {
        let What::Input(input) = &device.what else {
            continue;
        };
        if !input.caps.contains_key(&EV_REP) {
            continue;
        }
        let mut state = input.state.lock();
        if let Some(leds) = leds {
            state.leds = to_evdev(leds);
        }
        if let Some(repeat) = repeat {
            state.repeat = repeat;
        }
        drop(state);
        (input.changed)();
    }
}
