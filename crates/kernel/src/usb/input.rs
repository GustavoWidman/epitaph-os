//! HID input, one report pipe per interface. Each evdev open description
//! has its own clock, overflow boundary and queue of complete frames.
use super::{Device, FunctionDriver, Identity, Peripheral, Report, Setup};
use crate::{
    device::{self, What},
    poll::Head,
    process::signal::Restart,
    sync::IrqSpinLock,
    time::{self, Instant},
    uaccess,
};
use ::usb::hid::{Layout, Sample};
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

const KEY: u16 = 1;
const REL: u16 = 2;
const ABS: u16 = 3;
const LED: u16 = 17;
const REP: u16 = 20;
type Event = (u16, u16, i32);
const RECORD: usize = 24;
const DROPPED: Event = (0, 3, 0);
const SYN: Event = (0, 0, 0);
static NEXT: AtomicU32 = AtomicU32::new(0);

/// Console input hook. The console can consume Linux key codes here:
/// value 1 presses, 0 releases and 2 repeats a key.
fn console_key(_code: u16, _value: i32) {}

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
pub struct Input {
    pub dev: Dev,
    pub path: String,
    name: String,
    phys: String,
    serial: String,
    id: [u16; 4],
    caps: BTreeMap<u16, Vec<u8>>,
    ranges: BTreeMap<u16, (i32, i32)>,
    state: IrqSpinLock<State>,
}
pub(super) struct Hid {
    entry: Arc<Device>,
    input: Arc<Input>,
    report: Option<Report>,
    layout: Layout,
    interface: u8,
    leds: u8,
}
fn bit(bytes: &mut [u8], n: u16) {
    bytes[n as usize / 8] |= 1 << (n % 8);
}
fn supports(bytes: &[u8], n: u16) -> bool {
    bytes
        .get(n as usize / 8)
        .is_some_and(|v| v & (1 << (n % 8)) != 0)
}
fn bitmap_len(kind: u16) -> usize {
    if kind == KEY {
        96
    } else {
        8
    }
}
impl Hid {
    pub(super) fn attach(
        dev: &Arc<Peripheral>,
        on: &Arc<Device>,
        f: &FunctionDriver,
        id: Identity,
        name: String,
        serial: String,
    ) -> Option<Self> {
        let i = f.interface;
        let index = u16::from(i.number);
        let ep = f
            .endpoints
            .iter()
            .find(|ep| ep.kind == 3 && ep.address & 128 != 0)?;
        let layout = if i.subclass == 1
            && i.protocol == 1
            && dev
                .control(Setup::new(0x21, 11, 0, index, 0), &mut [])
                .is_ok()
        {
            Layout::boot_keyboard()
        } else {
            let data = dev.descriptor(1, 0x22, index, f.report_len?).ok()?;
            Layout::parse(&data)?
        };
        let _ = dev.control(Setup::new(0x21, 10, 0, index, 0), &mut []);
        let mut caps = BTreeMap::new();
        layout.capabilities(|kind, code| {
            let b = caps
                .entry(kind)
                .or_insert_with(|| alloc::vec![0;bitmap_len(kind)]);
            bit(b, code);
        });
        if !caps.contains_key(&KEY) && !caps.contains_key(&REL) && !caps.contains_key(&ABS) {
            return None;
        }
        if caps
            .get(&KEY)
            .is_some_and(|keys| keys[..32].iter().any(|b| *b != 0))
        {
            caps.insert(REP, Vec::new());
        }
        let mut types = alloc::vec![0;8];
        bit(&mut types, 0);
        for &kind in caps.keys() {
            bit(&mut types, kind);
        }
        caps.insert(0, types);
        let report = dev.interrupt(*ep).ok()?;
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let input = Arc::new(Input {
            dev: Dev::new(13, if n < 32 { 64 + n } else { 256 + n - 32 }),
            path: format!("input/event{n}"),
            name,
            phys: format!("usb-{}-{}/input{}", on.name, dev.slot, i.number),
            serial,
            id: [3, id.vendor, id.product, id.revision],
            caps,
            ranges: layout.absolute_ranges().collect(),
            state: IrqSpinLock::new(State {
                clients: Vec::new(),
                grab: None,
                gone: false,
                keys: BTreeMap::new(),
                leds: 0,
                repeat: [250, 33],
                next: None,
                axes: [0; 64],
            }),
        });
        let entry = device::add(Some(on), format!("event{n}"), What::Input(input.clone()));
        Some(Self {
            entry,
            input,
            report: Some(report),
            layout,
            interface: i.number,
            leds: 0,
        })
    }
    pub(super) fn service(&mut self, dev: &Peripheral) -> Instant {
        if let Some(report) = &self.report {
            if let Some(bytes) = report.read(dev) {
                if let Some(sample) = self.layout.decode(&bytes) {
                    self.input.sample(sample);
                }
                self.report = dev.interrupt(report.ep).ok();
            }
        }
        let (deadline, leds) = self.input.repeat();
        if leds != self.leds {
            if let Some((id, mut bytes)) = self.layout.leds(leds) {
                let _ = dev.control(
                    Setup::new(
                        0x21,
                        9,
                        512 | u16::from(id),
                        self.interface.into(),
                        bytes.len() as u16,
                    ),
                    &mut bytes,
                );
            }
            self.leds = leds;
        }
        deadline
    }
    pub(super) fn remove(self) {
        let clients = {
            let mut s = self.input.state.lock();
            s.gone = true;
            core::mem::take(&mut s.clients)
        };
        for c in clients.into_iter().filter_map(|w| w.upgrade()) {
            c.revoke();
        }
        device::remove(&self.entry);
    }
}
impl Input {
    pub(crate) fn open(self: &Arc<Self>) -> Result<Arc<dyn FileOps>> {
        let mut s = self.state.lock();
        if s.gone {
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
        s.clients.retain(|c| c.strong_count() != 0);
        s.clients.push(Arc::downgrade(&client));
        Ok(Arc::new(File {
            client,
            input: self.clone(),
        }))
    }
    fn sample(&self, sample: Sample) {
        let mut events = Vec::new();
        {
            let mut s = self.state.lock();
            let old = s.keys.remove(&sample.id).unwrap_or_default();
            for key in old.iter().filter(|k| !sample.keys.contains(k)) {
                if s.next.is_some_and(|p| p.0 == *key) {
                    s.next = None;
                }
                events.push((KEY, *key, 0));
            }
            for &key in sample.keys.iter().filter(|k| !old.contains(k)) {
                if key < 256 && s.repeat[0] != 0 && s.repeat[1] != 0 {
                    s.next = Some((key, time::now() + Duration::from_millis(s.repeat[0].into())));
                }
                events.push((KEY, key, 1));
            }
            s.keys.insert(sample.id, sample.keys);
            for (relative, axis, value) in sample.axes {
                if relative {
                    events.push((REL, axis, value));
                } else if core::mem::replace(&mut s.axes[axis as usize], value) != value {
                    events.push((ABS, axis, value));
                }
            }
        }
        self.deliver(&events)
    }
    fn repeat(&self) -> (Instant, u8) {
        let mut s = self.state.lock();
        let now = time::now();
        let mut key = None;
        if let Some((code, at)) = s.next {
            if at <= now {
                key = Some(code);
                s.next = Some((code, now + Duration::from_millis(s.repeat[1].into())));
            }
        }
        let next = s.next.map_or(Instant::NEVER, |v| v.1);
        let leds = s.leds;
        drop(s);
        if let Some(key) = key {
            self.deliver(&[(KEY, key, 2)]);
        }
        (next, leds)
    }
    fn deliver(&self, events: &[Event]) {
        if events.is_empty() {
            return;
        }
        let (clients, grabbed) = {
            let s = self.state.lock();
            if let Some(only) = s.grab.as_ref().and_then(Weak::upgrade) {
                (alloc::vec![only], true)
            } else {
                (
                    s.clients
                        .iter()
                        .filter_map(Weak::upgrade)
                        .collect::<Vec<_>>(),
                    false,
                )
            }
        };
        if !grabbed {
            for &(kind, code, value) in events {
                if kind == KEY && code < 256 {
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
        let mut q = self.queue.lock();
        if q.revoked {
            return;
        }
        let now = if q.clock == 0 {
            time::realtime()
        } else {
            Duration::from_nanos(time::now().as_nanos())
        };
        let encode = |(kind, code, value): Event| {
            let mut b = [0; RECORD];
            b[..8].copy_from_slice(&now.as_secs().to_ne_bytes());
            b[8..16].copy_from_slice(&u64::from(now.subsec_micros()).to_ne_bytes());
            b[16..18].copy_from_slice(&kind.to_ne_bytes());
            b[18..20].copy_from_slice(&code.to_ne_bytes());
            b[20..].copy_from_slice(&value.to_ne_bytes());
            b
        };
        for e in events.iter().copied().chain([SYN]) {
            if q.events.len() >= 256 {
                q.events.clear();
                q.events.push_back(encode(DROPPED));
            }
            q.events.push_back(encode(e));
        }
        drop(q);
        self.head.notify(PollEvents::IN);
    }
}
impl File {
    fn grab(&self, on: bool) -> Result<()> {
        let mut s = self.input.state.lock();
        let current = s.grab.as_ref().and_then(Weak::upgrade);
        if on {
            if current.is_some() {
                return Err(Errno::EBUSY);
            }
            s.grab = Some(Arc::downgrade(&self.client));
        } else {
            if !current.is_some_and(|c| Arc::ptr_eq(&c, &self.client)) {
                return Err(Errno::EINVAL);
            }
            s.grab = None;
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
            let mut q = self.client.queue.lock();
            if q.revoked {
                return Some(Err(Errno::ENODEV));
            }
            if q.events.is_empty() {
                return None;
            }
            let count = q.events.len().min(buf.len() / RECORD);
            for out in buf[..count * RECORD].as_chunks_mut::<RECORD>().0 {
                out.copy_from_slice(&q.events.pop_front().unwrap());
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
        for b in buf.as_chunks::<RECORD>().0 {
            let kind = u16::from_ne_bytes([b[16], b[17]]);
            let code = u16::from_ne_bytes([b[18], b[19]]);
            let value = i32::from_ne_bytes(b[20..24].try_into().unwrap());
            if kind == LED && self.input.caps.get(&LED).is_some_and(|v| supports(v, code)) {
                let mut s = self.input.state.lock();
                let old = s.leds;
                if value != 0 {
                    s.leds |= 1 << code;
                } else {
                    s.leds &= !(1 << code);
                }
                if old != s.leds {
                    drop(s);
                    self.input.deliver(&[(LED, code, i32::from(value != 0))]);
                    super::changed();
                }
            }
        }
        Ok(buf.len() / RECORD * RECORD)
    }
    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let q = self.client.queue.lock();
        if q.revoked {
            return PollEvents::ERR | PollEvents::HUP;
        }
        if q.events.is_empty() {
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
            let n = bytes.len().min(size);
            uaccess::copy_to_user(arg, &bytes[..n])?;
            Ok(n as u64)
        };
        let input = &self.input;
        match cmd {
            0x80044501 => uaccess::write(arg, &0x010001u32)?,
            0x80084502 => uaccess::write(arg, &input.id)?,
            0x80084503 => {
                let v = input.state.lock().repeat;
                uaccess::write(arg, &v)?;
            }
            0x40084503 => {
                if !input.caps.contains_key(&REP) {
                    return Err(Errno::ENOSYS);
                }
                let v = uaccess::read::<[u32; 2]>(arg)?;
                let mut s = input.state.lock();
                s.repeat = v;
                if v.contains(&0) {
                    s.next = None;
                }
            }
            0x40044590 => self.grab(arg != 0)?,
            0x40044591 => {
                if arg != 0 {
                    return Err(Errno::EINVAL);
                }
                let _ = self.grab(false);
                self.client.revoke();
            }
            0x400445a0 => {
                let id = uaccess::read::<i32>(arg)?;
                if !matches!(id, 0 | 1 | 7) {
                    return Err(Errno::EINVAL);
                }
                let mut q = self.client.queue.lock();
                let changed = q.clock != id && !q.events.is_empty();
                q.clock = id;
                if changed {
                    q.events.clear();
                    drop(q);
                    self.client.deliver(&[DROPPED]);
                }
            }
            _ if cmd >> 30 == 2 => match cmd as u8 {
                n @ 6..=8 => {
                    let s = match n {
                        6 => &input.name,
                        7 => &input.phys,
                        _ => &input.serial,
                    };
                    if s.is_empty() {
                        return Err(Errno::ENOENT);
                    }
                    return copy(format!("{s}\0").as_bytes());
                }
                9 | 0x1b => return copy(&[0; 8]),
                0x18 => {
                    let mut keys = [0; 96];
                    for &k in input.state.lock().keys.values().flatten() {
                        bit(&mut keys, k);
                    }
                    return copy(&keys);
                }
                0x19 => {
                    let mut leds = [0; 8];
                    leds[0] = input.state.lock().leds;
                    return copy(&leds);
                }
                n @ 0x20..=0x3f => {
                    let kind = u16::from(n - 0x20);
                    return copy(
                        input
                            .caps
                            .get(&kind)
                            .map_or(&[0; 96][..bitmap_len(kind)], Vec::as_slice),
                    );
                }
                n @ 0x40..=0x7f => {
                    let code = n - 0x40;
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
