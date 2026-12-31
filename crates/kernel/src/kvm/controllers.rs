//! The interrupt controllers of a machine's CPUs, and what leads there: the
//! numbers that its owner gives to interrupts, and eventfds. The controller
//! that devices are wired to is the owner's.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
};

use ::kvm::{
    apic::{Kind, Message},
    routes::{self, Route, Routes},
};
use abi::{kvm::*, Pod};
use spin::Once;
use vfs::{Errno, FileOps, OpenFile, PollEvents, PollHead, Result, WatchPlace, Watcher};

use super::{local::Local, machine::MOST_CPUS};
use crate::{
    eventfd::EventFd,
    mm::asked,
    process,
    sync::{IrqSpinLock, Mutex},
    uaccess,
};

pub struct Controllers {
    /// How many pins the owner's controller has, whose numbers come first.
    pins: u32,
    /// In the order in which they came.
    cpus: [Once<Arc<Local>>; MOST_CPUS],
    /// Which CPU is asked first the next time that any will do.
    turn: AtomicUsize,
    routes: IrqSpinLock<Routes>,
    wires: Mutex<Vec<Arc<Wire>>>,
}

impl Controllers {
    pub fn new(pins: u64) -> Result<Arc<Controllers>> {
        if pins > routes::MOST as u64 {
            return Err(Errno::EINVAL);
        }
        Ok(Arc::new(Controllers {
            pins: pins as u32,
            cpus: [const { Once::new() }; MOST_CPUS],
            turn: AtomicUsize::new(0),
            routes: IrqSpinLock::new(Routes::default()),
            wires: Mutex::new(Vec::new()),
        }))
    }

    /// The CPU that comes after `count` others.
    pub fn add(&self, count: usize, local: &Arc<Local>) {
        self.cpus[count].call_once(|| local.clone());
    }

    fn cpus(&self) -> impl Iterator<Item = &Arc<Local>> {
        self.cpus.iter().map_while(Once::get)
    }

    /// Brings `message` to whom it names. `sender` is the CPU that sends it, if
    /// one does. Returns whether it was new to any.
    pub fn send(&self, message: &Message, sender: Option<&Arc<Local>>) -> bool {
        let is_sender = |local: &Arc<Local>| sender.is_some_and(|from| Arc::ptr_eq(from, local));
        if message.kind == Kind::Lowest {
            let count = self.cpus().count().max(1);
            let first = self.turn.fetch_add(1, Ordering::Relaxed) % count;
            let turns = self.cpus().skip(first).chain(self.cpus().take(first));
            let ranks = turns.filter_map(|local| {
                let apic = &local.lock().apic;
                let takes_it = apic.takes_lowest() && apic.is_named(message.to, is_sender(local));
                takes_it.then(|| (local, apic.rank()))
            });
            let lowest = ranks.min_by_key(|(_, rank)| *rank);
            return lowest.is_some_and(|(local, _)| local.give(message));
        }
        self.cpus().fold(false, |is_new, local| {
            let is_named = local.lock().apic.is_named(message.to, is_sender(local));
            is_named && local.give(message) || is_new
        })
    }

    /// The interrupt with `number` comes. Returns whether it was new to any
    /// CPU.
    pub fn raise(&self, number: u32) -> bool {
        let message = self.routes.lock().at(number);
        message.is_some_and(|message| self.send(&message, None))
    }

    /// Whether the owner has to hear that a CPU is through with `vector`.
    pub fn wants_end(&self, vector: u8) -> bool {
        self.routes.lock().wants_end(self.pins, vector)
    }

    /// Takes the `struct kvm_irq_routing` at `at` in place of all routes.
    pub fn set_routes(&self, at: u64) -> Result<()> {
        let [count, flags]: [u32; 2] = [uaccess::read(at)?, uaccess::read(at + 4)?];
        if count as usize > routes::MOST || flags != 0 {
            return Err(Errno::EINVAL);
        }
        let mut entries = asked::filled(RoutingEntry::zeroed(), count as usize)?;
        uaccess::read_all(at + 8, &mut entries)?;
        let is_known = |entry: &RoutingEntry| {
            entry.kind == KVM_IRQ_ROUTING_MSI
                && entry.flags == 0
                && (entry.gsi as usize) < routes::MOST
        };
        if !entries.iter().all(is_known) {
            return Err(Errno::EINVAL);
        }
        let routes = entries.iter().map(|entry| Route {
            number: entry.gsi,
            address: u64::from(entry.address_hi) << 32 | u64::from(entry.address_lo),
            data: entry.data,
        });
        let routes = Routes::new(asked::list(entries.len(), routes)?).map_err(|_| Errno::EINVAL)?;
        let old = core::mem::replace(&mut *self.routes.lock(), routes);
        // With no lock held, as there may be many.
        drop(old);
        Ok(())
    }

    /// Ties an eventfd to a number, or unties it.
    pub fn wire(self: &Arc<Self>, given: &Irqfd) -> Result<()> {
        if given.flags & !KVM_IRQFD_FLAG_DEASSIGN != 0 || given.gsi as usize >= routes::MOST {
            return Err(Errno::EINVAL);
        }
        let file = process::file(given.fd as i32)?;
        let event = file.ops_as::<EventFd>().ok_or(Errno::EINVAL)?;
        let is_it = |wire: &Arc<Wire>| Arc::ptr_eq(&wire.event, &event);
        if given.flags & KVM_IRQFD_FLAG_DEASSIGN != 0 {
            let wire = self.take_wire(|wire| is_it(wire) && wire.number == given.gsi);
            if let Some(wire) = wire {
                wire.cut();
            }
            return Ok(());
        }
        let mut wires = self.wires.lock();
        if wires.iter().any(is_it) {
            return Err(Errno::EBUSY);
        }
        asked::grow(&mut wires, 1)?;
        let wire = Arc::new(Wire {
            controllers: self.clone(),
            number: given.gsi,
            file: Arc::downgrade(&file),
            event,
            place: WatchPlace::new(),
        });
        file.on_release(wire.clone());
        let head = wire.head();
        head.watch(wire.place(), wire.clone(), PollEvents::IN);
        wires.push(wire.clone());
        // It may have come before.
        wire.carry();
        Ok(())
    }

    /// Takes the wire out that `is_it` names. There is one at most.
    fn take_wire(&self, is_it: impl Fn(&Arc<Wire>) -> bool) -> Option<Arc<Wire>> {
        let mut wires = self.wires.lock();
        let at = wires.iter().position(is_it)?;
        Some(wires.swap_remove(at))
    }

    /// The machine goes. The wires keep this, so they have to go first.
    pub fn stop(&self) {
        let wires = core::mem::take(&mut *self.wires.lock());
        wires.iter().for_each(|wire| wire.cut());
    }
}

/// An eventfd that brings an interrupt, until the machine or the last
/// descriptor of the eventfd goes. It keeps both the controllers and the
/// eventfd, which has it among its watchers, and [`Wire::cut`] ends that.
struct Wire {
    controllers: Arc<Controllers>,
    number: u32,
    /// What programs have of the eventfd.
    file: Weak<OpenFile>,
    event: Arc<EventFd>,
    /// Among the watchers of the eventfd.
    place: WatchPlace,
}

impl Wire {
    fn place(&self) -> Pin<&WatchPlace> {
        // SAFETY: each is made in an `Arc`, which none leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }

    fn head(&self) -> Arc<dyn PollHead> {
        self.event.poll_head().expect("an eventfd has one")
    }

    fn carry(&self) {
        if self.event.take().is_some() {
            self.controllers.raise(self.number);
        }
    }

    /// Nothing calls it from here on.
    fn cut(self: &Arc<Self>) {
        self.head().unwatch(self.place());
        if let Some(file) = self.file.upgrade() {
            let hook: Arc<dyn Watcher> = self.clone();
            file.forget_release(&hook);
        }
    }
}

impl Watcher for Wire {
    fn wake(self: Arc<Self>, _: PollEvents) {
        self.carry();
    }

    fn released(self: Arc<Self>) {
        let is_it = |wire: &Arc<Wire>| Arc::ptr_eq(wire, &self);
        drop(self.controllers.take_wire(is_it));
        self.head().unwatch(self.place());
    }
}
