//! Sleeping transfers own the pipe through recovery. The pipes of a
//! device do not wait for each other, so a keyboard goes on while a disk in
//! the same device is busy. Disable Slot can cancel a transfer while its
//! submitter sleeps.
use super::{delay, Endpoint, Error, Host, Mutex, Result, Ring, Setup, Shared, Transfer};
use ::usb::{
    descriptor::kind,
    request,
    xhci::{self, completion, Trb},
};
use alloc::{sync::Arc, vec, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use spin::Once;

pub(super) struct Pipe {
    pub(super) ring: Ring,
    pub(super) packet: u16,
}
pub(super) struct Peripheral {
    pub(super) host: Arc<Host>,
    pub(super) slot: u8,
    pub(super) output: Shared,
    /// By device context index. Enumeration sets them up.
    pub(super) pipes: [Once<Mutex<Pipe>>; xhci::CONTEXTS],
    pub(super) gone: AtomicBool,
    /// Whether each wait for a transfer ends at once, as the device went away
    /// while it was set up. Its slot stays until that ends too.
    pub(super) is_given_up: AtomicBool,
    // Serialize submission and recovery with Disable Slot. A waiter never
    // holds this lock, so unplug can terminate a transfer that has no reply.
    pub(super) lifecycle: Mutex<()>,
}

impl Peripheral {
    pub(super) fn pipe(&self, dci: u8) -> Result<&Mutex<Pipe>> {
        Ok(self
            .pipes
            .get(usize::from(dci))
            .and_then(Once::get)
            .ok_or("missing USB endpoint")?)
    }
    /// Enumeration adds each pipe once, before anybody uses the device.
    pub(super) fn add_pipe(&self, dci: u8, pipe: Pipe) {
        self.pipes[usize::from(dci)].call_once(|| Mutex::new(pipe));
    }
    pub(super) fn run(&self, dci: u8, td: &[Trb]) -> Result<usize> {
        let mut pipe = self.pipe(dci)?.lock();
        let active = self.lifecycle.lock();
        if self.gone.load(Ordering::Acquire) || self.is_given_up.load(Ordering::Acquire) {
            return Err(Error::Removed);
        }
        let transfer = self.host.submit(
            &mut pipe.ring,
            self.slot,
            dci,
            td,
            super::host::Notify::Wait,
        )?;
        // Whoever gave it up in between did not see the transfer.
        if self.is_given_up.load(Ordering::Acquire) {
            self.host.end_waits(self.slot);
        }
        drop(active);
        let event = self.host.wait(
            &transfer,
            Duration::from_secs(if dci == xhci::EP0 { 2 } else { 30 }),
        );
        // The controller goes on with a transfer that has no event.
        let event = event.filter(|event| event.code() != completion::INVALID);
        match event.map(Trb::code) {
            Some(completion::SUCCESS | completion::SHORT_PACKET) => {
                Ok(transfer.remaining(event.unwrap(), td))
            }
            code => {
                let _active = self.lifecycle.lock();
                if self.gone.load(Ordering::Acquire) {
                    return Err(Error::Removed);
                }
                self.host.recover(
                    self.slot,
                    dci,
                    event.is_none(),
                    pipe.ring.dequeue(),
                    &self.output,
                )?;
                Err(match code {
                    Some(completion::STALL) => Error::Stall,
                    Some(completion::BABBLE) => Error::Invalid("USB babble"),
                    Some(completion::TRANSACTION_ERROR) => Error::Invalid("USB transaction error"),
                    _ => Error::Invalid("USB transfer failed"),
                })
            }
        }
    }
    pub(super) fn reset_toggle(&self, dci: u8) -> Result<()> {
        let pipe = self.pipe(dci)?.lock();
        let _active = self.lifecycle.lock();
        if self.gone.load(Ordering::Acquire) {
            return Err(Error::Removed);
        }
        let layout = self.host.layout;
        let input = Shared::new(layout.offset(xhci::CONTEXTS + 1))?;
        let command = layout.reset_toggle(
            &input,
            &self.output,
            input.address(0),
            self.slot,
            dci,
            pipe.ring.dequeue(),
        );
        self.host.command(command)?;
        Ok(())
    }

    pub(super) fn control(&self, setup: Setup, data: &mut [u8]) -> Result<usize> {
        if setup.length() != data.len() {
            return Err(Error::Invalid("wrong USB control size"));
        }
        let memory = Shared::new(data.len().max(1))?;
        if !setup.input() {
            memory.write(0, data)
        }
        let td = xhci::control(setup, memory.address(0));
        let received = data
            .len()
            .checked_sub(self.run(xhci::EP0, &td)?)
            .ok_or("invalid USB control length")?;
        if setup.input() {
            memory.read(0, &mut data[..received]);
        }
        Ok(received)
    }
    pub(super) fn descriptor(
        &self,
        recipient: u8,
        kind: u8,
        index: u16,
        len: u16,
    ) -> Result<Vec<u8>> {
        self.numbered_descriptor(recipient, kind, 0, index, len)
    }
    pub(super) fn numbered_descriptor(
        &self,
        recipient: u8,
        kind: u8,
        number: u8,
        index: u16,
        len: u16,
    ) -> Result<Vec<u8>> {
        let mut data = vec![0; len as usize];
        // Devices with slow firmware can NAK or stall their first reads.
        for _ in 0..3 {
            if let Ok(received) = self.control(
                Setup::descriptor(recipient, kind, number, index, len),
                &mut data,
            ) {
                // USB 2 hubs have variable-length port bitmaps. Other
                // descriptors here have a known length, including the
                // initial device and configuration header reads.
                if received == usize::from(len)
                    || (kind == kind::HUB && received >= 7 && received >= usize::from(data[0]))
                {
                    data.truncate(received);
                    return Ok(data);
                }
            }
            delay(20);
        }
        Err(Error::Invalid("USB descriptor unavailable"))
    }
    pub(super) fn string(&self, number: u8) -> Option<alloc::string::String> {
        if number == 0 {
            return None;
        }
        let mut data = [0; 255];
        let received = self
            .control(
                Setup::descriptor(request::DEVICE, kind::STRING, number, 0x409, 255),
                &mut data,
            )
            .ok()?;
        ::usb::descriptor::string(&data[..received])
    }
    /// Has the transfers of its setup fail. It takes no lock that is held for
    /// longer than a moment.
    pub(super) fn give_up(&self) {
        self.is_given_up.store(true, Ordering::Release);
        self.host.end_waits(self.slot);
    }
    pub(super) fn disconnect(&self) {
        let _active = self.lifecycle.lock();
        self.gone.store(true, Ordering::Release);

        self.host.disable(self.slot);
    }
    /// Asks for the next report of `ep`.
    pub(super) fn interrupt(self: &Arc<Self>, ep: Endpoint) -> Result<Report> {
        let memory = Shared::new(usize::from(self.pipe(ep.dci())?.lock().packet))?;
        Ok(Report {
            transfer: self.ask(ep, &memory)?,
            memory,
            dev: self.clone(),
            ep,
        })
    }
    fn ask(&self, ep: Endpoint, memory: &Shared) -> Result<Arc<Transfer>> {
        let mut pipe = self.pipe(ep.dci())?.lock();
        let td = xhci::normal(
            [(memory.address(0), u32::from(pipe.packet))].into_iter(),
            pipe.packet.into(),
            pipe.packet,
        )
        .ok_or("invalid interrupt size")?;
        self.host.submit(
            &mut pipe.ring,
            self.slot,
            ep.dci(),
            &td,
            super::host::Notify::Topology,
        )
    }
}

pub(super) struct Report {
    memory: Shared,
    transfer: Arc<Transfer>,
    dev: Arc<Peripheral>,
    ep: Endpoint,
}
impl Report {
    pub(super) fn read(&self) -> Option<Vec<u8>> {
        let event = self.transfer.answer()?;
        let mut data = Vec::new();
        if matches!(event.code(), completion::SUCCESS | completion::SHORT_PACKET) {
            if let Some(received) = self.memory.len().checked_sub(self.transfer.residue(event)) {
                data.resize(received, 0);
                self.memory.read(0, &mut data);
            }
        } else {
            self.recover(false);
            if event.code() == completion::STALL {
                // The device goes on stalling until it is told to stop.
                let _ = self
                    .dev
                    .control(Setup::clear_halt(self.ep.address), &mut []);
            }
        }
        Some(data)
    }
    /// Asks for the next report once this one is there, into the same memory.
    pub(super) fn ask_again(&mut self) -> Result<()> {
        self.transfer = self.dev.ask(self.ep, &self.memory)?;
        Ok(())
    }
    /// Has the endpoint rest after the transfer, which failed or, with
    /// `is_waiting`, goes on.
    fn recover(&self, is_waiting: bool) {
        let (dev, dci) = (&self.dev, self.ep.dci());
        if let Ok(pipe) = dev.pipe(dci) {
            let dequeue = pipe.lock().ring.dequeue();
            let _ = dev
                .host
                .recover(dev.slot, dci, is_waiting, dequeue, &dev.output);
        }
    }
}
impl Drop for Report {
    /// The controller has the address of the memory until the report is
    /// there. It forgets it, or is stopped if it does not do as told. Once
    /// the device is gone there is no endpoint to stop, and the controller
    /// would be stopped for that. So [`Peripheral::disconnect`] has
    /// [`Host::cancel`] give each transfer of the slot an answer first.
    fn drop(&mut self) {
        if self.transfer.answer().is_none() {
            self.recover(true);
        }
    }
}
