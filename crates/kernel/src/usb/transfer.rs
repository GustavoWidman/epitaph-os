//! A pipe serializes transfers with recovery. Disable Slot can still
//! cancel a transfer while its submitter sleeps.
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

pub(super) struct Pipe {
    pub(super) ring: Ring,
    pub(super) dci: u8,
    pub(super) packet: u16,
}
pub(super) struct Peripheral {
    pub(super) host: Arc<Host>,
    pub(super) slot: u8,
    pub(super) output: Shared,
    pub(super) pipes: Mutex<Vec<Pipe>>,
    pub(super) gone: AtomicBool,
    // Serialize submission and recovery with Disable Slot. A waiter never
    // holds this lock, so unplug can terminate a transfer that has no reply.
    pub(super) lifecycle: Mutex<()>,
}

impl Peripheral {
    pub(super) fn run(&self, dci: u8, td: &[Trb]) -> Result<usize> {
        let mut pipes = self.pipes.lock();
        let active = self.lifecycle.lock();
        if self.gone.load(Ordering::Acquire) {
            return Err(Error::Removed);
        }
        let pipe = pipes
            .iter_mut()
            .find(|pipe| pipe.dci == dci)
            .ok_or("missing USB endpoint")?;
        let transfer = self
            .host
            .submit(&mut pipe.ring, self.slot, dci, td, false)?;
        drop(active);
        let event = self.host.wait(
            &transfer,
            Duration::from_secs(if dci == xhci::EP0 { 2 } else { 30 }),
        );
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
        let pipes = self.pipes.lock();
        let _active = self.lifecycle.lock();
        if self.gone.load(Ordering::Acquire) {
            return Err(Error::Removed);
        }
        let pipe = pipes
            .iter()
            .find(|pipe| pipe.dci == dci)
            .ok_or("missing USB endpoint")?;
        let layout = self.host.layout;
        let input = Shared::new(layout.offset(33))?;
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
        let mut data = vec![0; len as usize];
        // Devices with slow firmware can NAK or stall their first reads.
        for _ in 0..3 {
            if let Ok(received) =
                self.control(Setup::descriptor(recipient, kind, 0, index, len), &mut data)
            {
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
    pub(super) fn disconnect(&self) {
        let _active = self.lifecycle.lock();
        self.gone.store(true, Ordering::Release);

        self.host.disable(self.slot);
    }
    pub(super) fn interrupt(&self, ep: Endpoint) -> Result<Report> {
        let mut pipes = self.pipes.lock();
        let pipe = pipes
            .iter_mut()
            .find(|pipe| pipe.dci == ep.dci())
            .ok_or("missing interrupt endpoint")?;
        let memory = Shared::new(usize::from(pipe.packet))?;
        let td = xhci::normal(
            [(memory.address(0), u32::from(pipe.packet))].into_iter(),
            pipe.packet.into(),
            pipe.packet,
        )
        .ok_or("invalid interrupt size")?;
        let transfer = self
            .host
            .submit(&mut pipe.ring, self.slot, pipe.dci, &td, true)?;
        Ok(Report {
            memory,
            transfer,
            ep,
        })
    }
}

pub(super) struct Report {
    memory: Shared,
    transfer: Arc<Transfer>,
    pub(super) ep: Endpoint,
}
impl Report {
    pub(super) fn read(&self, dev: &Peripheral) -> Option<Vec<u8>> {
        let event = self.transfer.answer()?;
        let mut data = Vec::new();
        if matches!(event.code(), completion::SUCCESS | completion::SHORT_PACKET) {
            if let Some(received) = self.memory.len().checked_sub(self.transfer.residue(event)) {
                data.resize(received, 0);
                self.memory.read(0, &mut data);
            }
        } else if let Some(pipe) = dev
            .pipes
            .lock()
            .iter()
            .find(|pipe| pipe.dci == self.ep.dci())
        {
            let _ = dev
                .host
                .recover(dev.slot, pipe.dci, false, pipe.ring.dequeue(), &dev.output);
        }
        Some(data)
    }
}
