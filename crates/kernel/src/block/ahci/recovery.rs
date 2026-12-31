//! The interrupt only freezes a failed queue. The recovery thread can
//! sleep during link initialization without holding any interrupt lock.
use super::{
    complete, log, poll,
    port::{reset_ports, Port},
    register::{EVENTS, IE, LINK, TFES},
    reset,
    watchdog::{self, Watched},
    Controller, Drive, State, ENABLE, GHC, IRQ,
};
use alloc::vec::Vec;
use ata::fis::{Command, ErrorLog, Status};
use ata::Blame;
use core::time::Duration;

const NCQ_ERROR_LOG: u8 = 0x10;

impl Controller {
    pub(super) fn recover(&self) {
        loop {
            self.work.wait_until(|| {
                self.ports
                    .iter()
                    .any(|port| matches!(port.queue.lock().state, State::Fault(_)))
                    .then_some(())
            });
            let _admin = self.admin.lock();
            for port in &self.ports {
                let state = port.queue.lock().state;
                if let State::Fault(flags) = state {
                    self.repair(port, flags);
                }
            }
        }
    }

    fn repair(&self, port: &Port, flags: u32) {
        let (active, queued) = {
            let mut queue = port.queue.lock();
            queue.state = State::Frozen;
            (queue.active.mask(), queue.active.queued())
        };
        if !port.stop() {
            return self.reset_all();
        }
        // READ LOG EXT and COMRESET both replace the task file.
        let task = port.status();
        let disk = port.disk.get().is_some_and(|disk| !disk.packet);
        let blame = |failed, status: Status| Blame {
            failed,
            garbled: disk && status.garbled(),
        };
        let mut blamed = Blame::default();
        if flags & TFES != 0 && flags & LINK == 0 {
            if queued {
                // READ LOG EXT page 10h must precede COMRESET, which
                // discards the record of the failing command.
                port.start();
                let error = port
                    .admin(Command::log(NCQ_ERROR_LOG), None, 512)
                    .ok()
                    .and_then(|(page, _)| ErrorLog::parse(&page, active));
                if let Some(error) = error {
                    log!(
                        Error,
                        "Epitaph ahci port {} tag {} LBA {}: {}",
                        port.number,
                        error.tag,
                        error.lba,
                        error.status.reason()
                    );
                    blamed = blame(1 << error.tag, error.status);
                } else if active.count_ones() == 1 {
                    blamed = blame(active, task);
                }
            } else {
                blamed = blame(active, task);
            }
        }
        let isolate = queued && blamed.failed == 0 && flags & TFES != 0;
        if self.revalidate(port, blamed, isolate).is_err() {
            self.reset_all();
        }
    }

    /// A second timeout, or a command engine that would not stop, calls
    /// for a host reset. Freeze every producer before touching GHC.
    fn reset_all(&self) {
        for port in &self.ports {
            let mut queue = port.queue.lock();
            if queue.state != State::Dead {
                queue.state = State::Frozen;
            }
            port.write(IE, 0);
        }
        if !reset(&self.regs) {
            self.function.disable_bus_master();
            for port in &self.ports {
                port.finish(State::Dead, Blame::default(), false);
            }
            return;
        }
        self.regs.write(IRQ, u32::MAX);
        self.regs.write(GHC, ENABLE);
        for port in &self.ports {
            if port.disk.get().is_none() || port.queue.lock().state == State::Dead {
                continue;
            }
            if self.revalidate(port, Blame::default(), false).is_err() {
                self.function.disable_bus_master();
                for port in &self.ports {
                    port.finish(State::Dead, Blame::default(), false);
                }
                return;
            }
        }
    }

    fn revalidate(&self, port: &Port, blamed: Blame, isolate: bool) -> Result<(), ()> {
        let state = match reset_ports(core::slice::from_ref(port), 1 << port.number)
            .pop()
            .unwrap()
        {
            Ok(found) if port.disk.get().is_some_and(|disk| disk.same_device(&found)) => {
                State::Live
            }
            Ok(_) => {
                log!(
                    Error,
                    "Epitaph ahci port {}: disk identity changed",
                    port.number
                );
                State::Offline
            }
            Err(why) => {
                log!(Error, "Epitaph ahci port {}: {why}", port.number);
                State::Offline
            }
        };
        if state == State::Offline && !port.stop() {
            return Err(());
        }
        port.finish(state, blamed, isolate);
        Ok(())
    }
}

impl Port {
    /// Only after the engine has stopped or PCI bus mastering is off
    /// may the caller reuse memory belonging to failed transfers.
    fn finish(&self, state: State, blamed: Blame, isolate: bool) {
        let mut finished = Vec::new();
        let mut queue = self.queue.lock();
        queue.state = state;
        queue.active = ata::Active::default();
        queue.lost = 0;
        for i in (0..queue.slots.len()).rev() {
            let Some(mut io) = queue.slots[i].take() else {
                continue;
            };
            let retries = blamed.retry(i, io.retries);
            if let Some(retries) = retries.filter(|_| state == State::Live) {
                io.retries = retries;
                io.single |= isolate;
                queue.waiting.push_front(io);
            } else {
                finished.push((io, false));
            }
        }
        if state != State::Live {
            finished.extend(queue.waiting.drain(..).map(|io| (io, false)));
        }
        if state != State::Dead {
            self.clear_events();
            self.write(IE, if state == State::Live { EVENTS } else { LINK });
        }
        self.issue(&mut queue, &mut finished);
        drop(queue);
        complete(finished);
    }
}

impl Watched for Controller {
    fn check(&self, expired: &dyn Fn(u32) -> bool) -> bool {
        let mut busy = false;
        for port in &self.ports {
            if port.queue.lock().active.mask() == 0 {
                continue;
            }
            self.reap(port);
            let is_slow = {
                let queue = port.queue.lock();
                let mut sent = queue.slots.iter().flatten();
                sent.any(|io| watchdog::is_slow(io.stamp))
            };
            if is_slow {
                watchdog::tell_of_slow(&format_args!("ahci port {}", port.number));
            }
            let _admin = self.admin.lock();
            let mut queue = port.queue.lock();
            if queue.state == State::Live {
                let late = queue
                    .slots
                    .iter()
                    .flatten()
                    .filter(|io| expired(io.stamp))
                    .map(|io| io.retries)
                    .max();
                if let Some(retries) = late {
                    queue.state = State::Frozen;
                    drop(queue);
                    if retries > 0 || self.revalidate(port, Blame::default(), false).is_err() {
                        self.reset_all();
                    }
                    queue = port.queue.lock();
                }
            }
            busy |= queue.active.mask() != 0;
        }
        busy
    }
}

impl Drive {
    /// Wait behind commands already on the wire, keeping subsequent
    /// block I/O in the software queue until this command ends.
    pub(super) fn exclusive<T>(
        &self,
        run: impl FnOnce(&Port) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        let _admin = self.hba.admin.lock();
        let port = self.port();
        {
            let mut queue = port.queue.lock();
            if queue.state != State::Live {
                return Err("port offline");
            }
            queue.state = State::Draining;
        }
        poll(Duration::from_secs(5), || {
            let queue = port.queue.lock();
            queue.active.mask() == 0 || queue.state != State::Draining
        });
        {
            let mut queue = port.queue.lock();
            if queue.state != State::Draining {
                return Err("port error");
            }
            if queue.active.mask() != 0 {
                queue.state = State::Live;
                return Err("port busy");
            }
            queue.state = State::Frozen;
            port.write(IE, 0);
        }
        let result = run(port);
        if result.is_err() && !port.is_ready() {
            if self.hba.revalidate(port, Blame::default(), false).is_err() {
                self.hba.reset_all();
            }
        } else {
            port.finish(State::Live, Blame::default(), false);
        }
        result
    }
}
