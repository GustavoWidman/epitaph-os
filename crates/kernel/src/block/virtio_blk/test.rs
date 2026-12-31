//! The driver with a device that a test plays, which answers when the test
//! says so.

use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use core::time::Duration;

use spin::Once;

use super::{Blk, HwQueue, QUEUE_SIZE, S_OK};
use crate::{
    block::{
        watchdog::{self, Watched},
        Backend, Batch, Segment,
    },
    device::poll,
    dma::{self, Shared},
    log,
    mm::PAGE_SIZE,
    mmio::Registers,
    pci::Function,
    sync::IrqSpinLock,
    test::{storage::ram_device_with, Test, TestResult},
    virtio_pci::{self, Transport, QUEUE_DESC, QUEUE_DEVICE, QUEUE_DRIVER},
};

pub(crate) const TESTS: &[Test] = &[(
    "a_request_out_for_long_is_told_of",
    a_request_out_for_long_is_told_of,
)];

fn check(holds: bool, otherwise: &'static str) -> TestResult {
    holds.then_some(()).ok_or(otherwise)
}

/// A device with one queue, which is not among the disks of the machine.
struct Simulated {
    registers: &'static Shared,
    blk: Arc<Blk>,
    /// How many requests it has answered.
    answered: u16,
}

impl Simulated {
    fn new() -> Result<Simulated, &'static str> {
        let page = || Shared::new(PAGE_SIZE).map(|memory| &*Box::leak(Box::new(memory)));
        let registers = page()?;
        registers.store(virtio_pci::QUEUE_SIZE, QUEUE_SIZE);
        let function = Function::simulated(page()?);
        let transport = Transport::simulated(Registers::simulated(registers), function);
        let queue = transport.setup_queue(0, QUEUE_SIZE, 0, true)?;
        let queue = HwQueue {
            queue,
            inflight: (0..QUEUE_SIZE).map(|_| None).collect(),
            waiting: Default::default(),
        };
        let blk = Arc::new(Blk {
            transport,
            indirect: false,
            queues: Once::new(),
        });
        blk.queues
            .call_once(|| [IrqSpinLock::new(queue)].into_iter().collect());
        Ok(Simulated {
            registers,
            blk,
            answered: 0,
        })
    }

    /// Answers the next request, without an interrupt.
    fn answer(&mut self) {
        const NEXT: u16 = virtio::DESC_F_NEXT;
        let [table, available, used] =
            [QUEUE_DESC, QUEUE_DRIVER, QUEUE_DEVICE].map(|at| self.registers.load::<u64>(at));
        let slot = u64::from(self.answered % QUEUE_SIZE);
        let head: u16 = dma::device_load(available + 4 + 2 * slot);
        let descriptor = |index: u16| table + 16 * u64::from(index);
        let mut last = head;
        while dma::device_load::<u16>(descriptor(last) + 12) & NEXT != 0 {
            last = dma::device_load(descriptor(last) + 14);
        }
        let status: u64 = dma::device_load(descriptor(last));
        dma::device_store(status, S_OK);
        dma::device_store(used + 4 + 8 * slot, u32::from(head));
        self.answered = self.answered.wrapping_add(1);
        dma::device_store(used + 2, self.answered);
    }

    /// Waits until the request that was sent last is out for long, and returns
    /// what the log says of it and whether one is still out.
    fn look(&self) -> Result<(String, bool), &'static str> {
        let is_slow = || {
            let queues = self.blk.queues.get().into_iter().flatten();
            let mut queues = queues.map(|queue| queue.lock().has(&watchdog::is_slow));
            queues.any(|has| has)
        };
        check(
            poll(Duration::from_secs(5), is_slow),
            "a request does not age",
        )?;
        let mut cursor = log::end();
        let is_busy = self.blk.check(&|_| false);
        let mut text = [0; 256];
        let mut said = Vec::new();
        while let Some(len) = log::next(&mut cursor, &mut text) {
            let line = String::from_utf8_lossy(&text[..len.min(text.len())]).into_owned();
            if line.starts_with("Epitaph virtio-blk ") {
                said.push(line);
            }
        }
        Ok((said.concat(), is_busy))
    }
}

/// The log tells of a request that the device leaves without an answer, and of
/// an answer without an interrupt, which ends the request.
fn a_request_out_for_long_is_told_of() -> TestResult {
    let mut host = Simulated::new()?;
    let (device, _) = ram_device_with(Vec::new(), PAGE_SIZE as u64, |disk| {
        disk.driver = Backend::Hardware(host.blk.clone());
    });
    let page = Shared::new(PAGE_SIZE)?;
    let read = || {
        let segment = Segment {
            phys: page.address(0),
            len: PAGE_SIZE as u32,
        };
        let mut batch = Batch::new(&device);
        batch.read(0, segment).map_err(|_| "a read was refused")?;
        Ok::<_, &'static str>(batch.submit())
    };

    let first = read()?;
    let (said, is_busy) = host.look()?;
    // The device asked to be told of the first request, and saw none.
    let at = "queue 0 (available 1, event 0, used 0, taken 0): a command has been out for over ";
    check(
        said.contains(at) && said.ends_with("and the device has not answered it"),
        "the log does not tell of a request without an answer",
    )?;
    check(is_busy, "nobody looks after the request any more")?;
    host.answer();
    host.blk.interrupt(0);
    check(first.wait().is_ok(), "a request with an answer fails")?;

    let second = read()?;
    host.answer();
    let (said, is_busy) = host.look()?;
    let at = "queue 0 (available 2, event 0, used 2, taken 1): ";
    check(
        said.contains(at) && said.ends_with("a command ended without an interrupt"),
        "the log does not tell of an answer without an interrupt",
    )?;
    check(!is_busy, "a request with an answer is still out")?;
    check(second.wait().is_ok(), "nobody took the answer")
}
