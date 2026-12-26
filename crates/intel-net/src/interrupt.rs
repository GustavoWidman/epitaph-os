use crate::{registers::*, Io, Layout, Model};

/// With spare vectors TX interrupts can stay masked until the ring fills.
/// Otherwise receive and transmit share a vector and poll together.
#[derive(Clone, Copy)]
pub struct Interrupts {
    pub pairs: usize,
    pub separate: bool,
    pub msix: bool,
    advanced: bool,
    layout: Layout,
}

/// Minimum gap between receive interrupts in units of 256 ns. An idle
/// vector can fire immediately. Hold the bulk setting through shorter
/// tail batches to avoid rewriting EITR on every poll.
pub fn interval(previous: u32, frames: usize, bytes: usize) -> u32 {
    if frames <= 2 || bytes < 2048 {
        INTERVAL
    } else if bytes >= 12 * 1024 || previous == BULK_INTERVAL {
        BULK_INTERVAL
    } else {
        STREAM_INTERVAL
    }
}

impl Interrupts {
    /// Update only the receiving vector and leave a running counter intact.
    pub fn moderate(self, io: &impl Io, index: usize, ticks: u32) {
        if !self.msix {
            io.write(ITR, ticks);
        } else if self.advanced {
            io.write(EITR + index * 4, ticks | PRESERVE_COUNTER);
        } else {
            io.write(EITR_74 + index * 4, ticks);
        }
    }

    pub fn new(model: &Model, cpus: usize, entries: usize) -> Self {
        let msix = entries > 1;
        let pairs = cpus.min(model.queues).min(entries.saturating_sub(1)).max(1);
        Self {
            pairs,
            separate: entries > 2 * pairs,
            msix,
            advanced: model.advanced(),
            layout: model.layout,
        }
    }

    pub fn other(self) -> usize {
        if self.separate {
            2 * self.pairs
        } else {
            self.pairs
        }
    }

    fn tx_vector(self, index: usize) -> usize {
        if self.separate {
            self.pairs + index
        } else {
            index
        }
    }

    fn mask(self, io: &impl Io, bits: u32, on: bool) {
        let (set, clear) = if self.msix && self.advanced {
            (EIMS, EIMC)
        } else {
            (IMS, IMC)
        };
        io.write(if on { set } else { clear }, bits);
    }

    pub fn receive(self, io: &impl Io, index: usize, on: bool) {
        let mask = if !self.msix {
            RX_TIMER
        } else if self.advanced {
            1 << index
        } else {
            (RXQ | if self.separate { 0 } else { TXQ }) << index
        };
        self.mask(io, mask, on);
    }

    pub fn transmit(self, io: &impl Io, index: usize, on: bool) {
        if !self.msix {
            self.mask(io, TX_WRITEBACK, on);
        } else if self.separate {
            self.mask(
                io,
                if self.advanced {
                    1 << self.tx_vector(index)
                } else {
                    TXQ << index
                },
                on,
            );
        }
    }

    pub fn link_changed(self, io: &impl Io) -> bool {
        let cause = io.read(ICR);
        if self.msix && !self.advanced {
            // Reading ICR on the 82574 can also acknowledge queue causes
            // that arrived while their vectors were masked for polling.
            let pending = cause & self.queue_causes();
            if pending != 0 {
                io.write(ICS, pending);
            }
            io.write(IMS, LSC | OTHER);
        }
        cause & LSC != 0
    }

    fn queue_causes(self) -> u32 {
        (RXQ | TXQ) * ((1 << self.pairs) - 1)
    }

    pub fn enable(self, io: &impl Io) {
        if !self.msix {
            io.write(ITR, INTERVAL);
            io.write(IMS, LSC | RX_TIMER);
            return;
        }
        let other = self.other();
        let throttle = if self.advanced { EITR } else { EITR_74 };
        for i in 0..=other {
            io.write(throttle + 4 * i, INTERVAL);
        }
        if !self.advanced {
            // The 82574 reports a receive queue without room here too, over and
            // over while a program keeps the CPU from the poll that makes room.
            // The first change of the link after a quiet time still comes at once.
            io.write(EITR_74 + 4 * other, LONGEST_INTERVAL);
        }
        if self.advanced {
            io.write(GPIE, MSIX_MODE);
            for q in 0..self.pairs {
                let (row, shift) = if self.layout == Layout::DualPort {
                    (q, 0)
                } else {
                    (q / 2, q % 2 * 16)
                };
                let pair = (VECTOR | q as u32) | ((VECTOR | self.tx_vector(q) as u32) << 8);
                io.change(IVAR + row * 4, u32::from(u16::MAX) << shift, pair << shift);
            }
            io.write(IVAR_MISC, (VECTOR | other as u32) << 8);
            io.write(EIAC, (1 << (other + 1)) - 1);
            io.write(EIAM, (1 << self.pairs) - 1);
            io.write(EIMS, 1 << other);
            io.write(IMS, LSC);
        } else {
            let mut table = EVERY_WRITEBACK | ((VECTOR_74 | other as u32) << 16);
            for q in 0..self.pairs {
                table |= (VECTOR_74 | q as u32) << (4 * q);
                table |= (VECTOR_74 | self.tx_vector(q) as u32) << (8 + 4 * q);
            }
            io.change(CTRL_EXT, AUTO_MASK, PBA_CLEAR | EXT_AUTO_MASK);
            io.write(IVAR_74, table);
            io.write(EIAC_74, self.queue_causes());
            io.write(IMS, OTHER | LSC);
        }
        for q in 0..self.pairs {
            self.receive(io, q, true);
        }
    }
}
