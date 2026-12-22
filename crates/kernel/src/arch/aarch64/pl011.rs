//! ARM's PL011, and the part of it that every server of theirs has.

use crate::{arch::contract::serial::Input, mmio::Registers};

const DR: usize = 0x000;
const FR: usize = 0x018;
const LCR_H: usize = 0x02c;
const IFLS: usize = 0x034;
const IMSC: usize = 0x038;
const RIS: usize = 0x03c;
const ICR: usize = 0x044;
/// How many bytes the registers take.
pub(super) const REGISTERS: usize = 0x1000;
/// Set beside the byte of zeros a break comes with.
const DR_BREAK: u32 = 1 << 10;
const FR_BUSY: u32 = 1 << 3;
const FR_RX_EMPTY: u32 = 1 << 4;
const FR_TX_FULL: u32 = 1 << 5;
const FR_TX_EMPTY: u32 = 1 << 7;
const LCR_H_FIFO_ENABLE: u32 = 1 << 4;
/// At what level of the transmit FIFO its interrupt comes. 0 is an eighth.
const IFLS_TX: u32 = 0b111;
/// Receive, and receive timeout for bytes left below the FIFO level.
const INT_RX: u32 = (1 << 4) | (1 << 6);
const INT_TX: u32 = 1 << 5;
/// What the transmit FIFO of every revision holds. Some hold twice as much.
const FIFO: usize = 16;
/// What that of a server holds, which is always on.
const SERVER_FIFO: usize = 32;

pub(super) struct Pl011 {
    registers: Registers,
    /// How many bytes the transmitter takes at once: one without its FIFO.
    fifo: usize,
    /// It has the registers that a server's may lack.
    is_whole: bool,
}

impl Pl011 {
    pub(super) fn new(registers: Registers, is_whole: bool) -> Self {
        let fifo = match is_whole {
            false => SERVER_FIFO,
            true if registers.read::<u32>(LCR_H) & LCR_H_FIFO_ENABLE != 0 => FIFO,
            true => 1,
        };
        Self {
            registers,
            fifo,
            is_whole,
        }
    }

    fn register(&self, offset: usize) -> u32 {
        self.registers.read(offset)
    }

    pub(super) fn enable_receive_interrupt(&self) {
        self.registers.write(ICR, 0x7ffu32);
        // The interrupt comes as the FIFO empties past its level, which 16
        // bytes in an empty one are always above.
        if self.is_whole {
            self.registers.write(IFLS, self.register(IFLS) & !IFLS_TX);
        }
        self.stop_sending();
    }

    pub(super) fn room(&self) -> usize {
        let flags = self.register(FR);
        match (flags & FR_TX_EMPTY != 0, flags & FR_TX_FULL != 0) {
            (true, _) => self.fifo(),
            (false, true) => 0,
            (false, false) => 1,
        }
    }

    pub(super) fn put(&self, byte: u8) {
        self.registers.write(DR, u32::from(byte));
    }

    pub(super) fn fifo(&self) -> usize {
        self.fifo
    }

    pub(super) fn is_idle(&self) -> bool {
        self.register(FR) & (FR_BUSY | FR_TX_EMPTY) == FR_TX_EMPTY
    }

    /// The interrupt stays raised from when the FIFO last emptied past its
    /// level until it is filled above it. After a start, and after fewer
    /// bytes than that, it is not raised however empty the FIFO is.
    pub(super) fn start_sending(&self) -> bool {
        self.registers.write(IMSC, INT_RX | INT_TX);
        self.register(RIS) & INT_TX != 0
    }

    pub(super) fn stop_sending(&self) {
        self.registers.write(IMSC, INT_RX);
    }

    pub(super) fn served(&self, more: bool) {
        if !more {
            self.stop_sending();
        }
    }

    pub(super) fn receive(&self) -> Option<Input> {
        if self.register(FR) & FR_RX_EMPTY != 0 {
            return None;
        }
        let received = self.register(DR);
        Some(match received & DR_BREAK {
            0 => Input::Byte(received as u8),
            _ => Input::Break,
        })
    }
}
