//! The hardware breakpoints and watchpoints of `aarch64`, and what a
//! debugger may make of the processor state.

use abi::{
    aarch64::{UserDebugRegister, UserHwdebugState},
    Errno, Pod,
};

/// How many registers of each kind the architecture has at most.
pub const MAX_REGISTERS: usize = 16;

/// The PSTATE bits a debugger may set: NZCV, DIT, SSBS and BTYPE.
const PSTATE_USER: u64 = 0xf000_0000 | 1 << 24 | 1 << 12 | 0b11 << 10;
/// The mode and the interrupt masks, which are zero for user code.
const PSTATE_KERNEL: u64 = 0x1f | 0b1111 << 6;

/// What a debugger that sets PSTATE to `new` gets, or `EINVAL` if that is no
/// state of user code.
pub fn checked_pstate(new: u64) -> Result<u64, Errno> {
    if new & PSTATE_KERNEL != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(new & PSTATE_USER)
}

/// What a register looks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An instruction about to run.
    Break,
    /// A load or a store.
    Watch,
}

const ENABLED: u32 = 1;
/// A match in user mode alone.
const USER: u32 = 0b10 << 1;

/// The breakpoints or the watchpoints of a thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DebugRegisters {
    kind: Kind,
    /// The value and the control register of each.
    registers: [(u64, u32); MAX_REGISTERS],
}

impl DebugRegisters {
    pub const fn new(kind: Kind) -> DebugRegisters {
        DebugRegisters {
            kind,
            registers: [(0, 0); MAX_REGISTERS],
        }
    }

    /// Whether the processor has to look for anything.
    pub fn is_armed(&self) -> bool {
        self.registers.iter().any(|(_, ctrl)| ctrl & ENABLED != 0)
    }

    /// What goes in the value and the control register of each.
    pub fn registers(&self) -> &[(u64, u32); MAX_REGISTERS] {
        &self.registers
    }

    /// The register set, for a processor with `count` registers of the kind
    /// and version `version` of the debug architecture.
    pub fn encode(&self, count: usize, version: u8) -> UserHwdebugState {
        let mut state = UserHwdebugState::zeroed();
        state.dbg_info = count as u32 | u32::from(version) << 8;
        for (out, &(addr, ctrl)) in state.dbg_regs.iter_mut().zip(&self.registers) {
            *out = UserDebugRegister { addr, ctrl, pad: 0 };
        }
        state
    }

    /// Takes the registers in `bytes`, the start of the register set, which
    /// may end with an address. Addresses lie below `limit`, where those of
    /// users end.
    pub fn decode(&mut self, bytes: &[u8], count: usize, limit: u64) -> Result<(), Errno> {
        let Some(entries) = bytes.get(8..) else {
            return Ok(());
        };
        let mut new = *self;
        for (n, entry) in entries.chunks(16).enumerate() {
            if entry.len() < 8 {
                return Err(Errno::EINVAL);
            }
            let address = u64::read_from(entry).expect("8 bytes");
            let control = match entry.len() {
                8 => new.registers.get(n).map_or(0, |&(_, ctrl)| ctrl),
                _ => u32::read_from(&entry[8..]).ok_or(Errno::EINVAL)?,
            };
            if n >= count.min(MAX_REGISTERS) {
                return Err(Errno::ENOSPC);
            }
            new.registers[n] = self.check(address, control, limit)?;
        }
        *self = new;
        Ok(())
    }

    /// What the registers hold for a request to look at `address` as
    /// `control` says.
    fn check(&self, address: u64, control: u32, limit: u64) -> Result<(u64, u32), Errno> {
        if address >= limit {
            return Err(Errno::EINVAL);
        }
        let (enabled, access, bytes) =
            (control & ENABLED, control >> 3 & 0b11, control >> 5 & 0xff);
        if enabled == 0 {
            return Ok((address, control & !ENABLED & 0x1fff));
        }
        // The bytes looked at are 1, 2, 4 or 8 and so on in a row.
        let row = bytes >> bytes.trailing_zeros().min(7);
        let in_a_row = bytes != 0 && row & (row + 1) == 0;
        let known = match self.kind {
            Kind::Break => access == 0,
            Kind::Watch => access != 0,
        };
        if !in_a_row || !known {
            return Err(Errno::EINVAL);
        }
        let (aligned, bytes) = match self.kind {
            Kind::Break => (address & !3, 0xf),
            Kind::Watch => (address & !7, bytes << (address & 7) & 0xff),
        };
        Ok((aligned, ENABLED | USER | access << 3 | bytes << 5))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: u64 = 1 << 48;

    fn set(kind: Kind, entries: &[(u64, u32)]) -> Result<DebugRegisters, Errno> {
        let mut state = UserHwdebugState::zeroed();
        for (out, &(addr, ctrl)) in state.dbg_regs.iter_mut().zip(entries) {
            *out = UserDebugRegister { addr, ctrl, pad: 0 };
        }
        let mut registers = DebugRegisters::new(kind);
        let len = 8 + 16 * entries.len();
        registers.decode(&state.as_bytes()[..len], 4, LIMIT)?;
        Ok(registers)
    }

    #[test]
    fn breakpoints_watch_one_instruction() {
        let set = |ctrl| set(Kind::Break, &[(0x1000, ctrl)]);
        let registers = set(0x1e5).unwrap();
        assert!(registers.is_armed());
        assert_eq!(registers.registers()[0], (0x1000, 0x1e5));
        // A debugger need not say that it means user mode.
        assert_eq!(set(0x1e1).unwrap(), registers);
        // A load, and no bytes.
        assert_eq!(set(0x1ed), Err(Errno::EINVAL));
        assert_eq!(set(0x005), Err(Errno::EINVAL));
        assert!(!set(0x1e4).unwrap().is_armed());
    }

    #[test]
    fn watchpoints_watch_bytes_in_a_row() {
        let set = |addr, ctrl| set(Kind::Watch, &[(addr, ctrl)]);
        // Four bytes stored to, at a multiple of four.
        let registers = set(0x1004, 1 | 2 << 3 | 0xf << 5).unwrap();
        assert_eq!(registers.registers()[0], (0x1000, 5 | 2 << 3 | 0xf0 << 5));
        assert_eq!(set(0x1000, 1 | 2 << 3 | 0b101 << 5), Err(Errno::EINVAL));
        assert_eq!(set(0x1000, 1 | 0xff << 5), Err(Errno::EINVAL));
        assert_eq!(set(LIMIT, 1 | 2 << 3 | 0xff << 5), Err(Errno::EINVAL));
    }

    #[test]
    fn sets_read_back_and_have_an_end() {
        let one = (0x1000, 5 | 3 << 3 | 0xff << 5);
        let registers = set(Kind::Watch, &[one, one]).unwrap();
        let state = registers.encode(4, 6);
        assert_eq!(state.dbg_info, 0x604);
        let mut again = DebugRegisters::new(Kind::Watch);
        again.decode(&state.as_bytes()[..40], 4, LIMIT).unwrap();
        assert_eq!(again, registers);
        assert_eq!(set(Kind::Watch, &[one; 5]), Err(Errno::ENOSPC));
        // Half an address.
        let bytes = &state.as_bytes()[..12];
        assert_eq!(again.decode(bytes, 4, LIMIT), Err(Errno::EINVAL));
    }

    #[test]
    fn pstate_stays_that_of_user_code() {
        assert_eq!(checked_pstate(0x6000_0000), Ok(0x6000_0000));
        assert_eq!(checked_pstate(0x6020_0000), Ok(0x6000_0000));
        for kernel in [0x5, 0x3c0] {
            assert_eq!(checked_pstate(kernel), Err(Errno::EINVAL));
        }
    }
}
