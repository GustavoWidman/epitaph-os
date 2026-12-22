//! Segment registers. A program finds the descriptors that Linux has in its
//! table: code for 32 bits, data, code for 64 bits and the number of the CPU.

use super::*;
use crate::ir::Op;

const ES: u8 = 0;
const CS: u8 = 1;
const SS: u8 = 2;
const DS: u8 = 3;
const FS: u8 = 4;
const GS: u8 = 5;

const USER_CODE32: u64 = 0x20;
const USER_DATA: u64 = 0x28;
const USER_CODE: u64 = 0x30;
const CPU_NUMBER: u64 = 0x78;
const RING: u64 = 3;

/// The register of PUSH and POP with this second opcode byte.
pub(super) fn pushed(op: u8) -> u8 {
    if op & 8 == 0 {
        FS
    } else {
        GS
    }
}

fn shift(register: u8) -> u8 {
    match register {
        ES => 32,
        DS => 40,
        FS => crate::X86_FS_SELECTOR as u8,
        GS => crate::X86_GS_SELECTOR as u8,
        _ => unreachable!(),
    }
}

impl Reader<'_> {
    pub(super) fn selector(&self, register: u8) -> Value {
        match register {
            CS => Imm(USER_CODE | RING),
            SS => Imm(USER_DATA | RING),
            _ => {
                let all = Reg(crate::X86_EXTRA_FLAGS);
                self.b
                    .low(self.b.alu(Shr, all, Imm(shift(register).into())), 8)
            }
        }
    }

    /// Whether the selector names one of these descriptors, with any ring.
    fn names(&self, selector: Value, descriptors: &[u64]) -> Value {
        const TABLE_AND_INDEX: u64 = 0xfffc;
        let entry = self.b.alu(And, selector, Imm(TABLE_AND_INDEX));
        descriptors.iter().fold(Imm(0), |found, &descriptor| {
            let same = self.b.alu(Eq, entry, Imm(descriptor));
            self.b.alu(Or, found, same)
        })
    }

    pub(super) fn set_selector(&self, register: u8, value: Value) -> Option<()> {
        let b = self.b;
        let selector = b.low(value, 16);
        let allowed = match register {
            CS | 6.. => return None,
            SS => b.alu(Eq, selector, Imm(USER_DATA | RING)),
            _ => self.names(
                selector,
                &[0, USER_CODE32, USER_DATA, USER_CODE, CPU_NUMBER],
            ),
        };
        let fault = Imm(crate::GENERAL_PROTECTION);
        b.step(Op::MaskedLoad(8), fault, b.alu(Xor, allowed, Imm(1)));
        if register != SS {
            let at = shift(register);
            let others = Imm(!(0xff << at));
            let kept = b.alu(And, Reg(crate::X86_EXTRA_FLAGS), others);
            let new = b.alu(Shl, b.low(selector, 8), Imm(at.into()));
            b.write(crate::X86_EXTRA_FLAGS, b.alu(Or, kept, new));
        }
        // Each of these descriptors has the base zero, and so has none.
        match register {
            FS => b.write(TLS, Imm(0)),
            GS => b.write(crate::X86_GS, Imm(0)),
            _ => {}
        }
        Some(())
    }

    pub(super) fn store_selector(&mut self) -> Option<()> {
        let width = self.bits();
        let (register, rm) = self.modrm(width)?;
        let register = register & 7;
        if register > GS {
            return None;
        }
        let memory = matches!(rm, Operand::Memory(..));
        self.put(rm, if memory { 16 } else { width }, self.selector(register));
        Some(())
    }

    pub(super) fn load_selector(&mut self) -> Option<()> {
        let (register, rm) = self.modrm(16)?;
        self.set_selector(register & 7, self.get(rm, 16))
    }

    /// LAR and LSL.
    pub(super) fn selector_rights(&mut self, op: u8) -> Option<()> {
        const LAR: u8 = 2;
        let b = self.b;
        let width = self.bits();
        let (r, rm) = self.modrm(16)?;
        let selector = self.get(rm, 16);
        // The access byte at bit 8 and the flags at bit 20. The limit of
        // the last descriptor would be the number of the CPU, which only
        // the vDSO asks for.
        let rights = [
            (USER_CODE32, 0x00c0_fb00),
            (USER_DATA, 0x00c0_f300),
            (USER_CODE, 0x00a0_fb00),
        ];
        let known = self.names(selector, &rights.map(|(descriptor, _)| descriptor));
        let result = if op == LAR {
            rights.iter().fold(Imm(0), |found, &(descriptor, value)| {
                b.select(self.names(selector, &[descriptor]), Imm(value), found)
            })
        } else {
            Imm(0xffff_ffff)
        };
        let old = b.low(Reg(r), width);
        if width == 16 {
            let value = b.select(known, result, old);
            self.put(Operand::Register(r), width, value);
        } else {
            b.write(r, b.select(known, result, Reg(r)));
        }
        b.write(Z, known);
        Some(())
    }

    /// VERR and VERW.
    pub(super) fn verify_selector(&self, rm: Operand, write: bool) {
        let descriptors = if write {
            &[USER_DATA][..]
        } else {
            &[USER_CODE32, USER_DATA, USER_CODE, CPU_NUMBER]
        };
        let good = self.names(self.get(rm, 16), descriptors);
        self.b.write(Z, good);
    }
}
