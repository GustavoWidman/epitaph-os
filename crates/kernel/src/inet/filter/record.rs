//! The filter of a socket in the record of the programs that the next kernel
//! goes on with, as the instructions that it is made of.

use alloc::sync::Arc;

use abi::Errno;
use bpf::{Instruction, Program, Refused};
use handover::{
    parts::{FilterInstruction, Holder, SocketFilter},
    Record, Why,
};

use super::Filter;
use crate::kexec::memory::{list_of, push};

impl Filter {
    /// Adds the filter to `record` as that of `holder`, if there is anything to
    /// say of it.
    pub fn record(&self, holder: &Holder, record: &mut Record) -> Result<(), Errno> {
        let Self { program, locked } = self;
        if program.is_none() && !locked {
            return Ok(());
        }
        let mut left = list_of(program.as_ref().map_or(0, |program| program.len()))?;
        left.extend(
            program
                .iter()
                .flat_map(|program| program.instructions())
                .map(recorded),
        );
        let filter = SocketFilter {
            socket: holder.clone(),
            is_locked: *locked,
            program: left,
        };
        push(&mut record.socket_filters, filter)
    }

    /// The filter that `record` has of `holder`.
    pub fn arrived(holder: &Holder, record: &Record) -> Result<Self, Why> {
        let Some(left) = record.filter_of(holder) else {
            return Ok(Self::default());
        };
        let SocketFilter {
            socket: _,
            is_locked,
            program,
        } = left;
        Ok(Self {
            program: program_again(program)?.map(Arc::new),
            locked: *is_locked,
        })
    }
}

/// Whether this kernel takes the instructions of `left`.
pub fn check(left: &SocketFilter) -> Result<(), Why> {
    program_again(&left.program).map(drop)
}

/// The program of these instructions, if there are any.
fn program_again(left: &[FilterInstruction]) -> Result<Option<Program>, Why> {
    if left.is_empty() {
        return Ok(None);
    }
    let mut raw = list_of(left.len()).map_err(|_| Why::NoMemory)?;
    raw.extend(left.iter().map(arrived));
    Program::for_packets(&raw)
        .map(Some)
        .map_err(|why| match why {
            Refused::NoRoom => Why::NoMemory,
            _ => Why::Value("instructions that no filter has"),
        })
}

fn recorded(instruction: Instruction) -> FilterInstruction {
    let Instruction {
        code,
        jump_true,
        jump_false,
        k,
    } = instruction;
    FilterInstruction {
        code,
        jump_true,
        jump_false,
        operand: k,
    }
}

fn arrived(left: &FilterInstruction) -> Instruction {
    let FilterInstruction {
        code,
        jump_true,
        jump_false,
        operand,
    } = *left;
    Instruction {
        code,
        jump_true,
        jump_false,
        k: operand,
    }
}
