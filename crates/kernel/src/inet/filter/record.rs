//! The filter of a socket in the record of the programs that the next kernel
//! goes on with, as the instructions that it is made of.

use alloc::sync::Arc;

use abi::Errno;
use bpf::{Instruction, Program};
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
        if program.is_empty() {
            return Ok(Self {
                program: None,
                locked: *is_locked,
            });
        }
        let mut raw = list_of(program.len()).map_err(|_| Why::NoMemory)?;
        raw.extend(program.iter().map(arrived));
        let program = Program::for_packets(&raw);
        let program = program.map_err(|_| Why::Value("instructions that no filter has"))?;
        Ok(Self {
            program: Some(Arc::new(program)),
            locked: *is_locked,
        })
    }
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
