//! Host calls and returns share a bounded stack of guest continuations.
use super::{Machine, Place, STORE, X86};

impl X86 {
    pub(super) fn predict_return(&mut self, next: u64) {
        self.mov(0, 15);
        self.subtract_stack_pointer(); // SUB RAX,RSP
        self.test_stack_depth(); // TEST EAX,4096
        let room = self.jump_equal(true);
        self.mov(4, 15);
        self.bind_short(room);
        if self.relocations.base.is_none() && next as i32 as u64 == next {
            self.push_immediate(next as u32);
        } else {
            self.materialize(0, Place::Address(next));
            self.push(0);
        }
    }
    // RAX keeps the guest target until both tag and entry match.
    // RDX and RCX address the table through the native call itself.
    pub(super) fn lookup(&mut self, next: Option<u64>, signal: Option<u16>) -> Option<usize> {
        let pending = signal.map(|offset| self.poll(offset));
        self.mov(1, 0);
        self.shift_table_index(); // SHL RCX,2
        self.mask_table_index(); // AND ECX,0xfff0
        self.load_table(); // MOV RDX,[R15]
        self.compare_table_tag(); // CMP [RDX+RCX],RAX
        let miss = self.jump_equal(false);
        self.test_table_target(); // CMP [RDX+RCX+8],0
        let empty = self.jump_equal(true);
        let ret = if let Some(pc) = next {
            self.predict_return(pc);
            self.table_branch(true);
            self.cache(true);
            Some(self.jump(false))
        } else {
            self.table_branch(false);
            None
        };
        self.bind_short(empty);
        self.bind_short(miss);
        if let Some(at) = pending {
            self.patch(at, self.code.len());
        }
        self.memory(STORE, 0, Place::State(crate::PC));
        ret
    }
}
