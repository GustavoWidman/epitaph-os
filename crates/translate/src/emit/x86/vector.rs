//! RAX carries the guest address. The guest and State can both be
//! unaligned, so use MOVDQU for each complete transfer.

use super::X86;

impl X86 {
    pub(super) fn transfer_vector(&mut self, slot: u8, load: bool) {
        if load {
            self.bytes(&[0xf3, 0x0f, 0x6f, 0x00]);
            self.movdqu(false, 0, slot);
        } else {
            self.movdqu(true, 0, slot);
            self.bytes(&[0xf3, 0x0f, 0x7f, 0x00]);
        }
    }
}
