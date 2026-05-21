use crate::exception::ExceptionKind;

use super::io;

const RET: &[u8; 4] = b"RET ";
const TRP: &[u8; 4] = b"TRP ";
const STATUS_BAD_EXEC_LEN: u8 = 2;
const FLAG_FAULT_ADDR_VALID: u8 = 1 << 1;

#[derive(Clone, Copy)]
pub(crate) struct TrapReply {
    status: u8,
    kind: ExceptionKind,
    ip: u64,
    fault_addr: Option<u64>,
    flags: u8,
}

impl TrapReply {
    pub(crate) const fn new(
        status: u8,
        kind: ExceptionKind,
        ip: u64,
        fault_addr: Option<u64>,
        flags: u8,
    ) -> Self {
        Self {
            status,
            kind,
            ip,
            fault_addr,
            flags,
        }
    }

    pub(crate) const fn bad_exec_len() -> Self {
        Self {
            status: STATUS_BAD_EXEC_LEN,
            kind: ExceptionKind::Unknown,
            ip: 0,
            fault_addr: None,
            flags: 0,
        }
    }
}

pub(crate) fn write_call(status: u8, result: u64) {
    for byte in RET {
        io::write_byte(*byte);
    }
    io::write_byte(status);
    for byte in result.to_le_bytes() {
        io::write_byte(byte);
    }
}

pub(crate) fn write_trap(reply: TrapReply) {
    for byte in TRP {
        io::write_byte(*byte);
    }
    io::write_byte(reply.status);
    io::write_byte(exception_kind_code(reply.kind));
    for byte in reply.ip.to_le_bytes() {
        io::write_byte(byte);
    }
    for byte in reply.fault_addr.unwrap_or(0).to_le_bytes() {
        io::write_byte(byte);
    }
    let mut flags = reply.flags;
    if reply.fault_addr.is_some() {
        flags |= FLAG_FAULT_ADDR_VALID;
    }
    io::write_byte(flags);
}

fn exception_kind_code(kind: ExceptionKind) -> u8 {
    match kind {
        ExceptionKind::Breakpoint => 1,
        ExceptionKind::PageFault => 2,
        ExceptionKind::UndefinedInstruction => 3,
        ExceptionKind::GeneralProtection => 4,
        ExceptionKind::DoubleFault => 5,
        ExceptionKind::Unknown => 255,
    }
}
