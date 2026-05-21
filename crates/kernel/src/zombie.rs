use crate::exception::ExceptionKind;
use crate::serial;

const READY: &str = "EPITAPH TEST/1 ready\r\n";
const CALL: &[u8; 4] = b"CALL";
const EXEC: &[u8; 4] = b"EXEC";
const RET: &[u8; 4] = b"RET ";
const TRP: &[u8; 4] = b"TRP ";
const STATUS_OK: u8 = 0;
const STATUS_BAD_ARGC: u8 = 1;
const STATUS_BAD_EXEC_LEN: u8 = 2;
const EXEC_MAX_LEN: usize = 256;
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

    const fn bad_exec_len() -> Self {
        Self {
            status: STATUS_BAD_EXEC_LEN,
            kind: ExceptionKind::Unknown,
            ip: 0,
            fault_addr: None,
            flags: 0,
        }
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn zombie_test_add(a: u64, b: u64) -> u64 {
    a + b
}

pub(crate) fn run() -> ! {
    let _ = core::hint::black_box(zombie_test_add as extern "C" fn(u64, u64) -> u64);
    crate::arch::zombie::install();
    serial::write_str(READY);

    loop {
        let mut opcode = [0u8; 4];
        read_exact(&mut opcode);
        if opcode == *CALL {
            handle_call();
        } else if opcode == *EXEC {
            handle_exec();
        }
    }
}

fn handle_call() -> ! {
    let address = read_u64();
    let argc = read_required_byte();
    let mut args = [0u64; 4];
    for slot in &mut args {
        *slot = read_u64();
    }

    let (status, result) = match argc {
        0 => (STATUS_OK, call0(address)),
        1 => (STATUS_OK, call1(address, args[0])),
        2 => (STATUS_OK, call2(address, args[0], args[1])),
        3 => (STATUS_OK, call3(address, args[0], args[1], args[2])),
        4 => (
            STATUS_OK,
            call4(address, args[0], args[1], args[2], args[3]),
        ),
        _ => (STATUS_BAD_ARGC, 0),
    };

    write_call_reply(status, result);
    crate::arch::halt()
}

fn handle_exec() -> ! {
    let len = read_u16() as usize;
    if len == 0 || len > EXEC_MAX_LEN {
        write_trap_reply(TrapReply::bad_exec_len());
        crate::arch::halt()
    }

    let mut bytes = [0u8; EXEC_MAX_LEN];
    read_exact(&mut bytes[..len]);

    write_trap_reply(crate::arch::zombie::exec(&bytes[..len]));
    crate::arch::halt()
}

fn call0(address: u64) -> u64 {
    let function: extern "C" fn() -> u64 = unsafe { core::mem::transmute(address as usize) };
    function()
}

fn call1(address: u64, arg0: u64) -> u64 {
    let function: extern "C" fn(u64) -> u64 = unsafe { core::mem::transmute(address as usize) };
    function(arg0)
}

fn call2(address: u64, arg0: u64, arg1: u64) -> u64 {
    let function: extern "C" fn(u64, u64) -> u64 =
        unsafe { core::mem::transmute(address as usize) };
    function(arg0, arg1)
}

fn call3(address: u64, arg0: u64, arg1: u64, arg2: u64) -> u64 {
    let function: extern "C" fn(u64, u64, u64) -> u64 =
        unsafe { core::mem::transmute(address as usize) };
    function(arg0, arg1, arg2)
}

fn call4(address: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> u64 {
    let function: extern "C" fn(u64, u64, u64, u64) -> u64 =
        unsafe { core::mem::transmute(address as usize) };
    function(arg0, arg1, arg2, arg3)
}

fn write_call_reply(status: u8, result: u64) {
    for byte in RET {
        serial::write_byte(*byte);
    }
    serial::write_byte(status);
    for byte in result.to_le_bytes() {
        serial::write_byte(byte);
    }
}

fn write_trap_reply(reply: TrapReply) {
    for byte in TRP {
        serial::write_byte(*byte);
    }
    serial::write_byte(reply.status);
    serial::write_byte(exception_kind_code(reply.kind));
    for byte in reply.ip.to_le_bytes() {
        serial::write_byte(byte);
    }
    for byte in reply.fault_addr.unwrap_or(0).to_le_bytes() {
        serial::write_byte(byte);
    }
    let mut flags = reply.flags;
    if reply.fault_addr.is_some() {
        flags |= FLAG_FAULT_ADDR_VALID;
    }
    serial::write_byte(flags);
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

fn read_u16() -> u16 {
    let mut bytes = [0u8; 2];
    read_exact(&mut bytes);
    u16::from_le_bytes(bytes)
}

fn read_u64() -> u64 {
    let mut bytes = [0u8; 8];
    read_exact(&mut bytes);
    u64::from_le_bytes(bytes)
}

fn read_exact(buffer: &mut [u8]) {
    for slot in buffer {
        *slot = read_required_byte();
    }
}

fn read_required_byte() -> u8 {
    loop {
        if let Some(byte) = read_byte() {
            return byte;
        }
    }
}

fn read_byte() -> Option<u8> {
    serial::read_byte()
}
