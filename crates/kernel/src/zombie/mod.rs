mod abi;
mod io;
mod probe;
mod reply;

pub(crate) use reply::TrapReply;

const READY: &str = "EPITAPH TEST/1 ready\r\n";
const CALL: &[u8; 4] = b"CALL";
const EXEC: &[u8; 4] = b"EXEC";
const STATUS_OK: u8 = 0;
const STATUS_BAD_ARGC: u8 = 1;
const EXEC_MAX_LEN: usize = 256;

pub(crate) fn run() -> ! {
    probe::keep_exports();
    crate::arch::zombie::install();
    io::write_str(READY);

    loop {
        let mut opcode = [0u8; 4];
        io::read_exact(&mut opcode);
        if opcode == *CALL {
            handle_call();
        } else if opcode == *EXEC {
            handle_exec();
        }
    }
}

fn handle_call() -> ! {
    let address = io::read_u64();
    let argc = io::read_required_byte();
    let mut args = [0u64; 4];
    for slot in &mut args {
        *slot = io::read_u64();
    }

    let (status, result) = match abi::call(address, argc, &args) {
        Some(result) => (STATUS_OK, result),
        None => (STATUS_BAD_ARGC, 0),
    };

    reply::write_call(status, result);
    crate::arch::halt()
}

fn handle_exec() -> ! {
    let len = io::read_u16() as usize;
    if len == 0 || len > EXEC_MAX_LEN {
        reply::write_trap(TrapReply::bad_exec_len());
        crate::arch::halt()
    }

    let mut bytes = [0u8; EXEC_MAX_LEN];
    io::read_exact(&mut bytes[..len]);

    reply::write_trap(crate::arch::zombie::exec(&bytes[..len]));
    crate::arch::halt()
}
