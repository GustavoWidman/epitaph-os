#[cfg(not(target_arch = "x86_64"))]
compile_error!("zombie-test is only supported on x86_64");

use crate::serial;

const READY: &str = "EPITAPH TEST/1 ready\r\n";
const PING: &[u8] = b"PING";
const PONG: &str = "OK pong\r\n";

pub(crate) fn run() -> ! {
    serial::write_str(READY);

    let mut matched = 0usize;
    loop {
        if let Some(byte) = read_byte() {
            if byte == PING[matched] {
                matched += 1;
                if matched == PING.len() {
                    serial::write_str(PONG);
                    crate::arch::halt();
                }
            } else {
                matched = usize::from(byte == PING[0]);
            }
        }
    }
}

fn read_byte() -> Option<u8> {
    serial::read_byte()
}
