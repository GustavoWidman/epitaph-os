//! How the PC's keyboard controller, the i8042, and the devices on its two
//! PS/2 ports are started and answer, over whatever carries the bytes.

pub const DISABLE_KEYBOARD: u8 = 0xad;
pub const DISABLE_MOUSE: u8 = 0xa7;
pub const WRITE_CONFIG: u8 = 0x60;
pub const ROUTE_MOUSE: u8 = 0xd4;
pub const TEST_MOUSE: u8 = 0xa9;
pub const ENABLE_MOUSE: u8 = 0xa8;
const SELF_TEST: u8 = 0xaa;
const SELF_OK: u8 = 0x55;
const TEST_KEYBOARD: u8 = 0xab;
const ENABLE_KEYBOARD: u8 = 0xae;
/// What the test of a port answers if nothing is wrong with it.
pub const PORT_OK: u8 = 0;

pub const TRANSLATE: u8 = 1 << 6;
pub const MOUSE_DISABLED: u8 = 1 << 5;
const KEYBOARD_DISABLED: u8 = 1 << 4;
pub const KEYBOARD_IRQ: u8 = 1;
pub const MOUSE_IRQ: u8 = 2;

pub const ACK: u8 = 0xfa;
pub const RESEND: u8 = 0xfe;
pub const SET_LEDS: u8 = 0xed;
pub const SET_RATE: u8 = 0xf3;
pub const DEFAULTS: u8 = 0xf6;
pub const IDENTIFY: u8 = 0xf2;
pub const ENABLE: u8 = 0xf4;
const DISABLE: u8 = 0xf5;
const SET_SCAN_CODE: u8 = 0xf0;
const SET_TWO: u8 = 2;

/// Repeat only the byte the device rejected, at most three transmissions in all.
pub fn exchange(mut attempt: impl FnMut() -> Option<u8>) -> Option<()> {
    for _ in 0..3 {
        match attempt()? {
            ACK => return Some(()),
            RESEND => continue,
            _ => return None,
        }
    }
    None
}

/// Each operation includes a bounded wait for the controller.
pub trait Controller {
    fn command(&mut self, byte: u8) -> Option<()>;
    fn data(&mut self, byte: u8) -> Option<()>;
    fn response(&mut self) -> Option<u8>;

    fn test(&mut self, command: u8) -> Option<u8> {
        self.command(command)?;
        self.response()
    }

    fn device(&mut self, mouse: bool, bytes: &[u8]) -> Option<()> {
        for &byte in bytes {
            exchange(|| {
                if mouse {
                    self.command(ROUTE_MOUSE)?;
                }
                self.data(byte)?;
                self.response()
            })?;
        }
        Some(())
    }

    fn config(&mut self, value: u8) -> Option<()> {
        self.command(WRITE_CONFIG)?;
        self.data(value)
    }
}

/// Some laptop controllers fail diagnostics but still translate the keyboard's
/// default set 2. Always try to resume scanning after a failed set selection.
pub fn keyboard(port: &mut impl Controller, mut warn: impl FnMut(&str)) -> Option<()> {
    if port.test(SELF_TEST) != Some(SELF_OK) {
        warn("controller self test failed");
    }
    port.config(TRANSLATE | MOUSE_DISABLED | KEYBOARD_DISABLED)?;
    if port.test(TEST_KEYBOARD) != Some(PORT_OK) {
        warn("keyboard port test failed");
    }
    port.command(ENABLE_KEYBOARD)?;
    if port.device(false, &[DISABLE]).is_none() {
        warn("cannot pause scanning");
    }
    if port.device(false, &[SET_SCAN_CODE, SET_TWO]).is_none() {
        warn("cannot select scan code set 2");
    }
    port.device(false, &[ENABLE])
}
