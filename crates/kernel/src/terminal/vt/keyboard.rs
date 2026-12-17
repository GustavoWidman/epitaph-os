//! Keyboard modes and lamps belong to a console. The tables that loadkeys
//! installs apply to the whole keyboard.
use super::Terminal;
use crate::{input, sync::Mutex, uaccess};
use abi::Errno;
use alloc::{collections::BTreeMap, vec, vec::Vec};
use vfs::Result;

pub(super) struct Keyboard {
    pub(super) mode: u32,
    meta: u32,
    flags: u8,
    lamps: Option<u8>,
}

impl Keyboard {
    pub(super) fn new() -> Self {
        Self {
            mode: 3,
            meta: 4,
            flags: 0,
            lamps: None,
        }
    }

    fn leds(&self) -> u8 {
        self.lamps.unwrap_or(self.flags & 7)
    }
}

static KEYS: Mutex<BTreeMap<[u8; 2], u16>> = Mutex::new(BTreeMap::new());
static FUNCTIONS: Mutex<BTreeMap<u8, Vec<u8>>> = Mutex::new(BTreeMap::new());
static ACCENTS: Mutex<Vec<[u32; 3]>> = Mutex::new(Vec::new());
static REPEAT: Mutex<[u32; 2]> = Mutex::new([250, 33]);

fn accents(cmd: u32, arg: u64) -> Result<()> {
    let unicode = cmd >= 0x4bfa;
    if cmd & 1 == 0 {
        let entries = ACCENTS.lock().clone();
        uaccess::write(arg, &(entries.len() as u32))?;
        if unicode {
            uaccess::write_all(arg + 4, &entries)?;
        } else {
            let bytes: Vec<u8> = entries.into_iter().flatten().map(|c| c as u8).collect();
            uaccess::copy_to_user(arg + 4, &bytes)?;
        }
    } else {
        let count = uaccess::read::<u32>(arg)? as usize;
        if count >= 256 {
            return Err(Errno::EINVAL);
        }
        let mut entries = vec![[0u32; 3]; count];
        if unicode {
            uaccess::read_all(arg + 4, &mut entries)?;
        } else {
            let data = uaccess::read_vec(arg + 4, 3 * count)?;
            for (out, &bytes) in entries.iter_mut().zip(data.as_chunks::<3>().0) {
                *out = bytes.map(u32::from);
            }
        }
        *ACCENTS.lock() = entries;
    }
    Ok(())
}

fn tables(cmd: u32, arg: u64) -> Result<()> {
    match cmd {
        0x4b46 | 0x4b47 => {
            let index = uaccess::read::<[u8; 2]>(arg)?;
            if cmd == 0x4b46 {
                let value = KEYS
                    .lock()
                    .get(&index)
                    .copied()
                    .unwrap_or(if index[1] == 0 { 0x27f } else { 0x200 });
                uaccess::write(arg + 2, &value)?;
            } else {
                let value = uaccess::read::<u16>(arg + 2)?;
                KEYS.lock().insert(index, value);
            }
        }
        0x4b48 => {
            let key = uaccess::read::<u8>(arg)?;
            let mut string = FUNCTIONS.lock().get(&key).cloned().unwrap_or_default();
            string.push(0);
            uaccess::copy_to_user(arg + 1, &string)?;
        }
        0x4b49 => {
            let key = uaccess::read::<u8>(arg)?;
            let mut string = uaccess::read_vec(arg + 1, 512)?;
            let len = string.iter().position(|&b| b == 0).ok_or(Errno::EINVAL)?;
            string.truncate(len);
            FUNCTIONS.lock().insert(key, string);
        }
        0x4b4a | 0x4b4b | 0x4bfa | 0x4bfb => accents(cmd, arg)?,
        0x4b52 => {
            let requested = uaccess::read::<[i32; 2]>(arg)?;
            let mut repeat = REPEAT.lock();
            for (old, new) in repeat.iter_mut().zip(requested) {
                if new > 0 {
                    *old = new as u32
                }
            }
            let settings = *repeat;
            drop(repeat);
            input::configure(None, Some(settings));
            uaccess::write(arg, &settings)?;
        }
        _ => return Err(Errno::ENOTTY),
    }
    Ok(())
}

pub(super) fn ioctl(tty: &Terminal, cmd: u32, arg: u64) -> Result<()> {
    let mut state = tty.state.lock();
    let kb = &mut state.screen.as_mut().unwrap().keyboard;
    let value = match cmd {
        0x4b31 => u32::from(kb.leds()),
        0x4b33 => 2,
        0x4b44 => kb.mode,
        0x4b62 => kb.meta,
        0x4b64 => u32::from(kb.flags),
        0x4b32 | 0x4b65 => {
            if cmd == 0x4b32 {
                kb.lamps = (arg < 8).then_some(arg as u8)
            } else if arg & !0x77 == 0 {
                kb.flags = arg as u8
            } else {
                return Err(Errno::EINVAL);
            }
            let leds = kb.leds();
            drop(state);
            if tty.dev.minor == super::active() {
                input::configure(Some(leds), None);
            }
            return Ok(());
        }
        0x4b45 if arg <= 4 => {
            kb.mode = arg as u32;
            return state.tty.flush(abi::FlushQueue::TCIFLUSH);
        }
        0x4b63 if matches!(arg, 3 | 4) => {
            kb.meta = arg as u32;
            return Ok(());
        }
        0x4b45 | 0x4b63 => return Err(Errno::EINVAL),
        _ => {
            drop(state);
            return tables(cmd, arg);
        }
    };
    drop(state);
    match cmd {
        0x4b31 | 0x4b33 | 0x4b64 => uaccess::write(arg, &(value as u8)),
        _ => uaccess::write(arg, &value),
    }
}
