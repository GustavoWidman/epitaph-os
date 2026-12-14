//! Signal dispositions, masks and alternate stacks. The calls keep the
//! state that delivery will act on.

use abi::{Errno, KernelSigaction, Personality, SigaltStack, Signal};

use super::Result;
use crate::{
    process::{current, NSIG, SS_DISABLE},
    uaccess,
};

const SIG_BLOCK: u32 = 0;
const SIG_UNBLOCK: u32 = 1;
const SIG_SETMASK: u32 = 2;
const SS_ONSTACK: i32 = 1;
const SS_AUTODISARM: i32 = 1 << 31;
/// `SIGKILL` and `SIGSTOP` can be neither caught nor blocked.
const UNBLOCKABLE: u64 = bit(Signal::SIGKILL) | bit(Signal::SIGSTOP);

const fn bit(signal: Signal) -> u64 {
    1 << (signal.0 - 1)
}

fn check_set_size(size: u64) -> Result<()> {
    if size == (NSIG / 8) as u64 {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

pub fn rt_sigaction(signal: u32, act: u64, old: u64, set_size: u64) -> Result {
    check_set_size(set_size)?;
    let number = signal as usize;
    if !(1..=NSIG).contains(&number) {
        return Err(Errno::EINVAL);
    }
    if act != 0 && UNBLOCKABLE & bit(Signal(signal)) != 0 {
        return Err(Errno::EINVAL);
    }
    let handlers = current().thread().signal_handlers();
    let previous = handlers.action(number);
    let new = match act {
        0 => None,
        address => {
            let mut action: KernelSigaction = uaccess::read(address)?;
            action.sa_mask &= !UNBLOCKABLE;
            Some(action)
        }
    };
    if old != 0 {
        uaccess::write(old, &previous)?;
    }
    if let Some(action) = new {
        handlers.set_action(number, action);
    }
    Ok(0)
}

pub fn rt_sigprocmask(how: u32, set: u64, old: u64, set_size: u64) -> Result {
    check_set_size(set_size)?;
    let current = current();
    let mut signals = current.thread().signals();
    let previous = signals.mask;
    if set != 0 {
        let set: u64 = uaccess::read(set)?;
        signals.mask = match how {
            SIG_BLOCK => previous | set,
            SIG_UNBLOCK => previous & !set,
            SIG_SETMASK => set,
            _ => return Err(Errno::EINVAL),
        } & !UNBLOCKABLE;
    }
    if old != 0 {
        uaccess::write(old, &previous)?;
    }
    current.thread().set_signals(signals);
    Ok(0)
}

/// No handler runs yet, so the thread is never on its alternate stack.
pub fn sigaltstack(personality: Personality, new: u64, old: u64) -> Result {
    let current = current();
    let mut signals = current.thread().signals();
    if old != 0 {
        uaccess::write(old, &signals.altstack)?;
    }
    if new != 0 {
        let stack: SigaltStack = uaccess::read(new)?;
        let mode = stack.ss_flags & !SS_AUTODISARM;
        if mode == SS_DISABLE {
            signals.altstack = SigaltStack {
                ss_sp: 0,
                ss_flags: SS_DISABLE,
                _pad: 0,
                ss_size: 0,
            };
        } else if mode == 0 || mode == SS_ONSTACK {
            if stack.ss_size < personality.min_sigstksz() as u64 {
                return Err(Errno::ENOMEM);
            }
            signals.altstack = SigaltStack {
                ss_flags: stack.ss_flags & SS_AUTODISARM,
                ..stack
            };
        } else {
            return Err(Errno::EINVAL);
        }
        current.thread().set_signals(signals);
    }
    Ok(0)
}
