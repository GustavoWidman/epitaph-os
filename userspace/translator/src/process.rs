//! Cross-architecture clone. A program stack and TLS pointer are guest
//! registers. The kernel must start the child with a translator stack.
use crate::{access, dispatch, Thread, ABI, GUEST, SP};
use abi::{CloneArgs, CloneFlags as F, Pod, Sysno};
use epitaph::{
    translation::{program_call, PROGRAM},
    Error, Result,
};
use translate::{Arch, State};

const NAMESPACES: u64 = F::CLONE_NEWNS.0
    | F::CLONE_EMPTY_MNTNS.0
    | F::CLONE_NEWUSER.0
    | F::CLONE_NEWPID.0
    | F::CLONE_NEWNET.0
    | F::CLONE_NEWIPC.0
    | F::CLONE_NEWUTS.0
    | F::CLONE_NEWCGROUP.0;

/// Which of the two processes no longer reads and writes files the way that
/// the translator did at its start.
#[derive(Clone, Copy)]
pub struct World {
    pub both: bool,
    pub child: bool,
}

pub fn create(s: &mut State, op: Sysno, mut args: [u64; 6]) -> Result<u64> {
    let op = if op == Sysno::vfork {
        // vfork supplies no stack. Request the equivalent sharing and
        // parent suspension on clone so we can pass the child's stack.
        args = [F::CLONE_VM.0 | F::CLONE_VFORK.0 | 17, 0, 0, 0, 0, 0];
        Sysno::clone
    } else {
        op
    };
    let number = u64::from(ABI.syscall_number(op).unwrap());
    let tls = if GUEST == Arch::X86 { 4 } else { 3 };
    let mut params = None;
    let (flags, stack, base) = match op {
        Sysno::fork => (0, 0, 0),
        Sysno::clone3 => {
            let size = args[1] as usize;
            if size < 64 {
                return Err(Error(22));
            }
            if size > 4096 {
                return Err(Error(7));
            }
            let mut bytes = [0u8; 4096];
            if access::read(args[0], &mut bytes[..size]) != size {
                return Err(Error(14));
            }
            if bytes[size_of::<CloneArgs>()..].iter().any(|&b| b != 0) {
                return Err(Error(7));
            }
            let params = params.insert(CloneArgs::read_from(&bytes).unwrap());
            if (params.stack == 0) != (params.stack_size == 0) {
                return Err(Error(22));
            }
            let top = params
                .stack
                .checked_add(params.stack_size)
                .ok_or(Error(22))?;
            args[1] = size.min(size_of::<CloneArgs>()) as u64;
            (params.flags, top, params.tls)
        }
        _ => (args[0], args[1], args[tls]),
    };
    let shared = flags & F::CLONE_VM.0 != 0;
    let world = World {
        // Without the memory in common neither sees what the other does.
        both: flags & (F::CLONE_FILES.0 | F::CLONE_FS.0) != 0 && !shared
            || flags & NAMESPACES != 0 && shared,
        child: flags & NAMESPACES != 0,
    };
    let mut child = s.clone();
    child.exclusive = [0; 2];
    child.r[0] = 0;
    if stack != 0 {
        child.r[SP] = stack
    }
    if flags & F::CLONE_SETTLS.0 != 0 {
        child.tls = base
    }
    if !shared {
        if let Some(params) = params.as_mut() {
            params.stack = 0;
            params.stack_size = 0;
            params.tls = Thread::current() as u64;
            args[0] = &raw const *params as u64;
        } else if op == Sysno::clone {
            args[1] = 0;
            args[tls] = Thread::current() as u64;
        }
        let result = dispatch::fork(world, || {
            // SAFETY: both processes continue on separate copies of this
            // stack. No host pointer in use in this frame changes.
            unsafe { program_call(number, args) }
        })?;
        if result == 0 {
            *s = child;
        }
        return Ok(result);
    }
    let ptr = dispatch::allocate(child, flags & F::CLONE_VFORK.0 == 0, world)?;
    let top = Thread::stack(ptr) as u64;
    if let Some(params) = params.as_mut() {
        params.stack = top - Thread::HOST_STACK as u64;
        params.stack_size = Thread::HOST_STACK as u64;
        params.tls = ptr as u64;
        args[0] = &raw const *params as u64;
    } else {
        args[1] = top;
        args[tls] = ptr as u64;
    }
    let result = spawn(PROGRAM | number, args, ptr);
    if result < 0 {
        dispatch::cancel(ptr);
        Err(Error(-result as i32))
    } else {
        Ok(result as u64)
    }
}

fn spawn(number: u64, args: [u64; 6], ptr: *mut Thread) -> i64 {
    let [a, b, c, d, e, _] = args;
    let result: i64;
    // SAFETY: the clone arguments give the child a fresh host stack.
    // Keep its block in a preserved register until the child takes it.
    // Only the parent can return to this Rust frame.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("svc #0","cbnz x0,2f","mov x0,x20","b {run}","2:",
            run=sym crate::run,in("x20")ptr,in("x8")number,inlateout("x0")a=>result,
            in("x1")b,in("x2")c,in("x3")d,in("x4")e);
    }
    // SAFETY: as above. CALL supplies the ABI return slot on the new stack.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("syscall","test rax,rax","jnz 2f","mov rdi,r12","call {run}","2:",
            run=sym crate::run,in("r12")ptr,inlateout("rax")number=>result,
            in("rdi")a,in("rsi")b,in("rdx")c,in("r10")d,in("r8")e,out("rcx")_,out("r11")_);
    }
    result
}
