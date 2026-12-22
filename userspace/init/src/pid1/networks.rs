//! The programs of a control group for `SocketBindAllow=`,
//! `SocketBindDeny=` and `RestrictNetworkInterfaces=`.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use bpf::device::Instruction;
use unit::config::networks::{BindRules, Interfaces, AF_INET, AF_INET6};
use unit::networks::{bind_program, interface_program};

use super::firewall::{bpf, pointer, Attr};
use crate::sys;

const PROG_LOAD: u32 = 5;
const PROG_ATTACH: u32 = 8;
const PROG_DETACH: u32 = 9;
const ALLOW_MULTI: u32 = 2;

const CGROUP_SKB: u32 = 8;
const CGROUP_SOCK_ADDR: u32 = 18;

const INGRESS: u32 = 0;
const EGRESS: u32 = 1;
const BIND4: u32 = 8;
const BIND6: u32 = 9;

/// A program at a hook, if there is one.
type Slot = Option<(Vec<Instruction>, OwnedFd)>;

/// The programs that hold for a group.
#[derive(Default)]
pub struct Networks {
    binds: [Slot; 2],
    interfaces: [Slot; 2],
}

impl Networks {
    pub fn limit_binds(&mut self, path: &str, rules: &BindRules) -> io::Result<()> {
        let hooks = [(AF_INET, BIND4), (AF_INET6, BIND6)];
        for (slot, (family, hook)) in self.binds.iter_mut().zip(hooks) {
            let code = bind_program(rules, family);
            replace(slot, path, CGROUP_SOCK_ADDR, hook, code)?;
        }
        Ok(())
    }

    /// Adds the names that no interface has to `missing`, if that changes
    /// anything.
    pub fn limit_interfaces(
        &mut self,
        path: &str,
        interfaces: &Interfaces,
        missing: &mut Vec<String>,
    ) -> io::Result<()> {
        let mut listed = Vec::new();
        let mut unknown = Vec::new();
        for name in &interfaces.names {
            match index(name) {
                Some(index) => listed.push(index),
                None => unknown.push(name.clone()),
            }
        }
        let limited = !interfaces.names.is_empty();
        let code = limited.then(|| interface_program(interfaces.allow, &listed));
        for (slot, hook) in self.interfaces.iter_mut().zip([INGRESS, EGRESS]) {
            if replace(slot, path, CGROUP_SKB, hook, code.clone())? {
                missing.append(&mut unknown);
            }
        }
        Ok(())
    }
}

/// The number of the interface called `name`.
fn index(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    // SAFETY: the name ends in a zero byte and outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

/// Puts `code` at `hook` in place of what `slot` has there, which stays until
/// the new program runs. Whether they differ.
fn replace(
    slot: &mut Slot,
    path: &str,
    kind: u32,
    hook: u32,
    code: Option<Vec<Instruction>>,
) -> io::Result<bool> {
    if slot.as_ref().map(|(code, _)| code) == code.as_ref() {
        return Ok(false);
    }
    let group = File::open(path)?;
    let change = |command, program: &OwnedFd, flags| {
        let mut attr: Attr = [0; 36];
        attr[..4].copy_from_slice(&[
            group.as_raw_fd() as u32,
            program.as_raw_fd() as u32,
            hook,
            flags,
        ]);
        bpf(command, &attr).map(drop)
    };
    let new = match code {
        Some(code) => {
            let program = load(&code, kind, hook)?;
            change(PROG_ATTACH, &program, ALLOW_MULTI)?;
            Some((code, program))
        }
        None => None,
    };
    if let Some((_, old)) = std::mem::replace(slot, new) {
        change(PROG_DETACH, &old, 0)?;
    }
    Ok(true)
}

fn load(code: &[Instruction], kind: u32, hook: u32) -> io::Result<OwnedFd> {
    let raw: Vec<_> = code.iter().map(|one| one.encode()).collect();
    let mut attr: Attr = [0; 36];
    attr[0] = kind;
    attr[1] = raw.len() as u32;
    pointer(&mut attr, 2, raw.as_ptr() as usize);
    pointer(&mut attr, 4, c"GPL".as_ptr() as usize);
    // The hook it is meant for.
    attr[17] = hook;
    sys::owned(bpf(PROG_LOAD, &attr)?)
}
