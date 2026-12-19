//! The cgroup packet hooks of IPAddressDeny=. The source address counts
//! on ingress and the destination on egress. A matching allow wins.

use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};

use bpf::device::Instruction;
use unit::config::resources::IpFilter;

use crate::sys;

// The first words of union bpf_attr, zero through the last supported field.
pub(super) type Attr = [u32; 36];

pub(super) fn bpf(command: u32, attr: &Attr) -> io::Result<i32> {
    // SAFETY: attr is readable for size_of::<Attr>(); each command below
    // keeps the buffers named by its pointer fields alive for the call.
    sys::check(unsafe {
        libc::syscall(libc::SYS_bpf, command, attr.as_ptr(), size_of::<Attr>()) as i32
    })
}

pub(super) fn pointer(attr: &mut Attr, word: usize, pointer: usize) {
    attr[word] = pointer as u32;
    attr[word + 1] = (pointer >> 32) as u32;
}

struct Lookup {
    map: OwnedFd,
    v4: bool,
    verdict: i32,
}

impl Lookup {
    fn new(prefixes: &[(IpAddr, u8)], v4: bool, verdict: i32) -> io::Result<Self> {
        let mut attr = [0; 36];
        // BPF_MAP_TYPE_LPM_TRIE, prefix length + address, one-byte value,
        // entry limit and BPF_F_NO_PREALLOC.
        attr[..5].copy_from_slice(&[11, if v4 { 8 } else { 20 }, 1, prefixes.len() as u32, 1]);
        let map = sys::owned(bpf(0, &attr)?)?;
        for &(ip, bits) in prefixes.iter().filter(|(ip, _)| ip.is_ipv4() == v4) {
            let mut key = [0u8; 20];
            key[..4].copy_from_slice(&u32::from(bits).to_ne_bytes());
            match ip {
                IpAddr::V4(ip) => key[4..8].copy_from_slice(&ip.octets()),
                IpAddr::V6(ip) => key[4..].copy_from_slice(&ip.octets()),
            }
            let value = 1u8;
            let mut attr = [0; 36];
            attr[0] = map.as_raw_fd() as u32;
            pointer(&mut attr, 2, key.as_ptr() as usize);
            pointer(&mut attr, 4, &raw const value as usize);
            bpf(2, &attr)?;
        }
        Ok(Lookup { map, v4, verdict })
    }
}

/// R6 holds the skb across helpers, R7 the protocol and R8 the two match bits.
fn load(lookups: &[Lookup], always: i32, ingress: bool) -> io::Result<OwnedFd> {
    let i = |code, to, from, offset, value| {
        Instruction {
            code,
            to,
            from,
            offset,
            value,
        }
        .encode()
    };
    let mut code = vec![
        i(0xbf, 6, 1, 0, 0),
        i(0x61, 7, 6, 16, 0),
        i(0xb4, 8, 0, 0, always),
    ];
    for lookup in lookups {
        let (protocol, len, source) = if lookup.v4 {
            (0x08, 4, 12)
        } else {
            (0xdd86, 16, 8)
        };
        let offset = if ingress { source } else { source + len };
        // Skip the other protocol. skb_load_bytes copies the address to
        // the stack; prepend its bit width for map_lookup_elem.
        code.extend([
            i(0x55, 7, 0, 14, protocol),
            i(0xbf, 1, 6, 0, 0),
            i(0xb4, 2, 0, 0, offset),
            i(0xbf, 3, 10, 0, 0),
            i(0x07, 3, 0, 0, -len),
            i(0xb4, 4, 0, 0, len),
            i(0x85, 0, 0, 0, 26),
            i(0x18, 1, 1, 0, lookup.map.as_raw_fd()),
            [0; 8],
            i(0xbf, 2, 10, 0, 0),
            i(0x07, 2, 0, 0, -len - 4),
            i(0x62, 2, 0, 0, len * 8),
            i(0x85, 0, 0, 0, 1),
            i(0x15, 0, 0, 1, 0),
            i(0x44, 8, 0, 0, lookup.verdict),
        ]);
    }
    // Only a deny without a matching allow drops the packet.
    code.extend([
        i(0xb7, 0, 0, 0, 1),
        i(0x55, 8, 0, 1, 2),
        i(0xb7, 0, 0, 0, 0),
        i(0x95, 0, 0, 0, 0),
    ]);
    let mut attr = [0; 36];
    attr[0] = 8; // BPF_PROG_TYPE_CGROUP_SKB
    attr[1] = code.len() as u32;
    pointer(&mut attr, 2, code.as_ptr() as usize);
    pointer(&mut attr, 4, c"GPL".as_ptr() as usize);
    sys::owned(bpf(5, &attr)?)
}

#[derive(Default)]
pub struct Firewall {
    filter: IpFilter,
    programs: Vec<OwnedFd>,
}

fn change(group: &File, fd: &OwnedFd, hook: usize, attach: bool) -> io::Result<()> {
    let mut attr = [0; 36];
    // BPF_F_ALLOW_MULTI leaves unrelated programs attached.
    attr[..4].copy_from_slice(&[
        group.as_raw_fd() as u32,
        fd.as_raw_fd() as u32,
        hook as u32,
        if attach { 2 } else { 0 },
    ]);
    bpf(if attach { 8 } else { 9 }, &attr).map(drop)
}

impl Firewall {
    pub fn update(&mut self, path: &str, filter: &IpFilter) -> io::Result<()> {
        if &self.filter == filter {
            return Ok(());
        }
        let group = File::open(path)?;
        let mut lookups = Vec::new();
        let mut always = 0;
        for (prefixes, verdict) in [(&filter.deny, 2), (&filter.allow, 1)] {
            if [true, false].into_iter().all(|v4| {
                prefixes
                    .iter()
                    .any(|(ip, bits)| ip.is_ipv4() == v4 && *bits == 0)
            }) {
                always |= verdict;
                continue;
            }
            for v4 in [true, false] {
                if prefixes.iter().any(|(ip, _)| ip.is_ipv4() == v4) {
                    lookups.push(Lookup::new(prefixes, v4, verdict)?);
                }
            }
        }
        let mut programs = Vec::new();
        if !filter.deny.is_empty() {
            let pair = [
                load(&lookups, always, true)?,
                load(&lookups, always, false)?,
            ];
            for (hook, fd) in pair.into_iter().enumerate() {
                if let Err(error) = change(&group, &fd, hook, true) {
                    for (old, fd) in programs.iter().enumerate() {
                        let _ = change(&group, fd, old, false);
                    }
                    return Err(error);
                }
                programs.push(fd);
            }
        }
        // Keep the previous policy in force until both directions are ready.
        for (hook, fd) in self.programs.iter().enumerate() {
            change(&group, fd, hook, false)?;
        }
        self.programs = programs;
        self.filter = filter.clone();
        Ok(())
    }
}
