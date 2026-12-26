//! The IP firewall instructions and maps used by systemd 262.2.

use std::{fs::File, os::fd::AsRawFd};

use crate::identity::must;
use crate::raw::*;

pub const PROG_LOAD: u64 = 5;
pub const EXIT: [u8; 8] = [0x95, 0, 0, 0, 0, 0, 0, 0];
pub const ARRAY: u32 = 2;
pub const TRIE: u32 = 11;
pub const IN: u32 = 0;
pub const OUT: u32 = 1;
pub const MULTI: u32 = 2;
pub const OVERRIDE: u32 = 1;

/// `union bpf_attr`, as the words it is made of.
pub type Attributes = [u32; 36];

pub fn bpf(command: u64, attributes: &mut Attributes) -> Result<u64, i32> {
    let size = size_of::<Attributes>() as u64;
    call(Sys::bpf, [command, attributes.as_mut_ptr() as u64, size])
}

pub fn put(attributes: &mut [u32], at: usize, address: u64) {
    attributes[at / 4] = address as u32;
    attributes[at / 4 + 1] = (address >> 32) as u32;
}

pub fn instruction(code: u8, to: u8, from: u8, offset: i16, value: i32) -> [u8; 8] {
    let ([o0, o1], [v0, v1, v2, v3]) = (offset.to_ne_bytes(), value.to_ne_bytes());
    [code, to | from << 4, o0, o1, v0, v1, v2, v3]
}

pub fn load(program: &[[u8; 8]]) -> Result<i32, i32> {
    load_for(8, 0, program)
}

/// Loads a program of `kind` that is meant for `hook`.
pub fn load_for(kind: u32, hook: u32, program: &[[u8; 8]]) -> Result<i32, i32> {
    let license = text("GPL");
    let mut attributes = [0; 36];
    attributes[0] = kind;
    attributes[17] = hook;
    attributes[1] = program.len() as u32;
    put(&mut attributes, 8, program.as_ptr() as u64);
    put(&mut attributes, 16, at(&license));
    attributes[12] = u32::from_ne_bytes(*b"skb_");
    attributes[13] = u32::from_ne_bytes(*b"test");
    bpf(PROG_LOAD, &mut attributes).map(|fd| fd as i32)
}

pub fn map(kind: u32, key: u32, limit: u32) -> Result<i32, i32> {
    map_with(kind, key, limit, u32::from(kind == TRIE))
}

pub fn map_with(kind: u32, key: u32, limit: u32, flags: u32) -> Result<i32, i32> {
    let mut a = [0; 36];
    a[..5].copy_from_slice(&[kind, key, 8, limit, flags]);
    a[7] = u32::from_ne_bytes(*b"test");
    bpf(0, &mut a).map(|n| n as i32)
}

pub fn element(command: u64, fd: i32, key: &[u32], mut value: u64, flags: u32) -> Result<u64, i32> {
    let mut a = [0; 36];
    a[0] = fd as u32;
    if !key.is_empty() {
        put(&mut a, 8, key.as_ptr() as u64);
    }
    if command != 3 {
        put(&mut a, 16, &mut value as *mut _ as u64);
    }
    a[6] = flags;
    bpf(command, &mut a).map(|_| value)
}

pub fn info(fd: i32) -> [u32; 64] {
    let mut info = [0; 64];
    let mut a = [0; 36];
    a[0] = fd as u32;
    a[1] = size_of_val(&info) as u32;
    put(&mut a, 8, info.as_mut_ptr() as u64);
    must(bpf(15, &mut a), "object info");
    info
}

/// The first instructions of a program, which must have as many.
pub fn instructions<const N: usize>(fd: i32) -> [[u8; 8]; N] {
    let mut read = [[0; 8]; N];
    let mut info = [0; 64];
    info[5] = size_of_val(&read) as u32;
    put(&mut info, 32, read.as_mut_ptr() as u64);
    let mut a = [0; 36];
    a[0] = fd as u32;
    a[1] = size_of_val(&info) as u32;
    put(&mut a, 8, info.as_mut_ptr() as u64);
    must(bpf(15, &mut a), "the instructions of a program");
    read
}

// systemd 262.2, bpf-firewall.c. The map load occupies two instruction slots.
pub fn firewall(ingress: bool, allow: Option<[i32; 2]>, counts: i32) -> Vec<[u8; 8]> {
    use instruction as i;
    let mut p = vec![
        i(0xbf, 6, 1, 0, 0),
        i(0x61, 7, 6, 16, 0),
        i(0xb4, 8, 0, 0, 0),
    ];
    if let Some([v4, v6]) = allow {
        for (map, proto, size, start) in [(v4, 0x08, 4, 12), (v6, 0xdd86, 16, 8)] {
            p.extend([
                i(0x55, 7, 0, 14, proto),
                i(0xbf, 1, 6, 0, 0),
                i(0xb4, 2, 0, 0, if ingress { start } else { start + size }),
                i(0xbf, 3, 10, 0, 0),
                i(0x07, 3, 0, 0, -size),
                i(0xb4, 4, 0, 0, size),
                i(0x85, 0, 0, 0, 26),
                i(0x18, 1, 1, 0, map),
                [0; 8],
                i(0xbf, 2, 10, 0, 0),
                i(0x07, 2, 0, 0, -size - 4),
                i(0x62, 2, 0, 0, size * 8),
                i(0x85, 0, 0, 0, 1),
                i(0x15, 0, 0, 1, 0),
                i(0x44, 8, 0, 0, 1),
            ]);
        }
        p.push(i(0x44, 8, 0, 0, 2));
    }
    p.extend([
        i(0xb7, 0, 0, 0, 1),
        i(0x55, 8, 0, 1, 2),
        i(0xb7, 0, 0, 0, 0),
        i(0x15, 0, 0, 21, 0),
    ]);
    for key in 0..2 {
        p.extend([
            i(0xb7, 0, 0, 0, key),
            i(0x63, 10, 0, -4, 0),
            i(0xbf, 2, 10, 0, 0),
            i(0x07, 2, 0, 0, -4),
            i(0x18, 1, 1, 0, counts),
            [0; 8],
            i(0x85, 0, 0, 0, 1),
            i(0x15, 0, 0, 2, 0),
            if key == 0 {
                i(0xb7, 1, 0, 0, 1)
            } else {
                i(0x61, 1, 6, 0, 0)
            },
            i(0xdb, 0, 1, 0, 0),
        ]);
    }
    p.extend([i(0xb7, 0, 0, 0, 1), EXIT]);
    p
}

pub fn change(command: u64, group: &File, fd: i32, hook: u32, flags: u32) -> Result<u64, i32> {
    let mut a = [0; 36];
    a[..4].copy_from_slice(&[group.as_raw_fd() as u32, fd as u32, hook, flags]);
    bpf(command, &mut a)
}

pub fn query(group: &File, hook: u32) -> Vec<u32> {
    let mut ids = [0; 8];
    let mut a = [0; 36];
    a[..3].copy_from_slice(&[group.as_raw_fd() as u32, hook, 1]);
    put(&mut a, 16, ids.as_mut_ptr() as u64);
    a[6] = ids.len() as u32;
    bpf(16, &mut a).unwrap();
    ids[..a[6] as usize].to_vec()
}

pub fn localhost() -> [i32; 2] {
    let v4 = map(TRIE, 8, 1).unwrap();
    let v6 = map(TRIE, 20, 1).unwrap();
    element(2, v4, &[8, 127], 1, 0).unwrap();
    element(2, v6, &[128, 0, 0, 0, 1 << 24], 1, 0).unwrap();
    [v4, v6]
}

pub fn counters(fd: i32) -> [u64; 2] {
    [0, 1].map(|index| element(1, fd, &[index], 0, 0).unwrap())
}
