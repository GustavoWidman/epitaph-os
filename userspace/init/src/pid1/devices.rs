//! Cgroup device access enforcement (`BPF_PROG_TYPE_CGROUP_DEVICE`) for
//! `DevicePolicy=` and `DeviceAllow=`.

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};

use bpf::device::Instruction;
use unit::config::resources::DeviceFilter;
use unit::devices::{build, parse_proc_devices, DeviceNode};

use super::firewall::{bpf, pointer, Attr};
use crate::sys;

const BPF_PROG_LOAD: u32 = 5;
const BPF_PROG_ATTACH: u32 = 8;
const BPF_PROG_DETACH: u32 = 9;

const BPF_PROG_TYPE_CGROUP_DEVICE: u32 = 15;
const BPF_CGROUP_DEVICE: u32 = 6;
const BPF_F_ALLOW_MULTI: u32 = 2;
const BPF_F_REPLACE: u32 = 4;

#[derive(Default)]
pub struct Devices {
    instructions: Option<Vec<Instruction>>,
    program: Option<OwnedFd>,
}

impl Devices {
    pub fn update(&mut self, path: &str, filter: &DeviceFilter) -> io::Result<()> {
        if !filter.is_active() && self.program.is_none() && self.instructions.is_none() {
            return Ok(());
        }
        let proc_devices = if filter.is_active() {
            fs::read_to_string("/proc/devices")
                .map(|text| parse_proc_devices(&text))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let instructions = build(filter, &proc_devices, stat_node).map_err(io::Error::other)?;
        if instructions == self.instructions && (instructions.is_none() || self.program.is_some()) {
            return Ok(());
        }
        let group = File::open(path)?;
        match instructions {
            Some(code) => {
                let new = load(&code)?;
                if let Some(old) = self.program.as_ref() {
                    match attach(
                        &group,
                        &new,
                        BPF_F_ALLOW_MULTI | BPF_F_REPLACE,
                        old.as_raw_fd() as u32,
                    ) {
                        Ok(()) => {}
                        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
                            attach(&group, &new, BPF_F_ALLOW_MULTI, 0)?;
                            let _ = detach(&group, old);
                        }
                        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                            attach(&group, &new, BPF_F_ALLOW_MULTI, 0)?;
                        }
                        Err(error) => return Err(error),
                    }
                } else {
                    attach(&group, &new, BPF_F_ALLOW_MULTI, 0)?;
                }
                self.program = Some(new);
                self.instructions = Some(code);
            }
            None => {
                if let Some(old) = self.program.as_ref() {
                    match detach(&group, old) {
                        Ok(()) => {}
                        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {}
                        Err(error) => return Err(error),
                    }
                }
                self.program = None;
                self.instructions = None;
            }
        }
        Ok(())
    }
}

fn stat_node(path: &str) -> Option<DeviceNode> {
    let meta = fs::metadata(path).ok()?;
    let kind = meta.file_type();
    let block = if kind.is_block_device() {
        true
    } else if kind.is_char_device() {
        false
    } else {
        return None;
    };
    let rdev = meta.rdev();
    Some(DeviceNode {
        block,
        major: libc::major(rdev) as u32,
        minor: libc::minor(rdev) as u32,
    })
}

fn load(instructions: &[Instruction]) -> io::Result<OwnedFd> {
    let raw: Vec<[u8; Instruction::SIZE]> = instructions
        .iter()
        .map(|instruction| instruction.encode())
        .collect();
    let mut attr: Attr = [0; 36];
    attr[0] = BPF_PROG_TYPE_CGROUP_DEVICE;
    attr[1] = raw.len() as u32;
    pointer(&mut attr, 2, raw.as_ptr() as usize);
    pointer(&mut attr, 4, c"GPL".as_ptr() as usize);
    // Program name at offset 48 (`prog_name`), matching systemd's "sd_devices".
    let mut name = [0u8; 16];
    name[..10].copy_from_slice(b"sd_devices");
    for (index, chunk) in name.as_chunks::<4>().0.iter().enumerate() {
        attr[12 + index] = u32::from_ne_bytes(*chunk);
    }
    sys::owned(bpf(BPF_PROG_LOAD, &attr)?)
}

fn attach(group: &File, program: &OwnedFd, flags: u32, replace_fd: u32) -> io::Result<()> {
    let mut attr: Attr = [0; 36];
    attr[..5].copy_from_slice(&[
        group.as_raw_fd() as u32,
        program.as_raw_fd() as u32,
        BPF_CGROUP_DEVICE,
        flags,
        replace_fd,
    ]);
    bpf(BPF_PROG_ATTACH, &attr).map(drop)
}

fn detach(group: &File, program: &OwnedFd) -> io::Result<()> {
    let mut attr: Attr = [0; 36];
    attr[..3].copy_from_slice(&[
        group.as_raw_fd() as u32,
        program.as_raw_fd() as u32,
        BPF_CGROUP_DEVICE,
    ]);
    bpf(BPF_PROG_DETACH, &attr).map(drop)
}
