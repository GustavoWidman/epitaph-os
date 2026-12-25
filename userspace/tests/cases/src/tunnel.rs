//! TUN and TAP devices: the calls of `/dev/net/tun`, and packets to write.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;

use crate::identity::expect;
use crate::namespaces::must;
use crate::raw::{call, Sys};

pub const TUNSETIFF: u64 = 0x4004_54ca;
pub const TUNSETPERSIST: u64 = 0x4004_54cb;
pub const TUNSETOWNER: u64 = 0x4004_54cc;
pub const TUNSETGROUP: u64 = 0x4004_54ce;
pub const TUNGETFEATURES: u64 = 0x8004_54cf;
pub const TUNSETOFFLOAD: u64 = 0x4004_54d0;
pub const TUNGETIFF: u64 = 0x8004_54d2;
pub const TUNGETSNDBUF: u64 = 0x8004_54d3;
pub const TUNSETSNDBUF: u64 = 0x4004_54d4;
pub const TUNGETVNETHDRSZ: u64 = 0x8004_54d7;
pub const TUNSETVNETHDRSZ: u64 = 0x4004_54d8;
pub const TUNSETQUEUE: u64 = 0x4004_54d9;
pub const TUNSETIFINDEX: u64 = 0x4004_54da;
pub const TUNSETCARRIER: u64 = 0x4004_54e2;

pub const IFF_TUN: u16 = 0x1;
pub const IFF_TAP: u16 = 0x2;
pub const IFF_NO_CARRIER: u16 = 0x40;
pub const IFF_MULTI_QUEUE: u16 = 0x100;
pub const IFF_ATTACH_QUEUE: u16 = 0x200;
pub const IFF_DETACH_QUEUE: u16 = 0x400;
pub const IFF_PERSIST: u16 = 0x800;
pub const IFF_NO_PI: u16 = 0x1000;
pub const IFF_VNET_HDR: u16 = 0x4000;
pub const IFF_TUN_EXCL: u16 = 0x8000;

pub const TUN_F_CSUM: u64 = 1;
pub const TUN_F_TSO4: u64 = 2;
pub const TUN_F_TSO6: u64 = 4;

/// The virtio header before a packet, without the count of buffers.
pub const VNET: usize = 10;
/// Room for the longest packet and its headers.
pub const ROOM: usize = 65536 + 64;

const O_NONBLOCK: i32 = 0o4000;

/// `struct ifreq` with flags.
pub fn request(name: &str, flags: u16) -> [u8; 40] {
    let mut request = [0; 40];
    request[..name.len()].copy_from_slice(name.as_bytes());
    request[16..18].copy_from_slice(&flags.to_ne_bytes());
    request
}

/// The name in a `struct ifreq`.
pub fn name_in(request: &[u8; 40]) -> String {
    let name: Vec<u8> = request.iter().copied().take_while(|&b| b != 0).collect();
    String::from_utf8_lossy(&name).into()
}

/// An opening of `/dev/net/tun`.
#[derive(Clone)]
pub struct Tunnel {
    pub file: Arc<File>,
    pub name: String,
}

impl Tunnel {
    /// One of no device yet.
    pub fn open() -> Tunnel {
        Tunnel::open_with(0)
    }

    fn open_with(flags: i32) -> Tunnel {
        let mut options = OpenOptions::new();
        let options = options.read(true).write(true).custom_flags(flags);
        Tunnel {
            file: Arc::new(must(options.open("/dev/net/tun"), "/dev/net/tun")),
            name: String::new(),
        }
    }

    /// The device `name`, new or one that waits for a program.
    pub fn new(name: &str, flags: u16) -> Tunnel {
        let mut tunnel = Tunnel::open();
        must(tunnel.join(name, flags), "TUNSETIFF");
        tunnel
    }

    /// [`Tunnel::new`] whose reads do not wait.
    pub fn nonblocking(name: &str, flags: u16) -> Tunnel {
        let mut tunnel = Tunnel::open_with(O_NONBLOCK);
        must(tunnel.join(name, flags), "TUNSETIFF");
        tunnel
    }

    pub fn join(&mut self, name: &str, flags: u16) -> Result<(), i32> {
        let mut request = request(name, flags);
        self.ioctl(TUNSETIFF, request.as_mut_ptr() as u64)?;
        self.name = name_in(&request);
        Ok(())
    }

    /// A call with a number or an address.
    pub fn ioctl(&self, what: u64, arg: u64) -> Result<u64, i32> {
        call(Sys::ioctl, [self.file.as_raw_fd() as u64, what, arg])
    }

    /// A call that takes an `int` by address.
    pub fn set(&self, what: u64, value: i32) -> Result<u64, i32> {
        self.ioctl(what, &raw const value as u64)
    }

    /// A call that returns an `int`.
    pub fn get(&self, what: u64) -> i32 {
        let mut value = 0i32;
        must(self.ioctl(what, &raw mut value as u64), "an int");
        value
    }

    /// The name and the flags of the device.
    pub fn told(&self) -> Result<(String, u16), i32> {
        let mut told = request("", 0);
        self.ioctl(TUNGETIFF, told.as_mut_ptr() as u64)?;
        let flags = u16::from_ne_bytes([told[16], told[17]]);
        Ok((name_in(&told), flags))
    }

    pub fn queue(&self, flags: u16) -> Result<u64, i32> {
        let request = request("", flags);
        self.ioctl(TUNSETQUEUE, request.as_ptr() as u64)
    }

    pub fn write(&self, packet: &[u8]) -> Result<usize, i32> {
        (&*self.file).write(packet).map_err(code)
    }

    pub fn read_up_to(&self, room: usize) -> Result<Vec<u8>, i32> {
        let mut bytes = vec![0; room];
        let length = (&*self.file).read(&mut bytes).map_err(code)?;
        bytes.truncate(length);
        Ok(bytes)
    }

    pub fn read(&self) -> Result<Vec<u8>, i32> {
        self.read_up_to(ROOM)
    }

    /// The next packet that `wanted` takes; others the stack sends on its own
    /// are passed over.
    pub fn read_until(&self, wanted: impl Fn(&[u8]) -> bool) -> Vec<u8> {
        loop {
            let packet = must(self.read(), "a packet");
            if wanted(&packet) {
                return packet;
            }
        }
    }
}

fn code(error: io::Error) -> i32 {
    error.raw_os_error().unwrap_or(0)
}

/// The checksum of `bytes`, RFC 1071.
pub fn checksum(bytes: &[u8]) -> u16 {
    let words = bytes.chunks(2);
    let sum: u32 = words
        .map(|word| u32::from(word[0]) << 8 | u32::from(*word.get(1).unwrap_or(&0)))
        .sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    !((sum & 0xffff) + (sum >> 16)) as u16
}

/// An IPv4 packet with a UDP datagram that has no checksum.
pub fn datagram(from: (Ipv4Addr, u16), to: (Ipv4Addr, u16), data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((28 + data.len() as u16).to_be_bytes());
    packet.extend([0, 0, 0x40, 0, 64, 17, 0, 0]);
    packet.extend(from.0.octets());
    packet.extend(to.0.octets());
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend(from.1.to_be_bytes());
    packet.extend(to.1.to_be_bytes());
    packet.extend((8 + data.len() as u16).to_be_bytes());
    packet.extend([0, 0]);
    packet.extend(data);
    expect(packet.len(), 28 + data.len(), "the length of a datagram");
    packet
}

/// The flags of a TCP segment.
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const ACK: u8 = 16;

/// An IPv4 packet with a TCP segment at `at`, a sequence number and one that
/// is acknowledged. A SYN allows selective acknowledgments.
pub fn segment(
    from: (Ipv4Addr, u16),
    to: (Ipv4Addr, u16),
    at: (u32, u32),
    flags: u8,
    data: &[u8],
) -> Vec<u8> {
    let options: &[u8] = match flags & SYN {
        0 => &[],
        _ => &[2, 4, 5, 180, 1, 1, 4, 2],
    };
    let mut upper = Vec::new();
    upper.extend(from.1.to_be_bytes());
    upper.extend(to.1.to_be_bytes());
    upper.extend(at.0.to_be_bytes());
    upper.extend(at.1.to_be_bytes());
    upper.extend([
        (20 + options.len() as u8) << 2,
        flags,
        0xff,
        0xff,
        0,
        0,
        0,
        0,
    ]);
    upper.extend(options);
    upper.extend(data);
    let mut summed = [from.0.octets(), to.0.octets()].concat();
    summed.extend([0, 6]);
    summed.extend((upper.len() as u16).to_be_bytes());
    summed.extend(&upper);
    let sum = checksum(&summed);
    upper[16..18].copy_from_slice(&sum.to_be_bytes());
    let mut packet = datagram((from.0, 0), (to.0, 0), &[]);
    packet.truncate(20);
    packet[2..4].copy_from_slice(&(20 + upper.len() as u16).to_be_bytes());
    packet[9] = 6;
    packet[10..12].fill(0);
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend(upper);
    packet
}

/// An IPv4 packet with an ICMP echo request from one address to the other.
pub fn ping((from, to): (Ipv4Addr, Ipv4Addr), number: u16) -> Vec<u8> {
    let mut packet = datagram((from, 0), (to, 0), &[]);
    packet[9] = 1;
    packet[10..12].fill(0);
    let sum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet[20..28].copy_from_slice(&[8, 0, 0, 0, 0, 0, 0, 0]);
    packet[26..28].copy_from_slice(&number.to_be_bytes());
    let sum = checksum(&packet[20..]);
    packet[22..24].copy_from_slice(&sum.to_be_bytes());
    packet
}

/// Whether `packet` is an IPv4 UDP datagram with `data`.
pub fn carries(packet: &[u8], data: &[u8]) -> bool {
    packet.len() == 28 + data.len() && packet[9] == 17 && packet.ends_with(data)
}
