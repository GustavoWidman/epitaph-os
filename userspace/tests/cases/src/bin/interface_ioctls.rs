//! The interface ioctls of `linux/sockios.h` on `lo`, as busybox ifconfig,
//! route and udhcpc use them: `SIOCGIFCONF` lists it with 127.0.0.1, its
//! name and index map to each other, its flags, address, netmask, hardware
//! type and MTU read back, the MTU changes and changes back, and a route
//! that `SIOCADDRT` adds shows in `/proc/net/route` until `SIOCDELRT`. Linux
//! takes the calls on any socket: the interface ones on inet, packet and
//! netlink sockets, those of IPv4 addresses and routes on inet and packet
//! ones. `/proc/net/dev` lists `lo`.

use std::ffi::{c_char, c_int, c_ulong, c_ushort, c_void};
use std::fs;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};

use cases::fail;
use cases::net::*;

const RTF_UP: c_ushort = 0x1;

/// `struct ifconf`.
#[repr(C)]
struct IfConf {
    len: c_int,
    buf: *mut c_void,
}

/// `struct sockaddr` holding a `struct sockaddr_in`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Sockaddr {
    family: u16,
    data: [u8; 14],
}

impl Sockaddr {
    fn ipv4(address: Ipv4Addr) -> Self {
        let mut data = [0; 14];
        data[2..6].copy_from_slice(&address.octets());
        Self {
            family: AF_INET as u16,
            data,
        }
    }
}

/// `struct rtentry` of a 64-bit machine.
#[repr(C)]
struct RtEntry {
    pad1: c_ulong,
    dst: Sockaddr,
    gateway: Sockaddr,
    genmask: Sockaddr,
    flags: c_ushort,
    pad2: i16,
    pad3: c_ulong,
    pad4: *mut c_void,
    metric: i16,
    dev: *const c_char,
    mtu: c_ulong,
    window: c_ulong,
    irtt: c_ushort,
}

const _: () = assert!(size_of::<RtEntry>() == 120);

fn main() {
    let lo = if_index("lo");
    let inet = must(socket(AF_INET, SOCK_DGRAM), "socket(AF_INET)");
    let packet = must(socket(AF_PACKET, SOCK_DGRAM), "socket(AF_PACKET)");
    let netlink = must(socket(AF_NETLINK, SOCK_RAW), "socket(AF_NETLINK)");
    for (family, fd) in [("inet", &inet), ("packet", &packet), ("netlink", &netlink)] {
        interface(family, fd, lo);
    }
    for (family, fd) in [("inet", &inet), ("packet", &packet)] {
        ipv4(family, fd);
        route(family, fd);
    }
    mtu(&inet);
    let dev = fs::read_to_string("/proc/net/dev").unwrap_or_else(|err| fail(err));
    if !dev.lines().any(|line| line.trim_start().starts_with("lo:")) {
        fail(format!("/proc/net/dev does not list lo:\n{dev}"));
    }
}

fn request(family: &str, fd: &OwnedFd, call: c_int, name: &str, ifreq: &mut IfReq) {
    must(
        ioctl_ifreq(fd, call, ifreq),
        &format!("{name} on lo through an {family} socket"),
    );
}

/// What every socket answers about `lo`.
fn interface(family: &str, fd: &OwnedFd, lo: c_int) {
    // With no buffer, SIOCGIFCONF says how long the list is.
    let mut conf = IfConf {
        len: 0,
        buf: std::ptr::null_mut(),
    };
    // SAFETY: `conf` is a `struct ifconf` without a buffer.
    let ret = unsafe { raw::ioctl(fd.as_raw_fd(), SIOCGIFCONF, &mut conf as *mut IfConf) };
    must(
        check(ret),
        &format!("SIOCGIFCONF through an {family} socket"),
    );
    let count = conf.len as usize / size_of::<IfReq>();
    let mut list = vec![IfReq::named(""); count + 1];
    conf.len = size_of_val(list.as_slice()) as c_int;
    conf.buf = list.as_mut_ptr().cast();
    // SAFETY: `conf` points at `list`, which has room for `conf.len` bytes.
    let ret = unsafe { raw::ioctl(fd.as_raw_fd(), SIOCGIFCONF, &mut conf as *mut IfConf) };
    must(
        check(ret),
        &format!("SIOCGIFCONF through an {family} socket"),
    );
    let listed = &list[..conf.len as usize / size_of::<IfReq>()];
    if listed.len() != count {
        fail(format!(
            "SIOCGIFCONF through an {family} socket listed {} interfaces, then {count}",
            listed.len()
        ));
    }
    if !listed
        .iter()
        .any(|entry| entry.name() == "lo" && entry.ipv4() == Some(Ipv4Addr::LOCALHOST))
    {
        let names: Vec<String> = listed.iter().map(IfReq::name).collect();
        fail(format!(
            "SIOCGIFCONF through an {family} socket does not list lo with 127.0.0.1: {names:?}"
        ));
    }

    let mut ifreq = IfReq::named("");
    ifreq.set_int(lo);
    request(family, fd, SIOCGIFNAME, "SIOCGIFNAME", &mut ifreq);
    if ifreq.name() != "lo" {
        fail(format!("SIOCGIFNAME of index {lo} named {}", ifreq.name()));
    }
    let mut ifreq = IfReq::named("lo");
    request(family, fd, SIOCGIFINDEX, "SIOCGIFINDEX", &mut ifreq);
    if ifreq.int() != lo {
        fail(format!(
            "SIOCGIFINDEX of lo gave {}, then {lo}",
            ifreq.int()
        ));
    }

    let mut ifreq = IfReq::named("lo");
    request(family, fd, SIOCGIFFLAGS, "SIOCGIFFLAGS", &mut ifreq);
    let want = IFF_UP | IFF_LOOPBACK | IFF_RUNNING;
    if ifreq.flags() & want != want {
        fail(format!(
            "SIOCGIFFLAGS of lo gave {:#x}, without all of {want:#x}",
            ifreq.flags()
        ));
    }
    let mut ifreq = IfReq::named("lo");
    request(family, fd, SIOCGIFHWADDR, "SIOCGIFHWADDR", &mut ifreq);
    if ifreq.addr() != (ARPHRD_LOOPBACK, [0; 14]) {
        fail(format!("SIOCGIFHWADDR of lo gave {:?}", ifreq.addr()));
    }
    let mut ifreq = IfReq::named("lo");
    request(family, fd, SIOCGIFMTU, "SIOCGIFMTU", &mut ifreq);
    if ifreq.int() != LOOPBACK_MTU {
        fail(format!("SIOCGIFMTU of lo gave {}", ifreq.int()));
    }
}

/// The IPv4 address and netmask of `lo`.
fn ipv4(family: &str, fd: &OwnedFd) {
    for (call, name, want) in [
        (SIOCGIFADDR, "SIOCGIFADDR", Ipv4Addr::LOCALHOST),
        (
            SIOCGIFNETMASK,
            "SIOCGIFNETMASK",
            Ipv4Addr::new(255, 0, 0, 0),
        ),
    ] {
        let mut ifreq = IfReq::named("lo");
        request(family, fd, call, name, &mut ifreq);
        if ifreq.ipv4() != Some(want) {
            fail(format!(
                "{name} of lo through an {family} socket gave {:?}, expected {want}",
                ifreq.addr()
            ));
        }
    }
}

/// The routes of `lo` in `/proc/net/route`, as `destination mask` in its
/// hex.
fn routes() -> Vec<String> {
    let table = fs::read_to_string("/proc/net/route").unwrap_or_else(|err| fail(err));
    table
        .lines()
        .skip(1)
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|fields| fields.len() >= 8 && fields[0] == "lo")
        .map(|fields| format!("{} {}", fields[1], fields[7]))
        .collect()
}

/// An address as `/proc/net/route` prints it: the `u32` in memory order,
/// in hex.
fn hex(address: Ipv4Addr) -> String {
    format!("{:08X}", u32::from_ne_bytes(address.octets()))
}

/// 10.11.0.0/16 on `lo` through `SIOCADDRT`, and gone after `SIOCDELRT`.
fn route(family: &str, fd: &OwnedFd) {
    let (dst, mask) = (Ipv4Addr::new(10, 11, 0, 0), Ipv4Addr::new(255, 255, 0, 0));
    let shown = format!("{} {}", hex(dst), hex(mask));
    let dev = c"lo";
    let mut entry = RtEntry {
        pad1: 0,
        dst: Sockaddr::ipv4(dst),
        gateway: Sockaddr::ipv4(Ipv4Addr::UNSPECIFIED),
        genmask: Sockaddr::ipv4(mask),
        flags: RTF_UP,
        pad2: 0,
        pad3: 0,
        pad4: std::ptr::null_mut(),
        metric: 0,
        dev: dev.as_ptr(),
        mtu: 0,
        window: 0,
        irtt: 0,
    };
    for (call, name, present) in [
        (SIOCADDRT, "SIOCADDRT", true),
        (SIOCDELRT, "SIOCDELRT", false),
    ] {
        // SAFETY: `entry` is a `struct rtentry` whose device name outlives
        // the call.
        let ret = unsafe { raw::ioctl(fd.as_raw_fd(), call, &mut entry as *mut RtEntry) };
        must(
            check(ret),
            &format!("{name} of {dst}/16 on lo through an {family} socket"),
        );
        let routes = routes();
        if routes.contains(&shown) != present {
            fail(format!(
                "after {name} of {dst}/16, /proc/net/route lists lo's routes {routes:?}"
            ));
        }
    }
}

/// `SIOCSIFMTU` changes the MTU of `lo` and changes it back.
fn mtu(fd: &OwnedFd) {
    for value in [1500, LOOPBACK_MTU] {
        let mut ifreq = IfReq::named("lo");
        ifreq.set_int(value);
        must(ioctl_ifreq(fd, SIOCSIFMTU, &mut ifreq), "SIOCSIFMTU of lo");
        let mut ifreq = IfReq::named("lo");
        must(ioctl_ifreq(fd, SIOCGIFMTU, &mut ifreq), "SIOCGIFMTU of lo");
        if ifreq.int() != value {
            fail(format!(
                "SIOCSIFMTU of lo to {value} left it {}",
                ifreq.int()
            ));
        }
    }
}

fn check(ret: c_int) -> std::io::Result<c_int> {
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}
