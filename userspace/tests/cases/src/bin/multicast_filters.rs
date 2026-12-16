//! The RFC 3678 group and source requests, IPv4's older filter form,
//! and the interface view of a socket membership.
use cases::{
    net::{raw, set_opt, AF_INET, AF_INET6},
    netlink::{dump, ifaddrmsg, open, Request, NLM_F_DUMP},
};
use std::{
    net::{IpAddr, UdpSocket},
    os::fd::AsRawFd,
};

fn get(socket: &UdpSocket, level: i32, name: i32, data: &mut [u8]) -> usize {
    let mut len = data.len() as u32;
    // SAFETY: both the request and the result fit in data.
    let result = unsafe {
        raw::getsockopt(
            socket.as_raw_fd(),
            level,
            name,
            data.as_mut_ptr().cast(),
            &mut len,
        )
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    len as usize
}

fn storage(ip: IpAddr) -> [u8; 128] {
    let mut bytes = [0; 128];
    match ip {
        IpAddr::V4(addr) => {
            bytes[0] = AF_INET as u8;
            bytes[4..8].copy_from_slice(&addr.octets());
        }
        IpAddr::V6(addr) => {
            bytes[0] = AF_INET6 as u8;
            bytes[8..24].copy_from_slice(&addr.octets());
        }
    }
    bytes
}

fn main() {
    for (any, group, src, level) in [
        ("0.0.0.0:0", "239.3.1.7", "127.0.0.1", 0),
        ("[::]:0", "ff02::77", "::1", 41),
    ] {
        let socket = UdpSocket::bind(any).unwrap();
        let mut req = [0; 136];
        req[0] = 1;
        req[8..].copy_from_slice(&storage(group.parse().unwrap()));
        let mut source = [0; 264];
        source[..136].copy_from_slice(&req);
        source[136..].copy_from_slice(&storage(src.parse().unwrap()));
        set_opt(&socket, level, 42, &req).unwrap();
        let request = Request::new(58, NLM_F_DUMP, 7, &ifaddrmsg(req[8], 0, 0, 0));
        let list = dump(&open(0), request, 58, 7);
        let group = if level == 0 {
            &req[12..16]
        } else {
            &req[16..32]
        };
        assert!(
            list.iter()
                .any(|msg| msg.attr(8, 7).as_deref() == Some(group)),
            "{group:?}"
        );
        set_opt(&socket, level, 43, &source).unwrap();
        let mut filter = [0; 272];
        filter[..136].copy_from_slice(&req);
        filter[140] = 1;
        assert_eq!(get(&socket, level, 48, &mut filter), 272);
        assert_eq!(filter[136], 0);
        assert_eq!(&filter[144..], &source[136..]);
        set_opt(&socket, level, 44, &source).unwrap();
        filter[136] = 1;
        set_opt(&socket, level, 48, &filter).unwrap();
        set_opt(&socket, level, 47, &source).unwrap();
        assert_eq!(
            set_opt(&socket, level, 45, &req)
                .unwrap_err()
                .raw_os_error(),
            Some(99)
        );
        set_opt(&socket, level, 46, &source).unwrap();
        set_opt(&socket, level, 45, &req).unwrap();
    }
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    let group = [239u8, 3, 4, 5];
    let local = [127, 0, 0, 1];
    set_opt(&socket, 0, 35, &[group, local]).unwrap();
    let mut filter = [
        239, 3, 4, 5, 127, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 127, 0, 0, 2u8,
    ];
    set_opt(&socket, 0, 41, &filter).unwrap();
    filter[8] = 0;
    filter[16..].fill(0);
    assert_eq!(get(&socket, 0, 41, &mut filter), 20);
    assert_eq!(filter[8], 1);
    assert_eq!(&filter[16..], &[127, 0, 0, 2]);
}
