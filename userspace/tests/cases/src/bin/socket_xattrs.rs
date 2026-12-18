//! User attributes on socket nodes and on the sockets themselves.

use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use cases::identity::{expect, must};
use cases::namespaces::{mount, umount};
use cases::overlays::Layers;
use cases::raw::{at, call, text, Sys, E2BIG, EINVAL, ENODATA, ENOSPC, EOPNOTSUPP, ERANGE};
use cases::socket_xattrs::{label, listener, remove, set};

fn limits() {
    let (left, right) = must(UnixStream::pair(), "socketpair");
    let fd = left.as_raw_fd() as u64;
    let add = |name: &str, bytes: &[u8]| set(fd, name, bytes, 0);
    expect(set(fd, "user.x", b"", 4), Err(EINVAL), "unknown flag");
    expect(add("trusted.x", b""), Err(EOPNOTSUPP), "trusted attribute");
    expect(
        add("system.sockprotoname", b""),
        Err(EOPNOTSUPP),
        "protocol",
    );
    let long = format!("user.{}", "x".repeat(251));
    expect(add(&long, b""), Err(ERANGE), "256 byte name");
    let large = vec![1; 65537];
    expect(add("user.x", &large), Err(E2BIG), "oversized value");
    let full = &large[..65536];
    must(add("user.x", full), "first 64 KiB");
    must(add("user.y", full), "second 64 KiB");
    expect(add("user.z", b"x"), Err(ENOSPC), "over 128 KiB");
    expect(
        add("user.x", b"x"),
        Err(ENOSPC),
        "charge before replacement",
    );
    must(add("user.z", b""), "only values count");
    label(right.as_raw_fd() as u64, b"UNIX-STREAM\0", b"other");
    must(remove(fd, "user.y"), "make room");
    must(add("user.x", full), "replace at exactly 128 KiB");
    must(add("user.y", full), "replacement freed the old value");

    for i in 3..128 {
        must(add(&format!("user.{i}"), b""), "fill attribute slots");
    }
    expect(add("user.extra", b""), Err(ENOSPC), "129th attribute");
    expect(
        set(fd, "user.z", b"", 1),
        Err(ENOSPC),
        "charge before CREATE",
    );
    expect(
        set(fd, "user.z", b"", 2),
        Err(ENOSPC),
        "replace at capacity",
    );
    must(remove(fd, "user.z"), "free a slot");
    must(add("user.extra", b""), "reuse a slot");
}

fn main() {
    let dir = "/tmp/socket-xattrs";
    must(std::fs::create_dir_all(dir), dir);
    must(mount("none", dir, "tmpfs", 0), "tmpfs");
    listener(&format!("{dir}/socket"));
    let layers = Layers::new(dir);
    layers.mount("");
    listener(&layers.at("merged/socket"));
    layers.unmount();
    must(umount(dir, 0), "unmount tmpfs");

    let tcp = must(TcpListener::bind("127.0.0.1:0"), "TCP listener");
    let fd = tcp.as_raw_fd() as u64;
    label(fd, b"TCP\0", b"tcp");
    let copy = must(tcp.try_clone(), "duplicate listener");
    let name = text("user.role");
    let mut byte = 0u8;
    let args = [fd, at(&name), (&raw mut byte) as u64, 1];
    expect(call(Sys::fgetxattr, args), Err(ERANGE), "short value");
    must(
        remove(copy.as_raw_fd() as u64, "user.role"),
        "remove via dup",
    );
    expect(remove(fd, "user.role"), Err(ENODATA), "shared attributes");
    limits();
}
