//! The pathname of a Unix listener and its descriptor name distinct inodes.

use std::fs::{self, Permissions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};

use crate::identity::{become_user, expect, isolated, must};
use crate::overlays::{attribute, set_attribute};
use crate::raw::{at, call, text, Sys, EACCES, EEXIST, EINVAL, ENODATA, EPERM, ERANGE};

const ROLE: &str = "user.role";
const PROTOCOL: &str = "system.sockprotoname";

pub fn set(fd: u64, name: &str, value: &[u8], flags: u64) -> Result<u64, i32> {
    let name = text(name);
    let args = [
        fd,
        at(&name),
        value.as_ptr() as u64,
        value.len() as u64,
        flags,
    ];
    call(Sys::fsetxattr, args)
}

pub fn remove(fd: u64, name: &str) -> Result<u64, i32> {
    call(Sys::fremovexattr, [fd, at(&text(name))])
}

pub fn get(fd: u64, name: &str) -> Result<Vec<u8>, i32> {
    let name = text(name);
    let read = |buf, len| call(Sys::fgetxattr, [fd, at(&name), buf, len]);
    let size = read(0, 0)?;
    let mut value = vec![0; size as usize];
    expect(read(value.as_mut_ptr() as u64, size), Ok(size), "fgetxattr");
    Ok(value)
}

/// Fails unless `want` are the names of the attributes, each with a NUL.
pub fn names(fd: u64, want: &[u8]) {
    let list = |buf, len| call(Sys::flistxattr, [fd, buf, len]);
    let size = want.len() as u64;
    expect(list(0, 0), Ok(size), "flistxattr size");
    let mut buf = vec![0; want.len()];
    let out = buf.as_mut_ptr() as u64;
    expect(list(out, size - 1), Err(ERANGE), "short list");
    expect(list(out, size), Ok(size), "flistxattr");
    expect(buf.as_slice(), want, "attribute names");
}

/// Leaves the role in place for a check through another descriptor.
pub fn label(fd: u64, protocol: &[u8], role: &[u8]) {
    names(fd, b"system.sockprotoname\0");
    expect(get(fd, PROTOCOL), Ok(protocol.to_vec()), "protocol");
    expect(get(fd, ROLE), Err(ENODATA), "new socket");
    expect(set(fd, ROLE, role, 2), Err(ENODATA), "replace missing");
    expect(set(fd, "user.", role, 0), Err(EINVAL), "empty suffix");
    must(set(fd, ROLE, b"", 1), "empty attribute");
    expect(get(fd, ROLE), Ok(vec![]), "empty value");
    expect(set(fd, ROLE, role, 1), Err(EEXIST), "create existing");
    must(set(fd, "user.a", b"one\0two", 0), "binary attribute");
    must(set(fd, ROLE, role, 2), "replace");
    names(fd, b"user.role\0user.a\0system.sockprotoname\0");
    expect(get(fd, "user.a"), Ok(b"one\0two".to_vec()), "binary value");
    must(remove(fd, "user.a"), "remove");
    expect(remove(fd, "user.a"), Err(ENODATA), "remove twice");
    expect(get(fd, ROLE), Ok(role.to_vec()), "socket role");
}

pub fn listener(path: &str) {
    let listener = must(UnixListener::bind(path), path);
    let fd = listener.as_raw_fd() as u64;
    let (file, name) = (text(path), text(ROLE));
    let arg = [at(&file), at(&name)];
    must(set_attribute(path, ROLE, b"path"), "lsetxattr");
    label(fd, b"UNIX-STREAM\0", b"listen");
    expect(attribute(path, ROLE), Ok(b"path".to_vec()), "lgetxattr");
    let mut buf = [0u8; 32];
    let out = buf.as_mut_ptr() as u64;
    let len = must(call(Sys::listxattr, [arg[0], out, 32]), "listxattr");
    expect(&buf[..len as usize], &b"user.role\0"[..], "node names");
    must(call(Sys::removexattr, arg), "removexattr");
    let value = b"node";
    must(
        call(Sys::setxattr, [arg[0], arg[1], value.as_ptr() as u64, 4, 1]),
        "setxattr",
    );
    let len = must(call(Sys::getxattr, [arg[0], arg[1], out, 32]), "getxattr");
    expect(&buf[..len as usize], value.as_slice(), "node role");

    let _client = must(UnixStream::connect(path), "connect");
    let (accepted, _) = must(listener.accept(), "accept");
    label(accepted.as_raw_fd() as u64, b"UNIX-STREAM\0", b"accepted");
    expect(
        get(fd, ROLE),
        Ok(b"listen".to_vec()),
        "listener after accept",
    );

    must(
        fs::set_permissions(path, Permissions::from_mode(0o777)),
        "chmod",
    );
    isolated(|| {
        become_user(1000, 1000, &[]);
        expect(
            attribute(path, ROLE),
            Ok(value.to_vec()),
            "world-readable node",
        );
        expect(set_attribute(path, ROLE, b""), Err(EPERM), "unowned node");
        expect(get(fd, ROLE), Ok(b"listen".to_vec()), "inherited socket");
        expect(set(fd, ROLE, b"", 0), Err(EPERM), "unowned socket");
        expect(remove(fd, ROLE), Err(EPERM), "removing another owner's tag");
        let (mine, _) = must(UnixStream::pair(), "user socket");
        let mine = mine.as_raw_fd() as u64;
        must(set(mine, ROLE, b"mine", 0), "owner");
        must(call(Sys::fchmod, [mine, 0]), "fchmod");
        expect(get(mine, ROLE), Err(EACCES), "read permission");
        expect(remove(mine, ROLE), Err(EACCES), "write permission");
    });
    must(call(Sys::lremovexattr, arg), "lremovexattr");
    expect(attribute(path, ROLE), Err(ENODATA), "node after removal");
    must(fs::remove_file(path), "unlink socket");
    must(remove(fd, ROLE), "listener after unlink");
}
