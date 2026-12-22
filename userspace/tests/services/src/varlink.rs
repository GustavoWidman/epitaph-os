//! Varlink client helpers for `services::managed_oom`.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::Duration;

pub const SOCKET: &str = "/run/systemd/io.systemd.ManagedOOM";

fn connect() -> io::Result<UnixStream> {
    let stream = UnixStream::connect(SOCKET)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(stream)
}

fn send_frame(stream: &mut UnixStream, json: &str) -> io::Result<()> {
    stream.write_all(json.as_bytes())?;
    stream.write_all(&[0])?;
    stream.flush()
}

fn read_frame(stream: &mut UnixStream) -> io::Result<String> {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before NUL",
                ))
            }
            Ok(_) if byte[0] == 0 => {
                return String::from_utf8(bytes)
                    .map_err(|e| io::Error::other(format!("invalid UTF-8: {e}")));
            }
            Ok(_) => bytes.push(byte[0]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn expect_closed(mut stream: UnixStream, what: &str) -> io::Result<()> {
    let mut byte = [0u8; 1];
    match stream.read(&mut byte) {
        Ok(0) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(())
        }
        Ok(_) => Err(io::Error::other(format!(
            "{what}: server sent unexpected data"
        ))),
        Err(e) => Err(io::Error::other(format!("{what}: unexpected error: {e}"))),
    }
}

fn check_introspection() -> io::Result<()> {
    let mut stream = connect()?;
    send_frame(&mut stream, r#"{"method":"org.varlink.service.GetInfo"}"#)?;
    let info = read_frame(&mut stream)?;
    if !info.contains("io.systemd.ManagedOOM")
        || !info.contains("org.varlink.service")
        || !info.contains("https://github.com/GustavoWidman/epitaph-os")
    {
        return Err(io::Error::other(format!("unexpected GetInfo: {info}")));
    }

    send_frame(
        &mut stream,
        r#"{"method":"org.varlink.service.GetInterfaceDescription","parameters":{"interface":"io.systemd.ManagedOOM"}}"#,
    )?;
    let desc = read_frame(&mut stream)?;
    if !desc.contains("SubscribeManagedOOMCGroups") || !desc.contains("SubscriptionTaken") {
        return Err(io::Error::other(format!(
            "unexpected GetInterfaceDescription: {desc}"
        )));
    }
    Ok(())
}

fn check_bad_peers() -> io::Result<()> {
    // Malformed JSON closes only that connection.
    let mut malformed = connect()?;
    send_frame(&mut malformed, "{not json")?;
    expect_closed(malformed, "malformed JSON")?;

    // Truncated message (EOF before NUL) closes only that connection.
    let mut truncated = connect()?;
    truncated.write_all(br#"{"method":"org.varlink.service.GetInfo""#)?;
    truncated.shutdown(Shutdown::Write)?;
    expect_closed(truncated, "truncated frame")?;

    // Oversized message (> 64 KiB without NUL) closes only that connection.
    let mut oversized = connect()?;
    let chunk = [b'a'; 4096];
    for _ in 0..17 {
        if oversized.write_all(&chunk).is_err() {
            break;
        }
    }
    expect_closed(oversized, "oversized frame")?;

    Ok(())
}

pub fn subscribe(log_path: &str) -> io::Result<()> {
    check_introspection()?;

    let mut stream = connect()?;
    send_frame(
        &mut stream,
        r#"{"method":"io.systemd.ManagedOOM.SubscribeManagedOOMCGroups","more":true}"#,
    )?;
    let initial = read_frame(&mut stream)?;
    if !initial.contains(r#""continues":true"#) {
        return Err(io::Error::other(format!(
            "initial reply missing continues: {initial}"
        )));
    }

    // A second streaming subscription from systemd-oomd.service gets SubscriptionTaken.
    let mut second = connect()?;
    send_frame(
        &mut second,
        r#"{"method":"io.systemd.ManagedOOM.SubscribeManagedOOMCGroups","more":true}"#,
    )?;
    let taken = read_frame(&mut second)?;
    if !taken.contains("io.systemd.ManagedOOM.SubscriptionTaken") {
        return Err(io::Error::other(format!(
            "expected SubscriptionTaken, got: {taken}"
        )));
    }
    drop(second);

    // Hostile peers must not disrupt our active subscription.
    check_bad_peers()?;

    let mut log = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(log_path)?;
    writeln!(log, "{initial}")?;
    log.flush()?;

    let ready = Command::new("systemd-notify").arg("--ready").status()?;
    if !ready.success() {
        return Err(io::Error::other("systemd-notify --ready failed"));
    }

    loop {
        match read_frame(&mut stream) {
            Ok(update) => {
                writeln!(log, "{update}")?;
                log.flush()?;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e),
        }
    }
}

pub fn denied() -> io::Result<()> {
    let mut stream = connect()?;
    send_frame(
        &mut stream,
        r#"{"method":"io.systemd.ManagedOOM.SubscribeManagedOOMCGroups","more":true}"#,
    )?;
    let reply = read_frame(&mut stream)?;
    if !reply.contains("org.varlink.service.PermissionDenied") {
        return Err(io::Error::other(format!(
            "expected PermissionDenied, got: {reply}"
        )));
    }
    Ok(())
}
