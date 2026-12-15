//! QEMU's gdbstub, over a Unix socket of the machine's own, and the client
//! that looks into the machine through it.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::utils::path_as_str;

/// The most bytes one packet reads or writes: QEMU's packets hold 4 KiB, in
/// two digits a byte.
pub(crate) const MAX_MEMORY: usize = 1024;

/// Where a machine's gdbstub listens. The socket goes with this.
pub(crate) struct GdbSocket(PathBuf);

impl GdbSocket {
    /// A socket no other machine uses. It lies in the temporary directory,
    /// since a build directory's path may be longer than a socket's may be.
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        Self(env::temp_dir().join(format!("epitaph-{}-{number}.gdb", process::id())))
    }

    /// The arguments that have QEMU listen on it, with the machine running.
    pub(crate) fn args(&self) -> Result<[String; 2], String> {
        let path = path_as_str(&self.0)?;
        Ok(["-gdb".into(), format!("unix:{path},server=on,wait=off")])
    }
}

impl Drop for GdbSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// A connection to a gdbstub. QEMU stops the machine when it is made.
pub(crate) struct GdbClient {
    stream: UnixStream,
}

impl GdbClient {
    pub(crate) fn connect(socket: &GdbSocket, timeout: Duration) -> Result<Self, String> {
        let deadline = Instant::now() + timeout;
        let stream = loop {
            match UnixStream::connect(&socket.0) {
                Ok(stream) => break stream,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
                Err(err) => {
                    return Err(format!(
                        "failed to connect to gdbstub at {}: {err}",
                        socket.0.display()
                    ))
                }
            }
        };
        let limit = Some(Duration::from_millis(200));
        stream
            .set_read_timeout(limit)
            .and_then(|()| stream.set_write_timeout(limit))
            .map_err(|err| format!("failed to configure gdbstub socket: {err}"))?;
        Ok(Self { stream })
    }

    pub(crate) fn interrupt(&mut self) -> Result<String, String> {
        self.stream
            .write_all(&[0x03])
            .map_err(|err| format!("failed to interrupt gdbstub target: {err}"))?;

        match self.read_packet_until(Instant::now() + Duration::from_millis(500)) {
            Ok(reply) if is_stop_reply(&reply) => Ok(reply),
            Ok(reply) => Err(format!(
                "gdbstub returned non-stop reply after interrupt: {reply}"
            )),
            Err(_) => self.query_stop(),
        }
    }

    pub(crate) fn write_memory(&mut self, address: u64, bytes: &[u8]) -> Result<(), String> {
        let mut body = String::new();
        write!(&mut body, "M{address:x},{:x}:", bytes.len())
            .map_err(|err| format!("failed to format gdbstub memory write packet: {err}"))?;
        for byte in bytes {
            write!(&mut body, "{byte:02x}")
                .map_err(|err| format!("failed to format gdbstub memory write packet: {err}"))?;
        }
        let reply = self.send_packet(&body)?;
        if reply == "OK" {
            Ok(())
        } else {
            Err(format!("gdbstub memory write failed: {reply}"))
        }
    }

    /// Reads up to [`MAX_MEMORY`] bytes at `address` as the selected CPU
    /// translates it. `None` where nothing is mapped.
    pub(crate) fn read_memory(
        &mut self,
        address: u64,
        len: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        let reply = self.send_packet(&format!("m{address:x},{len:x}"))?;
        if reply.starts_with('E') {
            return Ok(None);
        }
        parse_hex(&reply).map(Some)
    }

    /// The machine's CPUs, as [`GdbClient::select`] takes them.
    pub(crate) fn cpus(&mut self) -> Result<Vec<String>, String> {
        let mut cpus = Vec::new();
        let mut reply = self.send_packet("qfThreadInfo")?;
        while let Some(listed) = reply.strip_prefix('m') {
            cpus.extend(listed.split(',').map(str::to_string));
            reply = self.send_packet("qsThreadInfo")?;
        }
        Ok(cpus)
    }

    /// Has later packets read the registers and translations of `cpu`.
    pub(crate) fn select(&mut self, cpu: &str) -> Result<(), String> {
        match self.send_packet(&format!("Hg{cpu}"))?.as_str() {
            "OK" => Ok(()),
            reply => Err(format!("gdbstub has no CPU {cpu}: {reply}")),
        }
    }

    /// The selected CPU's registers, in the order gdb numbers them.
    pub(crate) fn registers(&mut self) -> Result<Vec<u8>, String> {
        let reply = self.send_packet("g")?;
        parse_hex(&reply)
    }

    /// Runs a command of QEMU's monitor and returns what it prints.
    pub(crate) fn monitor(&mut self, command: &str) -> Result<String, String> {
        let mut body = String::from("qRcmd,");
        for byte in command.bytes() {
            let _ = write!(body, "{byte:02x}");
        }
        let mut printed = Vec::new();
        let mut reply = self.send_packet(&body)?;
        while let Some(piece) = reply.strip_prefix('O').filter(|_| reply != "OK") {
            printed.extend(parse_hex(piece)?);
            reply = self.read_packet()?;
        }
        match reply.as_str() {
            "OK" => Ok(String::from_utf8_lossy(&printed).into_owned()),
            _ => Err(format!("QEMU refused the command {command:?}: {reply}")),
        }
    }

    /// Lets the machine run on without a debugger.
    pub(crate) fn detach(mut self) -> Result<(), String> {
        self.send_packet("D").map(drop)
    }

    pub(crate) fn continue_exec(&mut self) -> Result<(), String> {
        self.write_packet("c").map(|_| ())
    }

    fn query_stop(&mut self) -> Result<String, String> {
        let early_replies = self.write_packet("?")?;
        if let Some(reply) = early_replies.into_iter().find(|reply| is_stop_reply(reply)) {
            let _ = self.read_packet_until(Instant::now() + Duration::from_millis(100));
            return Ok(reply);
        }
        self.read_packet()
    }

    fn send_packet(&mut self, body: &str) -> Result<String, String> {
        let early_replies = self.write_packet(body)?;
        if let Some(reply) = early_replies.into_iter().next() {
            return Err(format!(
                "gdbstub returned asynchronous packet while writing {body:?}: {reply}"
            ));
        }
        self.read_packet()
    }

    fn write_packet(&mut self, body: &str) -> Result<Vec<String>, String> {
        let checksum = body
            .bytes()
            .fold(0u8, |checksum, byte| checksum.wrapping_add(byte));
        let packet = format!("${body}#{checksum:02x}");
        self.stream
            .write_all(packet.as_bytes())
            .map_err(|err| format!("failed to write gdbstub packet {body:?}: {err}"))?;

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut early_replies = Vec::new();
        loop {
            match self.read_byte_until(deadline, "gdbstub ack")? {
                b'+' => return Ok(early_replies),
                b'-' => return Err(format!("gdbstub rejected packet {body:?}")),
                b'$' => early_replies.push(self.read_packet_body()?),
                0x03 => {}
                other => {
                    return Err(format!(
                        "gdbstub rejected packet {body:?} with byte 0x{other:02x}"
                    ));
                }
            }
        }
    }

    fn read_packet(&mut self) -> Result<String, String> {
        self.read_packet_until(Instant::now() + Duration::from_secs(5))
    }

    fn read_packet_until(&mut self, deadline: Instant) -> Result<String, String> {
        loop {
            match self.read_byte_until(deadline, "gdbstub packet start")? {
                b'$' => return self.read_packet_body(),
                b'+' => continue,
                0x03 => continue,
                other => return Err(format!("unexpected gdbstub byte 0x{other:02x}")),
            }
        }
    }

    fn read_byte_until(&mut self, deadline: Instant, context: &str) -> Result<u8, String> {
        loop {
            let mut byte = [0u8; 1];
            match self.stream.read_exact(&mut byte) {
                Ok(()) => return Ok(byte[0]),
                Err(err)
                    if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
                        && Instant::now() < deadline =>
                {
                    continue;
                }
                Err(err) => return Err(format!("failed to read {context}: {err}")),
            }
        }
    }

    fn read_packet_body(&mut self) -> Result<String, String> {
        let mut body = Vec::new();
        let mut checksum = 0u8;
        loop {
            let mut byte = [0u8; 1];
            self.stream
                .read_exact(&mut byte)
                .map_err(|err| format!("failed to read gdbstub packet body: {err}"))?;
            if byte[0] == b'#' {
                break;
            }
            checksum = checksum.wrapping_add(byte[0]);
            body.push(byte[0]);
        }

        let mut expected = [0u8; 2];
        self.stream
            .read_exact(&mut expected)
            .map_err(|err| format!("failed to read gdbstub checksum: {err}"))?;
        let expected = parse_hex_byte(expected)?;
        if checksum != expected {
            self.stream
                .write_all(b"-")
                .map_err(|err| format!("failed to reject gdbstub packet checksum: {err}"))?;
            return Err("gdbstub packet checksum mismatch".to_string());
        }

        self.stream
            .write_all(b"+")
            .map_err(|err| format!("failed to ack gdbstub packet: {err}"))?;
        String::from_utf8(body).map_err(|err| format!("gdbstub packet is not utf-8: {err}"))
    }
}

fn is_stop_reply(reply: &str) -> bool {
    reply.starts_with('T') || reply.starts_with('S')
}

fn parse_hex(digits: &str) -> Result<Vec<u8>, String> {
    let (pairs, rest) = digits.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return Err("gdbstub sent half a byte".to_string());
    }
    pairs.iter().copied().map(parse_hex_byte).collect()
}

fn parse_hex_byte(bytes: [u8; 2]) -> Result<u8, String> {
    let high = parse_hex_nibble(bytes[0])?;
    let low = parse_hex_nibble(bytes[1])?;
    Ok((high << 4) | low)
}

fn parse_hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex digit 0x{byte:02x} in gdbstub packet")),
    }
}
