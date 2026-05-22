use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) struct GdbClient {
    stream: TcpStream,
}

impl GdbClient {
    pub(crate) fn connect(addr: SocketAddr, timeout: Duration) -> Result<Self, String> {
        let deadline = Instant::now() + timeout;
        loop {
            match TcpStream::connect(addr) {
                Ok(stream) => {
                    stream
                        .set_nodelay(true)
                        .map_err(|err| format!("failed to configure gdbstub socket: {err}"))?;
                    stream
                        .set_read_timeout(Some(Duration::from_millis(200)))
                        .map_err(|err| {
                            format!("failed to configure gdbstub read timeout: {err}")
                        })?;
                    stream
                        .set_write_timeout(Some(Duration::from_millis(200)))
                        .map_err(|err| {
                            format!("failed to configure gdbstub write timeout: {err}")
                        })?;
                    return Ok(Self { stream });
                }
                Err(err) if Instant::now() < deadline => {
                    let _ = err;
                    thread::sleep(Duration::from_millis(50));
                }
                Err(err) => return Err(format!("failed to connect to gdbstub at {addr}: {err}")),
            }
        }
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

    #[allow(dead_code)]
    pub(crate) fn write_byte(&mut self, address: u64, value: u8) -> Result<(), String> {
        self.write_memory(address, &[value])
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
