//! Incremental EXTERNAL authentication on a Unix connection. Start a client
//! with feed(&[]). Write each step's output before sending any messages.
//! On an error discard the connection.

use crate::{Error, Result};

/// How a client introduces itself.
#[derive(Clone, Copy, Debug)]
pub enum External {
    /// Send the hex-encoded decimal uid with AUTH.
    Initial(u32),
    /// Let the server use the socket credentials, as sd-bus does.
    Peer,
    /// Ask for mechanisms first, as godbus does, then use socket credentials.
    Probe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pending,
    Ready { unix_fd: bool },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Step {
    /// The first byte after BEGIN belongs to the binary message stream.
    pub consumed: usize,
    pub send: Vec<u8>,
    pub status: Status,
}

#[derive(Default)]
struct Line(Vec<u8>);

impl Line {
    fn push(&mut self, byte: u8) -> Result<Option<String>> {
        // Bound incomplete lines using sd-bus's BUS_AUTH_SIZE_MAX.
        if self.0.len() >= 64 * 1024 {
            return Err(Error::AuthLength);
        }
        if self.0.last() == Some(&b'\r') {
            if byte != b'\n' {
                return Err(Error::AuthProtocol);
            }
            self.0.pop();
            return String::from_utf8(std::mem::take(&mut self.0))
                .map(Some)
                .map_err(|_| Error::AuthProtocol);
        }
        if !matches!(byte, b' '..=b'~' | b'\r') {
            return Err(Error::AuthProtocol);
        }
        self.0.push(byte);
        Ok(None)
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

fn split(line: &str) -> (&str, &str) {
    line.split_once(' ')
        .map_or((line, ""), |(cmd, arg)| (cmd, arg.trim_start_matches(' ')))
}

#[derive(Clone, Copy, PartialEq)]
enum ServerState {
    Nul,
    Auth,
    Challenge,
    Accepted,
    Ready,
}

/// The uid must come from SO_PEERCRED. The GUID identifies the listening
/// socket and is shared by all connections to it.
pub struct Server {
    uid: u32,
    guid: [u8; 16],
    allow_fds: bool,
    negotiated: bool,
    state: ServerState,
    line: Line,
}

impl Server {
    pub fn new(peer_uid: u32, guid: [u8; 16], allow_fds: bool) -> Self {
        Self {
            uid: peer_uid,
            guid,
            allow_fds,
            negotiated: false,
            state: ServerState::Nul,
            line: Line::default(),
        }
    }

    pub fn feed(&mut self, input: &[u8]) -> Result<Step> {
        let mut send = Vec::new();
        let mut consumed = 0;
        for &byte in input {
            if self.state == ServerState::Ready {
                break;
            }
            consumed += 1;
            if self.state == ServerState::Nul {
                if byte != 0 {
                    return Err(Error::AuthProtocol);
                }
                self.state = ServerState::Auth;
            } else if let Some(line) = self.line.push(byte)? {
                self.dispatch(&line, &mut send)?;
            }
        }
        let status = if self.state == ServerState::Ready {
            Status::Ready {
                unix_fd: self.negotiated,
            }
        } else {
            Status::Pending
        };
        Ok(Step {
            consumed,
            send,
            status,
        })
    }

    fn reject(&mut self, out: &mut Vec<u8>) {
        self.state = ServerState::Auth;
        self.negotiated = false;
        out.extend_from_slice(b"REJECTED EXTERNAL\r\n");
    }

    fn identity(&mut self, id: &str, out: &mut Vec<u8>) {
        // dbus-broker sasl.c accepts empty DATA for the kernel-supplied
        // identity. Any explicit identity must be exactly that decimal uid.
        if !id.is_empty() && id != hex(self.uid.to_string().as_bytes()) {
            self.reject(out);
            return;
        }
        self.state = ServerState::Accepted;
        out.extend_from_slice(b"OK ");
        out.extend_from_slice(hex(&self.guid).as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    fn dispatch(&mut self, line: &str, out: &mut Vec<u8>) -> Result<()> {
        use ServerState::*;
        let (cmd, arg) = split(line);
        match (self.state, cmd, arg) {
            (Auth, "AUTH", mechanism) => match split(mechanism) {
                ("EXTERNAL", "") => {
                    self.state = Challenge;
                    out.extend_from_slice(b"DATA\r\n");
                }
                ("EXTERNAL", id) => self.identity(id, out),
                _ => self.reject(out),
            },
            (Challenge, "DATA", id) => self.identity(id, out),
            (Accepted, "NEGOTIATE_UNIX_FD", "") if self.allow_fds => {
                self.negotiated = true;
                out.extend_from_slice(b"AGREE_UNIX_FD\r\n");
            }
            (Accepted, "BEGIN", "") => self.state = Ready,
            (_, "BEGIN", _) => return Err(Error::AuthProtocol),
            (Challenge | Accepted, "CANCEL", "") | (_, "ERROR", _) => self.reject(out),
            _ => out.extend_from_slice(b"ERROR\r\n"),
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum ClientState {
    Start,
    Mechanisms,
    Challenge,
    Ok,
    Agreement,
    Ready,
}

pub struct Client {
    external: External,
    request_fds: bool,
    negotiated: bool,
    state: ClientState,
    line: Line,
    guid: Option<String>,
}

impl Client {
    pub fn new(external: External, request_fds: bool) -> Self {
        Self {
            external,
            request_fds,
            negotiated: false,
            state: ClientState::Start,
            line: Line::default(),
            guid: None,
        }
    }

    /// The server's hex GUID, available after OK.
    pub fn guid(&self) -> Option<&str> {
        self.guid.as_deref()
    }

    pub fn feed(&mut self, input: &[u8]) -> Result<Step> {
        let mut send = Vec::new();
        if self.state == ClientState::Start {
            send.push(0);
            match self.external {
                External::Probe => {
                    send.extend_from_slice(b"AUTH\r\n");
                    self.state = ClientState::Mechanisms;
                }
                External::Initial(uid) => {
                    send.extend_from_slice(b"AUTH EXTERNAL ");
                    send.extend_from_slice(hex(uid.to_string().as_bytes()).as_bytes());
                    send.extend_from_slice(b"\r\n");
                    self.state = ClientState::Ok;
                }
                External::Peer => self.challenge(&mut send),
            }
        }
        let mut consumed = 0;
        for &byte in input {
            if self.state == ClientState::Ready {
                break;
            }
            consumed += 1;
            if let Some(line) = self.line.push(byte)? {
                self.dispatch(&line, &mut send)?;
            }
        }
        let status = if self.state == ClientState::Ready {
            Status::Ready {
                unix_fd: self.negotiated,
            }
        } else {
            Status::Pending
        };
        Ok(Step {
            consumed,
            send,
            status,
        })
    }

    fn challenge(&mut self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"AUTH EXTERNAL\r\n");
        self.state = ClientState::Challenge;
    }

    fn begin(&mut self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"BEGIN\r\n");
        self.state = ClientState::Ready;
    }

    fn dispatch(&mut self, line: &str, out: &mut Vec<u8>) -> Result<()> {
        let (cmd, arg) = split(line);
        match (self.state, cmd, arg) {
            (ClientState::Mechanisms, "REJECTED", list)
                if list.split_ascii_whitespace().any(|m| m == "EXTERNAL") =>
            {
                self.challenge(out)
            }
            (ClientState::Challenge, "DATA", "") => {
                out.extend_from_slice(b"DATA\r\n");
                self.state = ClientState::Ok;
            }
            (ClientState::Ok, "OK", guid)
                if guid.len() == 32 && guid.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                self.guid = Some(guid.into());
                if self.request_fds {
                    self.state = ClientState::Agreement;
                    out.extend_from_slice(b"NEGOTIATE_UNIX_FD\r\n");
                } else {
                    self.begin(out);
                }
            }
            (ClientState::Agreement, "AGREE_UNIX_FD", "") => {
                self.negotiated = true;
                self.begin(out);
            }
            // Like sd-bus, allow a connection without descriptor passing.
            (ClientState::Agreement, "ERROR", _) => self.begin(out),
            (_, "REJECTED" | "ERROR", _) => return Err(Error::AuthRejected),
            _ => return Err(Error::AuthProtocol),
        }
        Ok(())
    }
}
