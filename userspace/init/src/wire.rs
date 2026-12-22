//! What the tools and the manager say to each other: the tool sends its name
//! and arguments, the manager what to print and the status to end with.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;

/// Where the manager listens.
pub const SOCKET: &str = "/run/systemd/manager";

/// Is there while the journal writer that ran last has failed, and the
/// journal files lack what the manager keeps.
pub const WRITER_FAILED: &str = "/run/systemd/journal/writer-failed";

/// The longest request taken.
pub const REQUEST_MAX: usize = 64 * 1024;

pub const OUT: u8 = 1;
pub const ERR: u8 = 2;
/// The status to end with, in four bytes. Nothing follows it.
pub const END: u8 = 3;

/// A request: its length, then each argument with a NUL after it.
pub fn request(arguments: &[String]) -> Vec<u8> {
    let body: Vec<u8> = arguments
        .iter()
        .flat_map(|argument| argument.bytes().chain([0]))
        .collect();
    let mut request = (body.len() as u32).to_le_bytes().to_vec();
    request.extend(body);
    request
}

/// Takes a whole request out of what has arrived. `Err` if it is too long.
pub fn parse_request(bytes: &[u8]) -> Result<Option<Vec<String>>, ()> {
    let Some((length, body)) = bytes.split_first_chunk::<4>() else {
        return Ok(None);
    };
    let length = u32::from_le_bytes(*length) as usize;
    if length > REQUEST_MAX {
        return Err(());
    }
    Ok(body.get(..length).map(|body| {
        let body = body.strip_suffix(&[0]).unwrap_or(body);
        body.split(|byte| *byte == 0)
            .map(|argument| String::from_utf8_lossy(argument).into_owned())
            .collect()
    }))
}

/// Adds one part of an answer to `out`.
pub fn frame(kind: u8, data: &[u8], out: &mut Vec<u8>) {
    out.push(kind);
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(data);
}

/// Asks the manager and prints its answer as it comes. Returns the status to
/// end with.
pub fn ask(arguments: &[String]) -> io::Result<i32> {
    let mut socket = UnixStream::connect(SOCKET)?;
    socket.write_all(&request(arguments))?;
    loop {
        let mut header = [0; 5];
        socket.read_exact(&mut header)?;
        let [kind, length @ ..] = header;
        let mut data = vec![0; u32::from_le_bytes(length) as usize];
        socket.read_exact(&mut data)?;
        match kind {
            OUT => {
                let mut out = io::stdout().lock();
                // Whoever read it may have had enough, as `head` has.
                if out.write_all(&data).and_then(|()| out.flush()).is_err() {
                    return Ok(0);
                }
            }
            ERR => io::stderr().write_all(&data)?,
            _ => {
                let status = data.first_chunk::<4>().copied().unwrap_or([1, 0, 0, 0]);
                return Ok(i32::from_le_bytes(status));
            }
        }
    }
}
