//! What `nfsdcld` is asked for, a program that keeps the names of the clients
//! where a restart does not lose them. A message has the same length in both
//! directions, and an answer begins as its question does.

use abi::Errno;
use alloc::vec::Vec;

/// The newest form of the messages. The second one has a place for a name in
/// Kerberos behind that of the client.
const NEWEST: u8 = 2;

/// The version, the command, the status and the number.
const HEAD: usize = 8;
const LEN: usize = 2;
const NAME: usize = 1024;
/// Its length and a hash.
const PRINCIPAL: usize = 1 + 32;

/// Bytes of the longest message.
pub const MOST: usize = HEAD + LEN + NAME + PRINCIPAL;

/// What the program can be asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    /// To keep a name.
    Create(&'a [u8]),
    Remove(&'a [u8]),
    /// To forget those from before the last restart that it was not told of
    /// since.
    EndGrace,
    /// To tell the names from before the last restart.
    BeginGrace,
    /// To say which form it knows.
    Version,
}

impl Command<'_> {
    fn number(&self) -> u8 {
        match self {
            Command::Create(_) => 0,
            Command::Remove(_) => 1,
            Command::EndGrace => 3,
            Command::BeginGrace => 4,
            Command::Version => 5,
        }
    }
}

/// What it says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer<'a> {
    /// One of the names. Others follow.
    Name(&'a [u8]),
    /// All is done. For a [`Command::Version`] there is a number.
    Done(u8),
    Failed(Errno),
}

/// How long all messages of a form are.
pub fn len(version: u8) -> usize {
    match version {
        ..NEWEST => MOST.saturating_sub(PRINCIPAL),
        _ => MOST,
    }
}

/// The form for a program that knows them up to `newest`.
pub fn version(newest: u8) -> u8 {
    newest.clamp(1, NEWEST)
}

/// Puts a question together. `None` if there is no memory for it, or if the name
/// is longer than any.
pub fn question(version: u8, number: u32, command: &Command<'_>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(len(version)).ok()?;
    out.extend_from_slice(&[version, command.number(), 0, 0]);
    out.extend_from_slice(&number.to_ne_bytes());
    if let Command::Create(name) | Command::Remove(name) = command {
        let len = u16::try_from(name.len()).ok()?;
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(name.get(..NAME.min(name.len()))?);
        if name.len() > NAME {
            return None;
        }
    }
    out.resize(len(version), 0);
    Some(out)
}

/// Reads an answer: the number of its question, and what it says.
pub fn answer(version: u8, bytes: &[u8]) -> Result<(u32, Answer<'_>), Errno> {
    if bytes.len() != len(version) {
        return Err(Errno::EINVAL);
    }
    let (head, rest) = bytes.split_first_chunk::<HEAD>().ok_or(Errno::EINVAL)?;
    let [_, _, low, high, number @ ..] = *head;
    let number = u32::from_ne_bytes(number);
    // It is 0 or the negative of an error.
    let status = i16::from_ne_bytes([low, high]);
    let error = match status {
        0 => None,
        _ => Some(Errno::from_raw(status.unsigned_abs()).unwrap_or(Errno::EIO)),
    };
    let said = match error {
        None => Answer::Done(rest.first().copied().unwrap_or(0)),
        Some(Errno::EINPROGRESS) => {
            let (len, name) = rest.split_first_chunk::<LEN>().ok_or(Errno::EINVAL)?;
            let len = usize::from(u16::from_ne_bytes(*len));
            let name = name.get(..NAME).and_then(|name| name.get(..len));
            let name = name.filter(|name| !name.is_empty());
            Answer::Name(name.ok_or(Errno::EINVAL)?)
        }
        Some(error) => Answer::Failed(error),
    };
    Ok((number, said))
}
