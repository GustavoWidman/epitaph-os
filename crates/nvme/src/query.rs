//! The admin commands that programs may send: those that read what the
//! controller says of itself, its namespaces and its health, and change
//! nothing.

use crate::{Command, ADMIN_IDENTIFY, PAGE};

const ADMIN_GET_LOG_PAGE: u8 = 0x02;

const LOG_ERRORS: u32 = 0x01;
const LOG_HEALTH: u32 = 0x02;
const LOG_FIRMWARE: u32 = 0x03;
const LOG_EFFECTS: u32 = 0x05;
const LOG_SELF_TESTS: u32 = 0x06;

/// The structures of an identify command with what a program needs to know
/// to read and write: the namespace's and the controller's own, and those of
/// their command sets.
const FOR_EVERYONE: [u32; 5] = [0x00, 0x01, 0x05, 0x06, 0x08];

/// A command that only reads, and ends in at most one page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Query {
    command: Command,
    len: usize,
    is_for_everyone: bool,
}

impl Query {
    /// Takes the opcode, the namespace and words 10 to 15 of a command, if it
    /// is an identify command or asks for a log page whose reading has no
    /// effect that lasts. A field that these commands do not use must be 0.
    pub fn parse(opcode: u8, namespace: u32, words: [u32; 6]) -> Option<Query> {
        let (len, is_for_everyone) = match opcode {
            ADMIN_IDENTIFY => {
                let structure = words[0] & 0xff;
                let is_known = words[0] & 0xff00 == 0 && [words[2], words[3], words[5]] == [0; 3];
                is_known.then_some((PAGE, FOR_EVERYONE.contains(&structure)))?
            }
            ADMIN_GET_LOG_PAGE => {
                // Bits 8 to 14 have a meaning of each log's own, and may have
                // the controller do something. Words 12 and 13 are where in
                // the log to begin.
                let log = words[0] & 0x7fff;
                let reads_only = matches!(
                    log,
                    LOG_ERRORS | LOG_HEALTH | LOG_FIRMWARE | LOG_EFFECTS | LOG_SELF_TESTS
                );
                let is_known = words[1] >> 16 == 0 && words[4..] == [0; 2];
                // The length counts words of 4 bytes from 0, as one.
                let more = u64::from(words[1]) << 16 | u64::from(words[0] >> 16);
                (reads_only && is_known).then_some(((more + 1) * 4, false))?
            }
            _ => return None,
        };
        if len > PAGE {
            return None;
        }
        let mut command = Command::new(opcode, namespace);
        command.0[10..].copy_from_slice(&words);
        Some(Query {
            command,
            len: len as usize,
            is_for_everyone,
        })
    }

    /// Asks for what a controller says of its health as a whole.
    pub fn health() -> Query {
        const LEN: u32 = 512;
        let words = [(LEN / 4 - 1) << 16 | LOG_HEALTH, 0, 0, 0, 0, 0];
        Query::parse(ADMIN_GET_LOG_PAGE, u32::MAX, words).expect("it only reads")
    }

    /// The command, which writes its answer to the page at `page`.
    pub fn command(&self, page: u64) -> Command {
        self.command.with_memory([page, 0])
    }

    /// The bytes that the controller writes, which are at most a page.
    #[expect(clippy::len_without_is_empty, reason = "it always reads something")]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether Linux lets a program without `CAP_SYS_ADMIN` ask this.
    pub fn is_for_everyone(&self) -> bool {
        self.is_for_everyone
    }
}
