//! What a kernel's file says of the records that the kernel reads, in an ELF
//! note. Who starts the kernel compares it with what it would write, as there
//! is no way back once the next kernel runs. **A kernel has the note only if
//! programs go on under it**: one that is started without it gets none.
//!
//! The note may grow at the end, by kinds of sections. Whatever else changes
//! needs another type of note.

use core::fmt;

use crate::{
    page,
    parts::{Aarch64Registers, X86Registers, READS},
    section::{Reads, Section},
};

/// The data page of the vDSO, which has a version like a section but is none:
/// it stays where programs have it, and each kernel after writes it. It
/// changes with a field that is there. A new one comes behind the others and
/// leaves it.
pub const VDSO_DATA: Reads = Reads {
    kind: 1 << 16,
    name: "the vDSO's data page",
    oldest: 1,
    written: 1,
    newest: 1,
};

/// The kind of the entry of a kernel that takes over a hardware watchdog that
/// runs. No record has a section of this kind, and a kernel without the entry
/// gets its programs all the same.
const HARDWARE_WATCHDOG: u32 = 172;

/// The kind of the entry for the calls of Epitaph's own. Its versions are the
/// revisions of them that the kernel has.
const NATIVE_CALLS: u32 = VDSO_DATA.kind + 1;

/// The sections, the vDSO, the calls and the watchdog.
const ENTRIES: usize = READS.len() + 3;

const X86_64: u16 = 62;
const HEAD: usize = 8;
const ENTRY: usize = 8;

/// The value of the note.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Accepts {
    /// The version of the page that leads to the record.
    page: u32,
    /// How many bytes the kernel notes on a frame. The notes take the place
    /// of the last kernel's, so they cannot be longer.
    frame_note_size: u32,
    sections: [Versions; ENTRIES],
}

/// The kind of a section, and the versions of it that the kernel reads.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Versions {
    kind: u32,
    oldest: u16,
    newest: u16,
}

impl Accepts {
    /// What this kernel reads, which has this revision of the calls of
    /// Epitaph's own.
    pub const fn new(frame_note_size: u32, calls: u16) -> Self {
        let mut sections = [Versions {
            kind: 0,
            oldest: 0,
            newest: 0,
        }; ENTRIES];
        let mut at = 0;
        while at <= READS.len() {
            let reads = if at < READS.len() {
                READS[at]
            } else {
                VDSO_DATA
            };
            sections[at] = Versions {
                kind: reads.kind,
                oldest: reads.oldest,
                newest: reads.newest,
            };
            at += 1;
        }
        sections[ENTRIES - 2] = Versions {
            kind: NATIVE_CALLS,
            oldest: calls,
            newest: calls,
        };
        sections[ENTRIES - 1] = Versions {
            kind: HARDWARE_WATCHDOG,
            oldest: 1,
            newest: 1,
        };
        Self {
            page: page::VERSION,
            frame_note_size,
            sections,
        }
    }
}

/// Whether a kernel sets the file at `path` below `/proc/sys` as another one had
/// it. Its file has a note of its own with the `paths` of all, each with a newline
/// after it, and zeroes up to the next word.
pub fn has_setting(paths: &[u8], path: &[u8]) -> bool {
    paths.split(|&byte| byte == b'\n').any(|own| own == path)
}

/// Whether a kernel with this `note` takes over a hardware watchdog that runs.
pub fn takes_watchdog(note: &[u8]) -> bool {
    let entries = note.get(HEAD..).unwrap_or_default().as_chunks::<ENTRY>().0;
    entries
        .iter()
        .any(|entry| versions(entry, "").kind == HARDWARE_WATCHDOG)
}

/// Whether a kernel with this `note` reads `version` of the section `kind`, which
/// may be more than the least that [`check`] asks for.
pub fn reads(note: &[u8], kind: u32, version: u16) -> bool {
    let entries = note.get(HEAD..).unwrap_or_default().as_chunks::<ENTRY>().0;
    let mut entries = entries.iter().map(|entry| versions(entry, ""));
    entries.any(|own| own.kind == kind && (own.oldest..=own.newest).contains(&version))
}

/// Why programs cannot go on under another kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
    /// It does not say what it reads.
    NoNote,
    Damaged,
    Page(u32),
    /// It notes more bytes on a frame than there is room for.
    FrameNotes {
        wants: u32,
        room: u32,
    },
    /// It does not know this section.
    Unknown(&'static str),
    /// It reads versions of the section that this kernel does not write.
    Versions {
        reads: Reads,
        writes: u16,
    },
    /// It lacks this revision of the calls of Epitaph's own.
    Calls(u16),
}

/// Compares the value of a kernel's note with what this kernel writes for a
/// CPU of the architecture `machine`, by its number in ELF files, and with the
/// versions of the [`VDSO_DATA`] and the revision of the calls of Epitaph's own
/// that programs may have.
pub fn check(
    note: Option<&[u8]>,
    machine: u16,
    frame_note_size: u32,
    vdso: &[u16],
    calls: u16,
) -> Result<(), Unfit> {
    let note = note.ok_or(Unfit::NoNote)?;
    let (head, sections) = note.split_at_checked(HEAD).ok_or(Unfit::Damaged)?;
    let (sections, rest) = sections.as_chunks::<ENTRY>();
    if !rest.is_empty() {
        return Err(Unfit::Damaged);
    }
    let page = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    if page != page::VERSION {
        return Err(Unfit::Page(page));
    }
    let wants = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    if wants > frame_note_size {
        let room = frame_note_size;
        return Err(Unfit::FrameNotes { wants, room });
    }
    let of_others = match machine {
        X86_64 => Aarch64Registers::KIND,
        _ => X86Registers::KIND,
    };
    let written = READS.iter().filter(|section| section.kind != of_others);
    let written = written.map(|section| (section, section.written));
    for (section, writes) in written.chain(vdso.iter().map(|&version| (&VDSO_DATA, version))) {
        let reads = sections
            .iter()
            .map(|entry| versions(entry, section.name))
            .find(|reads| reads.kind == section.kind)
            .ok_or(Unfit::Unknown(section.name))?;
        if !(reads.oldest..=reads.newest).contains(&writes) {
            return Err(Unfit::Versions { reads, writes });
        }
    }
    let mut entries = sections.iter().map(|entry| versions(entry, ""));
    let has_calls = entries
        .any(|reads| reads.kind == NATIVE_CALLS && (reads.oldest..=reads.newest).contains(&calls));
    has_calls.then_some(()).ok_or(Unfit::Calls(calls))
}

fn versions(entry: &[u8; ENTRY], name: &'static str) -> Reads {
    let [a, b, c, d, oldest @ .., e, f] = *entry;
    let newest = u16::from_le_bytes([e, f]);
    Reads {
        kind: u32::from_le_bytes([a, b, c, d]),
        name,
        oldest: u16::from_le_bytes(oldest),
        written: newest,
        newest,
    }
}

impl fmt::Display for Unfit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoNote => f.write_str("it does not take programs"),
            Self::Damaged => f.write_str("its note on programs is damaged"),
            Self::Page(version) => write!(f, "it reads version {version} of the handover page"),
            Self::FrameNotes { wants, room } => {
                write!(
                    f,
                    "it notes {wants} bytes on each frame, with room for {room}"
                )
            }
            Self::Unknown(section) => write!(f, "it does not know the section {section}"),
            Self::Versions { reads, writes } => {
                write!(f, "it reads {reads}, and this kernel writes {writes}")
            }
            Self::Calls(revision) => {
                write!(
                    f,
                    "it lacks revision {revision} of the calls of Epitaph's own"
                )
            }
        }
    }
}
