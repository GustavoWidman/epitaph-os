use crate::{
    note::{check, has_setting, reads, takes_watchdog, Accepts, Unfit, VDSO_DATA},
    parts::{Aarch64Registers, Clock, MemoryDisk, TrackedConnections, X86Registers, READS},
    section::{Reads, Section},
};

const X86_64: u16 = 62;
const AARCH64: u16 = 183;

/// The revision of the calls of Epitaph's own.
const CALLS: u16 = 3;

/// The value of a note whose sections, by kind, have the versions that
/// `versions` gives; none are left out.
fn note(versions: impl Fn(u32) -> Option<(u16, u16)>) -> Vec<u8> {
    let mut note = [1u32, 16].map(u32::to_le_bytes).concat();
    for section in entries() {
        if let Some((oldest, newest)) = versions(section.kind) {
            note.extend(section.kind.to_le_bytes());
            note.extend([oldest, newest].map(u16::to_le_bytes).concat());
        }
    }
    note.extend(with_calls(CALLS, CALLS));
    note
}

fn with_calls(oldest: u16, newest: u16) -> Vec<u8> {
    let kind = (VDSO_DATA.kind + 1).to_le_bytes();
    let versions = [oldest, newest].map(u16::to_le_bytes).concat();
    [&kind[..], &versions].concat()
}

fn entries() -> impl Iterator<Item = &'static Reads> {
    READS.iter().chain([&VDSO_DATA])
}

fn present(kind: u32) -> Option<(u16, u16)> {
    let section = entries().find(|section| section.kind == kind)?;
    Some((section.oldest, section.newest))
}

fn on_both(note: &[u8]) -> [Result<(), Unfit>; 2] {
    [X86_64, AARCH64].map(|machine| check(Some(note), machine, 16, &[VDSO_DATA.newest], CALLS))
}

#[test]
fn a_kernel_takes_its_own_records() {
    const SIZE: usize = size_of::<Accepts>();
    // SAFETY: the note is words without gaps.
    let bytes: [u8; SIZE] = unsafe { core::mem::transmute(Accepts::new(16, CALLS)) };
    let (own, watchdog) = bytes.split_at(SIZE - 8);
    assert!(own == &note(present)[..]);
    assert_eq!(watchdog, [172, 0, 0, 0, 1, 0, 1, 0]);
    assert_eq!(on_both(&bytes), [Ok(()); 2]);
    assert!(takes_watchdog(&bytes));
}

/// It gets its programs, and a watchdog has to stop before it starts.
#[test]
fn a_kernel_may_know_no_hardware_watchdog() {
    let without = note(present);
    assert_eq!(on_both(&without), [Ok(()); 2]);
    assert!(!takes_watchdog(&without));
    assert!(!takes_watchdog(&[]));
}

#[test]
fn a_later_kernel_takes_them_too() {
    // It reads what is written and later versions, notes less, and knows more.
    let written = |kind| entries().find(|section| section.kind == kind);
    let mut later = note(|kind| written(kind).map(|own| (own.written, own.newest + 2)));
    later[4] = 12;
    later.extend([99, 0, 0, 0, 1, 0, 1, 0]);
    assert_eq!(on_both(&later), [Ok(()); 2]);
}

#[test]
fn what_does_not_fit_has_a_name() {
    assert_eq!(check(None, X86_64, 16, &[], CALLS), Err(Unfit::NoNote));
    let whole = note(present);
    for cut in [0, 7, 9, whole.len() - 1] {
        assert_eq!(on_both(&whole[..cut]), [Err(Unfit::Damaged); 2], "{cut}");
    }
    let mut other = whole.clone();
    other[0] = 2;
    assert_eq!(on_both(&other), [Err(Unfit::Page(2)); 2]);
    let mut larger = whole;
    larger[4] = 17;
    let why = Unfit::FrameNotes {
        wants: 17,
        room: 16,
    };
    assert_eq!(on_both(&larger), [Err(why); 2]);
    assert_eq!(
        why.to_string(),
        "it notes 17 bytes on each frame, with room for 16"
    );

    let without = note(|kind| present(kind).filter(|_| kind != Clock::KIND));
    assert_eq!(on_both(&without), [Err(Unfit::Unknown("clock")); 2]);

    let writes = Clock::VERSION;
    let newer = note(|kind| match kind {
        Clock::KIND => Some((writes + 1, writes + 3)),
        _ => present(kind),
    });
    let [first, second] = on_both(&newer).map(|result| result.unwrap_err().to_string());
    assert_eq!(first, second);
    let reads = format!("it reads clock {} to {}", writes + 1, writes + 3);
    assert_eq!(first, format!("{reads}, and this kernel writes {writes}"));
}

/// It gets programs as long as no disk has what only version 2 says.
#[test]
fn a_kernel_may_know_the_first_disks_in_memory_alone() {
    let kind = MemoryDisk::KIND;
    let first = note(|own| match own == kind {
        true => Some((1, 1)),
        false => present(own),
    });
    assert_eq!(on_both(&first), [Ok(()); 2]);
    assert!(reads(&first, kind, 1) && !reads(&first, kind, 2));
    assert!(reads(&note(present), kind, 2));
    assert!(!reads(&[], kind, 1));
}

/// Rules may translate addresses before there is a connection, and a kernel that
/// knows the rules alone would take the answers of later ones for new. It is
/// refused as it is loaded, whatever rules there are.
#[test]
fn a_kernel_without_tracked_connections_is_refused() {
    let without = note(|kind| present(kind).filter(|_| kind != TrackedConnections::KIND));
    let why = Unfit::Unknown("tracked connections");
    assert_eq!(on_both(&without), [Err(why); 2]);
}

/// The registers of another CPU are never written.
#[test]
fn only_registers_of_the_cpu_count() {
    let without = |wanted| note(|kind| present(kind).filter(|_| kind != wanted));
    let no_x86 = Err(Unfit::Unknown("x86_64 registers"));
    let no_aarch64 = Err(Unfit::Unknown("aarch64 registers"));
    assert_eq!(on_both(&without(X86Registers::KIND)), [no_x86, Ok(())]);
    assert_eq!(
        on_both(&without(Aarch64Registers::KIND)),
        [Ok(()), no_aarch64]
    );
}

/// A program may have the vDSO of a kernel before this one.
#[test]
fn each_vdso_counts() {
    let note = note(|kind| match kind == VDSO_DATA.kind {
        true => Some((2, 4)),
        false => present(kind),
    });
    let on = |versions: &[u16]| check(Some(&note), X86_64, 16, versions, CALLS);
    assert_eq!(on(&[4, 2]), Ok(()));
    let why = on(&[3, 1]).unwrap_err().to_string();
    assert_eq!(
        why,
        "it reads the vDSO's data page 2 to 4, and this kernel writes 1"
    );
}

/// Programs go on to make the calls that they were made for.
#[test]
fn the_calls_of_programs_are_there() {
    let mut note = note(present);
    note.truncate(note.len() - 8);
    let lacks = Err(Unfit::Calls(CALLS));
    assert_eq!(on_both(&note), [lacks; 2]);
    let with = |oldest, newest| on_both(&[&note[..], &with_calls(oldest, newest)].concat());
    assert_eq!(with(CALLS - 1, CALLS), [Ok(()); 2]);
    assert_eq!(with(CALLS + 1, CALLS + 1), [lacks; 2]);
    assert_eq!(
        Unfit::Calls(CALLS).to_string(),
        "it lacks revision 3 of the calls of Epitaph's own"
    );
}

#[test]
fn a_setting_goes_by_its_whole_path() {
    let paths = b"kernel/sem\nvm/dirty_bytes\n\0\0";
    assert!(has_setting(paths, b"kernel/sem"));
    assert!(has_setting(paths, b"vm/dirty_bytes"));
    for path in [
        &b"kernel/se"[..],
        b"sem",
        b"dirty_bytes",
        b"vm/dirty_bytes_",
    ] {
        assert!(!has_setting(paths, path));
        assert!(!has_setting(&[], path));
    }
}
