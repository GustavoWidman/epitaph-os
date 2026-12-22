//! `/sys/kernel/notes` has the ELF notes of the kernel: the one with its
//! build ID, and those that Linux signs with its name.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use cases::identity::{expect, must};
use cases::namespaces::with_sys;

const BUILD_ID: u32 = 3;

struct Note<'a> {
    name: &'a [u8],
    kind: u32,
    content: &'a [u8],
}

fn notes(mut rest: &[u8]) -> Vec<Note<'_>> {
    let mut found = Vec::new();
    while !rest.is_empty() {
        let number = |at: usize| {
            let bytes = rest[at..at + 4].try_into().unwrap();
            u32::from_ne_bytes(bytes)
        };
        let [name, content] = [0, 4].map(|at| number(at) as usize);
        let from = 12 + name.next_multiple_of(4);
        found.push(Note {
            name: &rest[12..12 + name],
            kind: number(8),
            content: &rest[from..from + content],
        });
        let next = from + content.next_multiple_of(4);
        rest = rest.get(next..).unwrap_or_default();
    }
    found
}

fn main() {
    with_sys(|| {
        let path = "/sys/kernel/notes";
        let bytes = must(fs::read(path), path);
        let about = must(fs::metadata(path), "stat");
        expect(about.len(), bytes.len() as u64, "the size");
        expect(about.permissions().mode() & 0o777, 0o444, "the mode");
        let notes = notes(&bytes);
        let id = notes
            .iter()
            .find(|note| note.name == b"GNU\0" && note.kind == BUILD_ID)
            .expect("no build ID");
        expect(id.content.len(), 20, "the length of the build ID");
        assert!(
            id.content.iter().any(|byte| *byte != 0),
            "an empty build ID"
        );
        assert!(
            notes.iter().any(|note| note.name == b"Linux\0"),
            "no note of the kernel's own"
        );
    });
}
