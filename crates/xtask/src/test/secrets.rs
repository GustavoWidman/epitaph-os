//! Looks for secrets in the memory of a machine. The machine makes them itself
//! and tells of each with every bit turned, so that what it says is none.

use std::collections::{HashMap, HashSet};

/// What a line of the console starts with that tells of a secret: its name and
/// its bytes in hexadecimal come next.
const TELLS: &str = "kexec: secret ";
/// The bytes that are looked for at once: as many as a register has.
const PART: usize = 8;
const PAGE: usize = 4096;

/// How a secret lies in memory that is not written out.
const BYTES: &str = "its bytes";

/// A secret as it may lie in memory.
pub(super) struct Secret {
    name: String,
    form: &'static str,
    bytes: Vec<u8>,
}

/// The secrets that a machine has told of on its `console`, each as its bytes
/// and written out.
pub(super) fn told(console: &str) -> Vec<Secret> {
    let lines = console.lines().filter_map(|line| line.split_once(TELLS));
    let secrets = lines.filter_map(|(_, told)| {
        let (name, turned) = told.trim_end().split_once(' ')?;
        let (digits, []) = turned.as_bytes().as_chunks::<2>() else {
            return None;
        };
        let byte = |digits: &[u8; 2]| {
            let digits = std::str::from_utf8(digits).ok()?;
            u8::from_str_radix(digits, 16).ok().map(|byte| !byte)
        };
        let bytes: Vec<u8> = digits.iter().map(byte).collect::<Option<_>>()?;
        let written: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let secret = |form, bytes| Secret {
            name: name.to_string(),
            form,
            bytes,
        };
        Some([
            secret(BYTES, bytes),
            secret("its digits", written.into_bytes()),
        ])
    });
    secrets.flatten().collect()
}

/// A part of a secret that lies in memory, as long as it goes on there.
#[derive(Debug, PartialEq, Eq)]
struct Found {
    at: u64,
    len: usize,
    /// Which secret, and from which of its bytes on.
    secret: usize,
    from: usize,
}

/// A search for `secrets` in all that is shown to it.
pub(super) struct Search<'a> {
    secrets: &'a [Secret],
    /// Which secret each part is of, and where it is there.
    parts: HashMap<u64, (usize, usize)>,
    /// Which first two bytes a part has, as nearly all of the memory has others.
    starts: Vec<bool>,
    found: Vec<Found>,
}

impl<'a> Search<'a> {
    pub(super) fn new(secrets: &'a [Secret]) -> Self {
        let mut parts = HashMap::new();
        let mut starts = vec![false; 1 << 16];
        for (secret, it) in secrets.iter().enumerate() {
            for (number, part) in it.bytes.as_chunks::<PART>().0.iter().enumerate() {
                let part = u64::from_le_bytes(*part);
                starts[usize::from(part as u16)] = true;
                parts.insert(part, (secret, number * PART));
            }
        }
        Self {
            secrets,
            parts,
            starts,
            found: Vec::new(),
        }
    }

    /// Goes through `memory`, which is at the address `base`.
    pub(super) fn go_through(&mut self, base: u64, memory: &[u8]) {
        const ZEROS: [u8; PAGE + PART - 1] = [0; PAGE + PART - 1];
        for start in (0..memory.len()).step_by(PAGE) {
            // With the rest of the parts that start in it.
            let piece = &memory[start..memory.len().min(start + ZEROS.len())];
            // Most of it was never used, and to compare takes much less time.
            if *piece != ZEROS[..piece.len()] || self.parts.contains_key(&0) {
                self.go_through_page(base + start as u64, piece);
            }
        }
    }

    /// Calls nothing for nearly all bytes, as xtask is compiled without
    /// optimization.
    fn go_through_page(&mut self, base: u64, page: &[u8]) {
        let mut next = 0;
        while next + PART <= page.len() {
            let at = next;
            next += 1;
            if !self.starts[page[at] as usize | (page[at + 1] as usize) << 8] {
                continue;
            }
            let part = page[at..].first_chunk().copied().map(u64::from_le_bytes);
            let Some(&(secret, from)) = part.and_then(|part| self.parts.get(&part)) else {
                continue;
            };
            let at = base + at as u64;
            let last = self.found.iter_mut().rev().find(|it| it.secret == secret);
            match last {
                Some(it) if it.at + it.len as u64 == at && it.from + it.len == from => {
                    it.len += PART;
                }
                _ => self.found.push(Found {
                    at,
                    len: PART,
                    secret,
                    from,
                }),
            }
        }
    }

    /// The secrets from the number `first` on that do not lie there as a whole.
    pub(super) fn missing(&self, first: usize) -> Vec<String> {
        let is_there = |secret: usize| {
            let whole = self.secrets[secret].bytes.len();
            let mut found = self.found.iter();
            found.any(|it| it.secret == secret && it.len == whole)
        };
        (first..self.secrets.len())
            .filter(|&it| self.secrets[it].form == BYTES && !is_there(it))
            .map(|it| format!("{} is not found", self.secrets[it].name))
            .collect()
    }

    /// Where all that is found of any secret lies, if it is more than `cpus`
    /// CPUs may have left on stacks, which nobody wipes: a thread that handles
    /// a secret has a part of it in a register, and an interrupt or a call
    /// saves that. So one part for each CPU passes, if none lies beside another
    /// of its secret. It counts once wherever it lies, as an object that is
    /// made on a stack takes along what was there.
    pub(super) fn left(&self, cpus: usize) -> Vec<String> {
        let parts: HashSet<_> = self.found.iter().map(|it| (it.secret, it.from)).collect();
        if parts.len() <= cpus && self.found.iter().all(|it| it.len == PART) {
            return Vec::new();
        }
        let says = |it: &Found| {
            let secret = &self.secrets[it.secret];
            format!(
                "{} is at {:#x}, {} from {} on: {} of {}",
                secret.name,
                it.at,
                secret.form,
                it.from,
                it.len,
                secret.bytes.len()
            )
        };
        self.found.iter().map(says).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONSOLE: &str = "kexec: secret key ffeeddccbbaa99887766554433221100\r\n\
                           kexec: secret key f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff\r\n";

    /// Which are missing, but for the first one, and which are left by one CPU.
    fn search(memory: &[u8]) -> [Vec<String>; 2] {
        let secrets = told(CONSOLE);
        let mut search = Search::new(&secrets);
        search.go_through(0x1000, memory);
        [search.missing(2), search.left(1)]
    }

    #[test]
    fn finds_what_it_was_told_of() {
        let first: Vec<u8> = (0..16).map(|it| it * 0x11).collect();
        let last: Vec<u8> = (0..16).rev().collect();
        let zeros = [0; 5];
        assert_eq!(search(&zeros), [vec!["key is not found"], vec![]]);
        assert_eq!(search(&last[..15]), [vec!["key is not found"], vec![]]);
        let digits = b"0f0e0d0c0b0a09080706050403020100";
        let memory = [&zeros, &first[8..], &digits[..], &last[..]].concat();
        let [missing, left] = search(&memory);
        assert_eq!(missing, [""; 0]);
        assert_eq!(
            left,
            [
                "key is at 0x1005, its bytes from 8 on: 8 of 16",
                "key is at 0x100d, its digits from 0 on: 32 of 32",
                "key is at 0x102d, its bytes from 0 on: 16 of 16",
            ]
        );
    }

    #[test]
    fn finds_what_lies_across_pages() {
        let secrets = told(CONSOLE);
        for at in PAGE - 17..=PAGE + 1 {
            let mut memory = vec![0; 3 * PAGE + 5];
            memory[at..at + 16].copy_from_slice(&secrets[0].bytes);
            memory[3 * PAGE - 11..3 * PAGE + 5].copy_from_slice(&secrets[2].bytes);
            let mut search = Search::new(&secrets);
            search.go_through(0, &memory);
            let whole = |at| format!("key is at {at:#x}, its bytes from 0 on: 16 of 16");
            assert_eq!(search.left(1), [whole(at), whole(3 * PAGE - 11)]);
        }
    }

    #[test]
    fn lets_a_register_for_each_cpu_pass() {
        let lines = (0..5u8).map(|secret| {
            let turned = (0..24).map(|at| format!("{:02x}", !(secret * 24 + at)));
            format!("kexec: secret key {}\n", turned.collect::<String>())
        });
        let secrets = told(&lines.collect::<String>());
        let left = |memory: &[&[u8]]| {
            let mut search = Search::new(&secrets);
            search.go_through(0, &memory.join(&[0xff; 8][..]));
            search.left(4)
        };
        // What stays of each if its last eight bytes are not wiped.
        let ends: Vec<&[u8]> = secrets
            .iter()
            .step_by(2)
            .map(|it| &it.bytes[16..])
            .collect();
        assert_eq!(left(&ends[..4]), [""; 0]);
        assert_eq!(left(&[ends[0]; 9]), [""; 0]);
        let lies = |number| {
            let at = number * 16;
            format!("key is at {at:#x}, its bytes from 16 on: 8 of 24")
        };
        assert_eq!(left(&ends), (0..5).map(lies).collect::<Vec<_>>());
        // Two parts in a row are no register's.
        assert_eq!(
            left(&[&secrets[0].bytes[8..]]),
            ["key is at 0x0, its bytes from 8 on: 16 of 24"]
        );
    }
}
