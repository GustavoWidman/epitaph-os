//! Names for addresses in the kernel's code, from its symbols and line
//! tables.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;

use rustc_demangle::demangle;

use crate::utils::path_as_str;

/// The functions each address lies in, with the place in the source: the
/// one inlined deepest first, the one the others are inlined into last.
pub(crate) struct Names(BTreeMap<u64, Vec<String>>);

impl Names {
    /// Names `addresses` of `kernel`; none when that fails, which it says
    /// on stderr, so that a report has at least the numbers.
    pub(crate) fn find(kernel: &Path, addresses: BTreeSet<u64>) -> Self {
        Self(symbolize(kernel, &addresses).unwrap_or_else(|err| {
            eprintln!("cannot name the kernel's functions: {err}");
            BTreeMap::new()
        }))
    }

    /// Writes the functions at each of `addresses`, a line each.
    pub(crate) fn write(&self, report: &mut String, addresses: &[u64]) {
        for address in addresses {
            match self.0.get(address) {
                Some(names) => {
                    for name in names {
                        let _ = writeln!(report, "    {name}");
                    }
                }
                None => {
                    let _ = writeln!(report, "    {address:#x}");
                }
            }
        }
    }

    /// The function at `address` that nothing is inlined around, with the
    /// place in the source.
    pub(crate) fn caller(&self, address: u64) -> String {
        match self.0.get(&address).and_then(|names| names.last()) {
            Some(name) => name.clone(),
            None => format!("{address:#x}"),
        }
    }

    /// The same function without the place.
    pub(crate) fn function(&self, address: u64) -> &str {
        let names = self.0.get(&address).and_then(|names| names.last());
        names.map_or(UNKNOWN, |name| without_place(name))
    }

    /// The functions at `address`, outermost first.
    pub(crate) fn functions(&self, address: u64) -> impl Iterator<Item = &str> {
        let names = self.0.get(&address).into_iter().flatten().rev();
        names.map(|name| without_place(name))
    }

    /// The function inlined deepest at `address`, with the place.
    pub(crate) fn place(&self, address: u64) -> &str {
        let names = self.0.get(&address).and_then(|names| names.first());
        names.map_or(UNKNOWN, String::as_str)
    }
}

/// What code without a symbol is called.
const UNKNOWN: &str = "unknown";

fn without_place(name: &str) -> &str {
    name.rsplit_once(" at ")
        .map_or(name, |(function, _)| function)
}

#[cfg(test)]
impl<const N: usize> From<[(u64, Vec<String>); N]> for Names {
    fn from(names: [(u64, Vec<String>); N]) -> Self {
        Self(names.into())
    }
}

fn symbolize(
    kernel: &Path,
    addresses: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, Vec<String>>, String> {
    let mut child = Command::new("llvm-symbolizer")
        .args(["--obj", path_as_str(kernel)?, "--no-demangle", "--inlines"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to start llvm-symbolizer: {err}"))?;
    let asked: String = addresses.iter().map(|at| format!("{at:#x}\n")).collect();
    let mut stdin = child.stdin.take().expect("piped stdin");
    // It answers while it reads, so its output is drained meanwhile.
    let writer = thread::spawn(move || stdin.write_all(asked.as_bytes()));
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed to run llvm-symbolizer: {err}"))?;
    let _ = writer.join();
    let output = String::from_utf8_lossy(&output.stdout);
    Ok(addresses
        .iter()
        .zip(output.split("\n\n"))
        .map(|(&address, found)| (address, names(found)))
        .collect())
}

/// The names in the symbolizer's answer for one address: a line with the
/// function and a line with the place, for each function.
fn names(found: &str) -> Vec<String> {
    let lines: Vec<&str> = found.lines().collect();
    lines
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[function, place]| {
            let function = function_name(function);
            match source_line(place) {
                Some(place) => format!("{function} at {place}"),
                None => function,
            }
        })
        .collect()
}

/// The name of a function for a reader, of its `symbol`.
pub(crate) fn function_name(symbol: &str) -> String {
    without_generics(&format!("{:#}", demangle(symbol)))
}

/// `name` without the generic arguments of its functions and types, which can
/// be longer than the rest of a report: `<a::B<u8>>::c::<d::E>` is `a::B::c`.
/// What is left in angle brackets is a type and the trait it has the function
/// from, as in `<a::B as d::E>::f`.
fn without_generics(name: &str) -> String {
    let mut short = String::new();
    let mut rest = name;
    while let Some((before, group)) = rest.find('<').map(|at| rest.split_at(at)) {
        let Some(len) = bracketed(group) else {
            break;
        };
        let (group, after) = group.split_at(len);
        short.push_str(before);
        rest = after;
        if short.ends_with(|last: char| last.is_alphanumeric() || "_:}".contains(last)) {
            short.truncate(short.trim_end_matches(':').len());
            continue;
        }
        let inner = without_generics(&group[1..len - 1]);
        match inner.contains(" as ") {
            true => short.extend(["<", &inner, ">"]),
            false => short.push_str(&inner),
        }
    }
    short + rest
}

/// How long the `<…>` that `text` starts with is.
fn bracketed(text: &str) -> Option<usize> {
    let mut depth = 0;
    let mut last = ' ';
    for (at, char) in text.char_indices() {
        match char {
            '<' => depth += 1,
            // The other one is the arrow of a function's type.
            '>' if last != '-' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return Some(at + 1);
        }
        last = char;
    }
    None
}

/// The place `<path>:<line>:<column>` with a short path. None for code that
/// belongs to no line, like what the compiler merged from several.
fn source_line(place: &str) -> Option<&str> {
    let line = place.rsplit(':').nth(1)?;
    (line != "0").then(|| short_path(place))
}

/// The path of a source file from the workspace or the standard library's
/// sources on, wherever the compiler saw those.
fn short_path(path: &str) -> &str {
    ["/crates/", "/library/"]
        .iter()
        .find_map(|root| path.rfind(root))
        .map_or(path, |at| &path[at + 1..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_arguments_are_left_out() {
        for (name, short) in [
            ("kernel::sched::schedule", "kernel::sched::schedule"),
            (
                "<kernel::sched::idle::Idle>::halt",
                "kernel::sched::idle::Idle::halt",
            ),
            (
                "kernel::sched::wait::<fn(u8) -> bool, core::option::Option<u8>>::{closure#0}",
                "kernel::sched::wait::{closure#0}",
            ),
            (
                "<kernel::sync::Lock<alloc::vec::Vec<u8>>>::with::<()>",
                "kernel::sync::Lock::with",
            ),
            (
                "<kernel::a::B<u8> as core::ops::Index<usize>>::index::<u8>",
                "<kernel::a::B as core::ops::Index>::index",
            ),
            (
                "<&<a::B as a::C>::D as a::E>::f",
                "<&<a::B as a::C>::D as a::E>::f",
            ),
            ("a::b::{closure#1}::<u8>::c", "a::b::{closure#1}::c"),
            ("core::ops::<", "core::ops::<"),
        ] {
            assert_eq!(without_generics(name), short);
        }
    }

    #[test]
    fn code_of_no_line_has_no_place() {
        assert_eq!(
            source_line("/home/me/epitaph/crates/kernel/src/lib.rs:114:5"),
            Some("crates/kernel/src/lib.rs:114:5")
        );
        assert_eq!(
            source_line("/home/me/epitaph/crates/kernel/src/lib.rs:0:0"),
            None
        );
        assert_eq!(source_line("??:0:0"), None);
    }

    #[test]
    fn reads_the_functions_at_an_address() {
        assert_eq!(
            names("_ZN4core4hint9spin_loop17h0123456789abcdefE\n/rustc/5980/library/core/src/hint.rs:1:2\n_ZN6kernel4sync4lock17h0123456789abcdefE\n/home/me/crates/epitaph/crates/kernel/src/sync.rs:51:17"),
            [
                "core::hint::spin_loop at library/core/src/hint.rs:1:2",
                "kernel::sync::lock at crates/kernel/src/sync.rs:51:17"
            ]
        );
        assert_eq!(names("_start\n??:0:0"), ["_start"]);
        assert_eq!(
            short_path("/registry/spin/src/lib.rs"),
            "/registry/spin/src/lib.rs"
        );
    }
}
