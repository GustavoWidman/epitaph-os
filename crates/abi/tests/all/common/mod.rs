//! Checks values and layouts against the Linux uapi headers of each personality.
//!
//! Each check becomes a C `_Static_assert` that clang compiles against the
//! personality's headers, so the headers are read with full C semantics.

#![allow(dead_code)]

use std::env;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use abi::Personality;

fn required_env(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("missing ${name}; run the tests in `nix develop`"))
}

pub fn include_dir(personality: Personality) -> PathBuf {
    let var = match personality {
        Personality::LinuxX86_64 => "EPITAPH_LINUX_HEADERS_X86_64",
        Personality::LinuxAarch64 => "EPITAPH_LINUX_HEADERS_AARCH64",
    };
    PathBuf::from(required_env(var)).join("include")
}

pub fn read_header(personality: Personality, path: &str) -> String {
    let path = include_dir(personality).join(path);
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// Names of the `#define`s in `text` that `keep` accepts, with their raw values.
pub fn defines(text: &str, keep: impl Fn(&str) -> bool) -> Vec<(&str, &str)> {
    text.lines()
        .filter_map(|line| {
            let mut words = line
                .trim_start()
                .strip_prefix("#define")?
                .split_whitespace();
            Some((words.next()?, words.next()?))
        })
        .filter(|(name, _)| keep(name))
        .collect()
}

/// A C translation unit of static assertions for one personality.
pub struct CheckFile {
    personality: Personality,
    source: String,
}

impl CheckFile {
    pub fn new(personality: Personality, includes: &[&str]) -> CheckFile {
        let mut source = String::new();
        for include in includes {
            let _ = writeln!(source, "#include <{include}>");
        }
        CheckFile {
            personality,
            source,
        }
    }

    pub fn value(&mut self, name: &str, value: i64) {
        let _ = writeln!(
            self.source,
            "_Static_assert((long long)({name}) == {value}LL, \"{name} == {value}\");"
        );
    }

    pub fn undefined(&mut self, name: &str) {
        let _ = writeln!(
            self.source,
            "#ifdef {name}\n#error \"{name} is defined\"\n#endif"
        );
    }

    pub fn size(&mut self, c_type: &str, size: usize, align: usize) {
        let _ = writeln!(
            self.source,
            "_Static_assert(sizeof({c_type}) == {size}, \"sizeof({c_type}) == {size}\");\n\
             _Static_assert(_Alignof({c_type}) == {align}, \"_Alignof({c_type}) == {align}\");"
        );
    }

    pub fn offset(&mut self, c_type: &str, field: &str, offset: usize) {
        let _ = writeln!(
            self.source,
            "_Static_assert(__builtin_offsetof({c_type}, {field}) == {offset}, \
             \"offsetof({c_type}, {field}) == {offset}\");"
        );
    }

    /// Compiles the file and panics with clang's diagnostics if any check fails.
    pub fn check(self) {
        self.compile(&["-nostdinc"]);
    }

    pub fn check_with_libc(self) {
        let var = match self.personality {
            Personality::LinuxX86_64 => "EPITAPH_GLIBC_HEADERS_X86_64",
            Personality::LinuxAarch64 => "EPITAPH_GLIBC_HEADERS_AARCH64",
        };
        self.compile(&[
            "-nostdlibinc",
            "-isystem",
            &format!("{}/include", required_env(var)),
        ]);
    }

    fn compile(self, extra: &[&str]) {
        let target = match self.personality {
            Personality::LinuxX86_64 => "x86_64-linux-gnu",
            Personality::LinuxAarch64 => "aarch64-linux-gnu",
        };
        let mut child = Command::new(required_env("EPITAPH_CLANG"))
            .arg(format!("--target={target}"))
            .args(["-fsyntax-only", "-x", "c", "-"])
            .arg("-I")
            .arg(include_dir(self.personality))
            .args(extra)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to start clang");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(self.source.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{:?} disagrees with its headers:\n{}",
            self.personality,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// Adds a per-field offset check of a Rust type against a C type that may be
/// longer. Fields keep their C names.
#[macro_export]
macro_rules! offsets {
    ($file:expr, $c_type:literal, $ty:ty { $($field:ident),* $(,)? }) => {
        $($file.offset($c_type, stringify!($field), ::core::mem::offset_of!($ty, $field));)*
    };
}

/// Adds a size, alignment, and per-field offset check of a Rust type against
/// the C type of the same layout. Fields keep their C names.
#[macro_export]
macro_rules! layout {
    ($file:expr, $c_type:literal, $ty:ty { $($field:ident),* $(,)? }) => {
        $file.size($c_type, ::core::mem::size_of::<$ty>(), ::core::mem::align_of::<$ty>());
        $crate::offsets!($file, $c_type, $ty { $($field),* });
    };
}
