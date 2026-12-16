//! `core_pattern`: the name of the file or the command line of the program
//! that a core dump goes to, with `%` specifiers for facts about the process.

use alloc::{format, string::ToString, vec, vec::Vec};

/// What the specifiers stand for.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    /// The process, by its number in its own pid namespace, `%p`, and in the
    /// initial one, `%P`.
    pub pid: i32,
    pub global_pid: i32,
    /// The same of the thread that took the signal, `%i` and `%I`.
    pub tid: i32,
    pub global_tid: i32,
    pub uid: u32,
    pub gid: u32,
    /// What `PR_GET_DUMPABLE` says, `%d`.
    pub dumpable: u32,
    pub signal: u32,
    /// Seconds since 1970, `%t`.
    pub time: u64,
    /// `RLIMIT_CORE`, `%c`.
    pub limit: u64,
    pub cpu: usize,
    pub host: &'a [u8],
    /// The name of the thread, `%e`.
    pub comm: &'a [u8],
    /// The path of the program, whose last component is `%f` and all of which
    /// is `%E`.
    pub program: Option<&'a [u8]>,
}

/// Where a core dump goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    File(Vec<u8>),
    /// A program, which reads it from its standard input, its arguments, and
    /// whether they name a descriptor of the process.
    Program(Vec<Vec<u8>>, bool),
    /// The Unix socket of a server, and whether the server says first what it
    /// wants.
    Server(Vec<u8>, bool),
}

/// What `/proc/sys/kernel/core_pattern` holds.
#[derive(Clone, Copy, Debug)]
pub struct Pattern<'a>(&'a [u8]);

impl<'a> Pattern<'a> {
    /// The longest one, with the byte that Linux ends it with.
    pub const MAX: usize = 128;
    pub const DEFAULT: &'static [u8] = b"core";
    /// What the address of a Unix socket has room for, with a byte after it.
    const SOCKET_MAX: usize = 108;

    pub fn new(text: &'a [u8]) -> Pattern<'a> {
        Pattern(text)
    }

    /// The command line of the program that takes the core dumps, if one
    /// does.
    fn command(self) -> Option<&'a [u8]> {
        self.0.strip_prefix(b"|")
    }

    pub fn is_program(self) -> bool {
        self.command().is_some()
    }

    /// The path of the socket that takes the core dumps, if one does, and
    /// whether its server says first what it wants.
    fn server(self) -> Option<(&'a [u8], bool)> {
        let path = self.0.strip_prefix(b"@")?;
        Some(match path.strip_prefix(b"@") {
            Some(path) => (path, true),
            None => (path, false),
        })
    }

    pub fn is_server(self) -> bool {
        self.server().is_some()
    }

    /// Whether it may be the pattern. The path of a socket is absolute, fits
    /// its address and has no `..`.
    pub fn is_valid(self) -> bool {
        self.server().is_none_or(|(path, _)| {
            path.starts_with(b"/")
                && path.len() < Self::SOCKET_MAX
                && path.split(|&byte| byte == b'/').all(|name| name != b"..")
        })
    }

    /// Puts in the facts. `uses_pid` is `core_uses_pid`, which adds the pid to
    /// the name of a file that does not have it. `None` for a pattern that
    /// names no program where it should.
    pub fn expand(self, facts: &Facts, uses_pid: bool) -> Option<Target> {
        if let Some((path, says)) = self.server() {
            // A space would separate what may follow the path one day.
            let is_plain = self.is_valid() && !path.contains(&b' ');
            return is_plain.then(|| Target::Server(path.to_vec(), says));
        }
        let Some(command) = self.command() else {
            let mut name = vec![];
            let names_pid = expand(self.0, facts, &mut name, None);
            if uses_pid && !names_pid {
                name.extend_from_slice(format!(".{}", facts.pid).as_bytes());
            }
            return Some(Target::File(name));
        };
        // Spaces in the facts are no ends of arguments.
        let mut words = command.split(|&byte| byte == b' ' || byte == b'\t');
        let first = words.next().filter(|word| !word.is_empty())?;
        let rest = words.filter(|word| !word.is_empty());
        let mut pidfd = false;
        let argument = |word: &[u8]| {
            let mut argument = vec![];
            expand(word, facts, &mut argument, Some(&mut pidfd));
            argument
        };
        let arguments = core::iter::once(first).chain(rest).map(argument);
        Some(Target::Program(arguments.collect(), pidfd))
    }
}

/// Appends `text` to `out` with its specifiers replaced. Reports whether the
/// pid was among them.
fn expand(text: &[u8], facts: &Facts, out: &mut Vec<u8>, mut pidfd: Option<&mut bool>) -> bool {
    let mut names_pid = false;
    let mut bytes = text.iter();
    while let Some(&byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let number = |out: &mut Vec<u8>, number: u64| {
            out.extend_from_slice(number.to_string().as_bytes());
        };
        match bytes.next() {
            Some(b'%') => out.push(b'%'),
            Some(b'p') => {
                names_pid = true;
                number(out, facts.pid as u64);
            }
            Some(b'F') => {
                if let Some(requested) = pidfd.as_deref_mut() {
                    *requested = true;
                    number(out, 3);
                }
            }
            Some(b'P') => number(out, facts.global_pid as u64),
            Some(b'i') => number(out, facts.tid as u64),
            Some(b'I') => number(out, facts.global_tid as u64),
            Some(b'u') => number(out, facts.uid.into()),
            Some(b'g') => number(out, facts.gid.into()),
            Some(b'd') => number(out, facts.dumpable.into()),
            Some(b's') => number(out, facts.signal.into()),
            Some(b't') => number(out, facts.time),
            Some(b'c') => number(out, facts.limit),
            Some(b'C') => number(out, facts.cpu as u64),
            Some(b'h') => component(facts.host, out),
            Some(b'e') => component(facts.comm, out),
            Some(b'f') => {
                let path = facts.program.unwrap_or(facts.comm);
                let name = path.rsplit(|&byte| byte == b'/').next();
                component(name.unwrap_or_default(), out);
            }
            Some(b'E') => match facts.program {
                Some(path) => component(path, out),
                None => component(&[facts.comm, b" (path unknown)"].concat(), out),
            },
            // Linux drops the ones it does not know.
            _ => {}
        }
    }
    names_pid
}

/// Appends `text`, which the process may have chosen, so that it neither
/// names another directory nor vanishes.
fn component(text: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.extend(
        text.iter()
            .map(|&byte| if byte == b'/' { b'!' } else { byte }),
    );
    match &out[start..] {
        b"." | b".." => out[start] = b'!',
        b"" => out.push(b'!'),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FACTS: Facts = Facts {
        pid: 12,
        global_pid: 112,
        tid: 13,
        global_tid: 113,
        uid: 1000,
        gid: 100,
        dumpable: 1,
        signal: 11,
        time: 1_700_000_000,
        limit: u64::MAX,
        cpu: 3,
        host: b"nix",
        comm: b"a thread",
        program: Some(b"/bin/a.out"),
    };

    fn expand(pattern: &str, uses_pid: bool) -> Option<Target> {
        Pattern::new(pattern.as_bytes()).expand(&FACTS, uses_pid)
    }

    #[track_caller]
    fn names(pattern: &str, name: &str) {
        let target = Target::File(name.as_bytes().to_vec());
        assert_eq!(expand(pattern, false), Some(target));
    }

    #[test]
    fn every_specifier_stands_for_its_fact() {
        names(
            "/tmp/%p-%P-%i-%I-%u-%g-%d-%s-%t-%C",
            "/tmp/12-112-13-113-1000-100-1-11-1700000000-3",
        );
        names("%h.%e.%f.%E", "nix.a thread.a.out.!bin!a.out");
        names("%c", "18446744073709551615");
    }

    #[test]
    fn unknown_and_unfinished_specifiers_vanish() {
        names("a%zb%%c%", "ab%c");
    }

    #[test]
    fn the_pid_is_added_once() {
        let file = |name: &str| Some(Target::File(name.as_bytes().to_vec()));
        assert_eq!(expand("core", true), file("core.12"));
        assert_eq!(expand("core-%p", true), file("core-12"));
        assert_eq!(expand("core-%i", true), file("core-13.12"));
        assert_eq!(expand("core-%P", true), file("core-112.12"));
        assert_eq!(expand("", false), file(""));
    }

    #[test]
    fn names_stay_one_component() {
        let of = |comm: &[u8]| {
            let facts = Facts {
                comm,
                program: None,
                ..FACTS
            };
            match Pattern::new(b"/%e/%E").expand(&facts, false) {
                Some(Target::File(name)) => String::from_utf8(name).unwrap(),
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(of(b"../x"), "/..!x/..!x (path unknown)");
        assert_eq!(of(b".."), "/!./.. (path unknown)");
        assert_eq!(of(b"."), "/!/. (path unknown)");
        assert_eq!(of(b""), "/!/ (path unknown)");
    }

    #[test]
    fn programs_take_arguments() {
        let words = |words: &[&str]| {
            let words = words.iter().map(|word| word.as_bytes().to_vec());
            Some(Target::Program(words.collect(), false))
        };
        assert_eq!(
            expand("|/bin/dump %p  %e %h", true),
            words(&["/bin/dump", "12", "a thread", "nix"])
        );
        assert_eq!(expand("|/bin/dump", true), words(&["/bin/dump"]));
        assert_eq!(expand("|", false), None);
        assert_eq!(expand("| /bin/dump", false), None);
        assert!(Pattern::new(b"|x").is_program());
        assert!(!Pattern::new(b"x|").is_program());
    }

    #[test]
    fn sockets_have_plain_absolute_paths() {
        let server = |path: &str, says| Some(Target::Server(path.as_bytes().to_vec(), says));
        assert_eq!(expand("@/run/core", true), server("/run/core", false));
        assert_eq!(expand("@@/run/%p..", true), server("/run/%p..", true));
        assert_eq!(expand("@/run/a core", false), None);
        let long = |len: usize| [b"@/".as_slice(), &vec![b'x'; len - 1]].concat();
        assert!(Pattern::new(&long(107)).is_valid());
        for bad in ["@", "@@", "@run", "@@@/run", "@/../x", "@/x/.."] {
            assert!(!Pattern::new(bad.as_bytes()).is_valid(), "{bad}");
        }
        assert!(!Pattern::new(&long(108)).is_valid());
        assert!(Pattern::new(b"../core").is_valid());
    }
}
