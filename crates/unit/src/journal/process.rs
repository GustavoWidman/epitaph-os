//! What the journal says of the process that sent an entry, beside its
//! credentials.

use crate::name::Name;

const NAMES: [&str; 10] = [
    "_COMM",
    "_EXE",
    "_CMDLINE",
    "_SYSTEMD_CGROUP",
    "_SYSTEMD_SESSION",
    "_SYSTEMD_OWNER_UID",
    "_SYSTEMD_USER_UNIT",
    "_SYSTEMD_SLICE",
    "_SYSTEMD_USER_SLICE",
    "_SYSTEMD_INVOCATION_ID",
];
const COMM: usize = 0;
const EXE: usize = 1;
const CMDLINE: usize = 2;
const CGROUP: usize = 3;
const SESSION: usize = 4;
const OWNER: usize = 5;
const USER_UNIT: usize = 6;
const SLICE: usize = 7;
const USER_SLICE: usize = 8;
const INVOCATION: usize = 9;

/// The values of the fields in `NAMES`, as far as they are known.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process([Option<Box<[u8]>>; NAMES.len()]);

impl Process {
    fn set(&mut self, field: usize, value: &[u8]) {
        self.0[field] = (!value.is_empty()).then(|| value.into());
    }

    /// Takes the contents of `comm`, the target of `exe` and the contents of
    /// `cmdline`.
    pub fn set_program(&mut self, comm: &[u8], exe: &[u8], arguments: &[u8]) {
        self.set(COMM, comm.strip_suffix(b"\n").unwrap_or(comm));
        self.set(EXE, exe.strip_suffix(b" (deleted)").unwrap_or(exe));
        self.set(CMDLINE, command_line(arguments).as_bytes());
    }

    /// Takes the path of the group, which names the slices, the session and
    /// the unit of a user's own manager.
    pub fn set_group(&mut self, path: &str) {
        let (slices, inside) = skip_slices(path);
        let slice = slices.unwrap_or("-.slice");
        self.set(CGROUP, path.as_bytes());
        self.set(SLICE, slice.as_bytes());
        let owner = slice
            .strip_prefix("user-")
            .and_then(|name| name.strip_suffix(".slice"))
            .filter(|uid| uid.parse::<u32>().is_ok());
        self.set(OWNER, owner.unwrap_or_default().as_bytes());
        let (first, below) = inside.split_once('/').unwrap_or((inside, ""));
        let session = first
            .strip_prefix("session-")
            .and_then(|name| name.strip_suffix(".scope"));
        self.set(SESSION, session.unwrap_or_default().as_bytes());
        let is_manager = first.ends_with(".service")
            && (first.starts_with("user@") || first.starts_with("capsule@"));
        if session.is_some() || is_manager {
            let (slices, inside) = skip_slices(below);
            self.set(USER_SLICE, slices.unwrap_or("-.slice").as_bytes());
            let unit = inside.split('/').next().and_then(Name::parse);
            let unit = unit.as_ref().map_or("", Name::as_str);
            self.set(USER_UNIT, unit.as_bytes());
        }
    }

    pub fn set_invocation(&mut self, id: &str) {
        self.set(INVOCATION, id.as_bytes());
    }

    pub fn has_user_unit(&self) -> bool {
        self.0[USER_UNIT].is_some()
    }

    /// Fills the gaps from what was known before. A process that has ended
    /// no longer tells its program or its group.
    pub(super) fn keep(&mut self, before: &Process) {
        let in_group = self.0[CGROUP].is_some();
        for (field, old) in before.0.iter().enumerate() {
            let of_group = (CGROUP..INVOCATION).contains(&field);
            if self.0[field].is_none() && !(of_group && in_group) {
                self.0[field] = old.clone();
            }
        }
    }

    pub(super) fn fields(&self, mut emit: impl FnMut(&str, &[u8])) {
        for (name, value) in NAMES.iter().zip(&self.0) {
            if let Some(value) = value {
                emit(name, value);
            }
        }
    }

    /// The form in which it goes to the child that writes the files.
    pub fn encode(&self, out: &mut Vec<u8>) {
        for value in &self.0 {
            let value = value.as_deref().unwrap_or_default();
            out.extend((value.len() as u32).to_le_bytes());
            out.extend(value);
        }
    }

    pub fn decode(mut data: &[u8]) -> Option<Process> {
        let mut process = Process::default();
        for field in 0..NAMES.len() {
            let (length, rest) = data.split_first_chunk()?;
            let (value, rest) = rest.split_at_checked(u32::from_le_bytes(*length) as usize)?;
            process.set(field, value);
            data = rest;
        }
        data.is_empty().then_some(process)
    }
}

/// The last of the slices at the start of a path, and what comes after them.
fn skip_slices(path: &str) -> (Option<&str>, &str) {
    let mut last = None;
    let mut rest = path.trim_start_matches('/');
    loop {
        let (first, after) = rest.split_once('/').unwrap_or((rest, ""));
        if !first.ends_with(".slice") {
            return (last, rest);
        }
        last = Some(first);
        rest = after.trim_start_matches('/');
    }
}

/// The arguments, each quoted if a shell would take it for something else, as
/// `quote_command_line` of systemd does.
fn command_line(arguments: &[u8]) -> String {
    let end = arguments.iter().rposition(|byte| *byte != 0);
    let mut line = String::new();
    let Some(end) = end else { return line };
    for (index, argument) in arguments[..=end].split(|byte| *byte == 0).enumerate() {
        if index > 0 {
            line.push(' ');
        }
        let plain = std::str::from_utf8(argument).is_ok_and(|text| {
            let is_special = |c: char| c.is_ascii_control() || " \"\\`$*?['()<>|&;!".contains(c);
            !text.is_empty() && !text.contains(is_special)
        });
        if !plain {
            line.push('"');
        }
        for chunk in argument.utf8_chunks() {
            for c in chunk.valid().chars() {
                if c.is_ascii_control() {
                    line.push_str(&escaped(c as u8));
                } else {
                    if "\"\\`$".contains(c) {
                        line.push('\\');
                    }
                    line.push(c);
                }
            }
            for byte in chunk.invalid() {
                line.push_str(&escaped(*byte));
            }
        }
        if !plain {
            line.push('"');
        }
    }
    line
}

fn escaped(byte: u8) -> String {
    match byte {
        0x07 => "\\a".into(),
        0x08 => "\\b".into(),
        b'\t' => "\\t".into(),
        b'\n' => "\\n".into(),
        0x0b => "\\v".into(),
        0x0c => "\\f".into(),
        b'\r' => "\\r".into(),
        _ => format!("\\{byte:03o}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(process: &Process) -> Vec<String> {
        let mut fields = Vec::new();
        process.fields(|name, value| {
            fields.push(format!("{name}={}", String::from_utf8_lossy(value)));
        });
        fields
    }

    fn in_group(path: &str) -> Vec<String> {
        let mut process = Process::default();
        process.set_group(path);
        fields(&process)[1..].to_vec()
    }

    #[test]
    fn a_group_names_the_slices_the_session_and_the_users_unit() {
        assert_eq!(
            in_group("/system.slice/system-getty.slice/getty@tty1.service/below"),
            ["_SYSTEMD_SLICE=system-getty.slice"]
        );
        assert_eq!(in_group("/init.scope"), ["_SYSTEMD_SLICE=-.slice"]);
        assert_eq!(
            in_group("/user.slice/user-1000.slice/session-3.scope"),
            [
                "_SYSTEMD_SESSION=3",
                "_SYSTEMD_OWNER_UID=1000",
                "_SYSTEMD_SLICE=user-1000.slice",
                "_SYSTEMD_USER_SLICE=-.slice"
            ]
        );
        assert_eq!(
            in_group("/user.slice/user-1000.slice/user@1000.service/app.slice/foo.service"),
            [
                "_SYSTEMD_OWNER_UID=1000",
                "_SYSTEMD_USER_UNIT=foo.service",
                "_SYSTEMD_SLICE=user-1000.slice",
                "_SYSTEMD_USER_SLICE=app.slice"
            ]
        );
    }

    #[test]
    fn a_command_line_can_be_pasted_into_a_shell() {
        let line = |arguments: &[u8]| command_line(arguments);
        assert_eq!(
            line(b"/bin/echo\0a b\0\0c$d\0e\0\0"),
            r#"/bin/echo "a b" "" "c\$d" e"#
        );
        assert_eq!(line(b"\xc3\xa9\0\xff\n\0"), "\u{e9} \"\\377\\n\"");
        assert_eq!(line(b"\0\0"), "");
    }

    #[test]
    fn a_process_that_ended_keeps_what_was_known() {
        let mut before = Process::default();
        before.set_program(b"cat\n", b"/bin/cat (deleted)", b"cat\0");
        before.set_group("/user.slice/user-7.slice/session-1.scope");
        before.set_invocation("aa");
        let mut ended = Process::default();
        ended.set_program(b"cat\n", b"", b"");
        ended.keep(&before);
        assert_eq!(ended, before);
        let mut moved = Process::default();
        moved.set_group("/system.slice/a.service");
        moved.keep(&before);
        assert_eq!(
            fields(&moved),
            [
                "_COMM=cat",
                "_EXE=/bin/cat",
                "_CMDLINE=cat",
                "_SYSTEMD_CGROUP=/system.slice/a.service",
                "_SYSTEMD_SLICE=system.slice",
                "_SYSTEMD_INVOCATION_ID=aa"
            ]
        );
    }

    #[test]
    fn it_comes_out_of_its_encoding_whole_or_not_at_all() {
        let mut process = Process::default();
        process.set_program(b"cat\n", b"/bin/cat", b"cat\0-n\0");
        process.set_invocation("aa");
        let mut data = Vec::new();
        process.encode(&mut data);
        assert_eq!(Process::decode(&data), Some(process));
        for length in 0..data.len() {
            assert_eq!(Process::decode(&data[..length]), None);
        }
        data.push(0);
        assert_eq!(Process::decode(&data), None);
    }
}
