//! The unit-file grammar: sections of `Key=Value` lines, with comments and
//! lines continued by a trailing backslash.

/// One `Key=Value`, its value with continuations joined and the whitespace
/// around it gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub section: String,
    pub key: String,
    pub value: String,
    /// The line it starts on, from 1.
    pub line: usize,
}

/// A line that says nothing, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Malformed {
    pub line: usize,
    pub problem: &'static str,
}

/// Reads every assignment of a file, in order. A malformed line is reported
/// and skipped, as systemd does.
pub fn parse(text: &str) -> (Vec<Assignment>, Vec<Malformed>) {
    let mut reader = Reader::default();
    let mut joined: Option<(usize, String)> = None;
    for (number, line) in (1..).zip(text.lines()) {
        if line.trim_start().starts_with(['#', ';']) {
            continue;
        }
        let continued = line.len() - line.trim_end_matches('\\').len();
        let (line, continued) = match line.strip_suffix('\\') {
            Some(line) if continued % 2 == 1 => (line, true),
            _ => (line, false),
        };
        let (start, mut whole) = joined.take().unwrap_or((number, String::new()));
        whole.push_str(line);
        if continued {
            whole.push(' ');
            joined = Some((start, whole));
        } else {
            reader.line(start, &whole);
        }
    }
    if let Some((start, whole)) = joined {
        reader.line(start, &whole);
    }
    (reader.assignments, reader.malformed)
}

#[derive(Default)]
struct Reader {
    section: Option<String>,
    assignments: Vec<Assignment>,
    malformed: Vec<Malformed>,
}

impl Reader {
    fn line(&mut self, number: usize, line: &str) {
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        let problem = if let Some(header) = line.strip_prefix('[') {
            match header.strip_suffix(']') {
                Some(section) => {
                    self.section = Some(section.to_string());
                    return;
                }
                None => "invalid section header",
            }
        } else {
            match (line.split_once('='), &self.section) {
                (_, None) => "assignment outside of a section",
                (None, _) => "missing '='",
                (Some((key, _)), _) if key.trim().is_empty() => "missing key name before '='",
                (Some((key, value)), Some(section)) => {
                    self.assignments.push(Assignment {
                        section: section.clone(),
                        key: key.trim().to_string(),
                        value: value.trim().to_string(),
                        line: number,
                    });
                    return;
                }
            }
        };
        self.malformed.push(Malformed {
            line: number,
            problem,
        });
    }
}
