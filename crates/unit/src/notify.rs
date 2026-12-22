//! The command line of `systemd-notify`.

/// The processes around a run of the tool.
#[derive(Clone, Copy)]
pub struct Processes {
    pub own: i32,
    pub parent: i32,
    /// `$MANAGERPID`.
    pub manager: Option<i32>,
}

impl Processes {
    /// The process a message is about and from, unless the command line
    /// names one. A script runs the tool, and it is the script that counts,
    /// unless it became the tool: a message must not seem to be the
    /// manager's.
    fn usual(self) -> i32 {
        match self.parent <= 1 || Some(self.parent) == self.manager {
            true => self.own,
            false => self.parent,
        }
    }
}

/// What the command line asks for.
#[derive(Debug, Default)]
pub struct Request {
    /// The assignments to send.
    pub lines: Vec<String>,
    /// The process to send them as.
    pub sender: i32,
    /// Wait until the manager has read them.
    pub block: bool,
    /// Only say whether systemd runs the machine.
    pub booted: bool,
    pub help: bool,
    pub version: bool,
}

/// Reads the arguments, without the name of the tool. `now` is the monotonic
/// clock in microseconds.
pub fn request(arguments: &[String], processes: Processes, now: u64) -> Result<Request, String> {
    let usual = processes.usual();
    let mut request = Request {
        sender: usual,
        block: true,
        ..Request::default()
    };
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        let (option, value) = match argument.split_once('=') {
            Some((option, value)) if option.starts_with("--") => (option, Some(value)),
            _ => (argument.as_str(), None),
        };
        let lines = &mut request.lines;
        match (option, value) {
            ("--ready", None) => lines.push("READY=1".to_string()),
            ("--stopping", None) => lines.push("STOPPING=1".to_string()),
            ("--reloading", None) => lines.push(format!("RELOADING=1\nMONOTONIC_USEC={now}")),
            ("--status", value) => {
                let status = value
                    .map(str::to_string)
                    .or_else(|| rest.next().cloned())
                    .ok_or("--status needs a value")?;
                lines.push(format!("STATUS={status}"));
            }
            // Its value is optional, so it is never the next word.
            ("--pid", value) => {
                request.sender = match value.unwrap_or_default() {
                    "" | "auto" => usual,
                    "self" => processes.own,
                    "parent" => processes.parent,
                    pid => pid
                        .parse()
                        .ok()
                        .filter(|pid| *pid > 0)
                        .ok_or_else(|| format!("not a process ID: {pid}"))?,
                };
                lines.push(format!("MAINPID={}", request.sender));
            }
            ("--no-block", None) => request.block = false,
            ("--booted", None) => request.booted = true,
            ("-h" | "--help", None) => request.help = true,
            ("--version", None) => request.version = true,
            ("--", None) => {
                for word in rest.by_ref() {
                    assignment(word, lines)?;
                }
            }
            _ if argument.starts_with('-') => {
                return Err(format!("unrecognized option '{argument}'"));
            }
            _ => assignment(argument, lines)?,
        }
    }
    let asks = request.booted || request.help || request.version;
    match asks || !request.lines.is_empty() {
        true => Ok(request),
        false => Err("nothing to say".to_string()),
    }
}

fn assignment(word: &str, lines: &mut Vec<String>) -> Result<(), String> {
    match word.contains('=') {
        true => lines.push(word.to_string()),
        false => return Err(format!("not an assignment: {word}")),
    }
    Ok(())
}
