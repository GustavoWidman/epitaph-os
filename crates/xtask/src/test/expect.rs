//! Console scripts: `tests/console/<name>.expect`, a list of directives that
//! type into a boot's serial console and wait for its output.

use std::time::Duration;

use clap::ValueEnum;
use regex::Regex;

use super::catalog::{Image, Kernel};
use super::disks::Disks;
use crate::platform::{Board, Target};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) struct Script {
    /// The test name, `console::<file stem>`.
    pub(crate) name: String,
    pub(crate) image: Image,
    /// The one kernel it runs on, or None for every kernel of its image.
    pub(crate) kernel: Option<Kernel>,
    /// The one architecture it runs on, or None for both.
    pub(crate) arch: Option<Target>,
    /// More for the kernel's command line, in a boot of its own.
    pub(crate) options: Option<String>,
    /// The board of aarch64 that it runs on, if not the usual one, in a boot
    /// of its own.
    pub(crate) board: Option<Board>,
    /// The disks that the machine has, in a boot of its own.
    pub(crate) disks: Option<Disks>,
    pub(crate) steps: Vec<Step>,
}

pub(crate) enum Step {
    Expect {
        pattern: Pattern,
        /// What comes sooner than this is a failure.
        least: Duration,
        timeout: Duration,
        line: usize,
    },
    Send(Vec<u8>),
    /// Adds the report of a hung boot to the console's text.
    Report,
    /// Waits for the machine to reset, before which nothing more may come
    /// from it.
    Reset {
        timeout: Duration,
        line: usize,
    },
}

/// Lines of the kernel, which may come right behind a prompt.
const KERNEL_LINES: &str = r"(?:Epitaph [^\n]*\n)*";

/// What a script writes for the place in the source that a call of a backtrace
/// has behind its name, and what it stands for: nothing where the kernel has
/// no line tables.
const PLACE: &str = "{place}";
const PLACE_REGEX: &str = r" at \S+:\d+:\d+";

/// What an `expect` waits for.
pub(crate) struct Pattern {
    /// As the script has it, with what `PLACE` stands for.
    text: String,
    regex: Regex,
    /// Whether it ends with the end of a line. The regex takes the end of what
    /// has come so far for one, which may be in the middle of a line.
    ends_line: bool,
}

impl Pattern {
    fn parse(text: &str, places: bool) -> Result<Self, regex::Error> {
        let text = &text.replace(PLACE, if places { PLACE_REGEX } else { "" });
        // A prompt ends with a space, and no newline follows it.
        let prompt = text.strip_suffix('$').filter(|text| text.ends_with(' '));
        let regex = match prompt {
            Some(prompt) => Regex::new(&format!("(?m){prompt}{KERNEL_LINES}$"))?,
            None => Regex::new(&format!("(?m){text}"))?,
        };
        Ok(Self {
            text: text.into(),
            regex,
            ends_line: prompt.is_none() && text.ends_with('$') && !text.ends_with("\\$"),
        })
    }

    /// Where the first match in the output `text` ends.
    pub(crate) fn find_end(&self, text: &str) -> Option<usize> {
        let end = self.regex.find(text)?.end();
        (!self.ends_line || end < text.len()).then_some(end)
    }

    /// As the script has it, with what `PLACE` stands for.
    pub(crate) fn as_str(&self) -> &str {
        &self.text
    }
}

impl Script {
    /// Whether it has a boot of its own.
    pub(crate) fn is_alone(&self) -> bool {
        self.options.is_some() || self.board.is_some() || self.disks.is_some()
    }

    /// Whether its options have the guest run the test `name`.
    pub(crate) fn runs(&self, name: &str) -> bool {
        let options = self.options.iter().flat_map(|text| text.split(' '));
        let mut filters = options.filter_map(|option| option.strip_prefix("tests="));
        filters.any(|names| names.split(',').any(|named| named == name))
    }

    /// Whether the machine ends in it, which a panic may bring about.
    pub(crate) fn resets(&self) -> bool {
        matches!(self.steps.last(), Some(Step::Reset { .. }))
    }
}

/// Reads the script `text`. With `places`, the kernel it runs on has line
/// tables, so a backtrace says where in the source each call is.
pub(crate) fn parse(stem: &str, text: &str, places: bool) -> Result<Script, String> {
    let mut image = None;
    let mut kernel = None;
    let mut arch = None;
    let mut options = None;
    let mut board = None;
    let mut disks = None;
    let mut timeout = DEFAULT_TIMEOUT;
    let mut least = Duration::ZERO;
    let mut steps = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.trim_start().trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (directive, argument) = line.split_once(' ').unwrap_or((line, ""));
        let error = |message: String| format!("line {number}: {message}");
        if image.is_none() && directive != "boot" {
            return Err(error("the first directive must be `boot <image>`".into()));
        }
        match directive {
            "boot" if image.is_none() => {
                image = Some(Image::parse(argument).ok_or_else(|| {
                    error(format!(
                        "unknown image `{argument}`; use ktest, user, nix or default"
                    ))
                })?)
            }
            "kernel" => {
                kernel = Some(Kernel::parse(argument).ok_or_else(|| {
                    error(format!("unknown kernel `{argument}`; use epitaph or linux"))
                })?)
            }
            "arch" => {
                arch = Some(
                    Target::from_str(argument, false)
                        .map_err(|_| error(format!("unknown architecture `{argument}`")))?,
                )
            }
            "machine" => {
                board = Some(Board::parse(argument).ok_or_else(|| {
                    error(format!(
                        "unknown machine `{argument}`; use virt-el2, virt-unknown, virt-screen, sbsa-ref or q35-guests"
                    ))
                })?)
            }
            "options" => options = Some(argument.to_string()),
            "disks" => {
                disks = Some(Disks::parse(argument).ok_or_else(|| {
                    error(format!(
                        "unknown disks `{argument}`; use slow-flush, silent, slow or slow-journal"
                    ))
                })?)
            }
            "timeout" if argument == "boot" => {
                timeout = image
                    .map(Image::boot_timeout)
                    .ok_or_else(|| error("`timeout boot` needs the `boot` line first".into()))?;
            }
            "timeout" => timeout = seconds(argument).map_err(error)?,
            "least" => least = seconds(argument).map_err(error)?,
            "expect" => steps.push(Step::Expect {
                pattern: Pattern::parse(argument, places)
                    .map_err(|err| error(format!("bad regex: {err}")))?,
                least: std::mem::take(&mut least),
                timeout,
                line: number,
            }),
            "send" => {
                let mut bytes = unescape(argument).map_err(error)?;
                bytes.push(b'\n');
                steps.push(Step::Send(bytes));
            }
            "report" => steps.push(Step::Report),
            "reset" => steps.push(Step::Reset {
                timeout,
                line: number,
            }),
            "sendraw" => steps.push(Step::Send(unescape(argument).map_err(error)?)),
            _ => return Err(error(format!("unknown directive `{directive}`"))),
        }
    }
    if !least.is_zero() {
        return Err("`least` needs an `expect` after it".into());
    }
    if kernel != Some(Kernel::Epitaph) && steps.iter().any(|step| matches!(step, Step::Report)) {
        return Err("`report` needs `kernel epitaph`".into());
    }
    if board.is_some() && kernel != Some(Kernel::Epitaph) {
        return Err("`machine` needs `kernel epitaph`".into());
    }
    let resets = |step: &Step| matches!(step, Step::Reset { .. });
    if steps.iter().rev().skip(1).any(resets) {
        return Err("nothing can follow `reset`".into());
    }
    Ok(Script {
        name: format!("console::{stem}"),
        image: image.ok_or("the script is empty")?,
        kernel,
        arch,
        options,
        board,
        disks,
        steps,
    })
}

fn seconds(text: &str) -> Result<Duration, String> {
    let seconds = text.parse::<f64>().ok().filter(|seconds| *seconds > 0.0);
    let time = seconds.and_then(|seconds| Duration::try_from_secs_f64(seconds).ok());
    time.ok_or_else(|| format!("bad number of seconds `{text}`"))
}

fn unescape(text: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buffer = [0; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
            continue;
        }
        match chars.next() {
            Some('n') => bytes.push(b'\n'),
            Some('r') => bytes.push(b'\r'),
            Some('t') => bytes.push(b'\t'),
            Some('\\') => bytes.push(b'\\'),
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                bytes.push(
                    u8::from_str_radix(&hex, 16).map_err(|_| format!("bad escape `\\x{hex}`"))?,
                );
            }
            other => return Err(format!("bad escape `\\{}`", other.unwrap_or(' '))),
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::super::catalog;
    use super::*;
    use crate::commands::Flavor;

    fn parse(stem: &str, text: &str) -> Result<Script, String> {
        super::parse(stem, text, true)
    }

    fn find_end(pattern: &str, text: &str) -> Option<usize> {
        Pattern::parse(pattern, true).unwrap().find_end(text)
    }

    #[test]
    fn parses_a_script() {
        let script = parse(
            "shell",
            "# comment\nboot default\nkernel linux\ntimeout 2\nexpect # $\nsend echo $((6*7))\nsendraw \\x03\\\\\nexpect ^42$\n",
        )
        .unwrap();
        assert_eq!(script.name, "console::shell");
        assert_eq!(script.image, Image::Default);
        assert_eq!(script.kernel, Some(Kernel::Linux));
        assert_eq!(script.steps.len(), 4);
        assert!(matches!(&script.steps[1], Step::Send(bytes) if bytes == b"echo $((6*7))\n"));
        assert!(matches!(&script.steps[2], Step::Send(bytes) if bytes == b"\x03\\"));
        match &script.steps[3] {
            Step::Expect {
                pattern, timeout, ..
            } => {
                assert_eq!(pattern.find_end("$ echo\n42\n/ # "), Some(9));
                assert_eq!(*timeout, Duration::from_secs(2));
            }
            _ => panic!("expected an expect step"),
        }
    }

    #[test]
    fn a_step_can_wait_as_long_as_the_boot_may_take() {
        let script = parse("x", "boot ktest\ntimeout boot\nexpect a\n").unwrap();
        let limit = Image::Ktest.boot_timeout();
        assert!(matches!(&script.steps[0], Step::Expect { timeout, .. } if *timeout == limit));
        assert!(parse("x", "timeout boot\nboot ktest\nexpect a\n").is_err());
        assert!(parse("x", "timeout boot\nexpect a\n").is_err());
    }

    #[test]
    fn one_step_alone_may_come_too_soon() {
        let script = parse("x", "boot default\nleast 2.5\nexpect a\nexpect b\n").unwrap();
        let least: Vec<Duration> = script
            .steps
            .iter()
            .filter_map(|step| match step {
                Step::Expect { least, .. } => Some(*least),
                _ => None,
            })
            .collect();
        assert_eq!(least, [Duration::from_millis(2500), Duration::ZERO]);
        for wrong in ["least 3\n", "least 0\nexpect a\n", "least\nexpect a\n"] {
            assert!(
                parse("x", &format!("boot default\n{wrong}")).is_err(),
                "{wrong:?}"
            );
        }
    }

    #[test]
    fn a_line_ends_with_its_newline_and_a_prompt_with_the_output() {
        // The echo of `echo ready; sleep 9`, as far as it has come.
        assert_eq!(find_end("ready$", "# echo ready"), None);
        assert_eq!(find_end("ready$", "# echo ready; sleep 9\nready"), None);
        assert_eq!(
            find_end("ready$", "# echo ready; sleep 9\nready\n"),
            Some(27)
        );
        assert_eq!(find_end("^2\\d?$", "2"), None);
        assert_eq!(find_end("^2\\d?$", "29\n"), Some(2));
        assert_eq!(find_end("# $", "ready\n/ # "), Some(10));
        assert_eq!(find_end("costs 5\\$", "costs 5$"), Some(8));
        assert_eq!(find_end("ready", "# echo ready"), Some(12));
    }

    #[test]
    fn lines_of_the_kernel_may_follow_a_prompt() {
        let end = |text: &str| find_end("# $", text);
        let line = "/ # Epitaph large stack bytes left=17392\n";
        assert_eq!(end(line), Some(line.len()));
        assert_eq!(end(&line.repeat(2)), Some(2 * line.len()));
        assert_eq!(end(&line[..line.len() - 1]), None);
        assert_eq!(end("/ # echo ready\n"), None);
    }

    #[test]
    fn a_call_has_a_place_where_the_kernel_has_line_tables() {
        let matches = |places: bool, text: &str| {
            let pattern = Pattern::parse("^    a::(b|c){place}$", places).unwrap();
            pattern.find_end(text).is_some()
        };
        assert!(matches(true, "    a::b at src/a.rs:7:5\n"));
        assert!(!matches(true, "    a::b\n"));
        assert!(!matches(true, "    a::bc at src/a.rs:7:5\n"));
        assert!(matches(false, "    a::c\n"));
        assert!(!matches(false, "    a::c at src/a.rs:7:5\n"));
        assert!(!matches(false, "    a::cd\n"));
    }

    #[test]
    fn every_script_of_the_console_parses() {
        assert!(!catalog::scripts(Flavor::Debug).unwrap().is_empty());
    }

    #[test]
    fn rejects_scripts_without_boot() {
        assert!(parse("x", "expect a\n").is_err());
        assert!(parse("x", "boot nowhere\n").is_err());
        assert!(parse("x", "boot default\nwait 3\n").is_err());
        assert!(parse("x", "boot default\nreport\n").is_err());
        assert!(parse("x", "boot default\nkernel epitaph\nreport\n").is_ok());
        assert!(parse("x", "boot default\nmachine sbsa-ref\n").is_err());
        assert!(parse("x", "boot default\nkernel epitaph\nmachine pc\n").is_err());
        assert!(
            parse("x", "boot default\nkernel epitaph\nmachine sbsa-ref\n")
                .is_ok_and(|script| script.is_alone())
        );
        assert!(
            parse("x", "boot default\ndisks slow-flush\n").is_ok_and(|script| script.is_alone())
        );
        assert!(parse("x", "boot default\nreset\nexpect a\n").is_err());
        assert!(parse("x", "boot default\nreset\n").is_ok_and(|script| script.resets()));
    }
}
