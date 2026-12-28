//! The scalar values of unit files: booleans, time spans, sizes, modes,
//! signals and exit statuses.

/// Microseconds, as a span or as a time on the monotonic clock.
pub type Usec = u64;

pub const MSEC: Usec = 1000;
pub const SEC: Usec = 1000 * MSEC;
pub const MINUTE: Usec = 60 * SEC;
pub const HOUR: Usec = 60 * MINUTE;
pub const DAY: Usec = 24 * HOUR;
/// `infinity`: a timeout that never passes, a limit that is never reached.
pub const INFINITY: u64 = u64::MAX;

pub fn boolean(text: &str) -> Option<bool> {
    let any = |words: &[&str]| words.iter().any(|word| text.eq_ignore_ascii_case(word));
    if any(&["1", "yes", "y", "true", "t", "on"]) {
        Some(true)
    } else if any(&["0", "no", "n", "false", "f", "off"]) {
        Some(false)
    } else {
        None
    }
}

const UNITS: [(&[&str], Usec); 9] = [
    (&["usec", "us", "µs", "μs"], 1),
    (&["msec", "ms"], MSEC),
    (&["seconds", "second", "sec", "s", ""], SEC),
    (&["minutes", "minute", "min", "m"], MINUTE),
    (&["hours", "hour", "hr", "h"], HOUR),
    (&["days", "day", "d"], DAY),
    (&["weeks", "week", "w"], 7 * DAY),
    (&["months", "month", "M"], 2_629_800 * SEC),
    (&["years", "year", "y"], 31_557_600 * SEC),
];

/// More CPUs than a set of them can name.
const CPUS: u32 = 8192;

/// CPUs or memory nodes, in order: numbers and ranges such as `0-3`, with
/// commas or blanks between them.
pub fn cpus(text: &str) -> Result<Vec<u32>, String> {
    let mut cpus = Vec::new();
    let words = text.split(|c: char| c == ',' || c.is_whitespace());
    for word in words.filter(|word| !word.is_empty()) {
        let (low, high) = word.split_once('-').unwrap_or((word, word));
        let cpu = |text: &str| text.parse().ok().filter(|cpu: &u32| *cpu < CPUS);
        match (cpu(low), cpu(high)) {
            (Some(low), Some(high)) if low <= high => cpus.extend(low..=high),
            _ => return Err(format!("not a range of CPUs: {word}")),
        }
    }
    cpus.sort_unstable();
    cpus.dedup();
    Ok(cpus)
}

/// The numbers of the bits in `mask`, which is how the bus has a set of CPUs.
pub fn cpus_in(mask: &[u8]) -> impl Iterator<Item = u32> + '_ {
    let bits = (0..mask.len() * 8).filter(|bit| mask[bit / 8] & (1 << (bit % 8)) != 0);
    bits.map(|bit| bit as u32)
}

/// The mask with a bit for each of `cpus`, which are in order, in the whole
/// words that systemd sends.
pub fn mask_of(cpus: &[u32]) -> Vec<u8> {
    let mut mask = vec![0; cpus.last().map_or(0, |last| *last as usize / 64 * 8 + 8)];
    for cpu in cpus {
        mask[*cpu as usize / 8] |= 1 << (cpu % 8);
    }
    mask
}

/// `cpus`, which are in order, as [`cpus`](self::cpus) reads them.
pub fn cpu_ranges(cpus: impl Iterator<Item = u32>) -> String {
    let mut cpus = cpus.peekable();
    let mut ranges = Vec::new();
    while let Some(first) = cpus.next() {
        let mut last = first;
        while cpus.next_if_eq(&(last + 1)).is_some() {
            last += 1;
        }
        ranges.push(match first == last {
            true => first.to_string(),
            false => format!("{first}-{last}"),
        });
    }
    ranges.join(" ")
}

/// A time span such as `5min 20s`, `1.5h`, `infinity` or a bare number of
/// seconds.
pub fn span(text: &str) -> Option<Usec> {
    let mut rest = text.trim();
    if rest == "infinity" {
        return Some(INFINITY);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: Usec = 0;
    while !rest.is_empty() {
        let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let whole: u64 = match digits {
            0 => 0,
            _ => rest[..digits].parse().ok()?,
        };
        rest = &rest[digits..];
        let mut fraction = "";
        if let Some(tail) = rest.strip_prefix('.') {
            let count = tail.len() - tail.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            fraction = &tail[..count];
            rest = &tail[count..];
        }
        if digits == 0 && fraction.is_empty() || rest.starts_with('.') {
            return None;
        }
        rest = rest.trim_start();
        let letters = rest.len() - rest.trim_start_matches(char::is_alphabetic).len();
        let unit = &rest[..letters];
        let (_, scale) = UNITS.iter().find(|(names, _)| names.contains(&unit))?;
        rest = rest[letters..].trim_start();
        total = total.checked_add(whole.checked_mul(*scale)?)?;
        let mut place = *scale;
        for digit in fraction.bytes() {
            place /= 10;
            total = total.checked_add(u64::from(digit - b'0') * place)?;
        }
    }
    Some(total)
}

/// A time span in nanoseconds, which a bare number counts.
pub fn nanoseconds(text: &str) -> Option<u64> {
    let text = text.trim();
    let bare = text
        .strip_suffix("nsec")
        .or(text.strip_suffix("ns"))
        .unwrap_or(text)
        .trim_end();
    match bare.parse() {
        Ok(number) => Some(number),
        Err(_) => span(text)?.checked_mul(1000),
    }
}

/// A span as systemd prints it: `1min 30s`, `500ms`, `infinity`.
pub fn format_span(span: Usec) -> String {
    format_span_parts(span, false)
}

/// With microsecond accuracy systemd writes the last part of a span
/// as a decimal number of seconds or milliseconds.
pub(crate) fn precise_span(span: Usec) -> String {
    format_span_parts(span, true)
}

fn format_span_parts(span: Usec, decimal: bool) -> String {
    if span == INFINITY {
        return "infinity".to_string();
    }
    if span == 0 {
        return "0".to_string();
    }
    let mut rest = span;
    let mut parts = Vec::new();
    for (name, scale) in [
        ("y", 31_557_600 * SEC),
        ("month", 2_629_800 * SEC),
        ("w", 7 * DAY),
        ("d", DAY),
        ("h", HOUR),
        ("min", MINUTE),
        ("s", SEC),
        ("ms", MSEC),
        ("us", 1),
    ] {
        if rest >= scale {
            if decimal && rest < MINUTE && !rest.is_multiple_of(scale) {
                let precision = scale.ilog10() as usize;
                parts.push(format!(
                    "{}.{:0precision$}{name}",
                    rest / scale,
                    rest % scale
                ));
                break;
            }
            parts.push(format!("{}{name}", rest / scale));
            rest %= scale;
        }
    }
    parts.join(" ")
}

/// A number of bytes, with the suffixes `K`, `M`, `G`, `T`, `P` and `E` to
/// the base of 1024, or `infinity`.
pub fn size(text: &str) -> Option<u64> {
    if text == "infinity" {
        return Some(INFINITY);
    }
    let text = text.strip_suffix('B').unwrap_or(text);
    let (digits, shift) = match text.char_indices().next_back()? {
        (at, suffix) if suffix.is_ascii_alphabetic() => {
            let power = "KMGTPE".find(suffix)?;
            (text[..at].trim_end(), 10 * (power as u32 + 1))
        }
        _ => (text, 0),
    };
    digits.parse::<u64>().ok()?.checked_mul(1 << shift)
}

/// A number of bytes as systemd prints it: `512B`, `1.5K`, `64.0M`.
pub fn format_size(bytes: u64) -> String {
    let power = (bytes.max(1).ilog2() / 10) as usize;
    if power == 0 {
        return format!("{bytes}B");
    }
    let unit = 1u128 << (10 * power);
    let tenths = u128::from(bytes) * 10 / unit;
    let suffix = ["K", "M", "G", "T", "P", "E"][power - 1];
    format!("{}.{}{suffix}", tenths / 10, tenths % 10)
}

/// A percentage such as `20%` or `12.5%`, in hundredths of a percent.
pub fn share(text: &str) -> Option<u64> {
    let text = text.strip_suffix('%')?;
    let (whole, part) = text.split_once('.').unwrap_or((text, "0"));
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit());
    if !digits(whole) || !digits(part) || part.len() > 2 {
        return None;
    }
    let whole: u64 = whole.parse().ok()?;
    let part: u64 = format!("{part:0<2}").parse().ok()?;
    whole.checked_mul(100)?.checked_add(part)
}

/// A fraction between 0% and 100% in permyriad (0..=10000), accepting `%`
/// (up to two decimal places), `‰` (up to one decimal place) and `‱` (whole).
pub fn permyriad(text: &str) -> Option<u32> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    let (number, scale, max_places) = if let Some(n) = text.strip_suffix('‱') {
        (n, 1u32, 0usize)
    } else if let Some(n) = text.strip_suffix('‰') {
        (n, 10u32, 1usize)
    } else {
        (text.strip_suffix('%')?, 100u32, 2usize)
    };
    let (whole, frac) = match number.split_once('.') {
        Some((w, f)) if max_places > 0 && (1..=max_places).contains(&f.len()) => (w, f),
        Some(_) => return None,
        None => (number, ""),
    };
    if !digits(whole) || (!frac.is_empty() && !digits(frac)) {
        return None;
    }
    let whole: u32 = whole.parse().ok()?;
    let mut frac_val = 0u32;
    let mut place = scale;
    for byte in frac.bytes() {
        place /= 10;
        frac_val += u32::from(byte - b'0') * place;
    }
    let value = whole.checked_mul(scale)?.checked_add(frac_val)?;
    (value <= 10_000).then_some(value)
}

/// Scales a permyriad value (0..=10000) to `0..=u32::MAX`, rounding to closest,
/// matching systemd's `UINT32_SCALE_FROM_PERMYRIAD`.
pub fn scale_from_permyriad(permyriad: u32) -> u32 {
    let clamped = u64::from(permyriad.min(10_000));
    ((clamped * u64::from(u32::MAX) + 5_000) / 10_000) as u32
}

/// Scales a `0..=u32::MAX` fraction back to permyriad (0..=10000), rounding to
/// closest, matching systemd's `UINT32_SCALE_TO_PERMYRIAD`.
pub fn scale_to_permyriad(scale: u32) -> u32 {
    ((u64::from(scale) * 10_000 + u64::from(u32::MAX) / 2) / u64::from(u32::MAX)) as u32
}

/// An octal file mode.
pub fn mode(text: &str) -> Option<u32> {
    u32::from_str_radix(text, 8)
        .ok()
        .filter(|mode| *mode <= 0o7777)
}

const SIGNALS: [(&str, i32); 33] = [
    ("HUP", 1),
    ("INT", 2),
    ("QUIT", 3),
    ("ILL", 4),
    ("TRAP", 5),
    ("ABRT", 6),
    ("BUS", 7),
    ("FPE", 8),
    ("KILL", 9),
    ("USR1", 10),
    ("SEGV", 11),
    ("USR2", 12),
    ("PIPE", 13),
    ("ALRM", 14),
    ("TERM", 15),
    ("STKFLT", 16),
    ("CHLD", 17),
    ("CONT", 18),
    ("STOP", 19),
    ("TSTP", 20),
    ("TTIN", 21),
    ("TTOU", 22),
    ("URG", 23),
    ("XCPU", 24),
    ("XFSZ", 25),
    ("VTALRM", 26),
    ("PROF", 27),
    ("WINCH", 28),
    ("IO", 29),
    ("PWR", 30),
    ("SYS", 31),
    ("POLL", 29),
    ("IOT", 6),
];

pub const SIGHUP: i32 = 1;
pub const SIGINT: i32 = 2;
pub const SIGABRT: i32 = 6;
pub const SIGKILL: i32 = 9;
pub const SIGPIPE: i32 = 13;
pub const SIGTERM: i32 = 15;
pub const SIGCONT: i32 = 18;

pub(crate) const SIGRTMIN: i32 = 34;
pub(crate) const SIGRTMAX: i32 = 64;

/// A signal by number or name, with or without `SIG`, or `RTMIN+n`.
pub fn signal(text: &str) -> Option<i32> {
    if let Ok(number) = text.parse::<i32>() {
        return (1..=SIGRTMAX).contains(&number).then_some(number);
    }
    let name = text.strip_prefix("SIG").unwrap_or(text);
    let realtime = |from: i32, offset: &str, sign: i32| {
        let offset = match offset {
            "" => 0,
            _ => offset.get(1..)?.parse::<i32>().ok()?,
        };
        Some(from + sign * offset).filter(|signal| (SIGRTMIN..=SIGRTMAX).contains(signal))
    };
    if let Some(offset) = name.strip_prefix("RTMIN") {
        return realtime(SIGRTMIN, offset, 1);
    }
    if let Some(offset) = name.strip_prefix("RTMAX") {
        return realtime(SIGRTMAX, offset, -1);
    }
    SIGNALS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, number)| *number)
}

pub fn signal_name(signal: i32) -> String {
    match SIGNALS.iter().find(|(_, number)| *number == signal) {
        Some((name, _)) => format!("SIG{name}"),
        None if signal >= SIGRTMIN => format!("SIGRTMIN+{}", signal - SIGRTMIN),
        None => signal.to_string(),
    }
}

/// The exit statuses with names. 200 and up are those a service exits with
/// when the manager cannot set up its process.
pub const EXIT_NAMES: [(&str, i32); 58] = [
    ("SUCCESS", 0),
    ("FAILURE", 1),
    ("INVALIDARGUMENT", 2),
    ("NOTIMPLEMENTED", 3),
    ("NOPERMISSION", 4),
    ("NOTINSTALLED", 5),
    ("NOTCONFIGURED", 6),
    ("NOTRUNNING", 7),
    ("USAGE", 64),
    ("DATAERR", 65),
    ("NOINPUT", 66),
    ("NOUSER", 67),
    ("NOHOST", 68),
    ("UNAVAILABLE", 69),
    ("SOFTWARE", 70),
    ("OSERR", 71),
    ("OSFILE", 72),
    ("CANTCREAT", 73),
    ("IOERR", 74),
    ("TEMPFAIL", 75),
    ("PROTOCOL", 76),
    ("NOPERM", 77),
    ("CONFIG", 78),
    ("CHDIR", 200),
    ("NICE", 201),
    ("FDS", 202),
    ("EXEC", 203),
    ("MEMORY", 204),
    ("LIMITS", 205),
    ("OOM_ADJUST", 206),
    ("SIGNAL_MASK", 207),
    ("STDIN", 208),
    ("STDOUT", 209),
    ("CHROOT", 210),
    ("IOPRIO", 211),
    ("TIMERSLACK", 212),
    ("SECUREBITS", 213),
    ("SETSCHEDULER", 214),
    ("CPUAFFINITY", 215),
    ("GROUP", 216),
    ("USER", 217),
    ("CAPABILITIES", 218),
    ("CGROUP", 219),
    ("SETSID", 220),
    ("CONFIRM", 221),
    ("STDERR", 222),
    ("PAM", 224),
    ("NETWORK", 225),
    ("NAMESPACE", 226),
    ("NO_NEW_PRIVILEGES", 227),
    ("SECCOMP", 228),
    ("PERSONALITY", 230),
    ("RUNTIME_DIRECTORY", 233),
    ("STATE_DIRECTORY", 238),
    ("CACHE_DIRECTORY", 239),
    ("LOGS_DIRECTORY", 240),
    ("CONFIGURATION_DIRECTORY", 241),
    ("CREDENTIALS", 243),
];

pub fn exit_name(status: i32) -> Option<&'static str> {
    EXIT_NAMES
        .iter()
        .find(|(_, number)| *number == status)
        .map(|(name, _)| *name)
}

/// The exit statuses and signals of `SuccessExitStatus=` and its siblings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitSet {
    pub statuses: Vec<i32>,
    pub signals: Vec<i32>,
}

impl ExitSet {
    /// Adds the words of `text`, or empties the set if there are none. Gives
    /// back the words that name neither a status nor a signal.
    pub fn assign(&mut self, text: &str) -> Vec<String> {
        if text.is_empty() {
            *self = Self::default();
        }
        let mut unknown = Vec::new();
        for word in text.split_whitespace() {
            let named = EXIT_NAMES
                .iter()
                .find(|(name, _)| *name == word)
                .map(|(_, number)| *number);
            let status = named.or_else(|| word.parse().ok().filter(|n| (0..=255).contains(n)));
            match (status, signal(word)) {
                (Some(status), _) => self.statuses.push(status),
                (None, Some(signal)) => self.signals.push(signal),
                (None, None) => unknown.push(word.to_string()),
            }
        }
        unknown
    }
}

/// How a process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Status(i32),
    Signal { signal: i32, core: bool },
}

impl Exit {
    pub const SUCCESS: Exit = Exit::Status(0);

    /// Success is status 0, a status or signal of `extra`, and for a
    /// long-running process, which is told to end that way, `SIGHUP`,
    /// `SIGINT`, `SIGTERM` and `SIGPIPE`.
    pub fn is_clean(self, extra: &ExitSet, long_running: bool) -> bool {
        match self {
            Exit::Status(status) => status == 0 || extra.statuses.contains(&status),
            Exit::Signal { core: true, .. } => false,
            Exit::Signal { signal, .. } => {
                long_running && [SIGHUP, SIGINT, SIGTERM, SIGPIPE].contains(&signal)
                    || extra.signals.contains(&signal)
            }
        }
    }

    pub fn is_in(self, set: &ExitSet) -> bool {
        match self {
            Exit::Status(status) => set.statuses.contains(&status),
            Exit::Signal { signal, .. } => set.signals.contains(&signal),
        }
    }

    /// `$EXIT_CODE`.
    pub fn code(self) -> &'static str {
        match self {
            Exit::Status(_) => "exited",
            Exit::Signal { core: true, .. } => "dumped",
            Exit::Signal { core: false, .. } => "killed",
        }
    }

    /// `$EXIT_STATUS`: a number, or a signal's name without `SIG`.
    pub fn status(self) -> String {
        match self {
            Exit::Status(status) => status.to_string(),
            Exit::Signal { signal, .. } => {
                let name = signal_name(signal);
                name.strip_prefix("SIG").unwrap_or(&name).to_string()
            }
        }
    }
}

impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "code={}, status=", self.code())?;
        match self {
            Exit::Status(status) => {
                write!(f, "{status}")?;
                match exit_name(*status) {
                    Some(name) => write!(f, "/{name}"),
                    None => Ok(()),
                }
            }
            Exit::Signal { signal, .. } => write!(f, "{signal}/{}", self.status()),
        }
    }
}
