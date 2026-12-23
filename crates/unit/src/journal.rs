//! The log: the messages services and programs leave, the formats they
//! arrive in, and how `journalctl` picks and prints them.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::rc::Rc;

use crate::config::exec::LogRate;
use crate::manager::{Clock, Pid};
use crate::value::{Usec, SEC};
use crate::zone::{Zone, DAY};

mod attribution;
pub use attribution::{Attribution, Description};

mod backlog;
pub use backlog::Backlog;

mod fields;
pub use fields::Fields;

mod process;
pub use process::Process;

/// The longest message kept; the rest of a longer one is cut off.
pub const LINE_MAX: usize = 48 * 1024;

/// How many fields a unit may add to its entries, as in systemd.
pub const EXTRA_FIELDS: usize = 1014;
/// How long they may be together. They go to the writer in one packet with
/// what is known of the sender.
pub const EXTRA_BYTES: usize = 32 * 1024;

/// Whether a program or a unit may give a field this name. Those that begin
/// with an underscore are the journal's own.
pub fn is_field(name: &[u8]) -> bool {
    (1..=64).contains(&name.len())
        && name[0].is_ascii_uppercase()
        && name
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

/// Journal IDs have the same byte order in the file and in their hex form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id([u8; 16]);

impl Id {
    pub fn from_bytes(bytes: [u8; 16]) -> Option<Self> {
        (bytes != [0; 16]).then_some(Self(bytes))
    }

    pub fn parse(text: &str) -> Option<Self> {
        if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Self::from_bytes(u128::from_str_radix(text, 16).ok()?.to_be_bytes())
    }

    pub fn uuid(text: &str) -> Option<Self> {
        if text.len() != 36 || [8, 13, 18, 23].iter().any(|&i| text.as_bytes()[i] != b'-') {
            return None;
        }
        Self::parse(&text.replace('-', ""))
    }

    /// Prefer the kernel's UUID, falling back to random bytes in UUIDv4 form.
    pub fn random(uuid: &str, bytes: impl FnOnce() -> Option<[u8; 16]>) -> Option<Self> {
        Self::uuid(uuid).or_else(|| bytes().map(Self::version4))
    }

    /// Random bytes in UUIDv4 form.
    pub fn version4(mut bytes: [u8; 16]) -> Self {
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self(bytes)
    }

    fn hex(self) -> [u8; 32] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut dst = [0; 32];
        for (pair, byte) in dst.as_chunks_mut::<2>().0.iter_mut().zip(self.0) {
            *pair = [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]];
        }
        dst
    }

    pub fn bytes(self) -> [u8; 16] {
        self.0
    }
}

impl std::fmt::Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:032x}", u128::from_be_bytes(self.0))
    }
}

pub struct Identity {
    pub hostname: String,
    pub boot: Id,
    pub machine: Id,
    /// Persistent history requires both the kernel boot ID and a saved machine ID.
    pub stable: bool,
    /// What every entry says of the system.
    fields: Fields,
}

impl Identity {
    pub fn new(hostname: String, boot: Id, machine: Id, stable: bool) -> Self {
        let mut fields = Fields::default();
        fields.add("_BOOT_ID", &boot.hex());
        fields.add("_MACHINE_ID", &machine.hex());
        fields.add("_HOSTNAME", hostname.as_bytes());
        fields.add("_RUNTIME_SCOPE", b"system");
        Self {
            hostname,
            boot,
            machine,
            stable,
            fields,
        }
    }

    /// A substitute boot ID is local to this manager. Even a stable machine
    /// ID cannot make that sequence domain suitable for persistent history.
    pub fn resolve(
        hostname: String,
        boot_id: &str,
        machine_id: Option<Id>,
        mut random: impl FnMut() -> Option<Id>,
        save: impl FnOnce(Id) -> bool,
        problems: &mut Vec<String>,
    ) -> Self {
        let kernel = Id::uuid(boot_id);
        let boot = kernel.unwrap_or_else(|| {
            problems.push("Missing or invalid kernel boot ID, using a temporary ID and runtime journal storage".into());
            // Even without a random source, keep PID 1 running. This last
            // resort is never written to disk.
            random().unwrap_or_else(|| {
                problems.push("No random ID available, using a temporary boot timestamp".into());
                let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default().as_nanos();
                Id((time | 1).to_be_bytes())
            })
        });
        let (machine, saved) = match machine_id {
            Some(id) => (id, true),
            None => match random() {
                Some(id) => (id, save(id)),
                None => (boot, false),
            },
        };
        if !saved {
            problems.push("No stable machine ID, limiting the journal to runtime storage".into());
        }
        Self::new(hostname, boot, machine, kernel.is_some() && saved)
    }
}

/// Bounds of timestamps in journal entries. Zero is valid only since boot.
pub fn valid_clock(clock: Clock) -> bool {
    (1..1 << 55).contains(&clock.realtime) && clock.monotonic < 1 << 55
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SourceTime {
    #[default]
    Unknown,
    Kernel(Usec),
    Socket(Usec),
}

/// The credentials delivered by the socket, independent of any textual tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sender {
    pub pid: Pid,
    pub uid: u32,
    pub gid: u32,
}

impl Sender {
    fn fields(self, mut emit: impl FnMut(&str, &[u8])) {
        let mut buf = [0; 20];
        emit("_PID", decimal(&mut buf, self.pid));
        emit("_UID", decimal(&mut buf, self.uid));
        emit("_GID", decimal(&mut buf, self.gid));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Origin {
    Manager,
    Process(Sender),
    #[default]
    Unknown,
}

impl Origin {
    fn sender(self) -> Option<Sender> {
        match self {
            Self::Manager => Some(Sender {
                pid: 1,
                uid: 0,
                gid: 0,
            }),
            Self::Process(sender) => Some(sender),
            Self::Unknown => None,
        }
    }
}

/// The part kept for status, the console and the in-memory reader.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub clock: Clock,
    pub source: SourceTime,
    pub priority: u8,
    /// The sender's unit, or the unit a manager message concerns.
    pub unit: Option<Rc<str>>,
    pub identifier: Option<Rc<str>>,
    pub origin: Origin,
    pub syslog_pid: Option<Pid>,
    pub facility: Option<u16>,
    pub transport: Transport,
    pub message: Vec<u8>,
}

/// Native fields borrow the input through admission. For other transports
/// the entry itself holds the full message until it goes into the ring.
/// What is known of the sender goes to the files and not there.
#[derive(Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub entry: Entry,
    /// What a lookup of the sender found, with its credentials. An entry of
    /// the manager's has what the unit adds.
    pub sender: Option<Rc<Fields>>,
    native: Vec<(&'a str, &'a [u8])>,
    /// What an entry of the manager's own has beside its message.
    pub details: &'a [(&'static str, String)],
    /// It is no line for a console that only gets the status of units.
    pub quiet: bool,
    /// The sender wants the console to have it as well, as with
    /// `StandardOutput=journal+console`.
    pub console: bool,
}

impl From<Entry> for Record<'_> {
    fn from(entry: Entry) -> Self {
        Self {
            entry,
            sender: None,
            native: Vec::new(),
            details: &[],
            quiet: false,
            console: false,
        }
    }
}

// Journal numbers are at most a u64 in decimal. A visitor consumes the
// bytes before the next field, so the entire record can share scratch space.
fn decimal(buf: &mut [u8; 20], value: impl std::fmt::Display) -> &[u8] {
    use std::io::Write;
    let mut dst = &mut buf[..];
    write!(dst, "{value}").expect("integer fits");
    let used = 20 - dst.len();
    &buf[..used]
}

impl Record<'_> {
    /// Visits each field in full, including multiple values of a name.
    pub fn fields(&self, identity: &Identity, mut emit: impl FnMut(&str, &[u8])) {
        self.own_fields(&mut emit);
        for fields in self.shared_fields(identity) {
            fields.visit(&mut emit);
        }
    }

    /// The fields that other entries have as well.
    pub fn shared_fields<'b>(
        &'b self,
        identity: &'b Identity,
    ) -> impl Iterator<Item = &'b Fields> + Clone {
        [Some(&identity.fields), self.sender.as_deref()]
            .into_iter()
            .flatten()
    }

    /// Those that are made for this entry.
    pub fn own_fields(&self, mut emit: impl FnMut(&str, &[u8])) {
        let entry = &self.entry;
        let mut buf = [0; 20];
        for &(name, value) in &self.native {
            emit(name, value);
        }
        if self.native.is_empty() {
            emit("MESSAGE", &entry.message);
            if let Some(name) = &entry.identifier {
                emit("SYSLOG_IDENTIFIER", name.as_bytes());
            }
            if let Some(pid) = entry.syslog_pid {
                emit("SYSLOG_PID", decimal(&mut buf, pid));
            }
            if let Some(facility) = entry.facility {
                emit("SYSLOG_FACILITY", decimal(&mut buf, facility));
            }
        }
        for (name, value) in self.details {
            emit(name, value.as_bytes());
        }
        if !self.native.iter().any(|(name, _)| *name == "PRIORITY") {
            emit("PRIORITY", decimal(&mut buf, entry.priority));
        }
        let is_manager = entry.origin == Origin::Manager;
        let sender = entry.origin.sender();
        let sender = sender.filter(|_| is_manager || self.sender.is_none());
        entry.metadata(sender, &mut emit);
        if is_manager {
            // journalctl -u finds what is said of a unit by this group.
            emit("_SYSTEMD_CGROUP", b"/init.scope");
            emit("_SYSTEMD_SLICE", b"-.slice");
        }
    }
}

impl Entry {
    fn metadata(&self, sender: Option<Sender>, mut emit: impl FnMut(&str, &[u8])) {
        let mut buf = [0; 20];
        emit("_TRANSPORT", self.transport.name().as_bytes());
        match self.source {
            SourceTime::Unknown => {}
            SourceTime::Kernel(time) => {
                let time = decimal(&mut buf, time);
                emit("_SOURCE_BOOTTIME_TIMESTAMP", time);
                emit("_SOURCE_MONOTONIC_TIMESTAMP", time);
            }
            SourceTime::Socket(time) => emit("_SOURCE_REALTIME_TIMESTAMP", decimal(&mut buf, time)),
        }
        if let Some(sender) = sender {
            sender.fields(&mut emit);
        }
        if self.origin == Origin::Manager {
            emit("_SYSTEMD_UNIT", b"init.scope");
            if let Some(unit) = &self.unit {
                emit("UNIT", unit.as_bytes());
            }
        } else if let Some(unit) = &self.unit {
            emit("_SYSTEMD_UNIT", unit.as_bytes());
        }
    }
}

/// The way an entry came, as `_TRANSPORT` names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Transport {
    Kernel,
    Syslog,
    #[default]
    Journal,
    Stdout,
}

impl Transport {
    fn name(self) -> &'static str {
        match self {
            Transport::Kernel => "kernel",
            Transport::Syslog => "syslog",
            Transport::Journal => "journal",
            Transport::Stdout => "stdout",
        }
    }
}

impl Entry {
    /// An entry of the service manager's own.
    pub fn manager(unit: Option<Rc<str>>, priority: u8, message: String) -> Entry {
        Entry {
            clock: Clock::default(),
            priority,
            unit,
            identifier: Some("systemd".into()),
            origin: Origin::Manager,
            message: message.into_bytes(),
            ..Default::default()
        }
    }

    /// Forwarding shows every entry it covers, as journald does. A status
    /// line stays off a console that a unit uses, such as a login prompt.
    /// The console already has the kernel's messages.
    pub fn show_on_console(&self, status: u8, forward: bool, busy: impl FnOnce() -> bool) -> bool {
        if self.origin == Origin::Manager {
            forward || (self.priority <= status && !busy())
        } else {
            forward && self.transport != Transport::Kernel
        }
    }

    /// The entry as journald writes it to the console, whose terminal wants
    /// a carriage return before each new line.
    pub fn console_line(&self, time: bool) -> String {
        let mut line = String::new();
        if time {
            let now = self.clock.monotonic;
            let _ = write!(line, "[{:5}.{:06}] ", now / SEC, now % SEC);
        }
        line.push_str(self.identifier.as_deref().unwrap_or_default());
        match self.origin.sender().map(|sender| sender.pid) {
            Some(pid) => {
                let _ = write!(line, "[{pid}]: ");
            }
            None if self.identifier.is_some() => line.push_str(": "),
            None => {}
        }
        line.push_str(&String::from_utf8_lossy(&self.message));
        line.push('\n');
        line.replace('\n', "\r\n")
    }

    /// Takes the sender's name off the front of the message, and its process
    /// if it is there: `name[123]: text`. The first word is a name only if a
    /// colon ends it, as for `syslog_parse_identifier` of systemd.
    fn tag(message: &[u8]) -> Option<(&str, Option<Pid>, usize)> {
        let is_space = |byte: &u8| b" \t\n\r".contains(byte);
        let start = message.iter().position(|byte| !is_space(byte))?;
        let word = message[start..].split(is_space).next()?;
        let end = start + word.len();
        let tag = std::str::from_utf8(word.strip_suffix(b":")?).ok()?;
        let (name, pid) = match tag.strip_suffix(']').and_then(|tag| tag.rsplit_once('[')) {
            Some((name, pid)) => (name, pid.parse().ok()),
            None => (tag, None),
        };
        let space = message.get(end).is_some_and(is_space);
        (!name.is_empty()).then_some((name, pid, end + usize::from(space)))
    }

    fn cost(&self) -> usize {
        // Charge shared names to every entry, including both Rc headers.
        let name = |name: &Rc<str>| name.len() + 2 * size_of::<usize>();
        size_of::<Self>()
            + self.message.capacity()
            + self.unit.as_ref().map_or(0, name)
            + self.identifier.as_ref().map_or(0, name)
    }
}

enum Admission {
    Suppressed,
    Accepted,
    WithNotice(Entry),
}

/// What a unit added of each group of priorities, so that a flood of one
/// does not cost the others.
#[derive(Default)]
struct Added {
    rate: LogRate,
    /// `rate` is of a unit that runs, and has to be known when it logs.
    runs: bool,
    groups: [Group; 5],
}

/// What was added since `since`.
#[derive(Default)]
struct Group {
    since: Usec,
    count: u32,
    refused: u64,
}

impl Added {
    /// The groups are those of journald: critical and worse, errors,
    /// warnings, notices with information, and debugging.
    fn group(&mut self, priority: u8) -> &mut Group {
        &mut self.groups[match priority {
            0..=2 => 0,
            3 => 1,
            4 => 2,
            5 | 6 => 3,
            _ => 4,
        }]
    }
}

/// How many units are counted before those that are quiet are dropped.
const COUNTED: usize = 512;

/// The newest entries, as many as fit in a number of bytes. Each has a
/// number of its own, counted from the first one ever added.
pub struct Journal {
    entries: VecDeque<Option<Entry>>,
    /// Zero-based cursor position of the next commit, independent of eviction.
    next: u64,
    bytes: usize,
    limit: usize,
    added: HashMap<Rc<str>, Added>,
    /// How many units there may be in `added` before it is gone through.
    most_added: usize,
    default_rate: LogRate,
    /// How many bytes the journal's files may still grow by.
    room: u64,
}

/// Where the files have much room, more records pass, as with journald: twice
/// the number at 16 MiB, three times at 256 MiB, four times at 4 GiB.
fn with_room(burst: u32, room: u64) -> u32 {
    let power = room.checked_ilog2().unwrap_or(0);
    if power <= 20 {
        return burst;
    }
    let more = u64::from(burst) * u64::from(power - 16) / 4;
    more.try_into().unwrap_or(u32::MAX)
}

impl Journal {
    pub fn new(limit: usize) -> Journal {
        Journal {
            entries: VecDeque::new(),
            next: 0,
            bytes: 0,
            limit,
            added: HashMap::new(),
            most_added: COUNTED,
            default_rate: LogRate::default(),
            room: 0,
        }
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Do not renumber entries when applying the first storage policy
    /// to the startup buffer. The writer already has those sequence IDs.
    pub fn retain(&mut self, keep: impl Fn(&Entry) -> bool) {
        for slot in &mut self.entries {
            if let Some(entry) = slot.as_ref().filter(|e| !keep(e)) {
                self.bytes -= entry.cost() - size_of::<Entry>();
                *slot = None;
            }
        }
        while matches!(self.entries.front(), Some(None)) {
            self.entries.pop_front();
            self.bytes -= size_of::<Entry>();
        }
    }

    pub fn set_default_rate(&mut self, rate: LogRate) {
        self.default_rate = rate;
    }

    pub fn set_room(&mut self, room: u64) {
        self.room = room;
    }

    /// Gives a unit that starts a rate of its own.
    pub fn set_rate(&mut self, unit: &str, rate: LogRate) {
        let runs = rate != LogRate::default();
        match self.added.get_mut(unit) {
            Some(added) => (added.rate, added.runs) = (rate, runs),
            None if !runs => {}
            None => {
                let added = Added {
                    rate,
                    runs,
                    ..Added::default()
                };
                self.added.insert(unit.into(), added);
            }
        }
    }

    /// Nothing of a unit runs any more. What it logged still counts if it
    /// starts again at once.
    pub fn stopped(&mut self, unit: &str) {
        if let Some(added) = self.added.get_mut(unit) {
            added.runs = false;
            if added.groups.iter().all(|group| group.count == 0) {
                self.added.remove(unit);
            }
        }
    }

    /// An admitted record can have a suppression notice immediately before it.
    /// Both go through the same handoff, with independent sequence numbers.
    pub fn submit(&mut self, record: Record<'_>, mut handoff: impl FnMut(u64, &Record<'_>)) {
        if !valid_clock(record.entry.clock) {
            return;
        }
        match self.admit(&record.entry) {
            Admission::Suppressed => return,
            Admission::Accepted => {}
            Admission::WithNotice(note) => self.commit(note.into(), &mut handoff),
        }
        self.commit(record, &mut handoff);
    }

    fn admit(&mut self, entry: &Entry) -> Admission {
        let Some(unit) = entry
            .unit
            .as_ref()
            .filter(|_| entry.origin != Origin::Manager)
        else {
            return Admission::Accepted;
        };
        let now = entry.clock.monotonic;
        if self.added.len() >= self.most_added {
            self.added.retain(|_, added| {
                let interval = match added.rate == LogRate::default() {
                    true => self.default_rate.interval,
                    false => added.rate.interval,
                };
                let recent =
                    |group: &Group| group.count > 0 && now.saturating_sub(group.since) < interval;
                added.runs || added.groups.iter().any(recent)
            });
            // Those that are left are not gone through for every new unit.
            self.most_added = COUNTED.max(2 * self.added.len());
        }
        let added = self.added.entry(unit.clone()).or_default();
        let LogRate { interval, burst } = if added.rate == LogRate::default() {
            self.default_rate
        } else {
            added.rate
        };
        if interval == 0 || burst == 0 {
            return Admission::Accepted;
        }
        let burst = with_room(burst, self.room);
        let added = added.group(entry.priority);
        let mut admission = Admission::Accepted;
        if added.count == 0 || now.saturating_sub(added.since) >= interval {
            added.since = now;
            added.count = 0;
            let refused = std::mem::take(&mut added.refused);
            if refused > 0 {
                let text = format!("Suppressed {refused} messages from {unit}");
                let mut note = Entry::manager(Some(unit.clone()), 4, text);
                note.clock = entry.clock;
                admission = Admission::WithNotice(note);
            }
        }
        if added.count >= burst {
            added.refused = added.refused.saturating_add(1);
            return Admission::Suppressed;
        }
        added.count += 1;
        admission
    }

    fn commit(&mut self, record: Record<'_>, handoff: &mut impl FnMut(u64, &Record<'_>)) {
        let Some(sequence) = self.next.checked_add(1) else {
            return;
        };
        self.next = sequence;
        handoff(sequence, &record);
        let mut entry = record.entry;
        entry.message.truncate(LINE_MAX);
        entry.message.shrink_to_fit();
        self.bytes += entry.cost();
        self.entries.push_back(Some(entry));
        while self.bytes > self.limit && self.entries.len() > 1 {
            let oldest = self.entries.pop_front().expect("more than one entry");
            self.bytes -= oldest.as_ref().map_or(size_of::<Entry>(), Entry::cost);
        }
    }

    /// The numbers of the entries kept.
    pub fn range(&self) -> std::ops::Range<u64> {
        self.next - self.entries.len() as u64..self.next
    }

    pub fn get(&self, number: u64) -> Option<&Entry> {
        let index = number.checked_sub(self.range().start)?;
        self.entries.get(usize::try_from(index).ok()?)?.as_ref()
    }

    /// Where reading begins for the last `count` entries that `filter` lets
    /// through: the number of the first of them.
    pub fn tail(&self, filter: &Filter, count: usize) -> u64 {
        let range = self.range();
        if count == 0 {
            return range.end;
        }
        range
            .clone()
            .rev()
            .filter(|number| self.get(*number).is_some_and(|entry| filter.admits(entry)))
            .nth(count - 1)
            .unwrap_or(range.start)
    }
}

/// Which entries to show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    /// Units by name or glob. Empty is any.
    pub units: Vec<String>,
    pub identifiers: Vec<String>,
    pub priorities: Option<(u8, u8)>,
    /// Only what came from the kernel's log.
    pub kernel: bool,
    pub since: Option<Usec>,
    pub until: Option<Usec>,
}

impl Filter {
    pub fn admits(&self, entry: &Entry) -> bool {
        let unit = entry.unit.as_deref();
        (self.units.is_empty()
            || unit.is_some_and(|unit| self.units.iter().any(|want| matches(want, unit))))
            && (self.identifiers.is_empty()
                || entry
                    .identifier
                    .as_deref()
                    .is_some_and(|name| self.identifiers.iter().any(|want| want == name)))
            && self.since.is_none_or(|since| entry.clock.realtime >= since)
            && self.until.is_none_or(|until| entry.clock.realtime <= until)
            && (!self.kernel || entry.transport == Transport::Kernel)
            && self
                .priorities
                .is_none_or(|(low, high)| (low..=high).contains(&entry.priority))
    }
}

pub use crate::pattern::matches;

/// What the options of `journalctl` change in how an entry is printed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Style {
    /// The clocks wall times are on.
    pub local: Rc<Zone>,
    /// Fields of JSON however long they are.
    pub all: bool,
    pub no_hostname: bool,
}

/// How to print entries: the `-o` of `journalctl`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Output {
    #[default]
    Short,
    ShortFull,
    ShortPrecise,
    ShortUnix,
    ShortIso,
    ShortIsoPrecise,
    ShortMonotonic,
    Cat,
    Json,
}

impl Output {
    pub fn parse(text: &str) -> Option<Output> {
        Some(match text {
            "short" => Output::Short,
            "short-full" => Output::ShortFull,
            "short-precise" => Output::ShortPrecise,
            "short-unix" => Output::ShortUnix,
            "short-iso" => Output::ShortIso,
            "short-iso-precise" => Output::ShortIsoPrecise,
            "short-monotonic" => Output::ShortMonotonic,
            "cat" => Output::Cat,
            "json" => Output::Json,
            _ => return None,
        })
    }

    /// Adds `entry` to `out`, with the end of its line. Wall times are UTC.
    pub fn print(
        self,
        entry: &Entry,
        identity: &Identity,
        number: u64,
        all: bool,
        out: &mut String,
    ) {
        let style = Style {
            all,
            ..Style::default()
        };
        self.print_on(&style, entry, identity, number, out);
    }

    /// [`Output::print`] as `style` has it.
    pub fn print_on(
        self,
        style: &Style,
        entry: &Entry,
        identity: &Identity,
        number: u64,
        out: &mut String,
    ) {
        let local = &style.local;
        let realtime = entry.clock.realtime;
        match self {
            Output::Cat => {
                out.push_str(&String::from_utf8_lossy(&entry.message));
                out.push('\n');
                return;
            }
            Output::Json => return json(entry, identity, number, style.all, out),
            Output::Short | Output::ShortPrecise => {
                let at = local.reading((realtime / SEC) as i64);
                let month = MONTHS[at.month as usize - 1];
                let _ = write!(
                    out,
                    "{month} {:02} {:02}:{:02}:{:02}",
                    at.day, at.hour, at.minute, at.second
                );
                if self == Output::ShortPrecise {
                    let _ = write!(out, ".{:06}", realtime % SEC);
                }
            }
            Output::ShortFull => {
                let instant = (realtime / SEC) as i64;
                let at = local.reading(instant);
                // The epoch was a Thursday.
                let weekday = (at.seconds().div_euclid(DAY) + 4).rem_euclid(7);
                let _ = write!(
                    out,
                    "{} {:04}-{:02}-{:02} {:02}:{:02}:{:02} {}",
                    WEEKDAYS[weekday as usize],
                    at.year,
                    at.month,
                    at.day,
                    at.hour,
                    at.minute,
                    at.second,
                    local.at(instant).name
                );
            }
            Output::ShortUnix => {
                let _ = write!(out, "{}.{:06}", realtime / SEC, realtime % SEC);
            }
            Output::ShortIso | Output::ShortIsoPrecise => {
                let instant = (realtime / SEC) as i64;
                let at = local.reading(instant);
                let offset = local.at(instant).offset;
                let sign = if offset < 0 { '-' } else { '+' };
                let ahead = offset.unsigned_abs() / 60;
                let _ = write!(
                    out,
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
                    at.year, at.month, at.day, at.hour, at.minute, at.second,
                );
                if self == Output::ShortIsoPrecise {
                    let _ = write!(out, ".{:06}", realtime % SEC);
                }
                let _ = write!(out, "{sign}{:02}:{:02}", ahead / 60, ahead % 60);
            }
            Output::ShortMonotonic => {
                let monotonic = entry.clock.monotonic;
                let _ = write!(out, "[{:5}.{:06}]", monotonic / SEC, monotonic % SEC);
            }
        }
        let start = out.len();
        if !style.no_hostname {
            let _ = write!(out, " {}", identity.hostname);
        }
        let _ = write!(out, " {}", entry.identifier.as_deref().unwrap_or("unknown"));
        if let Some(pid) = entry.origin.sender().map(|s| s.pid).or(entry.syslog_pid) {
            let _ = write!(out, "[{pid}]");
        }
        out.push_str(": ");
        // Further lines of a message are indented below its first, but its
        // sender chooses how many there are and how long its name is.
        const DEEPEST: usize = 128;
        let indent = (out.len() - start).min(DEEPEST);
        for (index, line) in String::from_utf8_lossy(&entry.message)
            .split('\n')
            .enumerate()
        {
            if index > 0 {
                out.push('\n');
                out.extend(std::iter::repeat_n(' ', indent));
            }
            out.push_str(line);
        }
        out.push('\n');
    }
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// The in-memory journal has one sequence per boot. Its sequence number
/// remains unique even if two messages arrived in the same microsecond.
pub fn cursor(boot_id: &str, number: u64, clock: Clock) -> String {
    format!(
        "s={boot_id};i={:x};b={boot_id};m={:x};t={:x}",
        number + 1,
        clock.monotonic,
        clock.realtime
    )
}

/// One object a line, with the names journald gives the fields.
fn json(entry: &Entry, identity: &Identity, number: u64, all: bool, out: &mut String) {
    let boot = identity.boot.to_string();
    let cursor = cursor(&boot, number, entry.clock);
    out.push_str("{\"__CURSOR\":");
    quote(&cursor, out);
    let mut emit = |name: &str, value: &[u8]| {
        out.push(',');
        quote(name, out);
        out.push(':');
        json_value(name, value, all, out);
    };
    emit("__SEQNUM", (number + 1).to_string().as_bytes());
    emit("__SEQNUM_ID", boot.as_bytes());
    emit(
        "__REALTIME_TIMESTAMP",
        entry.clock.realtime.to_string().as_bytes(),
    );
    emit(
        "__MONOTONIC_TIMESTAMP",
        entry.clock.monotonic.to_string().as_bytes(),
    );
    identity.fields.visit(&mut emit);
    entry.metadata(entry.origin.sender(), &mut emit);
    emit("PRIORITY", entry.priority.to_string().as_bytes());
    if let Some(name) = &entry.identifier {
        emit("SYSLOG_IDENTIFIER", name.as_bytes());
    }
    if let Some(pid) = entry.syslog_pid {
        emit("SYSLOG_PID", pid.to_string().as_bytes());
    }
    if let Some(facility) = entry.facility {
        emit("SYSLOG_FACILITY", facility.to_string().as_bytes());
    }
    emit("MESSAGE", &entry.message);
    out.push_str("}\n");
}

/// Non-printable fields are arrays of unsigned bytes, including when
/// their contents are not valid UTF-8.
fn json_value(name: &str, bytes: &[u8], all: bool, out: &mut String) {
    // systemd counts the field name and '=' against the JSON threshold.
    if !all && name.len() + 1 + bytes.len() >= 4096 {
        out.push_str("null");
        return;
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if text
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        {
            quote(text, out);
            return;
        }
    }
    out.push('[');
    for (i, byte) in bytes.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let _ = write!(out, "{byte}");
    }
    out.push(']');
}

fn quote(text: &str, out: &mut String) {
    out.push('"');
    for char in text.chars() {
        match char {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            char if char < ' ' => {
                let _ = write!(out, "\\u{:04x}", char as u32);
            }
            char => out.push(char),
        }
    }
    out.push('"');
}

/// Takes a `<n>` priority, or a syslog facility and priority, off the front
/// of a line.
pub fn prefixed(line: &[u8]) -> (Option<u16>, &[u8]) {
    let parse = || {
        let line = line.strip_prefix(b"<")?;
        let end = line.iter().take(4).position(|b| *b == b'>')?;
        let (number, rest) = (&line[..end], &line[end + 1..]);
        if !number.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let number = std::str::from_utf8(number).ok()?.parse::<u16>().ok()?;
        Some((Some(number), rest))
    };
    parse().unwrap_or((None, line))
}

/// Reads a message of `syslog(3)`, as sent to `/dev/log`:
/// `<13>Jan  2 03:04:05 name[123]: text`. The sender is whoever the socket
/// says it is.
pub fn syslog(datagram: &[u8]) -> Entry {
    let end = datagram
        .iter()
        .rposition(|b| !matches!(b, b'\n' | 0))
        .map_or(0, |i| i + 1);
    let (priority, rest) = prefixed(&datagram[..end]);
    let rest = without_date(rest);
    // Copy just the body into the ring, without moving it or shrinking a
    // second allocation after removing the tag.
    let (identifier, syslog_pid, offset) = Entry::tag(rest)
        .map_or((None, None, 0), |(name, pid, offset)| {
            (Some(name.into()), pid, offset)
        });
    Entry {
        identifier,
        syslog_pid,
        clock: Clock::default(),
        priority: (priority.unwrap_or(5) & 7) as u8,
        facility: priority.map(|p| p >> 3),
        transport: Transport::Syslog,
        message: rest[offset..].to_vec(),
        ..Default::default()
    }
}

/// Reads a message of the kernel's log, as `/dev/kmsg` gives it:
/// `6,339,5140900,-;text`, with bytes of the text as `\x0a`. Lines about the
/// device it is from follow. Keep the source time separate from admission.
pub fn kernel(message: &[u8]) -> Option<(u64, Entry)> {
    let text = String::from_utf8_lossy(message);
    let (head, text) = text.split_once(';')?;
    let mut fields = head.split(',');
    let priority: u16 = fields.next()?.parse().ok()?;
    let number = fields.next()?.parse().ok()?;
    let monotonic = fields.next()?.parse().ok().filter(|t: &u64| *t < 1 << 55)?;
    let is_kernels = priority >> 3 == 0;
    let mut entry = Entry {
        source: SourceTime::Kernel(monotonic),
        priority: (priority & 7) as u8,
        unit: None,
        identifier: is_kernels.then(|| "kernel".into()),
        facility: Some(priority >> 3),
        transport: Transport::Kernel,
        message: unescape(text.split('\n').next()?),
        ..Default::default()
    };
    if !is_kernels {
        if let Some((name, pid, offset)) = Entry::tag(&entry.message) {
            entry.identifier = Some(name.into());
            entry.syslog_pid = pid;
            entry.message.drain(..offset);
        }
    }
    Some((number, entry))
}

/// Text with the bytes that `\x0a` and the like stand for.
fn unescape(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [byte, after @ ..] = rest {
        let escaped = || {
            let (digits, after) = after.strip_prefix(b"x")?.split_first_chunk::<2>()?;
            let digits = std::str::from_utf8(digits).ok()?;
            Some((u8::from_str_radix(digits, 16).ok()?, after))
        };
        let (byte, after) = match byte {
            b'\\' => escaped().unwrap_or((b'\\', after)),
            _ => (*byte, after),
        };
        bytes.push(byte);
        rest = after;
    }
    bytes
}

/// Takes `Jan  2 03:04:05 ` off the front.
fn without_date(bytes: &[u8]) -> &[u8] {
    if bytes.len() >= 16
        && bytes[3] == b' '
        && bytes[9] == b':'
        && bytes[12] == b':'
        && bytes[15] == b' '
        && MONTHS.iter().any(|month| month.as_bytes() == &bytes[..3])
    {
        &bytes[16..]
    } else {
        bytes
    }
}

/// Reads one native record and leaves the following records for later. A
/// field with a broken length or without its end is where the record ends.
/// Nothing can be read from there on.
pub fn native(mut rest: &[u8]) -> Option<(Record<'_>, &[u8])> {
    let mut native = Vec::new();
    let mut count = 0;
    let mut entry = Entry {
        priority: 6,
        ..Default::default()
    };
    while let Some((line, after)) = split_line(rest) {
        if line.is_empty() {
            rest = after;
            if !native.is_empty() {
                break;
            }
            count = 0;
            continue;
        }
        count += 1;
        if count > 1024 {
            return None;
        }
        let Some((key, value, after)) = native_field(line, after) else {
            break;
        };
        rest = after;
        if !is_field(key) {
            continue;
        }
        let name = std::str::from_utf8(key).ok()?;
        match name {
            "MESSAGE" => entry.message = value[..value.len().min(LINE_MAX)].to_vec(),
            "PRIORITY" => {
                if let [level @ b'0'..=b'9'] = value {
                    entry.priority = (level - b'0') & 7;
                }
            }
            "SYSLOG_IDENTIFIER" => {
                // Only the display name needs a copy. Keep the complete field below.
                entry.identifier =
                    Some(String::from_utf8_lossy(&value[..value.len().min(4096)]).into())
            }
            _ => {}
        }
        native.push((name, value));
    }
    (!native.is_empty()).then_some((
        Record {
            entry,
            sender: None,
            native,
            details: &[],
            quiet: false,
            console: false,
        },
        rest,
    ))
}

fn split_line(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = bytes.iter().position(|byte| *byte == b'\n')?;
    Some((&bytes[..end], &bytes[end + 1..]))
}

/// The name and the value of a field that begins with `line`, and what
/// follows it: `NAME=value`, or a name, a length and as many bytes.
fn native_field<'a>(line: &'a [u8], rest: &'a [u8]) -> Option<(&'a [u8], &'a [u8], &'a [u8])> {
    if let Some(at) = line.iter().position(|byte| *byte == b'=') {
        return Some((&line[..at], &line[at + 1..], rest));
    }
    let (length, rest) = rest.split_first_chunk::<8>()?;
    let length = usize::try_from(u64::from_le_bytes(*length)).ok()?;
    let (value, rest) = rest.split_at_checked(length)?;
    Some((line, value, rest.strip_prefix(b"\n")?))
}

/// The lines of a byte stream such as a service's output.
#[derive(Default)]
pub struct Lines {
    rest: Vec<u8>,
}

impl Lines {
    /// Adds what was read and hands each whole line to `line`. A line longer
    /// than [`LINE_MAX`] comes in pieces.
    pub fn push(&mut self, bytes: &[u8], mut line: impl FnMut(&[u8])) {
        for piece in bytes.split_inclusive(|byte| *byte == b'\n') {
            if self.rest.is_empty() && piece.ends_with(b"\n") {
                line(Self::trim(piece));
                continue;
            }
            self.rest.extend_from_slice(piece);
            if self.rest.ends_with(b"\n") || self.rest.len() >= LINE_MAX {
                self.finish(&mut line);
            }
        }
    }

    /// Hands over what is left when the stream ends.
    pub fn finish(&mut self, mut line: impl FnMut(&[u8])) {
        if self.rest.is_empty() {
            return;
        }
        line(Self::trim(&self.rest));
        self.rest.clear();
    }

    fn trim(mut line: &[u8]) -> &[u8] {
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            line = &line[..line.len() - 1];
        }
        line
    }
}

/// What a program says first on `/run/systemd/journal/stdout`, a line each.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamHeader {
    pub identifier: Option<String>,
    pub unit: Option<String>,
    pub priority: u8,
    pub facility: Option<u16>,
    /// Lines may begin with a priority of their own.
    pub prefixed: bool,
    /// The console is to have the lines as well.
    pub console: bool,
}

impl StreamHeader {
    /// The lines of a header.
    pub const LINES: usize = 7;

    pub fn parse(lines: &[String]) -> Option<StreamHeader> {
        let [identifier, unit, priority, prefixed, _, _, console] = lines else {
            return None;
        };
        let text = |text: &String| Some(text.clone()).filter(|text| !text.is_empty());
        // The user manager sends the facility and level together. As in
        // journald-stream.c, accept up to 999.
        let priority = priority.parse::<u16>().ok().filter(|level| *level <= 999)?;
        Some(StreamHeader {
            identifier: text(identifier),
            unit: text(unit),
            priority: (priority & 7) as u8,
            facility: (priority > 7).then_some(priority >> 3),
            prefixed: prefixed != "0",
            console: console != "0",
        })
    }
}
