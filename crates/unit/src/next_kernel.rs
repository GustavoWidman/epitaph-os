//! Which units have to stop so that the others can go on under the next kernel,
//! and which start again after it.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::mount_table::unescape;

/// What the kernel says stands in the way, from `/sys/kernel/epitaph_handover`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Survey {
    /// The lines about each process, by its number.
    processes: BTreeMap<u32, Vec<String>>,
    /// Those about connections that all programs closed.
    passing: Vec<String>,
    /// Those about swap areas that a kernel has for each that is on, in the
    /// order of `/proc/swaps`.
    swaps: Vec<String>,
    /// Those about single swap areas, with the path of each as the line has it.
    areas: Vec<(String, String)>,
    /// Those about disks that are made of others, with the name of each.
    made: Vec<(String, String)>,
    /// Those about the machine, its filesystems and its disks.
    others: Vec<String>,
}

/// What stands in the way, by what can be done about it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Blocked {
    /// The units whose processes or swap areas do, with the lines about each.
    pub units: BTreeMap<String, Vec<String>>,
    /// The lines about connections that all programs closed. Each ends by
    /// itself.
    pub passing: Vec<String>,
    /// The lines about what programs have only for a moment, by whose they are.
    pub brief: BTreeMap<String, Vec<String>>,
    /// The lines that no stop of a unit helps with.
    pub for_good: Vec<String>,
}

/// The process of the service manager.
const MANAGER: u32 = 1;
/// In the lines of descriptors that lead to a network namespace, or to a socket
/// in one. Only a kernel under which those cannot go on has such lines.
const TO_NETWORK: [&str; 2] = [" leads to net:[", " of another network namespace"];
/// At the end of the line of a swap area on a disk, and of one in a file, under
/// a kernel that hands over none.
const SWAP: [&str; 2] = [" has a swap area that is on", " has a swap file that is on"];
/// Before the path or the name in the lines about disks, and after it: in that
/// of a swap area that does not go on, and in that of a disk like `dm-0`.
const DISK: &str = "disks: ";
const AREA: &str = " is a swap area that ";
const MADE: &str = " is made of ";
/// In the line of a connection that all programs closed, and in the one for so
/// many that come and go that the kernel cannot count them.
const PASSING: [&str; 2] = [
    ", of no program, ",
    "there are connections that come and go",
];

/// In the lines about what a program has only for a moment: a tree of mounts
/// before it is at its place, under a kernel that does not hand over any, a
/// filesystem before it is mounted, as whoever starts a container has some, and
/// a file or a list of the kernel that is read in several pieces.
const BRIEF: [&str; 4] = [
    ", on a tree of mounts that is in no place",
    " leads to anon_inode:[fscontext]",
    ", half read from another root",
    " that has more of a list than its program has read",
];

/// Whether `line` is about something that most likely ends by itself at once.
pub fn is_brief(line: &str) -> bool {
    BRIEF.iter().any(|it| line.contains(it))
}

/// `lines` with one for each process and reason. It is the first of them, and
/// says how many more there are.
pub fn shortened(lines: &[String]) -> Vec<String> {
    let mut short: Vec<(&str, u32)> = Vec::new();
    let mut places = BTreeMap::new();
    for line in lines {
        let place = *places.entry(kind(line)).or_insert(short.len());
        match short.get_mut(place) {
            Some((_, more)) => *more += 1,
            None => short.push((line, 0)),
        }
    }
    let short = short.into_iter().map(|(line, more)| match more {
        0 => line.to_owned(),
        _ => format!("{line}, and {more} more like it"),
    });
    short.collect()
}

/// The process and the reason of a line, without its thread, its descriptor or
/// mapping and the name of a file.
fn kind(line: &str) -> (&str, &str, &str) {
    let whole = ("", "", line);
    let Some((subject, what)) = line.split_once(": ") else {
        return whole;
    };
    let pid = subject.split(' ').next().unwrap_or_default();
    if pid.parse::<u32>().is_err() {
        return whole;
    }
    // `descriptor 4 leads to`, or `7f00-7f10 maps`.
    let is_range = |word: &str| {
        let ends = word.split_once('-').map(|(start, end)| [start, end]);
        ends.is_some_and(|ends| ends.iter().all(|it| u64::from_str_radix(it, 16).is_ok()))
    };
    let mut words = what.splitn(3, ' ');
    let (first, second) = (words.next().unwrap_or_default(), words.next());
    let (which, what) = match second {
        Some(number) if first == "descriptor" && number.parse::<u32>().is_ok() => {
            (first, words.next().unwrap_or_default())
        }
        Some(_) if is_range(first) => ("mapping", &what[first.len() + 1..]),
        _ => ("", what),
    };
    match what.rsplit_once(", ") {
        Some((name, why)) if name.starts_with("leads to /") => (pid, which, why),
        _ => (pid, which, what),
    }
}

/// What programs had only for a moment, over many looks at what is in the way.
/// One that stays is no such thing, and stands in the way as all else does.
#[derive(Debug, Default)]
pub struct Moments {
    /// When the lines of the last look were there first.
    lines: BTreeMap<String, Instant>,
    looked: Option<Instant>,
    /// Who had any, at how many looks, and the last line about each.
    whose: BTreeMap<String, (u32, String)>,
    /// For how long somebody waited for these to be over.
    waited: Duration,
}

impl Moments {
    /// What is there for as long stays.
    const STAYS: Duration = Duration::from_secs(2);
    /// How long to wait in all.
    const MOST: Duration = Duration::from_secs(10);

    /// Takes in what `survey` found `now`.
    pub fn look(&mut self, survey: &Survey, now: Instant) {
        let lines = survey.processes.values().flatten();
        let lines = lines.filter(|line| is_brief(line)).map(|line| {
            let since = self.lines.get(line).copied().unwrap_or(now);
            (line.clone(), since)
        });
        self.lines = lines.collect();
        self.looked = Some(now);
    }

    /// Whether `line` was there at each look for long enough.
    pub fn stays(&self, line: &str) -> bool {
        let since = self.lines.get(line).zip(self.looked);
        since.is_some_and(|(first, last)| last.duration_since(*first) >= Self::STAYS)
    }

    /// Notes that somebody waited `long` as these lines were there, by whose
    /// they are.
    pub fn wait(&mut self, brief: &BTreeMap<String, Vec<String>>, long: Duration) {
        self.waited += long;
        for (whose, lines) in brief {
            let (looks, last) = self.whose.entry(whose.clone()).or_default();
            *looks += 1;
            if let Some(line) = lines.last() {
                last.clone_from(line);
            }
        }
    }

    /// Who was in the way for longer than anybody waits, if it took that long.
    pub fn too_long(&self) -> Option<Vec<String>> {
        let whose = self.whose.iter();
        let whose = whose.map(|(whose, (looks, last))| format!("{whose}, {looks} times: {last}"));
        (self.waited >= Self::MOST).then(|| whose.collect())
    }
}

/// Whose the brief `lines` are that the kernel found while programs rested.
/// `None` if something else was in the way as well, or nothing.
pub fn brief_at_rest(
    lines: &[String],
    group: impl Fn(u32) -> Option<String>,
) -> Option<BTreeMap<String, Vec<String>>> {
    let mut brief = BTreeMap::<_, Vec<_>>::new();
    for line in lines {
        let pid = line.split(' ').next().and_then(|first| first.parse().ok());
        let pid = pid.filter(|_| is_brief(line))?;
        let whose = match group(pid) {
            Some(group) => holder(&group),
            None => "a program that has ended".into(),
        };
        brief.entry(whose).or_default().push(line.clone());
    }
    (!brief.is_empty()).then_some(brief)
}

/// The unit of a process in this group, or what to call it without one.
fn holder(group: &str) -> String {
    unit_of(group).unwrap_or_else(|| "a program of no unit".into())
}

impl Survey {
    pub fn parse(text: &str) -> Self {
        let mut survey = Self::default();
        for line in text.lines().filter(|line| !line.is_empty()) {
            // `7 worker: why`, or `files: why`.
            let number = line
                .split_once(' ')
                .and_then(|(first, _)| first.parse().ok());
            let about = |what| line.strip_prefix(DISK)?.split_once(what);
            let is_of = |(name, _): (&str, _)| (name.to_owned(), line.to_owned());
            if let Some(area) = about(AREA).map(is_of) {
                survey.areas.push(area);
                continue;
            }
            if let Some(disk) = about(MADE).map(is_of) {
                survey.made.push(disk);
                continue;
            }
            let lines = match number {
                // The kernel has the first process stand for these.
                _ if PASSING.iter().any(|it| line.contains(it)) => &mut survey.passing,
                Some(pid) => survey.processes.entry(pid).or_default(),
                None if SWAP.iter().any(|it| line.ends_with(it)) => &mut survey.swaps,
                None => &mut survey.others,
            };
            lines.push(line.to_owned());
        }
        survey
    }

    /// Who of `units` has to stop, where `group` is the text of a process's
    /// `/proc/<pid>/cgroup`, and `swaps` has all [swap areas](Units::swaps). A
    /// process that is gone stands in nobody's way. `moments` has seen this one
    /// too.
    pub fn blocked(
        mut self,
        units: &Units,
        swaps: &[Swap],
        moments: &Moments,
        group: impl Fn(u32) -> Option<String>,
    ) -> Blocked {
        let mut blocked = Blocked {
            units: BTreeMap::new(),
            passing: self.passing,
            brief: BTreeMap::new(),
            for_good: self.others,
        };
        let ends = |line: &String| is_brief(line) && !moments.stays(line);
        if let Some(lines) = self.processes.remove(&MANAGER) {
            let (brief, lines): (Vec<_>, _) = lines.into_iter().partition(ends);
            blocked.add_managers(lines, units);
            blocked.add_brief("the service manager".into(), brief);
        }
        for (pid, lines) in self.processes {
            let Some(group) = group(pid) else {
                continue;
            };
            let (brief, lines): (Vec<_>, Vec<_>) = lines.into_iter().partition(ends);
            blocked.add_brief(holder(&group), brief);
            if lines.is_empty() {
                continue;
            }
            let lines_of = match unit_of(&group) {
                Some(unit) => blocked.units.entry(unit).or_default(),
                None => &mut blocked.for_good,
            };
            lines_of.extend(lines);
        }
        // While one is switched on or off, nobody knows which line is whose.
        let is_known = self.swaps.len() == swaps.len();
        for (at, line) in self.swaps.into_iter().enumerate() {
            let swap = swaps.get(at).filter(|_| is_known);
            blocked.add(swap.and_then(|swap| swap.unit.as_ref()), line);
        }
        for (path, line) in self.areas {
            let swap = swaps.iter().find(|swap| swap.is_called(&path));
            blocked.add(swap.and_then(|swap| swap.unit.as_ref()), line);
        }
        // One that is there for swap goes with the unit that made it.
        for (name, line) in self.made {
            let swap = swaps.iter().find(|swap| swap.disk.as_ref() == Some(&name));
            let unit = swap.and_then(|swap| swap.unit.as_ref());
            let makers = unit.map_or(Vec::new(), |unit| units.makers(unit));
            if makers.is_empty() {
                blocked.add(None, line.clone());
            }
            for maker in &makers {
                blocked.add(Some(maker), line.clone());
            }
        }
        blocked
    }
}

/// A swap area that is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swap {
    path: String,
    /// The name of its disk, such as `dm-0`, unless it is a file.
    disk: Option<String>,
    /// What is in it, in KiB, and what has room there still.
    used: u64,
    free: u64,
    /// The one that switches it on again after a stop.
    unit: Option<String>,
}

impl Swap {
    /// Whether the kernel calls it `name` in a line of the survey.
    fn is_called(&self, name: &str) -> bool {
        self.path.escape_debug().to_string() == name
    }
}

/// Why the areas of `swaps` whose units are in `stop` cannot go off, if that is
/// known before one tries. `meminfo` is `/proc/meminfo`.
pub fn has_no_room(swaps: &[Swap], stop: &[String], meminfo: &str) -> Option<String> {
    let available = meminfo.lines().find_map(|line| {
        let value = line.strip_prefix("MemAvailable:")?;
        value.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()
    })?;
    let goes = |swap: &&Swap| swap.unit.as_ref().is_some_and(|unit| stop.contains(unit));
    let (gone, stay): (Vec<_>, Vec<_>) = swaps.iter().partition(goes);
    let used: u64 = gone.iter().map(|swap| swap.used).sum();
    let room = available + stay.iter().map(|swap| swap.free).sum::<u64>();
    (used > room).then(|| {
        let paths: Vec<_> = gone.iter().map(|swap| swap.path.as_str()).collect();
        format!(
            "{} cannot go off: {} MiB are there, and there is room for {} MiB elsewhere",
            paths.join(" and "),
            used.div_ceil(1024),
            room / 1024
        )
    })
}

impl Blocked {
    /// Adds a line about something of `unit`, or of nobody that can stop.
    fn add(&mut self, unit: Option<&String>, line: String) {
        let lines = match unit {
            Some(unit) => self.units.entry(unit.clone()).or_default(),
            None => &mut self.for_good,
        };
        lines.push(line);
    }

    fn add_brief(&mut self, whose: String, lines: Vec<String>) {
        if !lines.is_empty() {
            self.brief.entry(whose).or_default().extend(lines);
        }
    }

    /// The manager keeps the network of each unit that has one of its own. Its
    /// `lines` do not say which one they are about, so all such units get
    /// those. A stop does not help if the manager keeps more for the unit.
    fn add_managers(&mut self, lines: Vec<String>, units: &Units) {
        let is_about = |line: &String| TO_NETWORK.iter().any(|it| line.contains(it));
        let (networks, own): (Vec<_>, _) = lines.into_iter().partition(is_about);
        self.for_good.extend::<Vec<_>>(own);
        if networks.is_empty() {
            return;
        }
        let mut is_known = false;
        for unit in units.with_networks() {
            is_known = true;
            if units.keeps(unit) {
                self.for_good.push(format!("{unit}: {KEPT}"));
            } else {
                self.units.insert(unit.to_owned(), networks.clone());
            }
        }
        if !is_known {
            self.for_good.extend(networks);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.units.is_empty()
            && self.passing.is_empty()
            && self.brief.is_empty()
            && self.for_good.is_empty()
    }
}

/// Before each reason that the kernel's log has for not starting another one.
const REFUSALS: [&str; 2] = [
    "Epitaph cannot load the next kernel: ",
    "Epitaph cannot leave its programs: ",
];

/// Why the kernel refused to load or to start another one, from what it said
/// meanwhile, as `/dev/kmsg` has it.
pub fn reasons(log: &str) -> Vec<String> {
    // `3,1207,5124817,-;Epitaph cannot...`
    let texts = log.lines().filter_map(|line| line.split_once(';'));
    let of = |text: &str| {
        REFUSALS
            .iter()
            .find_map(|it| text.strip_prefix(it).map(String::from))
    };
    texts.filter_map(|(_, text)| of(text)).collect()
}

/// The unit of a process in this group: the outermost one that is no slice, so
/// for a unit of a user's manager the service of that manager.
pub fn unit_of(cgroup: &str) -> Option<String> {
    let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
    // A name that could be a file of the kernel has a `_` before it.
    let plain = |name: &str| name.strip_prefix('_').unwrap_or(name).to_owned();
    path.split('/').find(|name| has_processes(name)).map(plain)
}

/// Whether a unit of this name can have processes, but for those that mount or
/// unmount something.
fn has_processes(unit: &str) -> bool {
    unit.ends_with(".service") || unit.ends_with(".scope")
}

/// Whether a unit of this name switches a swap area on and off. A stop of one
/// fails if there is no memory for what is in the area.
pub fn is_swap(unit: &str) -> bool {
    unit.ends_with(".swap")
}

/// What `systemctl show` says of each unit, by its `Id=`.
#[derive(Debug, Default)]
pub struct Units(BTreeMap<String, BTreeMap<String, String>>);

/// What stops along with a unit, by the settings of the manager itself.
const FOLLOWERS: [&str; 5] = [
    "RequiredBy",
    "RequisiteOf",
    "BoundBy",
    "ConsistsOf",
    "PropagatesStopTo",
];

/// What a unit has the manager start with it.
const NEEDS: [&str; 3] = ["Requires", "BindsTo", "Wants"];

/// When a unit was active for the last time, and since when it is again, in
/// microseconds.
const LEFT: &str = "ActiveExitTimestampMonotonic";
const CAME: &str = "ActiveEnterTimestampMonotonic";

/// The properties that [`Units`] looks at.
pub const PROPERTIES: [&str; 21] = [
    "Id",
    "ActiveState",
    LEFT,
    CAME,
    "CanStart",
    "CanStop",
    "Transient",
    "FragmentPath",
    "What",
    "Type",
    "PrivateNetwork",
    "FileDescriptorStorePreserve",
    "NFileDescriptorStore",
    FOLLOWERS[0],
    FOLLOWERS[1],
    FOLLOWERS[2],
    FOLLOWERS[3],
    FOLLOWERS[4],
    NEEDS[0],
    NEEDS[1],
    NEEDS[2],
];

/// Which units stop, and which start after that.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Those to stop by name.
    pub stop: Vec<String>,
    /// Those that the manager stops along with them.
    pub follow: Vec<String>,
    /// Those of both that nobody else was about to stop.
    pub start: BTreeSet<String>,
}

/// Why units cannot stop and be the same after the next start.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Lost {
    /// Those that are in the middle of their work, which ends by itself.
    pub at_work: Vec<String>,
    /// All others.
    pub for_good: Vec<String>,
}

const KEPT: &str = "the manager keeps descriptors for it in a network of its own, also after a \
     stop: stop it and empty its store with `systemctl clean --what=fdstore` first";
const AT_WORK: &str = "it is in the middle of its work";

impl Units {
    pub fn parse(text: &str) -> Self {
        let mut units = Self::default();
        for block in text.split("\n\n") {
            let settings = block.lines().filter_map(|line| line.split_once('='));
            let settings = settings.map(|(name, value)| (name.to_owned(), value.to_owned()));
            let settings: BTreeMap<_, _> = settings.collect();
            if let Some(id) = settings.get("Id").cloned() {
                units.0.insert(id, settings);
            }
        }
        units
    }

    fn says(&self, unit: &str, property: &str) -> &str {
        let settings = self.0.get(unit);
        settings
            .and_then(|own| own.get(property))
            .map_or("", String::as_str)
    }

    fn state(&self, unit: &str) -> &str {
        self.says(unit, "ActiveState")
    }

    fn is_down(&self, unit: &str) -> bool {
        matches!(self.state(unit), "" | "inactive" | "failed")
    }

    /// Whether it is there, or on its way there.
    fn is_up(&self, unit: &str) -> bool {
        !self.is_down(unit) && self.state(unit) != "deactivating"
    }

    /// The services and scopes that run.
    pub fn running(&self) -> impl Iterator<Item = &str> {
        let all = self.0.keys().map(String::as_str);
        all.filter(|unit| has_processes(unit) && !self.is_down(unit))
    }

    /// Each swap area in `table`, which is `/proc/swaps`, where `target` gives
    /// the path that another one leads to, and `disk` the name of the disk at
    /// one. The manager makes a unit also for an area that somebody else
    /// switched on. That one has no file, so nothing switches the area on
    /// again, and it does not count.
    pub fn swaps(
        &self,
        table: &str,
        target: impl Fn(&str) -> Option<String>,
        disk: impl Fn(&str) -> Option<String>,
    ) -> Vec<Swap> {
        let own = self.0.keys().filter(|unit| {
            is_swap(unit) && !self.is_down(unit) && !self.says(unit, "FragmentPath").is_empty()
        });
        let own: Vec<_> = own
            .map(|unit| (unit, target(self.says(unit, "What"))))
            .collect();
        let swap = |line: &str| {
            let words: Vec<_> = line.split_whitespace().collect();
            let path = unescape(words.first()?);
            let leads = |(_, what): &&(&String, Option<String>)| what.as_ref() == Some(&path);
            let unit = own.iter().find(leads).map(|(unit, _)| (*unit).clone());
            let kib = |at: usize| words.get(at)?.parse::<u64>().ok();
            let (size, used) = (kib(2).unwrap_or(0), kib(3).unwrap_or(0));
            Some(Swap {
                disk: disk(&path),
                path,
                used,
                free: size.saturating_sub(used),
                unit,
            })
        };
        table.lines().skip(1).filter_map(swap).collect()
    }

    /// The services that made the disk for `unit` before it started, and take
    /// it apart when they stop, such as one of `cryptsetup`. The manager starts
    /// them again with it. The unit has them itself, or its disk does.
    fn makers(&self, unit: &str) -> Vec<String> {
        let needs = |unit: &str| {
            let all = NEEDS.iter().flat_map(|name| {
                let names = self.says(unit, name).split_whitespace();
                names.map(str::to_owned).collect::<Vec<_>>()
            });
            all.collect::<BTreeSet<_>>()
        };
        let own = needs(unit);
        let devices = own.iter().filter(|name| name.ends_with(".device"));
        let of_devices: Vec<_> = devices.flat_map(|name| needs(name)).collect();
        // One that has ended and counts as there.
        let is_maker = |name: &String| {
            let is_done = self.state(name) == "active" && self.says(name, "Type") == "oneshot";
            name.ends_with(".service") && is_done
        };
        let all: BTreeSet<_> = own.into_iter().chain(of_devices).collect();
        all.into_iter().filter(is_maker).collect()
    }

    /// Those that have a network of their own, or something stored in one.
    fn with_networks(&self) -> impl Iterator<Item = &str> {
        let all = self.0.keys().map(String::as_str);
        all.filter(|unit| {
            let is_there = !self.is_down(unit) || self.keeps(unit);
            is_there && self.says(unit, "PrivateNetwork") == "yes"
        })
    }

    /// Whether the manager has descriptors for `unit` also while that is down.
    fn keeps(&self, unit: &str) -> bool {
        let is_kept = || self.says(unit, "FileDescriptorStorePreserve") == "yes";
        !matches!(self.says(unit, "NFileDescriptorStore"), "" | "0") && is_kept()
    }

    /// For how long `unit` was away before it came back, if it did.
    pub fn away(&self, unit: &str) -> Option<Duration> {
        let at = |property| self.says(unit, property).parse().ok();
        // 0 if it never was.
        let left = at(LEFT).filter(|&left: &u64| left > 0)?;
        let us = at(CAME)?.checked_sub(left)?;
        (self.state(unit) == "active").then_some(Duration::from_micros(us))
    }

    /// Those of `units` that are not active, and nobody starts them either.
    pub fn missing(&self, units: &BTreeSet<String>) -> Vec<String> {
        let missing = units.iter().filter(|unit| !self.is_up(unit));
        missing.cloned().collect()
    }

    /// How to have none of `units` run, for the unit `own` that does it. The
    /// reasons if one of them, or one that stops along with them, would not be
    /// the same after that.
    pub fn plan<'a>(
        &self,
        units: impl IntoIterator<Item = &'a String>,
        own: &str,
    ) -> Result<Plan, Lost> {
        let mut plan = Plan::default();
        plan.stop.extend(units.into_iter().cloned());
        let mut all = plan.stop.clone();
        let mut known: BTreeSet<String> = all.iter().cloned().collect();
        let mut next = 0;
        while let Some(unit) = all.get(next).cloned() {
            next += 1;
            for follower in FOLLOWERS.map(|name| self.says(&unit, name)) {
                for name in follower.split_whitespace() {
                    if !self.is_down(name) && known.insert(name.to_owned()) {
                        all.push(name.to_owned());
                    }
                }
            }
        }
        plan.follow = all.split_off(plan.stop.len());
        let by_name = plan.stop.iter().filter_map(|unit| {
            let may_not = || match self.says(unit, "CanStop") {
                "yes" => None,
                _ => Some("it may not be stopped by hand"),
            };
            let why = self.why_lost(unit, own).or_else(may_not)?;
            Some((format!("{unit}: {why}"), why))
        });
        let along = plan.follow.iter().filter_map(|unit| {
            let why = self.why_lost(unit, own)?;
            Some((format!("{unit}, which stops with others: {why}"), why))
        });
        let mut lost = Lost::default();
        for (reason, why) in by_name.chain(along) {
            match why {
                AT_WORK => lost.at_work.push(reason),
                _ => lost.for_good.push(reason),
            }
        }
        if lost != Lost::default() {
            return Err(lost);
        }
        let up = plan.stop.iter().chain(&plan.follow);
        plan.start = up.filter(|unit| self.is_up(unit)).cloned().collect();
        Ok(plan)
    }

    /// Why a start after a stop does not bring back what `unit` is, if it does
    /// not.
    fn why_lost(&self, unit: &str, own: &str) -> Option<&'static str> {
        if unit == own {
            return Some("it is what changes the kernel");
        }
        if unit.ends_with(".scope") {
            return Some("nothing starts a scope again");
        }
        if unit.starts_with("user@") {
            return Some("somebody's own services and programs are in it");
        }
        if self.says(unit, "Transient") != "no" {
            return Some("it has no file to start it again from");
        }
        if self.says(unit, "CanStart") != "yes" {
            return Some("it may not be started by hand");
        }
        let is_job = self.says(unit, "Type") == "oneshot";
        (is_job && self.state(unit) == "activating").then_some(AT_WORK)
    }
}

/// The units to start in one call, and those to start after them without what
/// they want. That would run what has ended by itself meanwhile once more.
pub fn in_turn(units: Vec<String>) -> (Vec<String>, Vec<String>) {
    units
        .into_iter()
        .partition(|unit| !unit.ends_with(".target"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SURVEY: &str = "\
1 init: descriptor 9 leads to anon_inode:bpf-prog
40 nginx: it uses io_uring
41 nginx, thread 43: it uses io_uring
50 sshd: descriptor 3 leads to socket:[7]
60 bash: a tracer watches it
70 gone: it uses io_uring
files: vda: srv/db lost data, which no fsync has told of yet
";

    fn group(pid: u32) -> Option<String> {
        let path = match pid {
            40 | 41 => "/system.slice/nginx.service",
            50 => "/user.slice/user-1000.slice/user@1000.service/app.slice/x.service",
            60 => "/lost",
            _ => return None,
        };
        Some(format!("0::{path}\n"))
    }

    #[test]
    fn a_line_belongs_to_the_unit_of_its_process() {
        let none = Units::default();
        let blocked = Survey::parse(SURVEY).blocked(&none, &[], &Moments::default(), group);
        let line = |at: usize| SURVEY.lines().nth(at).unwrap().to_owned();
        let of = |unit: &str| blocked.units[unit].clone();
        assert_eq!(blocked.units.len(), 2);
        assert_eq!(of("nginx.service"), [line(1), line(2)]);
        assert_eq!(of("user@1000.service"), [line(3)]);
        assert_eq!(blocked.for_good, [line(6), line(0), line(4)]);
        assert!(!blocked.is_empty());
        assert!(Survey::parse("\n")
            .blocked(&none, &[], &Moments::default(), group)
            .is_empty());
        let closed = "1 systemd: there is a connection one from 10.0.0.1:80 to 10.0.0.2:9, \
                      of no program, keeps to the BPF programs of a control group that is gone";
        let blocked = Survey::parse(closed).blocked(&none, &[], &Moments::default(), group);
        assert_eq!(blocked.passing, [closed]);
        assert!(blocked.for_good.is_empty() && !blocked.is_empty());
        // Whoever has ended meanwhile is no reason to stop anything.
        let gone = Survey::parse("70 gone: it uses io_uring\n");
        assert!(gone
            .blocked(&none, &[], &Moments::default(), group)
            .is_empty());
    }

    const TREE: &str = "50 runc: descriptor 9 leads to /, on a tree of mounts that is in no place";
    const LIST: &str =
        "1 init: descriptor 7 leads to /proc/1/mountinfo, half read from another root";

    #[test]
    fn nobody_stops_for_what_ends_by_itself() {
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        let mut moments = Moments::default();
        let mut look = |millis, lines: &[&str]| {
            let survey = Survey::parse(&lines.join("\n"));
            moments.look(&survey, at(millis));
            survey.blocked(&Units::default(), &[], &moments, group)
        };
        let ring = "50 runc: it uses io_uring";
        let both = look(0, &[TREE, LIST, ring]);
        assert_eq!(both.units["user@1000.service"], [ring]);
        assert!(both.for_good.is_empty());
        assert_eq!(both.brief["user@1000.service"], [TREE]);
        assert_eq!(both.brief["the service manager"], [LIST]);
        let one = look(1900, &[TREE]);
        assert!(one.units.is_empty() && !one.is_empty());
        // Another descriptor is another file.
        let other = TREE.replace('9', "10");
        assert!(look(1950, &[&other, TREE]).units.is_empty());
        let stays = look(2000, &[&other, TREE]);
        assert_eq!(stays.units["user@1000.service"], [TREE]);
        assert_eq!(stays.brief["user@1000.service"], [other.as_str()]);
        // One look without it, and it may be a new one.
        assert!(look(2100, &[&other]).units.is_empty());
        assert!(look(2200, &[TREE]).units.is_empty());
    }

    #[test]
    fn nobody_waits_for_a_unit_that_does_it_again_and_again() {
        let names = |all: &[&str]| -> Vec<String> { all.iter().map(|it| it.to_string()).collect() };
        let ended = TREE.replace("50 ", "70 ");
        let at_rest = brief_at_rest(&names(&[TREE, &ended]), group).unwrap();
        assert_eq!(at_rest["user@1000.service"], [TREE]);
        assert_eq!(at_rest["a program that has ended"], [ended]);
        assert_eq!(
            brief_at_rest(&names(&[TREE, "50 runc: it is traced"]), group),
            None
        );
        assert_eq!(brief_at_rest(&[], group), None);
        let mut moments = Moments::default();
        for _ in 0..99 {
            moments.wait(&at_rest, Duration::from_millis(100));
        }
        assert_eq!(moments.too_long(), None);
        moments.wait(&BTreeMap::new(), Duration::from_millis(100));
        let whose = moments.too_long().unwrap();
        assert_eq!(whose[1], format!("user@1000.service, 99 times: {TREE}"));
        assert_eq!(whose.len(), 2);
    }

    #[test]
    fn a_reason_has_one_line_for_each_process() {
        let lines = [
            "7 db: descriptor 4 leads to anon_inode:[io_uring]",
            "7 db: it uses io_uring",
            "7 db: descriptor 5 leads to anon_inode:[io_uring]",
            "7 db, thread 9: it uses io_uring",
            "8 db: descriptor 5 leads to anon_inode:[io_uring]",
            "8 db: 7f00-7f10 maps a file that the next kernel cannot find",
            "8 db: 8f00-8f10 maps a file that the next kernel cannot find",
            "8 db: 9f00-9f10 maps a file that the next kernel cannot find",
            "8 db: descriptor 6 leads to /a, b, on a filesystem",
            "8 db: descriptor 7 leads to /c, on a filesystem",
            "8 db: descriptor 8 leads to /c, half read",
            "8 db: its root directory / is on a filesystem",
            "files: vda: a: lost",
            "files: vda: b: lost",
        ];
        let short = [
            format!("{}, and 1 more like it", lines[0]),
            format!("{}, and 1 more like it", lines[1]),
            lines[4].into(),
            format!("{}, and 2 more like it", lines[5]),
            format!("{}, and 1 more like it", lines[8]),
            lines[10].into(),
            lines[11].into(),
            lines[12].into(),
            lines[13].into(),
        ];
        assert_eq!(shortened(&lines.map(String::from)), short);
        assert!(shortened(&[]).is_empty());
    }

    #[test]
    fn the_log_has_the_reasons() {
        let log = "\
6,90,1000,-;Epitaph has its files at rest after 1 ms
3,91,1200,-;Epitaph cannot leave its programs: 7 worker: it uses io_uring
 SUBSYSTEM=none
3,92,1300,-;Epitaph cannot load the next kernel: it has no note; and no more
";
        let why = ["7 worker: it uses io_uring", "it has no note; and no more"];
        assert_eq!(reasons(log), why);
        assert!(reasons("").is_empty());
    }

    #[test]
    fn a_unit_was_away_until_it_came_back() {
        let at = |left: u64, came: u64| format!("{LEFT}={left}\n{CAME}={came}");
        let units = units(&[
            block("back.service", "active", &at(2_000_000, 5_500_000)),
            block("never.service", "active", &at(0, 5_500_000)),
            block("coming.service", "activating", &at(7_000_000, 5_500_000)),
            block("down.service", "failed", &at(7_000_000, 5_500_000)),
        ]);
        let away = Some(Duration::from_millis(3500));
        assert_eq!(units.away("back.service"), away);
        for unit in [
            "never.service",
            "coming.service",
            "down.service",
            "gone.service",
        ] {
            assert_eq!(units.away(unit), None, "{unit}");
        }
    }

    #[test]
    fn a_group_has_the_name_of_its_unit() {
        let of = |path: &str| unit_of(&format!("1:name=systemd:/x.service\n0::{path}\n"));
        assert_eq!(of("/"), None);
        assert_eq!(of("/system.slice"), None);
        let nested = "/machine.slice/a@b\\x2dc.service/payload.service";
        assert_eq!(of(nested).as_deref(), Some("a@b\\x2dc.service"));
        assert_eq!(of("/_cpu.service").as_deref(), Some("cpu.service"));
        assert_eq!(unit_of(""), None);
    }

    /// A unit that can be started and stopped, but for what `other` says.
    fn block(id: &str, state: &str, other: &str) -> String {
        let usual = "CanStart=yes\nCanStop=yes\nTransient=no\n";
        format!("{usual}Id={id}\nActiveState={state}\n{other}\n")
    }

    fn units(blocks: &[String]) -> Units {
        Units::parse(&blocks.join("\n"))
    }

    fn names(all: &[&str]) -> Vec<String> {
        all.iter().map(|name| name.to_string()).collect()
    }

    const OWN: &str = "epitaph-next-kernel.service";

    #[test]
    fn what_depends_on_a_unit_goes_with_it() {
        let units = units(&[
            block("a.service", "active", "RequiredBy=b.service gone.service"),
            block(
                "b.service",
                "active",
                "ConsistsOf=c.mount\nBoundBy=a.service",
            ),
            block("c.mount", "active", "PropagatesStopTo=d.target"),
            block("d.target", "reloading", "RequisiteOf=e.service"),
            block("e.service", "deactivating", ""),
            block("gone.service", "inactive", "RequiredBy=other.service"),
            block("other.service", "active", ""),
        ]);
        let plan = units.plan(&names(&["a.service"]), OWN).unwrap();
        assert_eq!(plan.stop, ["a.service"]);
        let follow = ["b.service", "c.mount", "d.target", "e.service"];
        assert_eq!(plan.follow, follow);
        // Somebody else stops the last one.
        let start = names(&["a.service", "b.service", "c.mount", "d.target"]);
        assert_eq!(plan.start, start.into_iter().collect());
        let running: Vec<_> = units.running().collect();
        let all = ["a.service", "b.service", "e.service", "other.service"];
        assert_eq!(running, all);
    }

    #[test]
    fn some_units_would_not_be_the_same() {
        let all = [
            block("a.service", "active", ""),
            block("starting.service", "activating", "Type=notify"),
            block("done.service", "active", "Type=oneshot"),
            block("job.service", "activating", "Type=oneshot"),
            block("session-1.scope", "active", ""),
            block("user@1000.service", "active", ""),
            block("run-u1.service", "active", "Transient=yes"),
            block("kept.service", "active", "CanStop=no"),
            block("dbus.service", "active", "CanStart=no"),
            block(OWN, "activating", "Type=oneshot"),
        ];
        let known = units(&all);
        let may = |unit| known.plan(&names(&[unit]), OWN);
        for unit in ["a.service", "starting.service", "done.service"] {
            assert_eq!(
                may(unit).unwrap().start,
                names(&[unit]).into_iter().collect()
            );
        }
        // The manager said nothing about the last one.
        let not = all[3..].iter().filter_map(|text| text.lines().nth(3));
        let not = not.map(|line| line.trim_start_matches("Id="));
        for unit in not.chain(["unknown.service"]) {
            let why = may(unit).unwrap_err();
            let (at_work, for_good) = (why.at_work.first(), why.for_good.first());
            let (this, other) = match unit {
                "job.service" => (at_work, for_good),
                _ => (for_good, at_work),
            };
            let is_named = this.is_some_and(|why| why.starts_with(&format!("{unit}: ")));
            assert!(is_named && other.is_none(), "{why:?}");
        }
        // What goes along may refuse to be stopped by name, but no more.
        let with = |others: &str| {
            let first = block("first.service", "active", &format!("RequiredBy={others}"));
            let all: Vec<_> = all.iter().cloned().chain([first]).collect();
            units(&all).plan(&names(&["first.service"]), OWN)
        };
        assert_eq!(with("kept.service").unwrap().follow, ["kept.service"]);
        let why = with("job.service session-1.scope a.service").unwrap_err();
        assert_eq!((why.at_work.len(), why.for_good.len()), (1, 1));
    }

    #[test]
    fn a_network_that_the_manager_keeps_is_a_units() {
        let own = "1 init: descriptor 9 leads to anon_inode:bpf-prog";
        let net = "1 init: descriptor 12 leads to net:[4026532008]";
        let socket = "1 init: descriptor 9 leads to a socket of another network namespace";
        let all = [
            block("job.service", "activating", "PrivateNetwork=yes"),
            block("web.service", "active", "PrivateNetwork=yes"),
            block("ended.service", "inactive", "PrivateNetwork=yes"),
            block(
                "dumps.service",
                "inactive",
                "PrivateNetwork=yes\nNFileDescriptorStore=2\nFileDescriptorStorePreserve=yes",
            ),
            block("other.service", "active", "PrivateNetwork=no"),
        ];
        let blocked = |lines: &[&str], blocks: &[String]| {
            let survey = Survey::parse(&lines.join("\n"));
            let blocked = survey.blocked(&units(blocks), &[], &Moments::default(), group);
            (blocked.units, blocked.for_good)
        };
        let of = |all: &[&str], lines: &[&str]| -> BTreeMap<_, _> {
            all.iter()
                .map(|unit| (unit.to_string(), names(lines)))
                .collect()
        };
        let both = of(&["job.service", "web.service"], &[net, socket]);
        let up = [&all[..3], &all[4..]].concat();
        assert_eq!(blocked(&[own, net, socket], &up), (both, names(&[own])));
        // What it has stored is there after a stop.
        let (none, why) = blocked(&[socket], &all[2..]);
        assert!(none.is_empty() && why.len() == 1);
        assert!(why[0].starts_with("dumps.service: the manager keeps"));
        // Nobody has it, so no stop of a unit ends it.
        let nobody = [&all[2..3], &all[4..]].concat();
        assert_eq!(blocked(&[net], &nobody), (of(&[], &[]), names(&[net])));
        assert_eq!(blocked(&[own], &all), (of(&[], &[]), names(&[own])));
    }

    #[test]
    fn a_swap_area_is_in_the_way_of_its_unit() {
        const LINES: [&str; 4] = [
            "disks: vda2 has a swap area that is on",
            "disks: vda1 has a swap file that is on",
            "disks: vdb has a swap area that is on",
            "disks: loop0 is made of a file or of other disks",
        ];
        let units_of = |swaps: &[Swap]| -> Vec<_> {
            let units = swaps.iter().map(|swap| swap.unit.clone());
            units.collect()
        };
        const TABLE: &str = "\
Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/dev/vda2                               partition\t1024\t\t0\t\t-2
/srv/a\\040file                          file\t\t1024\t\t0\t\t-3
/dev/vdb                                partition\t1024\t\t0\t\t-4
";
        let own = |id: &str, state: &str, what: &str| {
            block(id, state, &format!("FragmentPath=/etc/{id}\nWhat={what}"))
        };
        let label = "dev-disk-by\\x2dlabel-swap.swap";
        let units = units(&[
            own(label, "active", "/dev/disk/by-label/swap"),
            own("srv-a\\x20file.swap", "active", "/srv/a file"),
            // It leads to nothing any more, or nobody has started it.
            own("gone.swap", "active", "/gone"),
            own("dev-vdb.swap", "inactive", "/dev/vdb"),
            // The manager has these from the table alone.
            block("dev-vda2.swap", "active", "FragmentPath=\nWhat=/dev/vda2"),
            block("dev-dm.swap", "active", "FragmentPath=\nWhat=/dev/vdb"),
        ]);
        let target = |path: &str| match path {
            "/dev/disk/by-label/swap" => Some("/dev/vda2".to_owned()),
            "/gone" => None,
            path => Some(path.to_owned()),
        };
        let swaps = units.swaps(TABLE, target, |_| None);
        let named = [Some(label), Some("srv-a\\x20file.swap"), None];
        assert_eq!(units_of(&swaps), named.map(|unit| unit.map(str::to_owned)));
        let blocked = |swaps: &[_]| {
            Survey::parse(&LINES.join("\n")).blocked(&units, swaps, &Moments::default(), group)
        };
        let with_all = blocked(&swaps);
        assert_eq!(with_all.for_good, [LINES[2], LINES[3]]);
        let of = |unit: &str, line: &str| (unit.to_owned(), names(&[line]));
        let both = [
            of(named[0].unwrap(), LINES[0]),
            of(named[1].unwrap(), LINES[1]),
        ];
        assert_eq!(with_all.units, both.into_iter().collect());
        assert!(units.plan(with_all.units.keys(), OWN).is_ok());
        // One went between the two looks.
        let with_less = blocked(&swaps[1..]);
        assert!(with_less.units.is_empty() && with_less.for_good.len() == 4);
        assert!(units.swaps("", target, |_| None).is_empty());
        // Another kernel names those alone that are in the way.
        let one = "disks: /srv/a file is a swap area that has a name that does not go on";
        let one = Survey::parse(one).blocked(&units, &swaps, &Moments::default(), group);
        assert!(one.for_good.is_empty() && one.units.len() == 1);
        assert!(one.units.contains_key("srv-a\\x20file.swap"));
        let odd = "disks: /srv/a\\u{7f} is a swap area that goes off";
        let odd = Survey::parse(odd).blocked(&units, &swaps, &Moments::default(), group);
        assert!(odd.units.is_empty() && odd.for_good.len() == 1);
    }

    #[test]
    fn a_disk_that_is_there_for_swap_goes_with_its_service() {
        const LINES: [&str; 3] = [
            "disks: dm-0 is made of a file or of other disks",
            "disks: dm-1 is made of a file or of other disks",
            "disks: /dev/mapper/swap is a swap area that is on a disk that is made of others",
        ];
        const TABLE: &str = "\
Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/dev/mapper/swap                        partition\t8192\t\t3000\t\t-2
/dev/vdb                                partition\t2048\t\t1024\t\t-3
";
        const MAPPED: &str = "/dev/mapper/swap";
        let target = |path: &str| Some(path.to_owned());
        let blocked = |swap: &str, others: &[String]| {
            let own = format!("FragmentPath=/etc/x\nWhat=/dev/mapper/swap\n{swap}");
            let own = block("crypt.swap", "active", &own);
            let units = units(&[&[own], others].concat());
            let disk = |path: &str| (path == MAPPED).then(|| "dm-0".to_owned());
            let swaps = units.swaps(TABLE, target, disk);
            let blocked = Survey::parse(&LINES.join("\n")).blocked(
                &units,
                &swaps,
                &Moments::default(),
                group,
            );
            let plan = units.plan(blocked.units.keys(), OWN);
            (blocked, plan, swaps)
        };
        let done = "Type=oneshot";
        let makes = block("mkswap.service", "active", done);
        let (own, plan, swaps) = blocked(
            "Wants=mkswap.service gone.service",
            std::slice::from_ref(&makes),
        );
        let of = |unit: &str, line: &str| (unit.to_owned(), names(&[line]));
        let both = [of("crypt.swap", LINES[2]), of("mkswap.service", LINES[0])];
        assert_eq!(own.units, both.into_iter().collect());
        assert_eq!(own.for_good, [LINES[1]]);
        let plan = plan.unwrap();
        assert_eq!(plan.start.len(), 2);

        // The disk has the service start.
        let device = block(
            "dev-mapper-swap.device",
            "active",
            "Requires=mkswap.service",
        );
        let of_disk = "BindsTo=dev-mapper-swap.device";
        let (own, ..) = blocked(of_disk, &[makes, device]);
        assert!(own.units.contains_key("mkswap.service"));
        // Nobody knows who made it.
        for other in [
            block("mkswap.service", "inactive", done),
            block("mkswap.service", "active", "Type=simple"),
        ] {
            let (own, ..) = blocked("Requires=mkswap.service", &[other]);
            assert_eq!(own.for_good, [LINES[0], LINES[1]]);
        }

        // What is there has to go elsewhere: to memory, or to the other area.
        let room = |kib: u64| {
            let meminfo = format!("MemTotal: 99999 kB\nMemAvailable:  {kib} kB\n");
            has_no_room(&swaps, &plan.stop, &meminfo)
        };
        assert_eq!(room(1976), None);
        let why = "/dev/mapper/swap cannot go off: 3 MiB are there, and there is room for 2 MiB elsewhere";
        assert_eq!(room(1975).as_deref(), Some(why));
        assert_eq!(has_no_room(&swaps, &[], "MemAvailable: 0 kB\n"), None);
    }

    #[test]
    fn only_what_is_missing_starts() {
        let units = units(&[
            block("back.service", "active", ""),
            block("coming.service", "activating", ""),
            block("failed.service", "failed", ""),
            block("going.service", "deactivating", ""),
            block("some.target", "inactive", ""),
            block("job.service", "inactive", ""),
        ]);
        let stopped = names(&[
            "back.service",
            "coming.service",
            "failed.service",
            "going.service",
            "some.target",
        ]);
        let missing = units.missing(&stopped.into_iter().collect());
        let (first, then) = in_turn(missing);
        assert_eq!(first, ["failed.service", "going.service"]);
        assert_eq!(then, ["some.target"]);
    }
}
