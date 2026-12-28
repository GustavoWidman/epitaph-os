//! Which units have to stop so that the others can go on under the next kernel,
//! and which start again after it.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::mount_table::unescape;

/// What the kernel says stands in the way, from `/sys/kernel/epitaph_handover`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Survey {
    /// The lines about each process, by its number.
    processes: BTreeMap<u32, Vec<String>>,
    /// Those about connections that all programs closed.
    passing: Vec<String>,
    /// Those about swap areas, in the order of `/proc/swaps`.
    swaps: Vec<String>,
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
    /// The lines that no stop of a unit helps with.
    pub for_good: Vec<String>,
}

/// The process of the service manager.
const MANAGER: u32 = 1;
/// In the lines of descriptors that lead to a network namespace, or to a socket
/// in one. Only a kernel under which those cannot go on has such lines.
const TO_NETWORK: [&str; 2] = [" leads to net:[", " of another network namespace"];
/// At the end of the line of a swap area on a disk, and of one in a file.
const SWAP: [&str; 2] = [" has a swap area that is on", " has a swap file that is on"];
/// In the line of a connection that all programs closed, and in the one for so
/// many that come and go that the kernel cannot count them.
const PASSING: [&str; 2] = [
    ", of no program, ",
    "there are connections that come and go",
];

impl Survey {
    pub fn parse(text: &str) -> Self {
        let mut survey = Self::default();
        for line in text.lines().filter(|line| !line.is_empty()) {
            // `7 worker: why`, or `files: why`.
            let number = line
                .split_once(' ')
                .and_then(|(first, _)| first.parse().ok());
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
    /// `/proc/<pid>/cgroup`, and `swaps` has the [unit](Units::of_swaps) of each
    /// swap area. A process that is gone stands in nobody's way.
    pub fn blocked(
        mut self,
        units: &Units,
        swaps: &[Option<String>],
        group: impl Fn(u32) -> Option<String>,
    ) -> Blocked {
        let mut blocked = Blocked {
            units: BTreeMap::new(),
            passing: self.passing,
            for_good: self.others,
        };
        if let Some(lines) = self.processes.remove(&MANAGER) {
            blocked.add_managers(lines, units);
        }
        for (pid, lines) in self.processes {
            let Some(group) = group(pid) else {
                continue;
            };
            let lines_of = match unit_of(&group) {
                Some(unit) => blocked.units.entry(unit).or_default(),
                None => &mut blocked.for_good,
            };
            lines_of.extend(lines);
        }
        // While one is switched on or off, nobody knows which line is whose.
        let is_known = self.swaps.len() == swaps.len();
        for (at, line) in self.swaps.into_iter().enumerate() {
            let unit = swaps.get(at).filter(|_| is_known).cloned().flatten();
            let lines_of = match unit {
                Some(unit) => blocked.units.entry(unit).or_default(),
                None => &mut blocked.for_good,
            };
            lines_of.push(line);
        }
        blocked
    }
}

impl Blocked {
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
        self.units.is_empty() && self.passing.is_empty() && self.for_good.is_empty()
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

/// When a unit was active for the last time, and since when it is again, in
/// microseconds.
const LEFT: &str = "ActiveExitTimestampMonotonic";
const CAME: &str = "ActiveEnterTimestampMonotonic";

/// The properties that [`Units`] looks at.
pub const PROPERTIES: [&str; 18] = [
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

    /// The unit of each swap area in `table`, which is `/proc/swaps`, where
    /// `target` gives the path that another one leads to. The manager makes a unit
    /// also for an area that somebody else switched on. That one has no file, so
    /// nothing switches the area on again, and it does not count.
    pub fn of_swaps(
        &self,
        table: &str,
        target: impl Fn(&str) -> Option<String>,
    ) -> Vec<Option<String>> {
        let own = self.0.keys().filter(|unit| {
            is_swap(unit) && !self.is_down(unit) && !self.says(unit, "FragmentPath").is_empty()
        });
        let own: Vec<_> = own
            .map(|unit| (unit, target(self.says(unit, "What"))))
            .collect();
        let areas = table.lines().skip(1);
        let areas = areas.filter_map(|line| line.split_whitespace().next());
        let unit_of = |area: &str| {
            let area = unescape(area);
            let leads = |(_, what): &&(&String, Option<String>)| what.as_ref() == Some(&area);
            own.iter().find(leads).map(|(unit, _)| (*unit).clone())
        };
        areas.map(unit_of).collect()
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
        let blocked = Survey::parse(SURVEY).blocked(&none, &[], group);
        let line = |at: usize| SURVEY.lines().nth(at).unwrap().to_owned();
        let of = |unit: &str| blocked.units[unit].clone();
        assert_eq!(blocked.units.len(), 2);
        assert_eq!(of("nginx.service"), [line(1), line(2)]);
        assert_eq!(of("user@1000.service"), [line(3)]);
        assert_eq!(blocked.for_good, [line(6), line(0), line(4)]);
        assert!(!blocked.is_empty());
        assert!(Survey::parse("\n").blocked(&none, &[], group).is_empty());
        let closed = "1 systemd: there is a connection one from 10.0.0.1:80 to 10.0.0.2:9, \
                      of no program, keeps to the BPF programs of a control group that is gone";
        let blocked = Survey::parse(closed).blocked(&none, &[], group);
        assert_eq!(blocked.passing, [closed]);
        assert!(blocked.for_good.is_empty() && !blocked.is_empty());
        // Whoever has ended meanwhile is no reason to stop anything.
        let gone = Survey::parse("70 gone: it uses io_uring\n");
        assert!(gone.blocked(&none, &[], group).is_empty());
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
            let blocked = survey.blocked(&units(blocks), &[], group);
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
        let swaps = units.of_swaps(TABLE, target);
        let named = [Some(label), Some("srv-a\\x20file.swap"), None];
        assert_eq!(swaps, named.map(|unit| unit.map(str::to_owned)));
        let blocked = |swaps: &[_]| Survey::parse(&LINES.join("\n")).blocked(&units, swaps, group);
        let with_all = blocked(&swaps);
        assert_eq!(with_all.for_good, [LINES[3], LINES[2]]);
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
        assert!(units.of_swaps("", target).is_empty());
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
