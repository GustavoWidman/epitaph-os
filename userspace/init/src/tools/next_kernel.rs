//! `epitaph-next-kernel`: starts another kernel under the running programs. It
//! stops the units that cannot go on for that time and starts them again.
//!
//! All it asks of the service manager is what `systemctl` does under any.

use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::mem::MaybeUninit;
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use epitaph_boot::elf::{build_id, KernelImage};
use unit::entries::{other_settings, system};
use unit::next_kernel::{
    brief_at_rest, has_no_room, in_turn, is_swap, reasons, shortened, unit_of, Blocked, Moments,
    Plan, Survey, Units, PROPERTIES,
};

use super::kexec::{self, Next, Programs};

const SURVEY: &str = "/sys/kernel/epitaph_handover";
const TRIAL: &str = "/proc/sys/kernel/epitaph_trial";
/// Has what tells the running kernel from all others.
const NOTES: &str = "/sys/kernel/notes";
/// The command line of the running kernel.
const LINE: &str = "/proc/cmdline";
/// The swap areas that are on.
const SWAPS: &str = "/proc/swaps";
/// Has the memory that is free.
const MEMINFO: &str = "/proc/meminfo";
/// The generation of NixOS whose units run.
const SYSTEM: &str = "/run/current-system";
/// The one whose kernel runs. Tools that compare the two tell from them whether
/// the machine has to restart.
const BOOTED: &str = "/run/booted-system";
/// Where the manager finds itself and the programs beside it. On an installed
/// machine it is a link to those of the system that the machine booted.
const PROGRAMS: &str = "/usr/lib/epitaph";
/// Has the garbage collector keep what that link names.
const ROOT: &str = "/nix/var/nix/gcroots/epitaph-programs";
/// Has the files of the unit.
const DIRECTORY: &str = "/run/epitaph";
/// The units that this has stopped, there from before the first one stops until
/// all are back. A process that was killed in between leaves it behind.
const STOPPED: &str = "/run/epitaph/next-kernel";
/// What the unit says, for whoever started it.
const TOLD: &str = "/run/epitaph/next-kernel.log";
/// Has the unit start a kernel that runs already. It takes this away.
const AGAIN: &str = "/run/epitaph/next-kernel-again";
const SERVICE: &str = "epitaph-next-kernel.service";
/// What a switch to another system holds, and a change of the kernel as well, so
/// that neither runs into the other. The first is that of an installed machine,
/// for the whole of a switch. NixOS has the second, and gives up if it is taken.
const LOCKS: [&str; 2] = [
    "/run/epitaph/switch.lock",
    "/run/nixos/switch-to-configuration.lock",
];
/// How long a switch may take that a change waits for.
const SWITCH: Duration = Duration::from_secs(600);
/// How long whoever ran a switch has to see that it is over. The machine may be
/// gone after a start of another kernel that fails.
const SEEN: Duration = Duration::from_secs(5);
/// How often to try. A socket or a timer may start a unit again meanwhile.
const TRIES: u32 = 4;
/// How long to wait for connections that all programs closed. The kernel holds
/// the ports of one for a minute after its end.
const CLOSED: Duration = Duration::from_secs(70);
/// How long to wait for units in the middle of their work.
const WORK: Duration = Duration::from_secs(10);
/// How often to look whether something has happened.
const TURN: Duration = Duration::from_millis(100);
/// The same while something is in the way. Each look is one at all processes of
/// the machine, and has the service manager show all units.
const LOOK: Duration = Duration::from_millis(500);

const HELP: &str = "epitaph-next-kernel [COMMAND]

  look             Show what would stop for another kernel and what stands in
                   the way
  start [--again]  Start the kernel of the default boot entry under the running
                   programs, if it is another one than the one that runs. With
                   --again, start it in any case

Without a command it looks. `start` has epitaph-next-kernel.service do it, which
goes on if the connection to this machine ends.";

pub fn run(name: &str, arguments: &[String]) -> i32 {
    let words: Vec<_> = arguments.iter().map(String::as_str).collect();
    let done = match words.as_slice() {
        [] | ["look"] => look(),
        ["start"] => match start(false) {
            Ok(status) => return status,
            Err(problem) => Err(problem),
        },
        ["start", "--again"] => match start_again() {
            Ok(status) => return status,
            Err(problem) => Err(problem),
        },
        // For the unit that a switch starts, with the seconds until a second try.
        ["switched", later] => match later.parse() {
            Ok(seconds) => return switched(Duration::from_secs(seconds)),
            Err(error) => Err(format!("{later}: {error}")),
        },
        // These two are for the other one alone.
        ["change"] => change(),
        ["restore"] => restore(),
        ["-h" | "--help"] => {
            println!("{HELP}");
            Ok(())
        }
        _ => Err(format!("no such command\n\n{HELP}")),
    };
    match done {
        Ok(()) => 0,
        Err(problem) => {
            let problem = format!("{name}: {problem}");
            tell(&problem);
            eprintln!("{problem}");
            1
        }
    }
}

/// Prints `line`, also to whoever started the unit.
fn say(line: &str) {
    // A journal that is away for a moment ends nothing.
    let _ = writeln!(std::io::stdout(), "{line}");
    tell(line);
}

/// The file of [`TOLD`], for a process of the unit.
static HEARD: OnceLock<File> = OnceLock::new();

fn tell(text: &str) {
    if let Some(mut file) = HEARD.get() {
        // Without it, the journal has the text.
        let _ = writeln!(file, "{text}");
    }
}

/// All that can be known of a change before anything stops for it.
struct Found {
    /// The kernel to start, if there is one.
    next: Option<Next>,
    blocked: Blocked,
    units: Units,
    plan: Plan,
    /// Why there can be no change.
    problems: Vec<String>,
    /// The same, for as long as units are in the middle of their work.
    at_work: Vec<String>,
    /// Whether something that these name can end. A problem with the kernel to
    /// start names nothing like that, and says itself what helps.
    has_to_end: bool,
}

impl Found {
    /// Has `moments` see this look too.
    fn now(moments: &mut Moments) -> Result<Self, String> {
        let mut problems = Vec::new();
        if let Some(left) = trial() {
            problems.push(format!(
                "nobody has confirmed that the running kernel works, \
                 and the machine resets in {left} s"
            ));
        }
        let next = kexec::find_default();
        let next = next.map_err(|problem| problems.push(problem)).ok();
        if let Some(next) = &next {
            problems.extend(is_of_these_units(next).err());
            problems.extend(next.files().err());
        }
        let of_the_kernel = problems.len();
        let survey = survey()?;
        moments.look(&survey, Instant::now());
        let units = units()?;
        let table = fs::read_to_string(SWAPS).unwrap_or_default();
        let target = |path: &str| Some(fs::canonicalize(path).ok()?.to_str()?.to_owned());
        let swaps = units.swaps(&table, target, disk_at);
        let mut blocked = survey.blocked(&units, &swaps, moments, group);
        problems.extend(shortened(&blocked.for_good));
        for lines in blocked.units.values_mut() {
            *lines = shortened(lines);
        }
        let mut at_work = Vec::new();
        let plan = units.plan(blocked.units.keys(), SERVICE);
        let plan = plan.unwrap_or_else(|lost| {
            for (reasons, all) in [(lost.for_good, &mut problems), (lost.at_work, &mut at_work)] {
                for reason in reasons {
                    let unit = reason.split(": ").next().unwrap_or_default();
                    let lines = blocked.units.get(unit).into_iter().flatten();
                    let lines: Vec<_> = lines.map(|line| format!("  {line}")).collect();
                    all.push(reason);
                    all.extend(lines);
                }
            }
            Plan::default()
        });
        // What these have ends with them.
        let stays = |unit: &String| !plan.stop.contains(unit) && !plan.follow.contains(unit);
        blocked.brief.retain(|whose, _| stays(whose));
        let meminfo = fs::read_to_string(MEMINFO).unwrap_or_default();
        problems.extend(has_no_room(&swaps, &plan.stop, &meminfo));
        let has_to_end = problems.len() > of_the_kernel || !at_work.is_empty();
        Ok(Self {
            next,
            blocked,
            units,
            plan,
            problems,
            at_work,
            has_to_end,
        })
    }

    /// The same once more, after a moment if programs have something in the way
    /// that ends by itself.
    fn after_a_moment(&self, moments: &mut Moments) -> Result<Self, String> {
        let from = Instant::now();
        thread::sleep(TURN);
        let next = Self::now(moments);
        moments.wait(&self.blocked.brief, from.elapsed());
        next
    }

    fn verdict(&self) -> Result<(), String> {
        let problems: Vec<_> = self.problems.iter().chain(&self.at_work).cloned().collect();
        if problems.is_empty() {
            return Ok(());
        }
        let why = told("as these stand in the way", &problems);
        let ways = match self.has_to_end {
            true => "\nEnd what is named here, or restart the machine with `systemctl reboot`.",
            false => "",
        };
        Err(format!(
            "another kernel cannot start under these programs, {why}{ways}"
        ))
    }
}

/// Fails if programs had something in the way again and again, for longer than
/// anybody waits. A stop of their units would end that, but also all else that
/// these do.
fn is_quiet(moments: &Moments) -> Result<(), String> {
    let Some(whose) = moments.too_long() else {
        return Ok(());
    };
    let why = "another kernel cannot start while programs have something open that it does not \
               take, each for a moment, but always another one";
    let ways = "Try again once they do less, or stop what is named here.";
    Err(format!("{}\n{ways}", told(why, &whose)))
}

/// The control group of a process, unless that is gone.
fn group(pid: u32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()
}

/// The name of the disk that is the block device at `path`, as `/sys/block` has
/// it, unless it is a partition.
fn disk_at(path: &str) -> Option<String> {
    let of = fs::metadata(path).ok()?;
    if !of.file_type().is_block_device() {
        return None;
    }
    let (major, minor) = (libc::major(of.rdev()), libc::minor(of.rdev()));
    let device = fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")).ok()?;
    if device.join("partition").exists() {
        return None;
    }
    Some(device.file_name()?.to_str()?.to_owned())
}

/// Fails if the kernel comes with other units than those that run, which the
/// boot of that kernel would then stand for although none of them ever ran.
fn is_of_these_units(next: &Next) -> Result<(), String> {
    let (Some(own), Ok(runs)) = (next.system(), fs::read_link(SYSTEM)) else {
        return Ok(());
    };
    match runs == Path::new(own) {
        true => Ok(()),
        false => Err(format!(
            "the boot entry {} starts {own}, and the units that run are of {}: \
             switch to that system first",
            next.entry(),
            runs.display()
        )),
    }
}

/// Whether the kernel of the last switch or of the default boot entry is the one
/// that runs, which this says then. One without a build ID is another one. The service manager and the
/// initramfs do not count, as they stay what they are under another kernel.
fn says_that_it_runs() -> bool {
    let runs = |next: &Next| is_the_running_one(next).unwrap_or(false);
    // Its entry may have no try left, and then the default one is for a crash.
    let spent = kexec::find_spent().filter(runs);
    let Some(next) = spent.or_else(|| kexec::find_default().ok().filter(runs)) else {
        return false;
    };
    say(&format!(
        "The kernel of the boot entry {} runs already.",
        next.entry()
    ));
    let line = fs::read_to_string(LINE).unwrap_or_default();
    if let Some(other) = other_settings(&line, next.command_line()) {
        say(&format!(
            "The entry has other settings for it: {other}. They need a restart of the machine, or \
             `epitaph-next-kernel start --again`."
        ));
    }
    true
}

fn is_the_running_one(next: &Next) -> Option<bool> {
    let mut file = Vec::new();
    let (mut kernel, _) = next.files().ok()?;
    kernel.read_to_end(&mut file).ok()?;
    let notes = fs::read(NOTES).ok()?;
    Some(KernelImage::parse(&file).ok()?.build_id()? == build_id(&notes)?)
}

fn look() -> Result<(), String> {
    says_that_it_runs();
    let mut moments = Moments::default();
    let mut found = Found::now(&mut moments)?;
    let mut quiet = Ok(());
    while found.problems.is_empty() && !found.blocked.brief.is_empty() && quiet.is_ok() {
        found = found.after_a_moment(&mut moments)?;
        quiet = is_quiet(&moments);
    }
    let mut stops: BTreeSet<_> = found.blocked.units.keys().collect();
    for unit in &found.plan.stop {
        println!("Stops and starts again: {unit}");
        let lines = &found.blocked.units[unit];
        lines.iter().for_each(|line| println!("  {line}"));
    }
    for unit in &found.plan.follow {
        println!("Does so along with them: {unit}");
        stops.insert(unit);
    }
    for unit in found.units.running() {
        if !stops.iter().any(|stop| *stop == unit) {
            println!("Goes on: {unit}");
        }
    }
    for line in &found.blocked.passing {
        println!("Has to end before that, which takes up to a minute: {line}");
    }
    found.verdict().and(quiet)
}

/// Starts the kernel of the default boot entry, if it is another one or `again`,
/// and gives an exit status. The unit runs the program that the machine booted
/// with. That may be of an older release, which starts the same kernel once more
/// and leaves [`BOOTED`] as it is, so this sees to both as well.
fn start(again: bool) -> Result<i32, String> {
    let status = if !again && runs_already()? {
        0
    } else {
        ask_the_unit()?
    };
    if status == 0 {
        name_the_booted();
    }
    Ok(status)
}

/// Whether there is nothing to start, also once a switch is over that may bring
/// another kernel.
fn runs_already() -> Result<bool, String> {
    let _alone = alone()?;
    Ok(says_that_it_runs())
}

/// Has the unit do it and prints what that says, and gives its exit status.
fn ask_the_unit() -> Result<i32, String> {
    let mut told = Told::from_here();
    let mut child = Command::new("systemctl")
        .args(["start", SERVICE])
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot run systemctl: {error}"))?;
    let status = loop {
        let done = child.try_wait().map_err(|error| error.to_string())?;
        told.print();
        if let Some(status) = done {
            break status;
        }
        thread::sleep(TURN);
    };
    // Some managers answer before the unit has cleaned up after itself.
    while !status.success() && unit_state()? == "deactivating" {
        told.print();
        thread::sleep(TURN);
    }
    told.print();
    if !told.is_heard {
        let mut why = String::new();
        let _ = child
            .stderr
            .take()
            .map(|mut it| it.read_to_string(&mut why));
        eprint!("{why}");
    }
    Ok(status.code().unwrap_or(1))
}

/// The same, also with a kernel that runs already.
fn start_again() -> Result<i32, String> {
    let ask = || {
        fs::create_dir_all(DIRECTORY)?;
        File::create(AGAIN)
    };
    ask().map_err(|error| format!("cannot write {AGAIN}: {error}"))?;
    let status = start(true);
    // The unit may have been at work already.
    let _ = fs::remove_file(AGAIN);
    status
}

/// Starts the kernel of a switch that has just ended, with another try `later`
/// if something stands in the way, such as a session or a build that is over
/// then. Gives an exit status.
fn switched(later: Duration) -> i32 {
    thread::sleep(SEEN);
    let status = start_once_confirmed();
    if status == 0 {
        return 0;
    }
    let seconds = later.as_secs();
    println!("The running kernel stays. One more try follows in {seconds} s.");
    thread::sleep(later);
    start_once_confirmed()
}

/// The switch may come right after another one. If nobody confirms the kernel of
/// that, the machine ends this wait.
fn start_once_confirmed() -> i32 {
    while trial().is_some() {
        thread::sleep(TURN);
    }
    start(false).unwrap_or_else(|problem| {
        eprintln!("{problem}");
        1
    })
}

/// The seconds that are left to confirm the running kernel, if nobody has.
fn trial() -> Option<String> {
    let left = fs::read_to_string(TRIAL).ok()?;
    let left = left.trim();
    (!matches!(left, "" | "0")).then(|| left.to_owned())
}

fn unit_state() -> Result<String, String> {
    let output = Command::new("systemctl")
        .args(["show", "--property=ActiveState", "--value", SERVICE])
        .output()
        .map_err(|error| format!("cannot run systemctl: {error}"))?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Reads [`TOLD`], of which each run of the unit makes a new one.
struct Told {
    /// The number of the file that was read last, and how much of it.
    inode: u64,
    read: u64,
    is_heard: bool,
}

impl Told {
    fn from_here() -> Self {
        let last = fs::metadata(TOLD).ok();
        Self {
            inode: last.as_ref().map_or(0, MetadataExt::ino),
            read: last.map_or(0, |last| last.len()),
            is_heard: false,
        }
    }

    fn print(&mut self) {
        let Ok(mut file) = File::open(TOLD) else {
            return;
        };
        let Ok(now) = file.metadata() else {
            return;
        };
        if now.ino() != self.inode || now.len() < self.read {
            (self.inode, self.read) = (now.ino(), 0);
        }
        let mut text = Vec::new();
        let _ = file.seek(SeekFrom::Start(self.read));
        let _ = file.read_to_end(&mut text);
        self.read += text.len() as u64;
        self.is_heard |= !text.is_empty();
        // Whoever reads this may be gone.
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(&text).and_then(|()| out.flush());
    }
}

fn change() -> Result<(), String> {
    let group = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    if unit_of(&group).as_deref() != Some(SERVICE) {
        return Err("only its unit can do that: epitaph-next-kernel start".into());
    }
    let made = fs::create_dir_all(DIRECTORY);
    made.map_err(|error| format!("cannot make {DIRECTORY}: {error}"))?;
    let _ = fs::remove_file(TOLD);
    let mut new = OpenOptions::new();
    // The kernel shows root alone what is in the way.
    new.create_new(true).append(true).mode(0o600);
    if let Ok(file) = new.open(TOLD) {
        let _ = HEARD.set(file);
    }
    let _alone = alone()?;
    if fs::remove_file(AGAIN).is_err() && says_that_it_runs() {
        return Ok(());
    }
    let mut stopped = Stopped::new()?;
    let changed = stopped.change();
    match &changed {
        Ok(pause) => {
            // What starts next may depend on the kernel.
            reload();
            name_the_booted();
            say(&format!("The machine runs {}.", kernel()));
            say(&format!(
                "Programs stood still for {:.2} s.",
                pause.as_secs_f64()
            ));
        }
        Err(_) => kexec::unload(),
    }
    let back = bring_back(&stopped.units);
    let _ = fs::remove_file(STOPPED);
    changed.and(back)
}

/// Waits for the end of a switch to another system or of another change, and
/// keeps the next one from starting for as long as the result is there.
fn alone() -> Result<Vec<File>, String> {
    let since = Instant::now();
    let mut held = Vec::new();
    let mut has_waited = false;
    for path in LOCKS {
        // Whoever can open it can hold everybody up.
        let mut lock = OpenOptions::new();
        let lock = lock.create(true).append(true).mode(0o600).open(path);
        let lock = match lock {
            // No system of NixOS was switched to since the boot.
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            lock => lock.map_err(|error| format!("cannot open {path}: {error}"))?,
        };
        while let Err(why) = lock.try_lock() {
            if let TryLockError::Error(error) = why {
                return Err(format!("cannot lock {path}: {error}"));
            }
            if since.elapsed() > SWITCH {
                return Err("a switch to another system or another change does not end".into());
            }
            if !has_waited {
                say("Waiting for the end of a switch to another system or of another change.");
                has_waited = true;
            }
            thread::sleep(TURN);
        }
        held.push(lock);
    }
    if has_waited {
        thread::sleep(SEEN);
    }
    Ok(held)
}

/// Ends what a change that was killed has left, which may be under either of
/// the two kernels.
fn restore() -> Result<(), String> {
    let text = match fs::read_to_string(STOPPED) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        text => text.map_err(|error| format!("cannot read {STOPPED}: {error}"))?,
    };
    if let Ok(file) = OpenOptions::new().append(true).open(TOLD) {
        let _ = HEARD.set(file);
    }
    say("The change was cut short.");
    // `systemctl reboot` would start it, with the last programs in it.
    if kexec::is_loaded() {
        kexec::unload();
    }
    reload();
    name_the_booted();
    say(&format!("The machine runs {}.", kernel()));
    let back = bring_back(&text.lines().map(str::to_owned).collect());
    let _ = fs::remove_file(STOPPED);
    back
}

/// Has the manager read again what it knows of the kernel, such as until when
/// somebody has to confirm this one.
fn reload() {
    let done = Command::new("systemctl").arg("daemon-reload").status();
    if !done.is_ok_and(|status| status.success()) {
        say("The service manager did not read its files again for this kernel.");
    }
}

/// Has [`BOOTED`] name the system of the kernel that runs, if that has one. It
/// need not be confirmed: a machine where nobody does that starts anew, and gets
/// the link of that start.
fn name_the_booted() {
    let line = fs::read_to_string(LINE).unwrap_or_default();
    let (Some(runs), Ok(booted)) = (system(&line), fs::read_link(BOOTED)) else {
        return;
    };
    if booted == Path::new(runs) {
        return;
    }
    let named = || {
        // The manager stays, whose system nothing else may name any more.
        if fs::read_link(PROGRAMS).is_ok() {
            replace_link(PROGRAMS, ROOT)?;
        }
        replace_link(runs, BOOTED)
    };
    if let Err(error) = named() {
        say(&format!("{BOOTED} still names the last system: {error}"));
    }
}

/// Makes `link` a link to `to`, whatever it was.
fn replace_link(to: &str, link: &str) -> io::Result<()> {
    let new = format!("{link}.new");
    match fs::remove_file(&new) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    symlink(to, &new)?;
    fs::rename(new, link)
}

struct Stopped {
    units: BTreeSet<String>,
}

impl Stopped {
    fn new() -> Result<Self, String> {
        let new = Self {
            units: BTreeSet::new(),
        };
        new.note().map(|()| new)
    }

    /// Writes down what is to start again.
    fn note(&self) -> Result<(), String> {
        let write = || {
            let new = format!("{STOPPED}.new");
            let mut file = File::create(&new)?;
            for unit in &self.units {
                writeln!(file, "{unit}")?;
            }
            fs::rename(new, STOPPED)
        };
        write().map_err(|error| format!("cannot write {STOPPED}: {error}"))
    }

    /// Gives for how long programs stood still. Whatever this does, all that it
    /// stopped is in its list before.
    fn change(&mut self) -> Result<Duration, String> {
        let mut moments = Moments::default();
        let mut found = Found::now(&mut moments)?;
        if let Some(next) = found.next.take() {
            let loaded = with_reasons(|| next.load(Programs::GoOn));
            match loaded {
                Ok(()) => say(&format!(
                    "Loaded the kernel of the boot entry {}.",
                    next.entry()
                )),
                // Its files may be known to be gone.
                Err(refusal) if found.problems.contains(&refusal.problem) => {}
                Err(refusal) => found.problems.push(refusal.to_string()),
            }
        }
        let mut problem = String::new();
        let mut tries = 0;
        while tries < TRIES {
            found = once_over(found, &mut moments)?;
            if found.blocked.is_empty() {
                let from = Instant::now();
                let (started, pause) = pause_during(|| with_reasons(start_loaded));
                let Err(refusal) = started else {
                    return Ok(pause);
                };
                problem = refusal.to_string();
                match brief_at_rest(&refusal.reasons, group) {
                    // It came after the last look, and is most likely over soon.
                    Some(brief) => {
                        thread::sleep(TURN);
                        moments.wait(&brief, from.elapsed());
                        is_quiet(&moments)?;
                    }
                    None => tries += 1,
                }
            } else {
                let stop = found.plan.stop.iter().cloned();
                let (swaps, others): (Vec<_>, Vec<_>) = stop.partition(|unit| is_swap(unit));
                // While all else runs, as this may take long and fail.
                self.stop(&found, &swaps).map_err(|problem| {
                    let why = "these swap areas are not off, and the journal of the units says \
                               why, such as that there is no memory for what is in one";
                    format!("{}\n{problem}", told(why, &swaps))
                })?;
                self.stop(&found, &others)?;
                problem = told("these started again", &found.plan.stop);
                tries += 1;
            }
            found = Found::now(&mut moments)?;
        }
        Err(problem)
    }

    /// Stops these of the units that `found` plans to stop, and what goes along
    /// with them.
    fn stop(&mut self, found: &Found, units: &[String]) -> Result<(), String> {
        for unit in units {
            say(&format!("Stopping {unit}:"));
            let lines = &found.blocked.units[unit];
            lines.iter().for_each(|line| say(&format!("  {line}")));
        }
        // What all of them can, a part of them can as well.
        let plan = found.units.plan(units, SERVICE).unwrap_or_default();
        self.units.extend(plan.start);
        self.note()?;
        systemctl(&["stop"], units)
    }
}

fn start_loaded() -> Result<(), String> {
    kexec::start().map_err(|error| format!("the next kernel does not start: {error}"))
}

/// What is `found` once all of it is over that ends by itself: the work of
/// units, connections that all programs closed, and what programs have only for
/// a moment.
fn once_over(mut found: Found, moments: &mut Moments) -> Result<Found, String> {
    let since = Instant::now();
    let (mut told_of_work, mut told_of_closed) = (false, false);
    loop {
        if !found.problems.is_empty() || since.elapsed() > WORK {
            found.verdict()?;
        }
        let closed = &found.blocked.passing;
        if found.at_work.is_empty() && closed.is_empty() {
            if found.blocked.brief.is_empty() {
                return Ok(found);
            }
            is_quiet(moments)?;
            found = found.after_a_moment(moments)?;
            continue;
        }
        if since.elapsed() > CLOSED {
            return Err(told("these connections do not end", closed));
        }
        for (lines, what, is_told) in [
            (&found.at_work, "the work of units", &mut told_of_work),
            (
                closed,
                "connections that all programs closed",
                &mut told_of_closed,
            ),
        ] {
            if !lines.is_empty() && !*is_told {
                say(&told(&format!("Waiting for {what}"), lines));
                *is_told = true;
            }
        }
        thread::sleep(LOOK);
        found = Found::now(moments)?;
    }
}

/// What went wrong with a call.
struct Refusal {
    problem: String,
    /// Why, as the kernel says in its log.
    reasons: Vec<String>,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.reasons.as_slice() {
            [] => f.write_str(&self.problem),
            reasons => f.write_str(&told(&self.problem, &shortened(reasons))),
        }
    }
}

/// Adds to what goes wrong with `what` why the kernel says so in its log.
fn with_reasons(what: impl FnOnce() -> Result<(), String>) -> Result<(), Refusal> {
    let mut log = OpenOptions::new();
    let log = log.read(true).custom_flags(libc::O_NONBLOCK);
    let mut log = log.open("/dev/kmsg").ok();
    if let Some(log) = &mut log {
        let _ = log.seek(SeekFrom::End(0));
    }
    let Err(problem) = what() else {
        return Ok(());
    };
    let said = log.map(messages).unwrap_or_default();
    let reasons = reasons(&said);
    Err(Refusal { problem, reasons })
}

/// What is left to read of the kernel's log.
fn messages(mut log: File) -> String {
    let mut said = String::new();
    let mut message = [0; 8192];
    loop {
        match log.read(&mut message) {
            Ok(length) if length > 0 => said += &String::from_utf8_lossy(&message[..length]),
            // Some have made room for newer ones.
            Err(error) if error.raw_os_error() == Some(libc::EPIPE) => {}
            _ => return said,
        }
    }
}

/// For how long a program that only ever sleeps for a moment stands still while
/// `what` runs.
fn pause_during<T>(what: impl FnOnce() -> T) -> (T, Duration) {
    let is_over = AtomicBool::new(false);
    // The pause may come before the watcher runs for the first time, or right
    // before it sees that all is over.
    let begin = Instant::now();
    thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let (mut last, mut longest) = (begin, Duration::ZERO);
            loop {
                let is_last = is_over.load(Ordering::Relaxed);
                let now = Instant::now();
                longest = longest.max(now - last);
                last = now;
                if is_last {
                    return longest;
                }
                thread::sleep(Duration::from_millis(1));
            }
        });
        let done = what();
        is_over.store(true, Ordering::Relaxed);
        (done, watcher.join().unwrap_or_default())
    })
}

/// Starts those of `stopped` that are not there, and says for how long each was
/// away.
fn bring_back(stopped: &BTreeSet<String>) -> Result<(), String> {
    if stopped.is_empty() {
        return Ok(());
    }
    // Without an answer, all of them.
    let missing = || match units() {
        Ok(units) => units.missing(stopped),
        Err(_) => stopped.iter().cloned().collect(),
    };
    let (first, then) = in_turn(missing());
    // What fails is missing after that.
    let _ = systemctl(&["start"], &first);
    let _ = systemctl(&["start", "--job-mode=ignore-requirements"], &then);
    if let Ok(units) = units() {
        for unit in stopped {
            if let Some(away) = units.away(unit) {
                say(&format!("{unit} was away for {:.1} s.", away.as_secs_f64()));
            }
        }
    }
    match missing().as_slice() {
        [] => Ok(()),
        missing => Err(told("these did not start again", missing)),
    }
}

fn survey() -> Result<Survey, String> {
    let text = fs::read_to_string(SURVEY).map_err(|error| match error.kind() {
        ErrorKind::PermissionDenied => "only root sees what stands in the way".into(),
        ErrorKind::NotFound => "this kernel does not hand over programs".to_string(),
        _ => format!("cannot read {SURVEY}: {error}"),
    })?;
    Ok(Survey::parse(&text))
}

fn units() -> Result<Units, String> {
    let output = Command::new("systemctl")
        .args(["show", "--property", &PROPERTIES.join(","), "*"])
        .output()
        .map_err(|error| format!("cannot run systemctl: {error}"))?;
    if !output.status.success() {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(format!("systemctl does not show the units: {}", why.trim()));
    }
    Ok(Units::parse(&String::from_utf8_lossy(&output.stdout)))
}

/// Has the manager do that for `units`, and waits for it.
fn systemctl(what: &[&str], units: &[String]) -> Result<(), String> {
    if units.is_empty() {
        return Ok(());
    }
    let mut command = Command::new("systemctl");
    // A name may begin with a dash.
    let status = command.args(what).arg("--").args(units).status();
    match status {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("systemctl {}: {status}", what[0])),
        Err(error) => Err(format!("cannot run systemctl: {error}")),
    }
}

fn told(what: &str, lines: &[String]) -> String {
    format!("{what}:\n  {}", lines.join("\n  "))
}

/// The name of the running kernel.
fn kernel() -> String {
    let mut names = MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: the kernel fills in all of them, each with a zero at its end.
    let names = unsafe {
        libc::uname(names.as_mut_ptr());
        names.assume_init()
    };
    let text = |name: &[libc::c_char]| {
        // SAFETY: as above.
        let name = unsafe { CStr::from_ptr(name.as_ptr()) };
        name.to_string_lossy().into_owned()
    };
    format!("{} {}", text(&names.release), text(&names.version))
}
