//! Has watches of `inotify` go on that are on files of an NFS server, under
//! one kernel after another. The service manager has a path unit on one, and
//! `inotifywait` listens to one with a name and to one without. This program
//! has an instance of its own, whose files nobody else keeps. The server is
//! Linux on a machine beside, and says nothing while one of the kernels
//! starts. A kernel that knows no such watches is not started.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::thread::{park, sleep, spawn};
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::kernel_log::KernelLog;
use cases::nfs_beside::{serve, try_mount_of, Beside, AT, SERVER};
use cases::raw::{EBUSY, ECANCELED};
use cases::watches::{
    shown, Inotify, IN_ALL_EVENTS, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_MODIFY, IN_MOVED_FROM,
    IN_MOVED_TO, IN_ONESHOT,
};
use disk::kexec::{self, KEEP_PROGRAMS};
use disk::manager::{self, is_over, look, run, seen, systemctl, until, NEXT, SURVEY};
use disk::next::{self, archive_of, command_line, is_emulated, say, Next, PROGRAM};
use disk::stay::{make, mount, unmount, NODEV, NOSUID};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// The kernel that `epitaph-next-kernel` starts.
const BY_TOOL: u32 = 1;
/// The kernel that gives up as many starts once it has written all down.
const REFUSING: u32 = 3;
const REFUSED: u32 = 3;
/// The kernel that starts while the server says nothing, for so many seconds.
const ALONE: u32 = 4;
const SILENCE: u64 = 8;
/// The kernel that gets no more memory to go on with than was counted.
const TIGHT: u32 = 5;

/// Has a line for each run of the service that the path unit starts.
const RUNS: &str = "/run/runs";
/// What `inotifywait` heard, and what it says once it listens.
const HEARD: &str = "/run/heard";
const LISTENS: &str = "/run/listens";
/// The units of this test, with what each has beside its name.
const OWN: [(&str, &str); 3] = [
    (
        "watched.path",
        "[Path]\nPathChanged=/tmp/nfs/watched\nUnit=heard.service\n",
    ),
    (
        "heard.service",
        "[Unit]\nStartLimitIntervalSec=0\n\
         [Service]\nType=oneshot\nExecStart=sh -c 'echo run >> /run/runs'\n",
    ),
    (
        "listens.service",
        "[Service]\nExecStart=sh -c 'exec /nix/profile/disk/inotifywait -m -o /run/heard \
         --format \"%%w %%e\" -e modify -e close_write \
         /tmp/nfs/listened /tmp/nfs/held /tmp/nfs/closed 2> /run/listens'\n",
    ),
];
const SYSTEMCTL: &str = "#!/bin/sh\nexec /real/systemctl \"$@\"\n";
const UNITS: [&str; 2] = ["watched.path", "listens.service"];

/// What a kernel's note has of leases and of watches: the number of each
/// section, and the first and the last version that the kernel reads.
const READS: [(u32, [u16; 2]); 2] = [(43, [1, 1]), (44, [1, 2])];
const EOPNOTSUPP: i32 = 95;
/// Where the survey tells of an overlay on one with files of the server.
const DEEP: &str = "an overlay on one with a layer whose files another machine has";
/// How long the attributes of a file hold.
const ACTIMEO: Duration = Duration::from_secs(1);

fn main() -> ! {
    match std::env::args().nth(1).as_deref() {
        Some("test") => test(),
        Some(word) if word != "serves" => fail(format!("no such word: {word}")),
        _ => {}
    }
    if command_line().split_whitespace().any(|it| it == "serves") {
        mount("proc", "/proc", "proc", NOSUID | NODEV, "");
        mount("tmpfs", "/tmp", "tmpfs", NOSUID | NODEV, "");
        mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
        serve();
        fail("the server is over");
    }
    manager::become_it(
        "/libexec/nfs_watched",
        &OWN,
        Duration::from_secs(2),
        SYSTEMCTL,
    )
}

fn at(name: &str) -> String {
    format!("{AT}/{name}")
}

fn read(path: &str) -> String {
    // It comes with the first line.
    fs::read_to_string(path).unwrap_or_default()
}

fn append(name: &str) {
    let path = at(name);
    let mut file = must(File::options().append(true).open(&path), &path);
    must(file.write_all(b"more\n"), &path);
}

fn test() -> ! {
    manager::to_console();
    let mut beside = Beside::find();
    make(AT);
    let options = format!("vers=4.2,actimeo={}", ACTIMEO.as_secs());
    must(try_mount_of((SERVER, "/"), AT, &options, 0), AT);
    beside.order(
        "mkdir many; for it in watched listened held closed quiet; do echo begun > $it; done",
    );
    let mut units = Units::start();
    let own = Own::new();
    own.hears_of_no_other(&mut beside);
    units.hear();
    let left = own.leaves(0);
    own.has_unread(&left);
    own.hears(left, &mut beside);

    has_layer();
    let next = Next::on_disk();
    next.install(BY_TOOL);
    is_not_for_an_older_one();
    units.hear();
    let left = own.leaves(0);
    own.has_unread(&left);
    own.hears(left, &mut beside);
    say("a kernel that knows no such watches was not started");

    for number in 1..=KERNELS {
        match number {
            BY_TOOL => next.install(number),
            REFUSING => next.load_with(number, &format!("epitaph.handover=refuses:{REFUSED}")),
            TIGHT => next.load_with(number, "epitaph.handover=tight"),
            _ => next.load(number),
        }
        let left = own.leaves(number);
        until("one name goes", || hidden(&mut beside).lines().count() == 2);
        let names = hidden(&mut beside);
        let of_manager = units.of_manager();
        let survey = must(fs::read_to_string(SURVEY), SURVEY);
        expect(survey, String::new(), "what is in the way");
        if number == REFUSING + 1 {
            (0..REFUSED).for_each(|_| start(Err(ECANCELED)));
        }
        let silence = (number == ALONE).then(|| {
            // Nobody waits for the end of an opening.
            until("what is closed is so at the server", || {
                beside.order("opened").lines().count() == 2
            });
            Silence::begin(&mut beside)
        });
        match number {
            BY_TOOL => starts_by_tool(),
            _ => start(Ok(0)),
        }
        next::look_at_count(number);
        expect(units.found(), Some(of_manager), "what the manager watches");
        own.has_unread(&left);
        if let Some(silence) = silence {
            silence.end();
        }
        expect(hidden(&mut beside), names, "the names at the server");
        own.hears(left, &mut beside);
        units.hear();
        say(&format!("watches went on under kernel {number}"));
    }

    own.hears_of_no_other(&mut beside);
    units.end(&mut beside);
    must(unmount(AT, 0), AT);
    let mut lines: Vec<String> = own.shown(&[]).lines().map(str::to_owned).collect();
    lines.sort();
    let wanted = [
        "many: IGNORED",
        "many: UNMOUNT ISDIR",
        "quiet: IGNORED",
        "quiet: UNMOUNT",
    ];
    expect(
        &lines[..],
        &wanted.map(str::to_owned)[..],
        "the last events",
    );
    until("the end of the client", || beside.order("clients") == "0");
    say(&format!(
        "watches on files of a server went on under {KERNELS} kernels"
    ));
    loop {
        park();
    }
}

/// The names that files have at the server which were deleted while they were
/// open.
fn hidden(beside: &mut Beside) -> String {
    beside.order("ls -A | grep '^[.]nfs' || true")
}

/// What this program watches, which nobody else has open.
struct Own {
    events: Inotify,
    quiet: i32,
    many: i32,
}

/// Watches that a kernel leaves to the next one, on files that are deleted: one
/// before anybody opened it, one that is still open, and one that was closed
/// after that. One more tells of the next event alone.
struct Left {
    number: u32,
    removed: i32,
    hidden: i32,
    alone: i32,
    once: i32,
    file: File,
}

impl Left {
    fn names(&self) -> [(i32, &'static str); 4] {
        [
            (self.removed, "removed"),
            (self.hidden, "hidden"),
            (self.alone, "alone"),
            (self.once, "once"),
        ]
    }
}

impl Own {
    fn new() -> Self {
        let events = Inotify::open();
        let names = IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO;
        Self {
            quiet: events.add(&at("quiet"), IN_ALL_EVENTS),
            many: events.add(&at("many"), names),
            events,
        }
    }

    fn shown(&self, others: &[(i32, &str)]) -> String {
        let own = [(self.quiet, "quiet"), (self.many, "many")];
        shown(&self.events.events(), &[&own, others].concat())
    }

    /// Has events that nobody reads.
    fn leaves(&self, number: u32) -> Left {
        append("quiet");
        let make = |name: &str, mask| {
            let path = at(&format!("{name}_{number}"));
            let file = must(File::create(&path), &path);
            (self.events.add(&path, mask), file, path)
        };
        let remove = |path: String| must(fs::remove_file(&path), &path);
        let (once, ..) = make("once", IN_MODIFY | IN_ONESHOT);
        let (removed, file, path) = make("removed", IN_ALL_EVENTS & !IN_CLOSE_WRITE);
        drop(file);
        remove(path);
        let (hidden, file, path) = make("hidden", IN_ALL_EVENTS);
        remove(path);
        let (alone, closed, path) = make("alone", IN_ALL_EVENTS);
        remove(path);
        drop(closed);
        Left {
            number,
            removed,
            hidden,
            alone,
            once,
            file,
        }
    }

    fn has_unread(&self, left: &Left) {
        let wanted = "quiet: OPEN\nquiet: MODIFY\nquiet: CLOSE_WRITE\n\
                      removed: ATTRIB\nremoved: DELETE_SELF\nremoved: IGNORED\n\
                      alone: CLOSE_WRITE";
        let shown = self.shown(&left.names());
        expect(shown, wanted.to_owned(), "what nobody had read");
    }

    /// Hears of all that happens, by the watches that it had.
    fn hears(&self, left: Left, beside: &mut Beside) {
        let (number, names) = (left.number, left.names());
        let again = self.events.add(&at("quiet"), IN_ALL_EVENTS);
        expect(again, self.quiet, "the watch that a file has");
        append("quiet");
        let made = at(&format!("many/{number}"));
        must(File::create(&made), &made);
        must(fs::remove_file(&made), &made);
        (0..2).for_each(|_| append(&format!("once_{number}")));
        let wanted = format!(
            "quiet: OPEN\nquiet: MODIFY\nquiet: CLOSE_WRITE\n\
             many: CREATE {number}\nmany: DELETE {number}\nonce: MODIFY\nonce: IGNORED"
        );
        expect(self.shown(&names), wanted, "what happens now");

        // The client has the other name go with the last opening. That is no
        // event, and only who has the watch can end it.
        drop(left.file);
        until("one name goes", || hidden(beside).lines().count() == 1);
        for watch in [left.hidden, left.alone] {
            expect(self.events.remove(watch), Ok(()), "removing a watch");
        }
        let wanted = "hidden: CLOSE_WRITE\nhidden: IGNORED\nalone: IGNORED";
        expect(self.shown(&names), wanted.to_owned(), "the end of a file");
    }

    /// No client hears of what others do.
    fn hears_of_no_other(&self, beside: &mut Beside) {
        beside.order("echo other >> quiet; echo other > many/other");
        sleep(ACTIMEO + Duration::from_millis(200));
        let text = read(&at("quiet"));
        expect(text.ends_with("other\n"), true, "whether it is there");
        must(fs::metadata(at("many/other")), "what another one made");
        let own = self.shown(&[]);
        beside.order("rm many/other");
        let wanted = "quiet: OPEN\nquiet: ACCESS\nquiet: CLOSE_NOWRITE";
        expect(own, wanted.to_owned(), "what is heard of others");
    }
}

/// The units that watch files, and what they have to hear.
struct Units {
    seen: [String; 2],
    /// How an instance names the file of the path unit.
    watched: String,
    /// The file that shows what `inotifywait` watches, and what it says.
    watches: (String, String),
    runs: usize,
    heard: String,
    held: File,
}

impl Units {
    fn start() -> Self {
        systemctl(&[&["start"][..], &UNITS].concat());
        until("inotifywait listens", || {
            read(LISTENS).contains("established")
        });
        let [held, closed] = ["held", "closed"].map(|name| {
            let path = at(name);
            let file = must(File::options().append(true).open(&path), &path);
            must(fs::remove_file(&path), &path);
            file
        });
        // Nothing but the watch has it from here on.
        drop(closed);
        let watched = must(fs::metadata(at("watched")), "watched");
        let pid = systemctl(&["show", "--property", "MainPID", "--value", UNITS[1]]);
        let watches = format!("/proc/{}/fdinfo/3", pid.trim());
        let has = must(fs::read_to_string(&watches), &watches);
        expect(has.matches("inotify wd:").count(), 3, &has);
        Self {
            seen: UNITS.map(seen),
            watched: format!(" ino:{:x} sdev:{:x} ", watched.ino(), watched.dev()),
            watches: (watches, has),
            runs: 0,
            heard: format!("{AT}/closed CLOSE_WRITE,CLOSE\n"),
            held,
        }
    }

    fn change(&mut self) {
        append("watched");
        self.runs += 1;
        append("listened");
        must(self.held.write_all(b"more\n"), "a file without a name");
        for (name, what) in [
            ("listened", "MODIFY"),
            ("listened", "CLOSE_WRITE,CLOSE"),
            ("held", "MODIFY"),
        ] {
            self.heard += &format!("{AT}/{name} {what}\n");
        }
    }

    fn have_heard(&self) {
        until("the service runs", || {
            read(RUNS).lines().count() >= self.runs
        });
        until("inotifywait hears", || {
            read(HEARD).len() >= self.heard.len()
        });
        expect(read(RUNS).lines().count(), self.runs, "the runs");
        expect(read(HEARD), self.heard.clone(), "what inotifywait heard");
        expect(UNITS.map(seen), self.seen.clone(), "the units");
        let (path, has) = &self.watches;
        expect(&read(path), has, "what inotifywait watches");
    }

    /// Waits for the watch of the path unit, which has none while its service
    /// runs.
    fn of_manager(&self) -> String {
        until("the path unit watches again", || self.found().is_some());
        self.have_heard();
        self.found()
            .unwrap_or_else(|| fail("the path unit does not watch"))
    }

    /// What the manager's instance says that watches the file of the path unit.
    fn found(&self) -> Option<String> {
        let files = must(fs::read_dir("/proc/1/fdinfo"), "the manager's files");
        // One may be closed meanwhile.
        let mut texts = files.flatten().map(|file| fs::read_to_string(file.path()));
        // An epoll names files by their numbers, too.
        let is_it = |line: &str| line.starts_with("inotify ") && line.contains(&self.watched);
        texts.find_map(|text| text.ok().filter(|text| text.lines().any(is_it)))
    }

    /// Hears of another change, and of none before.
    fn hear(&mut self) {
        self.have_heard();
        self.change();
        self.have_heard();
    }

    fn end(self, beside: &mut Beside) {
        drop(self.held);
        until("no name is left", || hidden(beside).is_empty());
        let heard = format!("{}{AT}/held CLOSE_WRITE,CLOSE\n", self.heard);
        until("inotifywait hears of the end", || read(HEARD) == heard);
    }
}

/// Starts the next kernel, or has it given up. A thread that made no other call
/// asks for it, as the kernel tells how much of its stack that took at most.
fn start(wanted: Result<u64, i32>) {
    let mut busy = 0;
    let result = loop {
        let asked = spawn(next::reboot).join();
        match asked.unwrap_or_else(|_| fail("a thread")) {
            // An answer may be on its way just then.
            Err(EBUSY) if busy < 20 => busy += 1,
            result => break result,
        }
        sleep(Duration::from_millis(20));
    };
    expect(result, wanted, "starting the next kernel");
    if busy != 0 {
        say(&format!("{busy} starts were refused before one"));
    }
}

fn starts_by_tool() {
    let (looked, why, can_start) = look();
    expect(can_start, true, &format!("{looked}{why}"));
    let done = run(NEXT, &["start"]);
    let told = String::from_utf8_lossy(&done.stdout).into_owned();
    let result = (done.status.code(), told.contains("Stopping"));
    expect(result, (Some(0), false), &told);
}

/// A server that says nothing for a while, which no watch needs.
struct Silence(Instant);

impl Silence {
    fn begin(beside: &mut Beside) -> Self {
        let from = Instant::now();
        beside.order(&format!("silent {SILENCE}"));
        sleep(Duration::from_millis(600));
        Self(from)
    }

    /// Waits until it is over.
    fn end(self) {
        let took = self.0.elapsed();
        say(&format!("the events are there {took:?} into the silence"));
        let silence = Duration::from_secs(SILENCE);
        if !is_emulated() && took > silence {
            fail("a start waits for the server");
        }
        sleep((silence + ACTIMEO).saturating_sub(took));
    }
}

/// The next kernel can have an overlay on files of the server, but none on that.
fn has_layer() {
    for name in ["upper", "work", "over", "deep", "bottom"] {
        make(&format!("/tmp/{name}"));
    }
    let layers = format!("lowerdir={AT}/many,upperdir=/tmp/upper,workdir=/tmp/work");
    mount("overlay", "/tmp/over", "overlay", 0, &layers);
    let survey = || must(fs::read_to_string(SURVEY), SURVEY);
    expect(survey(), String::new(), "what is in the way");
    let layers = "lowerdir=/tmp/over:/tmp/bottom";
    mount("overlay", "/tmp/deep", "overlay", 0, layers);
    let told = survey();
    expect(told.contains(DEEP), true, &told);
    for directory in ["/tmp/deep", "/tmp/over"] {
        must(unmount(directory, 0), directory);
    }
    expect(survey(), String::new(), "what is in the way");
}

/// A kernel that reads only the first version of watches is not even loaded,
/// and no unit stops for it.
fn is_not_for_an_older_one() {
    const OLDER: &str = "/tmp/older-kernel";
    let note: Vec<u8> = READS
        .iter()
        .flat_map(|(kind, versions)| {
            let versions = versions.map(u16::to_le_bytes).concat();
            [&kind.to_le_bytes()[..], &versions].concat()
        })
        .collect();
    for (from, to) in [(PROGRAM, PROGRAM), ("/etc/kexec-kernel", OLDER)] {
        let mut kernel = must(fs::read(from), from);
        let places = kernel.windows(note.len()).enumerate();
        let places: Vec<usize> = places
            .filter(|(_, bytes)| *bytes == note)
            .map(|(at, _)| at)
            .collect();
        let [place] = places[..] else {
            fail(format!("the note is at {places:?}"));
        };
        kernel[place + note.len() - 2] = 1;
        must(fs::write(to, kernel), to);
    }

    let initramfs = "/tmp/initramfs";
    must(fs::write(initramfs, archive_of(&[])), initramfs);
    let open = |path: &str| must(File::open(path), path);
    let files = (open(OLDER), open(initramfs));
    let loaded = kexec::load(&files.0, &files.1, &command_line(), KEEP_PROGRAMS);
    let error = loaded.err().and_then(|why| why.raw_os_error());
    expect(error, Some(EOPNOTSUPP), "loading an older kernel");
    let mut log = KernelLog::whole();
    let is_named =
        log.any(|line| line.contains("cannot keep programs") && line.contains("watches"));
    expect(is_named, true, "whether the log says why");
    is_over();

    let done = run(NEXT, &["start"]);
    let told = [done.stdout, done.stderr].concat();
    let told = String::from_utf8_lossy(&told).into_owned();
    let result = (done.status.success(), told.contains("Stopping"));
    expect(result, (false, false), &told);
    let why = "It does not take the programs of the running one.";
    expect(told.contains(why), true, &told);
    is_over();
}
