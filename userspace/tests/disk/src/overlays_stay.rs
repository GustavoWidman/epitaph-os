//! Has programs go on with files of overlays under one kernel after another:
//! with layers on one filesystem or on several, files that were copied while
//! somebody had them open, that lost their name or that only got other
//! attributes, directories that are half read, programs that run from a layer
//! below, an overlay on another one, and layers that are mounted nowhere else.
//! Each looks itself whether all is as it was, and changes some of it. The first
//! process looks whether the kernel says the same of all of them, tries to start
//! the next kernel while a file is being copied, and starts it.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, symlink, FileExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{self, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::thread;

use cases::fail;
use cases::identity::{expect, must};
use cases::idmapped_mounts::{mount_with, owners};
use cases::kernel_log::KernelLog;
use cases::memory::{Region, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_READ};
use cases::namespaces::{map_to_root, unshare, CLONE_NEWNS, CLONE_NEWUSER, MS_PRIVATE, MS_REC};
use cases::overlays::{self, attribute, set_attribute};
use cases::pty;
use cases::raw::{at, call, text, Sys, CWD, EXDEV};
use cases::sys::{self, Pid};
use disk::next::{self, say, Next};
use disk::stay::{
    self, compare, entries, make, mount, names, unmount, Child, DETACH, NODEV, NOEXEC, NOSUID,
    RDONLY, REMOUNT,
};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// Has this program do nothing but wait.
const WAIT: &str = "wait";
/// What the root is on.
const DEVICE: &str = "/dev/vda1";
/// Where layers are on the disk, and where they are in memory.
const DISK: &str = "/disk/overlays";
const MEMORY: &str = "/run/overlays";
/// Where the overlays are mounted.
const MERGED: &str = "/run/merged";

const FIFREEZE: u64 = 0xc004_5877;
const FITHAW: u64 = 0xc004_5878;
const EBUSY: i32 = 16;

fn main() -> ! {
    if std::env::args().nth(1).as_deref() == Some(WAIT) {
        loop {
            thread::park();
        }
    }
    let next = Next::on_disk();
    stay::begin();
    mount_all();
    let children = children();
    for number in 1..=KERNELS {
        next.load(number);
        if number == 3 {
            refused_while_copying(number);
        }
        let before = describe(&children);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        compare(&before, &describe(&children));
        children.iter().for_each(Child::look);
        say(&format!("the overlays are there under kernel {number}"));
    }
    children.into_iter().for_each(Child::end);
    // Those that they had.
    while call(Sys::wait4, [u64::MAX, 0, 0, 0]).is_ok() {}
    for name in names(MERGED) {
        // One that is in a namespace of its own is not mounted here.
        let _ = unmount(&format!("{MERGED}/{}", name.to_string_lossy()), 0);
    }
    must(fs::remove_dir_all(DISK), DISK);
    // An overlay that still had a layer there would keep the disk from that.
    must(unmount("/disk", 0), "unmounting the disk");
    must(unmount("/run", DETACH), "unmounting /run");
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!("overlays went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}

fn mount_all() {
    let bare = NOSUID | NODEV | NOEXEC;
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    for directory in ["/run", "/disk"] {
        make(directory);
    }
    mount("run", "/run", "tmpfs", NOSUID | NODEV, "");
    mount(DEVICE, "/disk", "ext4", 0, "");
    [DISK, MEMORY, MERGED].into_iter().for_each(make);
}

fn children() -> Vec<Child> {
    let all = ",index=on,redirect_dir=on,metacopy=on";
    vec![
        // These get mounts of their own, among which would be the overlays that
        // others have by then, and nobody could mount those again.
        Child::new("with an overlay on another", stacked),
        Child::new("that never stops to copy", copying),
        Child::new("with many overlays", many),
        Child::new("that is root among its overlays", of_a_user),
        Child::new("with an overlay on a disk", || {
            changes("same", DISK, DISK, "")
        }),
        Child::new("whose files show what they are of", || {
            changes("tagged", DISK, MEMORY, &format!("{all},xino=on"))
        }),
        Child::new("whose layers have numbers of their own", || {
            changes("apart", MEMORY, DISK, &format!("{all},xino=off"))
        }),
        Child::new("whose files are copied from a disk", || {
            copied("copied-up", DISK, MEMORY)
        }),
        Child::new("whose files are copied to a disk", || {
            copied("copied-down", MEMORY, DISK)
        }),
        Child::new("with files without a name", || gone("gone", DISK, MEMORY)),
        Child::new("with files on the disk without a name", || {
            gone("gone-on-disk", DISK, DISK)
        }),
        Child::new("with a layer that has other owners", with_owners),
        Child::new("that lists a directory", listing),
        Child::new("that runs a program", runs),
        Child::new("with an overlay that no crash may hit", volatile),
    ]
}

/// The layers of an overlay, of which `low1` is above `low2`, and its place.
struct Layers {
    below: String,
    above: String,
    merged: String,
}

impl Layers {
    /// New ones, below in the directory `below` and with those for changes in
    /// `above`.
    fn new(name: &str, below: &str, above: &str) -> Self {
        let own = Self {
            below: format!("{below}/{name}"),
            above: format!("{above}/{name}"),
            merged: format!("{MERGED}/{name}"),
        };
        for layer in ["low1", "low2"] {
            make(&own.low(layer));
        }
        for layer in ["upper", "work"] {
            make(&format!("{}/{layer}", own.above));
        }
        make(&own.merged);
        own
    }

    fn low(&self, name: &str) -> String {
        format!("{}/{name}", self.below)
    }

    fn at(&self, name: &str) -> String {
        format!("{}/{name}", self.merged)
    }

    /// Has a file below, in the directories that it takes.
    fn put(&self, name: &str, bytes: impl AsRef<[u8]>) {
        let path = self.low(name);
        if let Some((directory, _)) = path.rsplit_once('/') {
            make(directory);
        }
        must(fs::write(&path, bytes), &path);
    }

    fn options(&self, more: &str) -> String {
        let (low, above) = (&self.below, &self.above);
        format!("lowerdir={low}/low1:{low}/low2,upperdir={above}/upper,workdir={above}/work{more}")
    }

    fn mount(&self, more: &str) {
        let done = overlays::mount(&self.merged, &self.options(more));
        must(done, &format!("mounting {}", self.merged));
    }

    fn unmount(&self) {
        must(unmount(&self.merged, 0), &self.merged);
    }
}

fn open(path: &str, options: &mut OpenOptions) -> File {
    must(options.open(path), path)
}

fn to_read(path: &str) -> File {
    open(path, File::options().read(true))
}

fn to_write(path: &str) -> File {
    open(path, File::options().read(true).write(true))
}

fn append(path: &str, text: &str) {
    let mut file = open(path, File::options().append(true));
    must(file.write_all(text.as_bytes()), path);
}

fn read(path: &str) -> String {
    must(fs::read_to_string(path), path)
}

/// Of which files a [`tree`] has the numbers that tell them from others.
#[derive(Clone, Copy, PartialEq)]
enum Numbers {
    All,
    /// With `xino=off`, a directory of layers on several filesystems has its
    /// number only for as long as somebody uses it.
    Files,
    None,
}

/// All that is below `directory`, by its path from there: what each file is, and
/// what it has.
fn tree(directory: &str, numbers: Numbers) -> Vec<(String, String)> {
    let mut all = Vec::new();
    let mut left = vec![directory.to_string()];
    while let Some(path) = left.pop() {
        let meta = must(fs::symlink_metadata(&path), &path);
        let mut text = format!("{:o} {} {}", meta.mode(), meta.uid(), meta.gid());
        if numbers == Numbers::All || numbers == Numbers::Files && !meta.is_dir() {
            let numbers = [
                meta.dev(),
                meta.ino(),
                meta.nlink(),
                meta.mtime_nsec() as u64,
            ];
            text += &format!(" {numbers:?}");
        }
        if meta.is_dir() {
            let within = names(&path).into_iter();
            left.extend(within.map(|name| format!("{path}/{}", name.to_string_lossy())));
        } else if meta.is_symlink() {
            text += &format!(" to {:?}", must(fs::read_link(&path), &path));
        } else {
            text += &format!(" has {:?}", read(&path));
        }
        all.push((path[directory.len()..].to_string(), text));
    }
    all.sort();
    all
}

/// Changes an overlay under each kernel in all ways that there are, and finds it
/// as the last one had it. At the end a new mount shows the same.
fn changes(name: &str, below: &str, above: &str, more: &str) -> impl FnMut() {
    let layers = Layers::new(name, below, above);
    let is_all = more.contains("redirect_dir=on");
    for round in 0..=KERNELS {
        layers.put(&format!("low2/dir/grows-{round}"), "from below");
        layers.put(&format!("low2/dir/goes-{round}"), "from below");
        layers.put(&format!("low1/mode-{round}"), "only its mode");
        layers.put(&format!("low1/moved-{round}/within"), "in it");
    }
    layers.put("low2/both", "from the lowest");
    layers.put("low1/both", "from the one above");
    layers.put("low1/dir/above", "above");
    layers.put("low2/hidden/below", "nobody sees this");
    layers.put("low1/hidden/above", "but this");
    let opaque = set_attribute(&layers.low("low1/hidden"), "trusted.overlay.opaque", b"y");
    must(opaque, "the mark of an opaque directory");
    layers.put("low2/gone", "nobody sees this");
    let whiteout = text(&layers.low("low1/gone"));
    let args = [CWD, at(&whiteout), 0o020000, 0];
    must(call(Sys::mknodat, args), "a whiteout");
    layers.put("low2/one", "of two names\n");
    must(
        fs::hard_link(layers.low("low2/one"), layers.low("low2/other")),
        "a link",
    );
    must(symlink("dir/above", layers.low("low2/link")), "a link");
    layers.mount(more);
    let numbers = match more.contains("xino=off") {
        true => Numbers::Files,
        false => Numbers::All,
    };
    let directory = to_read(&layers.at("dir"));
    let number = must(directory.metadata(), "a directory").ino();
    let more = more.to_string();
    let mut directory = Some(directory);
    let mut round = 0;
    let mut before = tree(&layers.merged, numbers);
    move || {
        compare(&before, &tree(&layers.merged, numbers));
        let path = layers.at("dir");
        let found = must(fs::metadata(&path), &path).ino();
        expect(found, number, "the number of a directory that is open");
        append(&layers.at(&format!("dir/grows-{round}")), " and above");
        let goes = layers.at(&format!("dir/goes-{round}"));
        must(fs::remove_file(&goes), &goes);
        let new = layers.at(&format!("new-{round}"));
        must(fs::create_dir(&new), &new);
        must(fs::write(format!("{new}/file"), "new"), &new);
        // A file that has no more than another mode gets its contents under the
        // next kernel.
        let mode = layers.at(&format!("mode-{round}"));
        must(
            fs::set_permissions(&mode, Permissions::from_mode(0o640)),
            &mode,
        );
        if round > 0 {
            append(&layers.at(&format!("mode-{}", round - 1)), " and its text");
            append(&layers.at(&format!("new-{}/file", round - 1)), " once");
        }
        let moved = layers.at(&format!("moved-{round}"));
        let done = fs::rename(&moved, format!("{moved}-away"));
        let why = done.err().and_then(|why| why.raw_os_error());
        expect(why, (!is_all).then_some(EXDEV), "a directory from below");
        // One file or two, by the option `index`.
        append(&layers.at("one"), "again\n");
        let both = ["one", "other"].map(|name| read(&layers.at(name)));
        expect(both[0].lines().count(), 2 + round as usize, "the file");
        expect(both[0] == both[1], is_all, "under its other name");
        before = tree(&layers.merged, numbers);
        round += 1;
        if round > KERNELS {
            directory.take();
            let seen = tree(&layers.merged, Numbers::None);
            layers.unmount();
            layers.mount(&more);
            compare(&seen, &tree(&layers.merged, Numbers::None));
            layers.unmount();
        }
    }
}

fn map(file: &File, flags: i32) -> Region {
    must(Region::map(1, PROT_READ, flags, file.as_raw_fd()), "mmap")
}

/// Has files open and mapped that somebody else has copied. The descriptor from
/// before reads what the file has, but maps what it had. Under each kernel
/// another file is copied that is open since before the first one.
fn copied(name: &str, below: &str, above: &str) -> impl FnMut() {
    struct One {
        reader: File,
        mapped: [Region; 2],
        writer: Option<File>,
    }
    let layers = Layers::new(name, below, above);
    let path = |number: u32| format!("file-{number}");
    for number in 0..=KERNELS {
        layers.put(&format!("low1/{}", path(number)), vec![b'o'; PAGE]);
    }
    layers.mount("");
    let begin = |number| {
        let reader = to_read(&layers.at(&path(number)));
        let mapped = [MAP_SHARED, MAP_PRIVATE].map(|flags| map(&reader, flags));
        One {
            reader,
            mapped,
            writer: None,
        }
    };
    let mut all: Vec<One> = (0..=KERNELS).map(begin).collect();
    let mut round = 0;
    move || {
        for (number, one) in all.iter_mut().enumerate() {
            let is_its_turn = number == round;
            let path = layers.at(&path(number as u32));
            if is_its_turn {
                one.writer = Some(to_write(&path));
            }
            if let Some(writer) = &one.writer {
                must(writer.write_all_at(&[round as u8], 0), "writing");
                must(writer.write_all_at(&[round as u8], round as u64), "writing");
            }
            let wanted = match one.writer {
                Some(_) => round as u8,
                None => b'o',
            };
            let mut byte = [0];
            must(one.reader.read_exact_at(&mut byte, 0), "reading");
            expect(byte[0], wanted, "what the descriptor from before reads");
            let named = must(fs::read(&path), &path);
            expect(named[0], wanted, "what is there");
            expect(named.len(), PAGE, "how much is there");
            for mapped in one.mapped.iter().chain([&map(&one.reader, MAP_SHARED)]) {
                expect(mapped.get(0), b'o', "what the descriptor from before maps");
            }
            let numbers = |meta: fs::Metadata| (meta.dev(), meta.ino(), meta.mode());
            let open = numbers(must(one.reader.metadata(), "an open file"));
            expect(
                open,
                numbers(must(fs::metadata(&path), &path)),
                "its number",
            );
        }
        round += 1;
    }
}

/// Has files open that lost their names: one from below, one from above, and one
/// that was copied, also after its descriptor to read was there.
fn gone(name: &str, below: &str, above: &str) -> impl FnMut() {
    let layers = Layers::new(name, below, above);
    for name in ["below", "copied", "later"] {
        layers.put(&format!("low2/dir/{name}"), "from below");
    }
    layers.mount("");
    let path = |name: &str| layers.at(&format!("dir/{name}"));
    must(fs::write(path("above"), "from above"), "a file above");
    let below = to_read(&path("below"));
    let (above, was_copied) = (to_write(&path("above")), to_read(&path("copied")));
    let copied = to_write(&path("copied"));
    // Only its place is kept, until somebody writes to it.
    let later = to_read(&path("later"));
    for name in ["below", "above", "copied", "later"] {
        must(fs::remove_file(path(name)), name);
    }
    let has = |file: &File, wanted: &str| {
        let meta = must(file.metadata(), "a file without a name");
        expect(meta.len(), wanted.len() as u64, "its length");
        let mut bytes = vec![0; wanted.len()];
        must(file.read_exact_at(&mut bytes, 0), "reading it");
        expect(String::from_utf8_lossy(&bytes).as_ref(), wanted, "its text");
    };
    let mut round = 0;
    let mut wanted = ["from above", "from below", "from below"].map(String::from);
    let numbers = [&below, &above, &copied, &later];
    let numbers = numbers.map(|file| must(file.metadata(), "a file").ino());
    move || {
        has(&below, "from below");
        has(&above, &wanted[0]);
        has(&copied, &wanted[1]);
        has(&was_copied, &wanted[1]);
        has(&later, &wanted[2]);
        let now = [&below, &above, &copied, &later];
        let now = now.map(|file| must(file.metadata(), "a file").ino());
        expect(now, numbers, "the numbers of files without a name");
        round += 1;
        let line = format!(" {round}");
        for (file, wanted) in [&above, &copied].into_iter().zip(&mut wanted) {
            must(
                file.write_all_at(line.as_bytes(), wanted.len() as u64),
                "writing",
            );
            *wanted += &line;
        }
        if round >= 3 {
            // Finds it by its descriptor, and is the first to write to it.
            let again = format!("/proc/self/fd/{}", later.as_raw_fd());
            append(&again, &line);
            wanted[2] += &line;
        }
    }
}

/// Reads a directory of three layers in parts, and sees each name once.
fn listing() -> impl FnMut() {
    let layers = Layers::new("listed", DISK, MEMORY);
    let name = |number: usize| format!("dir/a-name-of-some-length-{number:05}");
    for (layer, numbers) in [("low2", 0..500), ("low1", 400..900)] {
        numbers.for_each(|number| layers.put(&format!("{layer}/{}", name(number)), ""));
    }
    layers.mount("");
    for number in 850..1000 {
        must(fs::write(layers.at(&name(number)), "above"), "a file above");
    }
    for number in (0..1000).step_by(9) {
        must(fs::remove_file(layers.at(&name(number))), "a file less");
    }
    let path = layers.at("dir");
    let directory = to_read(&path);
    let wanted: BTreeSet<String> = {
        let all = names(&path).into_iter();
        let all = all.map(|name| name.to_string_lossy().into_owned());
        all.chain([".".into(), "..".into()]).collect()
    };
    expect(wanted.len(), 1000 - 112 + 2, "the names of all layers");
    let mut seen = Vec::new();
    let mut round = 0;
    move || {
        round += 1;
        let is_last = round == KERNELS + 1;
        loop {
            let next = entries(&directory, 4096);
            let is_end = next.is_empty();
            seen.extend(next);
            if is_end || !is_last {
                break;
            }
        }
        if is_last {
            let all: BTreeSet<_> = seen.iter().cloned().collect();
            expect(all.len(), seen.len(), "a name is there twice");
            expect(all == wanted, true, "a name is missing");
        } else {
            expect(seen.len() < wanted.len(), true, "some is left to read");
        }
    }
}

/// Runs a program from the layer below, which is copied under another kernel,
/// while it still runs.
fn runs() -> impl FnMut() {
    let layers = Layers::new("runs", DISK, MEMORY);
    let own = must(fs::read("/proc/self/exe"), "this program");
    layers.put("low1/program", &own);
    let mode = |path: &str, mode| {
        must(
            fs::set_permissions(path, Permissions::from_mode(mode)),
            path,
        )
    };
    mode(&layers.low("low1/program"), 0o755);
    layers.mount("");
    let program = layers.at("program");
    let mut running = vec![start(&program)];
    let mut round = 0;
    move || {
        const ETXTBSY: i32 = 26;
        let opened = File::options().write(true).open(&program);
        let why = opened.err().and_then(|why| why.raw_os_error());
        expect(why, Some(ETXTBSY), "a program that runs");
        for child in &mut running {
            expect(must(child.try_wait(), "wait4"), None, "a program that ran");
            let link = format!("/proc/{}/exe", child.id());
            let name = must(fs::read_link(&link), &link);
            expect(name.to_string_lossy().as_ref(), &*program, "its name");
        }
        round += 1;
        match round {
            // Its bytes are the same in either layer.
            2 => mode(&program, 0o700),
            4 => running.push(start(&program)),
            _ => {}
        }
        expect(must(fs::read(&program), &program) == own, true, "its bytes");
        if round > KERNELS {
            for mut child in running.drain(..) {
                must(child.kill(), "kill");
                must(child.wait(), "wait4");
            }
        }
    }
}

fn start(program: &str) -> process::Child {
    let mut command = Command::new(program);
    let started = command.arg(WAIT).stdin(Stdio::null()).spawn();
    let child = must(started, program);
    sleeps(child.id() as Pid);
    child
}

/// Returns once `pid` sleeps in a call.
fn sleeps(pid: Pid) {
    let path = format!("/proc/{pid}/stat");
    let state = || {
        let stat = read(&path);
        let state = stat.rsplit(") ").next();
        state.and_then(|rest| rest.chars().next())
    };
    pty::expect_soon(state, Some('S'), "a program that waits");
}

fn mounts_of_its_own() {
    must(unshare(CLONE_NEWNS), "mounts of its own");
    mount("", "/", "", MS_REC | MS_PRIVATE, "");
}

/// Has an overlay on another one, both with a layer in a filesystem that nobody
/// mounts any more, in a namespace of its own.
fn stacked() -> impl FnMut() {
    mounts_of_its_own();
    let memory = "/run/hidden";
    make(memory);
    mount("hidden", memory, "tmpfs", 0, "");
    let first = Layers::new("first", memory, DISK);
    first.put("low2/lowest", "lowest");
    first.put("low1/middle", "middle");
    first.mount("");
    let second = Layers::new("second", memory, memory);
    let low = format!("lowerdir={}", first.merged);
    let options = second.options("");
    let (_, above) = options.split_once(',').expect("it has several");
    let done = overlays::mount(&second.merged, &format!("{low},{above}"));
    must(done, "an overlay on another");
    first.unmount();
    must(unmount(memory, DETACH), memory);
    expect(names(memory).len(), 0, "what is left of the layers");
    let mut lowest = to_read(&second.at("lowest"));
    let mut wanted = ["lowest", "middle"].map(String::from);
    let mut round = 0;
    move || {
        let has = ["lowest", "middle"].map(|name| read(&second.at(name)));
        expect(&has, &wanted, "what the overlay on the other has");
        let mut bytes = vec![0; wanted[0].len()];
        must(lowest.read_exact_at(&mut bytes, 0), "reading");
        expect(bytes == wanted[0].as_bytes(), true, "an open file");
        // The first of them is copied under the third kernel.
        for (number, name) in ["lowest", "middle"].iter().enumerate() {
            if number == 1 || round >= 3 {
                append(&second.at(name), " and more");
                wanted[number] += " and more";
            }
        }
        if round == 4 {
            lowest = to_read(&second.at("lowest"));
        }
        round += 1;
    }
}

/// Has an overlay in a user namespace of its own, whose marks are attributes
/// that any user may set.
fn of_a_user() -> impl FnMut() {
    must(unshare(CLONE_NEWUSER | CLONE_NEWNS), "a user namespace");
    map_to_root(0, 0);
    let memory = "/run/of-a-user";
    make(memory);
    mount("own", memory, "tmpfs", 0, "");
    let layers = Layers::new("of-a-user", memory, memory);
    for round in 0..=KERNELS {
        layers.put(&format!("low2/goes-{round}"), "from below");
        layers.put(&format!("low1/grows-{round}"), "from below");
        layers.put(&format!("low1/emptied-{round}/within"), "from below");
    }
    layers.mount(",userxattr");
    let mut round = 0;
    let mut before = tree(&layers.merged, Numbers::All);
    move || {
        compare(&before, &tree(&layers.merged, Numbers::All));
        let goes = layers.at(&format!("goes-{round}"));
        must(fs::remove_file(&goes), &goes);
        append(&layers.at(&format!("grows-{round}")), " and above");
        let emptied = layers.at(&format!("emptied-{round}"));
        must(fs::remove_dir_all(&emptied), &emptied);
        must(fs::create_dir(&emptied), &emptied);
        expect(names(&emptied).len(), 0, "what a new directory has");
        let layer = format!("{}/upper/emptied-{round}", layers.above);
        let mark = attribute(&layer, "user.overlay.opaque");
        expect(mark, Ok(b"y".to_vec()), "the mark of an opaque directory");
        before = tree(&layers.merged, Numbers::All);
        round += 1;
        if round > KERNELS {
            let seen = tree(&layers.merged, Numbers::None);
            layers.unmount();
            layers.mount(",userxattr");
            compare(&seen, &tree(&layers.merged, Numbers::None));
        }
    }
}

/// Has a layer whose files belong to others than on their filesystem, as those
/// of a container do that has its own users.
fn with_owners() -> impl FnMut() {
    let layers = Layers::new("owners", MEMORY, DISK);
    let name = |number: u32| format!("file-{number}");
    for number in 0..=KERNELS {
        let path = format!("low1/{}", name(number));
        layers.put(&path, "from below");
        must(chown(layers.low(&path), Some(5), Some(6)), "chown");
    }
    let low = layers.low("low1");
    mount_with(&low, &low, &owners());
    layers.mount("");
    let owner = |path: &str| {
        let meta = must(fs::metadata(path), path);
        (meta.uid(), meta.gid())
    };
    let mut round = 0;
    move || {
        for number in 0..=KERNELS {
            let owner = owner(&layers.at(&name(number)));
            expect(owner, (10_005, 10_006), "whose a file is");
        }
        append(&layers.at(&name(round)), " and above");
        let copy = format!("{}/upper/{}", layers.above, name(round));
        expect(owner(&copy), (10_005, 10_006), "whose the copy is");
        expect(read(&copy), "from below and above".into(), "the copy");
        round += 1;
    }
}

/// Has an overlay that nobody may mount again, as it never waits for a disk.
fn volatile() -> impl FnMut() {
    let layers = Layers::new("volatile", DISK, DISK);
    layers.put("low1/file", "");
    layers.mount(",volatile");
    let path = layers.at("file");
    let mut file = open(&path, File::options().read(true).append(true));
    let mut round = 0;
    move || {
        round += 1;
        must(file.write_all(b"line\n"), &path);
        must(file.sync_all(), "fsync");
        expect(read(&path).lines().count(), round, "what was written");
        if round > KERNELS as usize {
            // Whoever has a file open has the overlay, too.
            must(unmount(&layers.merged, DETACH), &layers.merged);
            file = to_read("/dev/null");
            const EINVAL: i32 = 22;
            let again = overlays::mount(&layers.merged, &layers.options(""));
            expect(again, Err(EINVAL), "a new mount of what may be broken");
        }
    }
}

/// How many bytes `has`, and which of its pages are not as in `wanted`.
fn difference(has: &[u8], wanted: &[u8]) -> String {
    let pages = has.chunks(PAGE).zip(wanted.chunks(PAGE)).enumerate();
    let other = pages.filter(|(_, (has, wanted))| !has.starts_with(wanted));
    let other: Vec<(usize, &[u8])> = other.map(|(page, (has, _))| (page, has)).collect();
    let empty = other
        .iter()
        .filter(|(_, has)| has.iter().all(|byte| *byte == 0));
    let ends = [other.first(), other.last()].map(|end| end.map(|(page, _)| page));
    format!(
        "{} bytes, of whose pages {} differ, from {:?} to {:?}, {} of them empty",
        has.len(),
        other.len(),
        ends[0],
        ends[1],
        empty.count()
    )
}

/// Has a thread copy a file from below again and again, each time in a new
/// overlay.
fn copying() -> impl FnMut() {
    const LEN: usize = 8 << 20;
    mounts_of_its_own();
    let layers = Layers::new("copying", DISK, MEMORY);
    let pattern = || (0..LEN).map(|at| (at / 7) as u8).collect::<Vec<u8>>();
    let bytes = pattern();
    layers.put("low1/large", &bytes);
    let copies = Arc::new(AtomicU32::new(0));
    let count = copies.clone();
    thread::spawn(move || loop {
        layers.mount("");
        let path = layers.at("large");
        append(&path, "!");
        let has = must(fs::read(&path), &path);
        if has.len() != LEN + 1 || has[..LEN] != bytes {
            let read = |path: &str| must(fs::read(path), path);
            let above = format!("{}/upper/large", layers.above);
            let all = [
                ("the copy", has),
                ("once more", read(&path)),
                ("above", read(&above)),
                ("below", read(&layers.low("low1/large"))),
                ("in memory", bytes),
            ];
            let wanted = pattern();
            let all = all.map(|(what, has)| format!("{what}: {}", difference(&has, &wanted)));
            let copies = count.load(Ordering::Relaxed);
            fail(format!(
                "after {copies} copies one is wrong\n{}",
                all.join("\n")
            ));
        }
        layers.unmount();
        // The next copy meets data that is still on its way to the disk.
        layers.put("low1/large", &bytes);
        for layer in ["upper", "work"] {
            let layer = format!("{}/{layer}", layers.above);
            must(fs::remove_dir_all(&layer), &layer);
            make(&layer);
        }
        count.fetch_add(1, Ordering::Relaxed);
    });
    move || {
        let last = copies.load(Ordering::Relaxed);
        let is_more = || copies.load(Ordering::Relaxed) > last;
        pty::expect_soon(is_more, true, "one more copy");
    }
}

/// So many overlays on so many layers that a wrong estimate of what they take
/// shows, with a file of each open.
fn many() -> impl FnMut() {
    const OVERLAYS: usize = 50;
    const LAYERS: usize = 20;
    mounts_of_its_own();
    let place = format!("{MEMORY}/many");
    make(&place);
    // The options of a mount take no more than a page.
    must(std::env::set_current_dir(&place), &place);
    for layer in 0..LAYERS {
        make(&format!("l{layer}/dir"));
        let path = format!("l{layer}/dir/file-{layer}");
        must(fs::write(&path, layer.to_string()), &path);
    }
    let lower: Vec<String> = (0..LAYERS).map(|layer| format!("l{layer}")).collect();
    let all: Vec<[File; 2]> = (0..OVERLAYS)
        .map(|number| {
            let of = |name: &str| format!("{name}{number}");
            [of("u"), of("w"), of("m")]
                .iter()
                .for_each(|name| make(name));
            let options = format!(
                "lowerdir={},upperdir=u{number},workdir=w{number}",
                lower.join(":")
            );
            must(overlays::mount(&of("m"), &options), "one of many");
            let directory = format!("m{number}/dir");
            let file = format!("{directory}/file-{}", number % LAYERS);
            [to_read(&file), to_read(&directory)]
        })
        .collect();
    let mut round = 0;
    move || {
        for (number, [file, directory]) in all.iter().enumerate() {
            let wanted = (number % LAYERS).to_string();
            let mut bytes = vec![0; wanted.len()];
            must(file.read_exact_at(&mut bytes, 0), "reading");
            expect(bytes == wanted.as_bytes(), true, "one of many files");
            let path = format!("/proc/self/fd/{}/new-{round}", directory.as_raw_fd());
            must(fs::write(&path, "new"), &path);
        }
        let count = names("m7/dir").len();
        expect(count, LAYERS + 1 + round, "the names in one of many");
        round += 1;
    }
}

/// Copies a file to a disk that stands still. Programs cannot go on then, the
/// kernel says why, and the copy is whole once the disk goes on.
fn refused_while_copying(number: u32) {
    const LEN: usize = 32 << 20;
    let layers = Layers::new("refused", MEMORY, DISK);
    let bytes: Vec<u8> = (0..LEN).map(|at| (at / 11) as u8).collect();
    layers.put("low1/large", &bytes);
    layers.mount("");
    let path = layers.at("large");
    let disk = to_read("/disk");
    let state = |command: u64, what: &str| {
        must(
            call(Sys::ioctl, [disk.as_raw_fd() as u64, command, 0]),
            what,
        );
    };
    state(FIFREEZE, "FIFREEZE");
    let copier = sys::spawn(|| {
        append(&path, "!");
        0
    });
    let is_there = || {
        let stat = read(&format!("/proc/{copier}/stat"));
        stat.contains(") D ") || stat.contains(") S ")
    };
    pty::expect_soon(is_there, true, "a copy that waits for the disk");
    expect(
        next::reboot(),
        Err(EBUSY),
        "a kernel in the middle of a copy",
    );
    let why = "Epitaph cannot leave its programs: a thread does not come to rest";
    let is_told = KernelLog::whole().any(|line| line.contains(why));
    expect(is_told, true, "why it does not start");
    state(FITHAW, "FITHAW");
    expect(sys::exit_code(sys::wait(copier)), Some(0), "the copy");
    let has = must(fs::read(&path), &path);
    let is_same = has.len() == LEN + 1 && has[..LEN] == bytes;
    expect(is_same, true, "a file that was copied");
    layers.unmount();
    must(fs::remove_dir_all(&layers.below), &layers.below);
    say(&format!("a copy was in the way of kernel {number}"));
}

/// What the kernel says of the mounts, the open files and the mapped ones of the
/// `children`.
fn describe(children: &[Child]) -> Vec<(String, String)> {
    let own = "/proc/self/mountinfo".to_string();
    let mut all = vec![(own.clone(), read(&own))];
    for child in children {
        let directory = format!("/proc/{}", child.pid);
        if child.name == "that never stops to copy" {
            continue;
        }
        for file in ["mountinfo", "maps"] {
            let path = format!("{directory}/{file}");
            all.push((path.clone(), read(&path)));
        }
        for name in names(&format!("{directory}/fd")) {
            let path = Path::new(&directory).join("fd").join(&name);
            let link = must(fs::read_link(&path), "a link");
            all.push((path.display().to_string(), format!("{link:?}")));
            let path = Path::new(&directory).join("fdinfo").join(&name);
            let path = path.display().to_string();
            all.push((path.clone(), read(&path)));
        }
    }
    all
}
