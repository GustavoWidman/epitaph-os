//! Overlays of directories, on layers of whatever filesystem a directory is
//! of: what a program sees through one, and what is in the layers after it
//! changed it.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, PermissionsExt};
use std::process::Command;

use crate::access_lists::{self, ACCESS};
use crate::fail;
use crate::memory::{Region, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_READ, PROT_RW};
use crate::namespaces::{inside, umount};
use crate::raw::{
    at, call, text, Sys, CWD, EEXIST, EISDIR, ENODATA, ENOENT, ENOTDIR, ENOTEMPTY, EXDEV,
};
use crate::watches::{shown, Inotify, IN_ALL_EVENTS, IN_DELETE_SELF};

const RENAME_NOREPLACE: u64 = 1;
const RENAME_EXCHANGE: u64 = 2;

/// Fails unless `got` is `want`.
pub fn expect<T: PartialEq + std::fmt::Debug>(got: T, want: T, what: &str) {
    if got != want {
        fail(format!("{what}: got {got:?}, want {want:?}"));
    }
}

/// The value of a call that must work, whatever its kind of error.
pub fn must<T, E: std::fmt::Display>(result: Result<T, E>, what: &str) -> T {
    result.unwrap_or_else(|err| fail(format!("{what} failed: {err}")))
}

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

/// Mounts an overlay with `options` on `on`.
pub fn mount(on: &str, options: &str) -> Result<u64, i32> {
    let (name, on, options) = (text("overlay"), text(on), text(options));
    let args = [at(&name), at(&on), at(&name), 0, at(&options)];
    call(Sys::mount, args)
}

pub fn read(path: &str) -> String {
    must(fs::read_to_string(path), path)
}

pub fn names(dir: &str) -> Vec<String> {
    let name = |entry: std::io::Result<fs::DirEntry>| {
        must(entry, dir).file_name().to_string_lossy().into_owned()
    };
    let mut names: Vec<String> = must(fs::read_dir(dir), dir).map(name).collect();
    names.sort();
    names
}

/// The value of an attribute of the file at `path`, not followed.
pub fn attribute(path: &str, name: &str) -> Result<Vec<u8>, i32> {
    let (path, name) = (text(path), text(name));
    let mut value = vec![0u8; 4096];
    let room = [value.as_mut_ptr() as u64, value.len() as u64];
    let args = [at(&path), at(&name), room[0], room[1]];
    let len = call(Sys::lgetxattr, args)?;
    value.truncate(len as usize);
    Ok(value)
}

pub fn set_attribute(path: &str, name: &str, value: &[u8]) -> Result<u64, i32> {
    let (path, name) = (text(path), text(name));
    let value = [value.as_ptr() as u64, value.len() as u64];
    let args = [at(&path), at(&name), value[0], value[1], 0];
    call(Sys::lsetxattr, args)
}

fn rename(from: &str, to: &str, flags: u64) -> Result<u64, i32> {
    let (from, to) = (text(from), text(to));
    call(Sys::renameat2, [CWD, at(&from), CWD, at(&to), flags])
}

/// Whether the file at `path` is a whiteout.
pub fn is_whiteout(path: &str) -> bool {
    let meta = must(fs::symlink_metadata(path), path);
    meta.file_type().is_char_device() && meta.rdev() == 0
}

/// A directory with the layers of an overlay and the place it is on.
pub struct Layers(pub String);

impl Layers {
    /// New ones in `dir`, with `upper`, `work`, `merged` and the lower
    /// layers `low1`, the top one, and `low2`.
    pub fn new(dir: &str) -> Layers {
        for name in ["upper", "work", "merged", "low1", "low2"] {
            must(fs::create_dir_all(format!("{dir}/{name}")), name);
        }
        Layers(dir.into())
    }

    /// The path of `name`, whose first part is the layer.
    pub fn at(&self, name: &str) -> String {
        format!("{}/{name}", self.0)
    }

    pub fn put(&self, name: &str, text: &str) {
        let path = self.at(name);
        if let Some((dir, _)) = path.rsplit_once('/') {
            must(fs::create_dir_all(dir), dir);
        }
        must(fs::write(&path, text), &path);
    }

    /// The options that name the layers, with `more` after them.
    pub fn options(&self, more: &str) -> String {
        let dir = &self.0;
        let layers = format!("lowerdir={dir}/low1:{dir}/low2,upperdir={dir}/upper");
        format!("{layers},workdir={dir}/work{more}")
    }

    pub fn mount(&self, more: &str) {
        let done = mount(&self.at("merged"), &self.options(more));
        must(done, &format!("mounting with {more:?}"));
    }

    pub fn unmount(&self) {
        must(umount(&self.at("merged"), 0), "umount");
    }

    pub fn remount(&self, more: &str) {
        self.unmount();
        self.mount(more);
    }
}

/// The layers are one tree: the top one's names win, directories are
/// merged, whiteouts and opaque directories hide what is below.
fn merged(layers: &Layers) {
    layers.put("low2/both", "from 2");
    layers.put("low1/both", "from 1");
    layers.put("low2/dir/below", "below");
    layers.put("low1/dir/above", "above");
    layers.put("low2/hidden/below", "below");
    layers.put("low1/hidden/above", "above");
    layers.put("low2/gone", "gone");
    let gone = text(&layers.at("low1/gone"));
    must(call(Sys::mknodat, [CWD, at(&gone), 0o020000, 0]), "mknod");
    let opaque = set_attribute(&layers.at("low1/hidden"), "trusted.overlay.opaque", b"y");
    must(opaque, "the mark of an opaque directory");
    layers.mount("");

    let of = |name: &str| read(&layers.at(&format!("merged/{name}")));
    expect(&*of("both"), "from 1", "a file in both layers");
    expect(
        names(&layers.at("merged/dir")),
        vec!["above".into(), "below".into()],
        "a merged directory",
    );
    expect(
        names(&layers.at("merged/hidden")),
        vec!["above".to_string()],
        "an opaque directory",
    );
    let refused = error(File::open(layers.at("merged/hidden/below")));
    expect(refused, Some(2), "what an opaque directory hides");
    expect(
        error(fs::metadata(layers.at("merged/gone"))),
        Some(2),
        "a whiteout",
    );
    expect(
        names(&layers.at("merged")).contains(&"gone".into()),
        false,
        "its name",
    );
    let seen = attribute(&layers.at("merged/hidden"), "trusted.overlay.opaque");
    expect(seen, Err(ENODATA), "the mark through the overlay");

    // A listing is the same however it is read, and goes on after a seek.
    for number in 0..500 {
        layers.put(&format!("low{}/many/file{number}", number % 2 + 1), "");
    }
    layers.remount("");
    expect(
        names(&layers.at("merged/many")).len(),
        500,
        "a long listing",
    );
    layers.unmount();
}

/// The first change of a file of a lower layer copies it to the upper one,
/// with all that makes it up.
fn copied_up(layers: &Layers) {
    let file = layers.at("low1/data");
    let mut data = vec![b'a'; 300_000];
    data[299_999] = b'z';
    must(fs::write(&file, &data), "a file");
    must(
        fs::set_permissions(&file, Permissions::from_mode(0o640)),
        "chmod",
    );
    must(
        std::os::unix::fs::chown(&file, Some(1000), Some(100)),
        "chown",
    );
    must(set_attribute(&file, "user.note", b"kept"), "an attribute");
    let old = std::time::UNIX_EPOCH + std::time::Duration::new(1_000_000, 123_456_789);
    let times = fs::FileTimes::new().set_modified(old).set_accessed(old);
    let opened = must(OpenOptions::new().write(true).open(&file), "opening it");
    must(opened.set_times(times), "its times");
    drop(opened);
    layers.mount("");

    let merged = layers.at("merged/data");
    let before = must(fs::metadata(&merged), "stat");
    let mut reader = must(File::open(&merged), "opening it to read");
    must(
        fs::set_permissions(&merged, Permissions::from_mode(0o600)),
        "chmod",
    );
    let upper = must(fs::metadata(layers.at("upper/data")), "the copy");
    let what = (upper.mode(), upper.uid(), upper.gid(), upper.len());
    expect(what, (0o100600, 1000, 100, 300_000), "what the copy is");
    expect(
        upper.modified().ok(),
        Some(old),
        "when the copy was changed",
    );
    let kept = attribute(&layers.at("upper/data"), "user.note");
    expect(kept, Ok(b"kept".to_vec()), "its attribute");
    let after = must(fs::metadata(&merged), "stat");
    let id = |meta: &fs::Metadata| (meta.dev(), meta.ino(), meta.nlink());
    expect(id(&after), id(&before), "the file it is, after the copy");
    let low = must(fs::metadata(&file), "the lower file");
    expect(low.mode(), 0o100640, "the mode of the lower file");
    expect(
        fs::read(&merged).ok().as_deref(),
        Some(&data[..]),
        "the data",
    );

    // A descriptor from before the copy reads the copy; only maps of the
    // old file stay.
    let mut writer = must(OpenOptions::new().write(true).open(&merged), "opening");
    must(writer.write_all(b"new"), "writing");
    let mut start = [0u8; 3];
    must(reader.read_exact(&mut start), "the old descriptor");
    expect(&start, b"new", "what the old descriptor reads");
    expect(&read(&merged)[..4], "newa", "what another reads");
    must(writer.sync_all(), "fsync");
    must(reader.sync_all(), "fsync of the old one");
    drop((reader, writer));

    // What is cut at open is not copied.
    layers.unmount();
    must(fs::write(layers.at("low1/cut"), &data), "a file");
    layers.mount("");
    must(fs::write(layers.at("merged/cut"), "short"), "cutting it");
    expect(&*read(&layers.at("upper/cut")), "short", "the copy");
    expect(
        names(&layers.at("work/work")),
        Vec::<String>::new(),
        "the work directory",
    );
    layers.unmount();
}

/// Holes stay holes in a copy.
fn sparse(layers: &Layers) {
    let file = must(File::create(layers.at("low1/sparse")), "a file");
    must(file.set_len(8 << 20), "its length");
    let write = |offset: u64| std::os::unix::fs::FileExt::write_all_at(&file, b"data", offset);
    must(write(4 << 20), "its data");
    must(file.sync_all(), "fsync");
    drop(file);
    layers.mount("");
    let opened = OpenOptions::new()
        .append(true)
        .open(layers.at("merged/sparse"));
    must(
        must(opened, "opening").write_all(b"end"),
        "writing at its end",
    );
    let upper = must(fs::metadata(layers.at("upper/sparse")), "the copy");
    expect(upper.len(), (8 << 20) + 3, "its length");
    if upper.blocks() * 512 > 2 << 20 {
        fail(format!("the copy takes {} blocks", upper.blocks()));
    }
    let mut file = must(File::open(layers.at("merged/sparse")), "opening");
    let mut data = [0u8; 4];
    must(file.seek(SeekFrom::Start(4 << 20)), "seek");
    must(file.read_exact(&mut data), "reading");
    expect(&data, b"data", "the data between the holes");
    drop(file);
    layers.unmount();
}

/// What is removed leaves a whiteout only where a lower layer has the name,
/// and what takes its place hides all of it.
fn removed(layers: &Layers) {
    layers.put("low1/file", "low");
    layers.put("low2/dir/below", "below");
    layers.mount("");
    let merged = |name: &str| layers.at(&format!("merged/{name}"));
    let upper = |name: &str| layers.at(&format!("upper/{name}"));

    must(fs::remove_file(merged("file")), "unlink");
    expect(is_whiteout(&upper("file")), true, "the whiteout");
    expect(error(fs::metadata(merged("file"))), Some(2), "the name");
    must(fs::write(merged("file"), "again"), "making it again");
    expect(&*read(&upper("file")), "again", "in place of the whiteout");
    must(fs::write(merged("own"), ""), "a file of the upper layer");
    must(fs::remove_file(merged("own")), "unlink");
    expect(
        error(fs::symlink_metadata(upper("own"))),
        Some(2),
        "no whiteout for it",
    );

    expect(
        error(fs::remove_dir(merged("dir"))),
        Some(ENOTEMPTY),
        "rmdir",
    );
    must(fs::remove_file(merged("dir/below")), "unlink");
    must(
        fs::remove_dir(merged("dir")),
        "rmdir of a directory with whiteouts",
    );
    expect(is_whiteout(&upper("dir")), true, "its whiteout");
    must(fs::create_dir(merged("dir")), "making it again");
    expect(names(&merged("dir")), Vec::<String>::new(), "what it has");
    let opaque = attribute(&upper("dir"), "trusted.overlay.opaque");
    expect(opaque, Ok(b"y".to_vec()), "the mark on it");
    layers.remount("");
    expect(names(&merged("dir")), Vec::<String>::new(), "after a mount");
    layers.unmount();
}

/// Renames within and across directories, of files in either layer.
fn renamed(layers: &Layers) {
    layers.put("low1/a", "a");
    layers.put("low1/b", "b");
    layers.put("low1/tree/leaf", "leaf");
    layers.mount("");
    let merged = |name: &str| layers.at(&format!("merged/{name}"));
    let upper = |name: &str| layers.at(&format!("upper/{name}"));
    must(fs::rename(merged("a"), merged("c")), "rename");
    expect(is_whiteout(&upper("a")), true, "what is left behind");
    expect(&*read(&merged("c")), "a", "the file");
    let refused = rename(&merged("b"), &merged("c"), RENAME_NOREPLACE);
    expect(refused, Err(EEXIST), "RENAME_NOREPLACE");
    must(
        rename(&merged("b"), &merged("c"), RENAME_EXCHANGE),
        "an exchange",
    );
    expect(
        (&*read(&merged("b")), &*read(&merged("c"))),
        ("a", "b"),
        "the files",
    );
    must(fs::rename(merged("b"), merged("c")), "rename over a file");
    expect(&*read(&merged("c")), "a", "the file");

    // A directory with names below moves only if the mount may leave a
    // mark of where they are; programs copy it otherwise.
    let refused = error(fs::rename(merged("tree"), merged("moved")));
    expect(
        refused,
        Some(EXDEV),
        "rename of a directory of a lower layer",
    );
    must(fs::create_dir(merged("own")), "mkdir");
    must(
        fs::rename(merged("own"), merged("other")),
        "rename of an own one",
    );
    layers.remount(",redirect_dir=on");
    must(
        fs::rename(merged("tree"), merged("moved")),
        "rename with redirects",
    );
    expect(&*read(&merged("moved/leaf")), "leaf", "what is in it");
    let mark = attribute(&upper("moved"), "trusted.overlay.redirect");
    expect(mark, Ok(b"tree".to_vec()), "the mark on it");
    layers.remount(",redirect_dir=on");
    expect(&*read(&merged("moved/leaf")), "leaf", "after a mount");
    expect(error(fs::metadata(merged("tree"))), Some(2), "the old name");
    layers.unmount();
}

/// What a change that fails or does nothing leaves in the upper layer:
/// nothing.
fn unchanged(layers: &Layers) {
    layers.put("low1/dir/file", "file");
    layers.put("low1/dir/other", "other");
    layers.put("low1/dir/below/leaf", "leaf");
    layers.mount("");
    let merged = |name: &str| layers.at(&format!("merged/dir/{name}"));
    let rows = [
        ("file", "file", 0, None),
        ("file", "other", RENAME_NOREPLACE, Some(EEXIST)),
        ("file", "below", 0, Some(EISDIR)),
        ("below", "file", 0, Some(ENOTDIR)),
        ("below", "new", 0, Some(EXDEV)),
        ("missing", "new", 0, Some(ENOENT)),
    ];
    for (from, to, flags, want) in rows {
        let what = format!("rename of {from} to {to} with {flags}");
        expect(rename(&merged(from), &merged(to), flags).err(), want, &what);
        expect(names(&layers.at("upper")), vec![], &what);
    }
    let refused = error(fs::remove_dir(merged("below")));
    expect(refused, Some(ENOTEMPTY), "rmdir");
    expect(names(&layers.at("upper")), vec![], "what rmdir leaves");
    layers.unmount();
}

/// A new directory is marked as all there is of it only with options that
/// forbid to change the layers below between two mounts.
fn new_directory(layers: &Layers) {
    let rows = [
        ("", Err(ENODATA)),
        (",redirect_dir=on", Ok(b"y".to_vec())),
        (",index=on", Ok(b"y".to_vec())),
        (",metacopy=on", Ok(b"y".to_vec())),
        (",xino=on", Ok(b"y".to_vec())),
    ];
    for (at, (options, want)) in rows.into_iter().enumerate() {
        layers.mount(options);
        must(fs::create_dir(layers.at(&format!("merged/{at}"))), "mkdir");
        let mark = attribute(&layers.at(&format!("upper/{at}")), "trusted.overlay.opaque");
        expect(mark, want, &format!("the mark with {options:?}"));
        layers.unmount();
    }
}

/// The names of a file of a lower layer stay names of one file with
/// `index=on`.
fn linked(layers: &Layers) {
    layers.put("low1/one", "low");
    must(
        fs::hard_link(layers.at("low1/one"), layers.at("low1/two")),
        "link",
    );
    layers.mount(",index=on");
    let merged = |name: &str| layers.at(&format!("merged/{name}"));
    let id = |name: &str| {
        let meta = must(fs::metadata(merged(name)), name);
        (meta.dev(), meta.ino(), meta.nlink())
    };
    expect(id("one"), id("two"), "the two names");
    must(fs::write(merged("one"), "new"), "writing to one");
    expect(&*read(&merged("two")), "new", "what the other reads");
    expect(id("one"), id("two"), "the two names after the copy");
    must(fs::hard_link(merged("two"), merged("three")), "a third");
    expect(id("three").2, 3, "the links");
    must(fs::remove_file(merged("one")), "unlink");
    expect(id("three").2, 2, "the links");
    expect(&*read(&merged("three")), "new", "what the last reads");
    layers.unmount();
}

/// A change of a file's attributes copies no data with `metacopy=on`.
fn without_data(layers: &Layers) {
    must(
        fs::write(layers.at("low1/big"), vec![b'd'; 1 << 20]),
        "a file",
    );
    layers.mount(",metacopy=on");
    let merged = layers.at("merged/big");
    must(
        fs::set_permissions(&merged, Permissions::from_mode(0o600)),
        "chmod",
    );
    let upper = || must(fs::metadata(layers.at("upper/big")), "the copy");
    expect(upper().len(), 1 << 20, "the length of the copy");
    // An attribute may take a block.
    expect(upper().blocks() < 16, true, "a copy without data");
    let mark = attribute(&layers.at("upper/big"), "trusted.overlay.metacopy");
    expect(mark.is_ok(), true, "the mark on it");
    let seen = must(fs::metadata(&merged), "stat");
    expect(seen.blocks() * 512 >= 1 << 20, true, "the blocks it shows");
    expect(read(&merged).len(), 1 << 20, "its data");
    let opened = OpenOptions::new().append(true).open(&merged);
    must(must(opened, "opening").write_all(b"!"), "writing");
    expect(
        upper().blocks() * 512 >= 1 << 20,
        true,
        "the data in the copy",
    );
    let mark = attribute(&layers.at("upper/big"), "trusted.overlay.metacopy");
    expect(mark, Err(ENODATA), "the mark on it");
    expect(read(&merged).len(), (1 << 20) + 1, "its data");
    layers.unmount();
}

/// Maps are of the file in the layer, and a shared one writes to it.
fn mapped(layers: &Layers) {
    must(
        fs::write(layers.at("low1/map"), vec![b'm'; 3 * PAGE]),
        "a file",
    );
    layers.mount("");
    let merged = layers.at("merged/map");
    let file = must(File::open(&merged), "opening");
    let fd = file.as_raw_fd();
    let old = must(Region::map(3, PROT_READ, MAP_SHARED, fd), "a map");
    let own = must(Region::map(3, PROT_RW, MAP_PRIVATE, fd), "a private map");
    expect(old.get(1), b'm', "what it reads");
    own.set(0, b'p');

    let both = OpenOptions::new().read(true).write(true).open(&merged);
    let both = must(both, "opening to write");
    let fd = both.as_raw_fd();
    let shared = must(Region::map(3, PROT_RW, MAP_SHARED, fd), "a shared map");
    shared.set(2, b'w');
    let data = must(fs::read(&merged), "reading");
    expect((data[0], data[2 * PAGE]), (b'm', b'w'), "what was written");
    must(both.sync_all(), "fsync");
    let upper = must(fs::read(layers.at("upper/map")), "the copy");
    expect(upper[2 * PAGE], b'w', "the copy");
    expect(
        (old.get(2), own.get(0)),
        (b'm', b'p'),
        "the maps from before the copy",
    );
    let maps = read("/proc/self/maps");
    let named = maps.lines().filter(|line| line.ends_with(&merged));
    expect(named.count(), 3, "the maps with its name");
    for region in [old, own, shared] {
        region.unmap(0..3);
    }
    drop((file, both));
    layers.unmount();
}

/// A program runs from a lower layer and from the upper one, and what runs
/// cannot be written to.
fn executed(layers: &Layers) {
    let own = must(std::env::current_exe(), "the test itself");
    must(
        fs::copy(&own, layers.at("low1/program")),
        &format!("a copy of {own:?}"),
    );
    layers.mount("");
    let merged = layers.at("merged/program");
    for what in ["from the lower layer", "from the upper layer"] {
        let run = must(Command::new(&merged).arg("exit").status(), what);
        expect(run.code(), Some(42), what);
        let opened = OpenOptions::new().append(true).open(&merged);
        drop(must(opened, "opening it to write"));
    }
    layers.unmount();
}

/// Locks are on the file of the overlay, whichever layer it is in.
fn locked(layers: &Layers) {
    layers.put("low1/lock", "lock");
    layers.mount("");
    let merged = layers.at("merged/lock");
    let first = must(File::open(&merged), "opening");
    must(first.lock(), "flock");
    let second = must(OpenOptions::new().append(true).open(&merged), "opening");
    expect(second.try_lock().is_err(), true, "the lock after a copy");
    must(first.unlock(), "unlock");
    expect(second.try_lock().is_ok(), true, "the lock once free");
    drop((first, second));
    layers.unmount();
}

/// inotify tells of what happens in the overlay.
fn watched(layers: &Layers) {
    layers.put("low1/dir/file", "low");
    layers.mount("");
    let merged = |name: &str| layers.at(&format!("merged/{name}"));
    let inotify = Inotify::open();
    let dir = inotify.add(&merged("dir"), IN_ALL_EVENTS & !1);
    let file = inotify.add(&merged("dir/file"), IN_ALL_EVENTS & !1);
    let opened = OpenOptions::new().append(true).open(merged("dir/file"));
    must(must(opened, "opening").write_all(b"!"), "writing");
    must(
        fs::rename(merged("dir/file"), merged("dir/moved")),
        "rename",
    );
    must(fs::remove_file(merged("dir/moved")), "unlink");
    must(fs::write(merged("dir/new"), ""), "a file");
    let events = shown(&inotify.events(), &[(dir, "dir"), (file, "file")]);
    let want = "\
dir: OPEN file
file: OPEN
dir: MODIFY file
file: MODIFY
dir: CLOSE_WRITE file
file: CLOSE_WRITE
dir: MOVED_FROM file #1
dir: MOVED_TO moved #1
file: MOVE_SELF
file: ATTRIB
file: DELETE_SELF
file: IGNORED
dir: DELETE moved
dir: CREATE new
dir: OPEN new
dir: CLOSE_WRITE new";
    expect(&*events, want, "the events");
    drop(inotify);
    layers.unmount();
}

/// A watch ends with the name of its file, also if the file stays in a lower
/// layer, where it has a link still. Each name of one with two is a file of
/// its own.
fn watched_below(layers: &Layers) {
    layers.put("low1/one", "low");
    layers.put("low1/two", "low");
    must(
        fs::hard_link(layers.at("low1/two"), layers.at("low1/other")),
        "a link",
    );
    layers.mount("");
    let merged = |name: &str| layers.at(&format!("merged/{name}"));
    let inotify = Inotify::open();
    let [one, two] = ["one", "two"].map(|name| inotify.add(&merged(name), IN_DELETE_SELF));
    let open = must(File::open(merged("one")), "opening");
    must(fs::remove_file(merged("one")), "unlink");
    must(fs::remove_file(merged("two")), "unlink one of two names");
    expect(must(open.metadata(), "fstat").nlink(), 1, "the links");
    let names = [(one, "one"), (two, "two")];
    let events = shown(&inotify.events(), &names);
    let want = "two: DELETE_SELF\ntwo: IGNORED";
    expect(&*events, want, "while the other is open");
    drop(open);
    let events = shown(&inotify.events(), &names);
    expect(&*events, "one: DELETE_SELF\none: IGNORED", "the events");
    drop(inotify);
    layers.unmount();
}

/// What has no data has a place in the upper layer as well.
fn other_kinds(layers: &Layers) {
    must(symlink("to", layers.at("low1/link")), "a link");
    must(
        Command::new("/bin/busybox")
            .args(["mkfifo", &layers.at("low1/pipe")])
            .status(),
        "mkfifo",
    );
    layers.mount("");
    let merged = |name: &str| layers.at(&format!("merged/{name}"));
    for name in ["link", "pipe"] {
        must(
            std::os::unix::fs::lchown(merged(name), Some(7), None),
            "chown",
        );
        let meta = must(
            fs::symlink_metadata(layers.at(&format!("upper/{name}"))),
            name,
        );
        expect(meta.uid(), 7, name);
    }
    let link = fs::read_link(layers.at("upper/link")).ok();
    expect(link, Some("to".into()), "where the copied link points");
    layers.unmount();
}

/// The numbers of files: those on one filesystem show its own.
fn numbered(layers: &Layers) {
    layers.put("low1/file", "");
    layers.put("low1/dir/file", "");
    layers.mount("");
    let of = |name: &str| must(fs::metadata(layers.at(name)), name);
    let (dir, file) = (of("merged/dir"), of("merged/file"));
    expect(
        dir.dev() != of("low1/dir").dev(),
        true,
        "the device of a directory",
    );
    expect(file.ino(), of("low1/file").ino(), "the number of a file");
    let mut seen = BTreeMap::new();
    for entry in must(fs::read_dir(layers.at("merged")), "listing").flatten() {
        let listed = std::os::unix::fs::DirEntryExt::ino(&entry);
        seen.insert(entry.file_name().to_string_lossy().into_owned(), listed);
    }
    expect(
        seen.get("file").copied(),
        Some(file.ino()),
        "the number listed",
    );
    expect(
        seen.get("dir").copied(),
        Some(dir.ino()),
        "that of a directory",
    );
    layers.unmount();
}

/// The list of who may use a file is copied with it, and followed.
fn access_lists(layers: &Layers) {
    layers.put("low1/file", "low");
    // The owner reads and writes, user 1000 reads, all others nothing.
    let list = access_lists::list(0o600, &[(2, 4, 1000)], 4);
    must(
        set_attribute(&layers.at("low1/file"), ACCESS, &list),
        "the list",
    );
    layers.mount("");
    let merged = layers.at("merged/file");
    let check = |what: &str| {
        expect(attribute(&merged, ACCESS).as_ref(), Ok(&list), what);
        for (user, want) in [(1000, None), (1001, Some(13))] {
            crate::identity::isolated(|| {
                crate::identity::become_user(user, 100, &[]);
                expect(error(File::open(&merged)), want, what);
            });
        }
    };
    check("in the lower layer");
    must(std::os::unix::fs::chown(&merged, Some(0), Some(5)), "chown");
    check("in the upper layer");
    expect(
        attribute(&layers.at("upper/file"), ACCESS).as_ref(),
        Ok(&list),
        "the copy",
    );
    layers.unmount();
}

/// Every check of overlays, with the layers in `base`. Their program calls
/// this before anything else, for the copy of itself that it runs.
pub fn check(base: &str) {
    if std::env::args().nth(1).as_deref() == Some("exit") {
        std::process::exit(42);
    }
    type Check = (&'static str, fn(&Layers));
    let checks: [Check; 18] = [
        ("merged", merged),
        ("copied_up", copied_up),
        ("sparse", sparse),
        ("removed", removed),
        ("renamed", renamed),
        ("unchanged", unchanged),
        ("new_directory", new_directory),
        ("linked", linked),
        ("without_data", without_data),
        ("mapped", mapped),
        ("executed", executed),
        ("locked", locked),
        ("watched", watched),
        ("watched_below", watched_below),
        ("other_kinds", other_kinds),
        ("numbered", numbered),
        ("access_lists", access_lists),
        ("unnamed", unnamed),
    ];
    let dir = format!("{base}/overlays");
    inside(0, || {
        for (name, check) in checks {
            println!("{name}");
            check(&Layers::new(&format!("{dir}/{name}")));
        }
    });
    must(fs::remove_dir_all(&dir), "removing the layers");
}

/// The checks of files without a name and of holes hold through an overlay.
fn unnamed(layers: &Layers) {
    layers.mount("");
    crate::unnamed_files::check(&layers.at("merged"));
    crate::holes_and_whiteouts::holes(&layers.at("merged/holes"));
    layers.unmount();
}
