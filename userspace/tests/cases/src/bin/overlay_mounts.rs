//! Mounting overlays: their options and how the mount table shows them, the
//! layers given by descriptor, layers with nothing but data, read-only and
//! volatile ones, and mounts by a user in a namespace of their own.

use std::fs;
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};

use cases::identity::{become_user, isolated};
use cases::mount_fds::{attach, close, command, fsmount, fsopen, set, set_file, CREATE};
use cases::namespaces::{self, inside, map_to_root, umount, unshare};
use cases::overlays::{
    attribute, expect, is_whiteout, mount, must, names, read, set_attribute, Layers,
};
use cases::raw::*;

const HERE: &str = "/tmp/overlay_mounts";
const SET_UP: &str = "setting up the layers";

/// The options of the overlay on `at`, without those of its mount.
fn options(at: &str) -> String {
    let table = read("/proc/self/mountinfo");
    let line = table
        .lines()
        .find(|line| line.split(' ').nth(4) == Some(at));
    let last = line.and_then(|line| line.rsplit(' ').next());
    last.unwrap_or_default().to_string()
}

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

fn shown(layers: &Layers) {
    let merged = layers.at("merged");
    for (given, shown) in [
        // The first mount gives the upper layer a number, in an attribute.
        ("", ",uuid=on"),
        ("", ""),
        (
            ",redirect_dir=on,index=on,metacopy=on",
            ",redirect_dir=on,index=on,metacopy=on",
        ),
        (",metacopy=on", ",redirect_dir=on,metacopy=on"),
        (",redirect_dir=off,nfs_export=off", ""),
        (",redirect_dir=nofollow,xino=on", ",redirect_dir=nofollow"),
        (
            ",userxattr,default_permissions",
            ",default_permissions,redirect_dir=nofollow,uuid=on,userxattr",
        ),
        (",uuid=null", ",uuid=null"),
    ] {
        layers.mount(given);
        let want = format!("rw,{}{shown}", layers.options(""));
        expect(options(&merged), want, given);
        layers.unmount();
    }
    let root = || must(fs::metadata(&merged), "stat");
    layers.mount("");
    let name = text(&merged);
    let mut stats = [0u64; 15];
    must(
        call(Sys::statfs, [at(&name), stats.as_mut_ptr() as u64]),
        "statfs",
    );
    expect(stats[0], 0x794c7630, "the kind statfs gives");
    expect(
        root().dev() != must(fs::metadata(layers.at("upper")), "stat").dev(),
        true,
        "its device",
    );
    layers.unmount();
}

fn refused(layers: &Layers) {
    let on = layers.at("merged");
    let (low, upper) = (layers.at("low1"), layers.at("upper"));
    for wrong in [
        String::new(),
        format!("lowerdir={low}"),
        format!("lowerdir={low},upperdir={upper}"),
        format!("lowerdir={low},upperdir={upper},workdir={upper}/in"),
        layers.options(",frobnicate"),
        layers.options(",index=maybe"),
        layers.options(",metacopy=on,redirect_dir=off"),
        layers.options(",userxattr,redirect_dir=on"),
    ] {
        let want = match wrong.ends_with("/in") {
            true => Err(ENOENT),
            false => Err(EINVAL),
        };
        expect(mount(&on, &wrong), want, &wrong);
    }
    let twice = format!("lowerdir={low}:{low}");
    expect(mount(&on, &twice), Err(ELOOP), &twice);
    let missing = format!("lowerdir={low}:{low}/no");
    expect(mount(&on, &missing), Err(ENOENT), &missing);
    isolated(|| {
        become_user(1000, 100, &[]);
        expect(mount(&on, &layers.options("")), Err(EPERM), "by a user");
    });
}

/// Without an upper layer nothing changes, and a mount with one can be made
/// read-only and back.
fn read_only(layers: &Layers) {
    const MS_REMOUNT: u64 = 32;
    layers.put("low1/one", "1");
    layers.put("low2/two", "2");
    let merged = layers.at("merged");
    let remount = |flags: u64| {
        let (none, on) = (text("overlay"), text(&merged));
        let args = [at(&none), at(&on), at(&none), MS_REMOUNT | flags, 0];
        call(Sys::mount, args)
    };
    let write = || error(fs::write(format!("{merged}/one"), "new"));
    let dirs = format!("lowerdir={0}/low1:{0}/low2", layers.0);
    must(mount(&merged, &dirs), "two lower layers");
    expect(
        names(&merged),
        vec!["one".to_string(), "two".into()],
        "what they have",
    );
    expect(write(), Some(EROFS), "a write");
    let mode = fs::Permissions::from_mode(0o600);
    let refused = error(fs::set_permissions(format!("{merged}/one"), mode));
    expect(refused, Some(EROFS), "chmod");
    expect(remount(0), Err(EROFS), "to make it read-write");
    layers.unmount();

    layers.mount("");
    must(remount(1), "to make it read-only");
    expect(write(), Some(EROFS), "a write");
    expect(&options(&merged)[..3], "ro,", "its options");
    must(remount(0), "to make it read-write");
    expect(write(), None, "a write");
    layers.unmount();
}

/// Layers whose names have what separates them, and ones by descriptor.
fn named(layers: &Layers) {
    layers.put("a:b/one", "1");
    layers.put("c,d/two", "2");
    layers.put("low1/three", "3");
    let merged = layers.at("merged");
    let dir = &layers.0;
    let escaped = format!("lowerdir={dir}/a\\:b:{dir}/c\\,d:{dir}/low1");
    must(mount(&merged, &escaped), "escaped names");
    let all = vec!["one".to_string(), "three".into(), "two".into()];
    expect(names(&merged), all.clone(), "what they have");
    layers.unmount();

    let setup = must(fsopen("overlay"), "fsopen");
    let give = |key: &str, name: &str| must(set(setup, key, Some(&layers.at(name))), key);
    give("lowerdir+", "a:b");
    let file = namespaces::open_path(&layers.at("c,d"));
    must(set_file(setup, "lowerdir+", file), "a layer by descriptor");
    close(file);
    give("lowerdir+", "low1");
    give("upperdir", "upper");
    give("workdir", "work");
    let refused = set(setup, "lowerdir+", Some(&layers.at("no")));
    expect(refused, Err(ENOENT), "a layer that is not there");
    must(command(setup, CREATE), "create");
    let made = must(fsmount(setup, 0), "fsmount");
    must(attach(made, &merged), "move_mount");
    close(made);
    close(setup);
    expect(names(&merged), all, "what they have");
    let want = format!(
        "rw,lowerdir+={dir}/a:b,lowerdir+={dir}/c\\054d,lowerdir+={dir}/low1,\
         upperdir={dir}/upper,workdir={dir}/work,uuid=on"
    );
    expect(options(&merged), want, "the options shown");
    layers.unmount();
}

/// The files of one layer have their data in another, by the path in an
/// attribute: how images that share files by content are mounted.
fn data_only(layers: &Layers) {
    layers.put("data/ab/cdef", "by content");
    layers.put("low1/etc/file", "");
    let file = layers.at("low1/etc/file");
    must(
        fs::File::options()
            .write(true)
            .open(&file)
            .and_then(|file| file.set_len(10)),
        SET_UP,
    );
    must(
        set_attribute(&file, "trusted.overlay.metacopy", b""),
        SET_UP,
    );
    must(
        set_attribute(&file, "trusted.overlay.redirect", b"/ab/cdef"),
        SET_UP,
    );
    must(chown(&file, Some(7), Some(7)), SET_UP);
    let merged = layers.at("merged");
    let dir = &layers.0;
    let given = format!("lowerdir={dir}/low1::{dir}/data,redirect_dir=on,metacopy=on");
    must(mount(&merged, &given), "a layer of data");
    expect(names(&merged), vec!["etc".to_string()], "what it adds");
    let seen = layers.at("merged/etc/file");
    expect(&*read(&seen), "by content", "the data");
    let meta = must(fs::metadata(&seen), "stat");
    expect((meta.uid(), meta.len()), (7, 10), "the metadata");
    layers.unmount();

    let upper = format!("{given},upperdir={dir}/upper,workdir={dir}/work");
    must(mount(&merged, &upper), "with an upper layer");
    must(fs::write(&seen, "new"), "writing");
    expect(&*read(&seen), "new", "the file");
    expect(
        &*read(&layers.at("data/ab/cdef")),
        "by content",
        "the data below",
    );
    layers.unmount();
}

/// Hundreds of layers, one of them with each file.
fn many(layers: &Layers) {
    const COUNT: usize = 300;
    // Each by a short name, as the options have to fit in a page.
    must(std::env::set_current_dir(&layers.0), "chdir");
    for number in 0..COUNT {
        must(fs::create_dir(format!("{number}")), SET_UP);
        must(
            fs::write(format!("{number}/f{number}"), format!("{number}")),
            SET_UP,
        );
        must(
            fs::write(format!("{number}/all"), format!("{number}")),
            SET_UP,
        );
    }
    let list: Vec<String> = (0..COUNT).map(|number| number.to_string()).collect();
    let done = mount("merged", &format!("lowerdir={}", list.join(":")));
    must(done, "many layers");
    expect(names("merged").len(), COUNT + 1, "the names");
    expect(&*read("merged/f299"), "299", "a file of the last");
    expect(&*read("merged/all"), "0", "a file of all");
    must(std::env::set_current_dir("/"), "chdir");
    layers.unmount();
}

/// An overlay is a lower layer of another, and no more than that.
fn nested(layers: &Layers) {
    layers.put("low1/file", "low");
    for name in ["second", "third", "other"] {
        must(fs::create_dir(layers.at(name)), name);
    }
    layers.mount("");
    let over = |from: &str, on: &str| {
        let options = format!("lowerdir={}:{}", layers.at(from), layers.at("other"));
        mount(&layers.at(on), &options)
    };
    must(over("merged", "second"), "an overlay of an overlay");
    expect(&*read(&layers.at("second/file")), "low", "a file in it");
    expect(over("second", "third"), Err(EINVAL), "one more");
    must(umount(&layers.at("second"), 0), "umount");
    layers.unmount();
}

/// What a volatile overlay left cannot be used again: the disk may not have
/// what was written.
fn volatile(layers: &Layers) {
    layers.mount(",volatile");
    let file = must(fs::File::create(layers.at("merged/file")), "a file");
    must(file.sync_all(), "fsync");
    drop(file);
    layers.unmount();
    let again = mount(&layers.at("merged"), &layers.options(""));
    expect(again, Err(EINVAL), "mounting it again");
    must(
        fs::remove_dir_all(layers.at("work/work/incompat")),
        "removing the mark",
    );
    layers.mount("");
    layers.unmount();
}

/// The layers are read and changed as who mounted the overlay may.
fn of_the_mounter(layers: &Layers) {
    layers.put("low1/open/file", "low");
    let mode = fs::Permissions::from_mode;
    must(
        fs::set_permissions(layers.at("low1/open"), mode(0o777)),
        SET_UP,
    );
    must(
        fs::set_permissions(layers.at("low1/open/file"), mode(0o666)),
        SET_UP,
    );
    layers.put("low1/closed", "secret");
    must(
        fs::set_permissions(layers.at("low1/closed"), mode(0o600)),
        SET_UP,
    );
    must(fs::create_dir(layers.at("on")), SET_UP);
    must(mount(&layers.at("on"), &layers.options("")), "mounting");
    for hidden in ["low1", "low2", "upper", "work"] {
        must(fs::set_permissions(layers.at(hidden), mode(0o700)), SET_UP);
    }
    must(fs::set_permissions(layers.at("on"), mode(0o755)), SET_UP);
    isolated(|| {
        become_user(1000, 100, &[]);
        let file = layers.at("on/open/file");
        expect(
            error(fs::read(layers.at("low1/open/file"))),
            Some(EACCES),
            "the layer",
        );
        must(fs::write(&file, "new"), "writing");
        expect(&*read(&file), "new", "the file");
        must(fs::write(layers.at("on/open/mine"), "mine"), "a new file");
        expect(
            error(fs::read(layers.at("on/closed"))),
            Some(EACCES),
            "another's file",
        );
        expect(
            error(fs::write(layers.at("on/mine"), "")),
            Some(EACCES),
            "in root's directory",
        );
    });
    let mine = must(fs::metadata(layers.at("upper/open/mine")), "the new file");
    expect((mine.uid(), mine.gid()), (1000, 100), "whose it is");
    must(umount(&layers.at("on"), 0), "umount");
}

/// A user in a namespace of their own has an overlay of their directories.
fn by_a_user(layers: &Layers) {
    layers.put("low1/file", "low");
    layers.put("low1/dir/below", "below");
    layers.put("low1/gone", "gone");
    fn give(path: &std::path::Path) {
        must(chown(path, Some(1000), Some(100)), SET_UP);
        if path.is_dir() {
            for entry in must(fs::read_dir(path), SET_UP).flatten() {
                give(&entry.path());
            }
        }
    }
    give(layers.0.as_ref());
    isolated(|| {
        become_user(1000, 100, &[]);
        must(call(Sys::prctl, [4, 1]), "dumpable");
        must(
            unshare(namespaces::CLONE_NEWUSER | namespaces::CLONE_NEWNS),
            "unshare",
        );
        map_to_root(1000, 100);
        let merged = layers.at("merged");
        for denied in [",redirect_dir=on", ",metacopy=on"] {
            let refused = mount(&merged, &layers.options(denied));
            expect(refused, Err(EPERM), denied);
        }
        layers.mount(",userxattr");
        must(fs::write(layers.at("merged/file"), "new"), "writing");
        must(fs::remove_file(layers.at("merged/gone")), "unlink");
        must(
            fs::remove_dir_all(layers.at("merged/dir")),
            "removing a directory",
        );
        must(fs::create_dir(layers.at("merged/dir")), "making it again");
        expect(
            names(&layers.at("merged/dir")),
            Vec::<String>::new(),
            "what it has",
        );
        let meta = must(fs::metadata(layers.at("merged/file")), "stat");
        expect((meta.uid(), meta.gid()), (0, 0), "whose the file is");
        layers.remount(",userxattr");
        let left = vec!["dir".to_string(), "file".into()];
        expect(names(&merged), left, "the names after a mount");
        layers.unmount();
    });
    expect(is_whiteout(&layers.at("upper/gone")), true, "the whiteout");
    let mark = attribute(&layers.at("upper/dir"), "user.overlay.opaque");
    expect(mark, Ok(b"y".to_vec()), "the mark on the directory");
    let meta = must(fs::metadata(layers.at("upper/file")), "stat");
    expect((meta.uid(), meta.gid()), (1000, 100), "whose the copy is");
}

fn main() {
    type Check = (&'static str, fn(&Layers));
    let checks: [Check; 10] = [
        ("shown", shown),
        ("refused", refused),
        ("read_only", read_only),
        ("named", named),
        ("data_only", data_only),
        ("many", many),
        ("nested", nested),
        ("volatile", volatile),
        ("of_the_mounter", of_the_mounter),
        ("by_a_user", by_a_user),
    ];
    inside(0, || {
        for (name, check) in checks {
            println!("{name}");
            check(&Layers::new(&format!("{HERE}/{name}")));
        }
    });
    must(fs::remove_dir_all(HERE), "removing the layers");
}
