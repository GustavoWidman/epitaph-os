//! What a mount gives nobody who had it not before: an overlay changes its
//! layers with the rights of whoever mounted it, a mount that came from a
//! more privileged namespace goes on hiding what is below it, and a bind
//! mount of a directory leads to nothing outside of that.

use std::fs;
use std::os::unix::fs::chown;

use cases::identity::{become_user, isolated};
use cases::namespaces::{self, inside, map_to_root, unshare, CLONE_NEWNS, CLONE_NEWUSER};
use cases::namespaces::{MS_BIND, MS_REC, MS_UNBINDABLE};
use cases::overlays::{expect, mount, must, names, read, Layers};
use cases::raw::*;

const HERE: &str = "/tmp/mount_rights";
const SET_UP: &str = "setting up the directories";

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

fn give(path: &str) {
    must(chown(path, Some(1000), Some(100)), SET_UP);
}

/// Runs `body` as a user who is root in namespaces of their own.
fn as_user(body: impl FnOnce()) {
    isolated(|| {
        become_user(1000, 100, &[]);
        must(call(Sys::prctl, [4, 1]), "dumpable");
        must(unshare(CLONE_NEWUSER | CLONE_NEWNS), "unshare");
        map_to_root(1000, 100);
        body();
    });
}

fn upper_of_others(layers: &Layers) {
    layers.put("low1/file", "low");
    for path in ["low1", "low1/file", "work"] {
        give(&layers.at(path));
    }
    as_user(|| {
        layers.mount(",userxattr");
        let merged = layers.at("merged");
        let file = format!("{merged}/file");
        expect(error(fs::write(&file, "new")), Some(EACCES), "writing");
        expect(error(fs::remove_file(&file)), Some(EACCES), "unlink");
        let new = fs::write(format!("{merged}/new"), "");
        expect(error(new), Some(EACCES), "a new file");
        expect(&*read(&file), "low", "the file");
        layers.unmount();
    });
    expect(
        names(&layers.at("upper")),
        Vec::<String>::new(),
        "the upper layer",
    );
}

fn work_of_others(layers: &Layers) {
    layers.put("low1/file", "low");
    layers.put("work/work/text", "text");
    layers.put("work/work/deep/text", "deep");
    for path in ["low1", "low1/file", "upper"] {
        give(&layers.at(path));
    }
    as_user(|| {
        layers.mount(",userxattr");
        let file = layers.at("merged/file");
        expect(error(fs::write(&file, "new")), Some(EROFS), "writing");
        expect(&*read(&file), "low", "the file");
        layers.unmount();
    });
    expect(
        names(&layers.at("work")),
        vec!["work".to_string()],
        "the work directory",
    );
    expect(&*read(&layers.at("work/work/text")), "text", "a file in it");
    let deep = read(&layers.at("work/work/deep/text"));
    expect(&*deep, "deep", "one further down");
}

/// Mounts something over `hidden/covered` that the namespaces of a user get
/// as a mount that has to stay, and runs `body` there.
fn under_cover(layers: &Layers, body: impl FnOnce()) {
    layers.put("hidden/covered/text", "text");
    must(fs::create_dir(layers.at("hidden/open")), SET_UP);
    inside(0, || {
        let covered = layers.at("hidden/covered");
        must(namespaces::mount("none", &covered, "tmpfs", 0), "a tmpfs");
        as_user(body);
    });
}

fn layer_over_a_locked_mount(layers: &Layers) {
    under_cover(layers, || {
        let merged = layers.at("merged");
        let over = |lower: &str| {
            let options = format!("lowerdir={}:{}", layers.at(lower), layers.at("low1"));
            mount(&merged, &options)
        };
        expect(over("hidden"), Err(EINVAL), "a layer over the mount");
        expect(names(&merged), Vec::<String>::new(), "what is mounted");
        must(over("hidden/open"), "a layer beside the mount");
    });
}

fn unbindable_locked_mount(layers: &Layers) {
    under_cover(layers, || {
        let (hidden, merged) = (layers.at("hidden"), layers.at("merged"));
        let bind = |flags| namespaces::mount(&hidden, &merged, "", MS_BIND | flags);
        expect(bind(0), Err(EINVAL), "a bind without the mount");
        let covered = layers.at("hidden/covered");
        must(
            namespaces::mount("", &covered, "", MS_UNBINDABLE),
            "MS_UNBINDABLE",
        );
        expect(bind(MS_REC), Err(EPERM), "a recursive bind");
        expect(names(&merged), Vec::<String>::new(), "what is mounted");
    });
}

fn up_from_a_directory_that_left(layers: &Layers) {
    layers.put("tree/secret", "secret");
    layers.put("tree/part/dir/file", "file");
    inside(0, || {
        let (part, place) = (layers.at("tree/part"), layers.at("merged"));
        must(namespaces::mount(&part, &place, "", MS_BIND), "a bind");
        must(std::env::set_current_dir(format!("{place}/dir")), "chdir");
        let (dir, out) = (layers.at("tree/part/dir"), layers.at("tree/dir"));
        must(fs::rename(&dir, &out), "moving the directory out");
        expect(&*read("file"), "file", "what is in it");
        for up in ["..", "../secret", "../..", "../../tree"] {
            expect(error(fs::metadata(up)), Some(ENOENT), up);
        }
        let left = error(std::env::set_current_dir(".."));
        expect(left, Some(ENOENT), "chdir to ..");
        must(fs::rename(&out, &dir), "moving it back");
        expect(names(".."), vec!["dir".to_string()], "the directory above");
    });
}

fn main() {
    type Check = (&'static str, fn(&Layers));
    let checks: [Check; 5] = [
        ("upper_of_others", upper_of_others),
        ("work_of_others", work_of_others),
        ("layer_over_a_locked_mount", layer_over_a_locked_mount),
        ("unbindable_locked_mount", unbindable_locked_mount),
        (
            "up_from_a_directory_that_left",
            up_from_a_directory_that_left,
        ),
    ];
    inside(0, || {
        for (name, check) in checks {
            println!("{name}");
            check(&Layers::new(&format!("{HERE}/{name}")));
        }
    });
    must(fs::remove_dir_all(HERE), "removing the directories");
}
