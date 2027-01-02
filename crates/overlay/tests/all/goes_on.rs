//! Overlays that another kernel makes again from what this one says of them.
//! `churn.rs` has it done in the middle of random changes; here is what those
//! do not come to.

use crate::common;

use std::sync::Arc;

use abi::Errno;
use common::{go_on, mkdirs, mount, overlay, setxattr, survey, World};
use overlay::Overlay;
use vfs::{flags::DIRSYNC, FileSystem, Inode, WriteAt};

const LAYERS: &str = "lowerdir=/a:/b,upperdir=/u,workdir=/w";

fn world() -> World {
    let world = World::new();
    mkdirs(&world, &["/a", "/b", "/u", "/w", "/m"]);
    world
}

fn file(world: &World, path: &str) -> Arc<dyn Inode> {
    world.lookup(path).unwrap().inode().clone()
}

fn read(file: &Arc<dyn Inode>) -> Vec<u8> {
    let mut data = vec![0; file.metadata().size as usize];
    let len = file.read_at(0, &mut data).unwrap();
    assert_eq!(len, data.len());
    data
}

/// Has the overlay go on with the files at `paths`, after `change`.
fn with_files(
    world: &World,
    overlay: Arc<Overlay>,
    paths: &[&str],
    change: impl Fn(),
) -> (Arc<Overlay>, Vec<Arc<dyn Inode>>) {
    let held = paths.iter().map(|path| file(world, path)).collect();
    change();
    go_on(world, "/m", overlay, held)
}

#[test]
fn files_without_a_name() {
    let world = world();
    world.write_file("/b/below", b"from below");
    world.write_file("/u/above", b"from above");
    world.write_file("/b/copied", b"from below too");
    let overlay = mount(&world, "/m", LAYERS).unwrap();
    let paths = ["/m/below", "/m/above", "/m/copied"];
    let (_overlay, files) = with_files(&world, overlay, &paths, || {
        common::write_at(&world, "/m/copied", b"F", 0).unwrap();
        paths.iter().for_each(|path| world.unlink(path).unwrap());
    });
    let without = survey(&world, "/m");
    assert!(without.is_empty());
    let wanted = [&b"from below"[..], b"from above", b"From below too"];
    for (file, wanted) in files.iter().zip(wanted) {
        assert!(file.is_removed());
        assert_eq!(read(file), wanted);
        // The first is copied for that, and gets no name.
        file.write_at(WriteAt::Offset(5), b"b/o/v/e").unwrap();
        assert_eq!(read(file)[..12], [&wanted[..5], b"b/o/v/e"].concat());
    }
    assert_eq!(survey(&world, "/m"), without);
    assert_eq!(world.list("/w/work").len(), 2);
}

/// A layer made in an overlay says so with attributes, as it can make no
/// whiteouts there.
#[test]
fn whiteouts_that_are_files() {
    let world = world();
    mkdirs(&world, &["/a/d", "/b/d"]);
    world.write_file("/b/d/gone", b"b");
    world.write_file("/a/d/gone", b"");
    setxattr(&world, "/a/d", "trusted.overlay.opaque", b"x").unwrap();
    setxattr(&world, "/a/d/gone", "trusted.overlay.whiteout", b"y").unwrap();
    let overlay = mount(&world, "/m", LAYERS).unwrap();
    let (_overlay, dirs) = with_files(&world, overlay, &["/m/d"], || {});
    assert_eq!(world.list("/m/d").len(), 2);
    assert_eq!(world.stat("/m/d/gone").err(), Some(Errno::ENOENT));
    assert!(Arc::ptr_eq(&dirs[0], &file(&world, "/m/d")));
}

#[test]
fn layers_with_only_data() {
    let world = world();
    mkdirs(&world, &["/data"]);
    for name in ["seen", "unseen", "later"] {
        let path = format!("/a/{name}");
        world.write_file(&format!("/data/{name}"), name.as_bytes());
        world.write_file(&path, b"");
        let to = format!("/{name}");
        setxattr(&world, &path, "trusted.overlay.metacopy", b"").unwrap();
        setxattr(&world, &path, "trusted.overlay.redirect", to.as_bytes()).unwrap();
        let path = world.lookup(&path).unwrap();
        path.truncate(&world.cred, name.len() as i64).unwrap();
    }
    let options = "lowerdir=/a::/data,upperdir=/u,workdir=/w";
    let overlay = mount(&world, "/m", options).unwrap();
    assert_eq!(world.read_file("/m/seen").unwrap(), b"seen");
    // Nobody looked for the data of the second so far.
    let paths = ["/m/seen", "/m/unseen"];
    let (_overlay, files) = with_files(&world, overlay, &paths, || {});
    assert_eq!(read(&files[0]), b"seen");
    for name in ["seen", "unseen", "later"] {
        let read = world.read_file(&format!("/m/{name}"));
        assert_eq!(read.unwrap(), name.as_bytes());
    }
    assert_eq!(read(&files[1]), b"unseen");
}

#[test]
fn an_overlay_counts_as_a_layer() {
    let world = world();
    mkdirs(&world, &["/n"]);
    let below = mount(&world, "/m", "lowerdir=/a:/b").unwrap();
    let (_below, _) = with_files(&world, below, &[], || {});
    mount(&world, "/n", "lowerdir=/m:/u").unwrap();
    let third = overlay(&world, "lowerdir=/n:/w");
    assert_eq!(third.err(), Some(Errno::EINVAL));
}

/// Somebody may move a layer into another, where it shows as no directory.
#[test]
fn a_layer_in_a_layer() {
    let world = world();
    let overlay = mount(&world, "/m", LAYERS).unwrap();
    let (_overlay, _) = with_files(&world, overlay, &[], || {});
    world.rename("/b", "/a/in", 0).unwrap();
    assert_eq!(world.stat("/m/in").err(), Some(Errno::ELOOP));
    world.rename("/w", "/a/work", 0).unwrap();
    assert_eq!(world.stat("/m/work").err(), Some(Errno::ELOOP));
}

#[test]
fn what_a_remount_changed() {
    let world = world();
    let overlay = mount(&world, "/m", LAYERS).unwrap();
    overlay.remount(true).unwrap();
    overlay.synchrony().unwrap().change(DIRSYNC, DIRSYNC);
    let (overlay, _) = with_files(&world, overlay, &[], || {});
    assert!(overlay.read_only());
    assert_eq!(overlay.synchrony().unwrap().get(), DIRSYNC);
    overlay.remount(false).unwrap();
    world.write_file("/m/new", b"new");
    // One without a work directory never changes.
    common::unmount(&world, "/m");
    let overlay = mount(&world, "/m", "lowerdir=/a:/b").unwrap();
    let (overlay, _) = with_files(&world, overlay, &[], || {});
    assert_eq!(overlay.remount(false), Err(Errno::EROFS));
}

/// What nobody waited for may be lost once the machine stops, but not with a
/// change of the kernel.
#[test]
fn a_volatile_overlay() {
    let world = world();
    let options = format!("{LAYERS},volatile");
    let overlay = mount(&world, "/m", &options).unwrap();
    world.write_file("/m/kept", b"kept");
    let (first, _) = with_files(&world, overlay, &["/m/kept"], || {});
    assert_eq!(world.read_file("/m/kept").unwrap(), b"kept");
    assert!(first.options().contains("volatile"));
    drop(first);
    common::unmount(&world, "/m");
    let again = overlay_at(&world, &options);
    assert_eq!(again, Some(Errno::EINVAL));
}

fn overlay_at(world: &World, options: &str) -> Option<Errno> {
    overlay(world, options).err()
}

/// Two overlays with an index do not share the directory for changes.
#[test]
fn the_directories_stay_taken() {
    let world = world();
    let options = format!("{LAYERS},index=on");
    let overlay = mount(&world, "/m", &options).unwrap();
    let (first, _) = with_files(&world, overlay, &[], || {});
    assert_eq!(overlay_at(&world, &options), Some(Errno::EBUSY));
    drop(first);
    common::unmount(&world, "/m");
    assert_eq!(overlay_at(&world, &options), None);
}
