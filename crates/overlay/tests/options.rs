//! The options of a mount: what they mean, and which are refused.

mod common;

use abi::Errno;
use common::{asked, mkdirs, mount, overlay, setxattr, unmount, World};
use cred::{Capability, Cred};
use overlay::options::{split, split_lower, Redirect};
use vfs::FileSystem;

fn world() -> World {
    let world = World::new();
    mkdirs(
        &world,
        &["/a", "/b", "/c", "/u", "/w", "/m", "/a:b", "/u/in", "/a/in"],
    );
    world
}

fn options(world: &World, options: &str) -> String {
    overlay(world, options).unwrap().options()
}

#[test]
fn a_comma_after_a_backslash_is_part_of_the_value() {
    let parts = |text: &'static str| -> Vec<(String, Option<String>)> {
        let text_of = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let options = split(text.as_bytes());
        options
            .map(|(key, value)| (text_of(key), value.map(text_of)))
            .collect()
    };
    let pair = |key: &str, value: Option<&str>| (key.to_string(), value.map(str::to_string));
    assert_eq!(
        parts(r"lowerdir=/a\,b,volatile,,xino=on"),
        [
            pair("lowerdir", Some(r"/a\,b")),
            pair("volatile", None),
            pair("xino", Some("on")),
        ],
    );
    assert_eq!(parts(r"a=\\,b"), [pair("a", Some(r"\\")), pair("b", None)]);
}

#[test]
fn colons_separate_lower_layers() {
    let lower = |text: &str| {
        split_lower(text.as_bytes()).map(|layers| {
            let text_of = |name| String::from_utf8(name).unwrap();
            let layers = layers.into_iter().map(|(name, data)| (text_of(name), data));
            layers.collect::<Vec<_>>()
        })
    };
    let one = |name: &str, data| (name.to_string(), data);
    assert_eq!(lower("/a"), Ok(vec![one("/a", false)]));
    assert_eq!(lower("/a:/b"), Ok(vec![one("/a", false), one("/b", false)]));
    assert_eq!(
        lower(r"/a\:b:/c"),
        Ok(vec![one(r"/a\:b", false), one("/c", false)])
    );
    assert_eq!(
        lower("/a:/b::/c::/d"),
        Ok(vec![
            one("/a", false),
            one("/b", false),
            one("/c", true),
            one("/d", true)
        ]),
    );
    for wrong in [":/a", "/a:", "/a::", "/a:::/b", "/a::/b:/c", "::/a"] {
        assert_eq!(lower(wrong), Err(Errno::EINVAL), "{wrong}");
    }
    let many = vec!["/a"; 501].join(":");
    assert_eq!(lower(&many), Err(Errno::EINVAL));
}

#[test]
fn the_mount_shows_its_options() {
    let world = world();
    assert_eq!(
        options(&world, r"lowerdir=/a\:b:/b,upperdir=/u,workdir=/w"),
        r",lowerdir=/a\134:b:/b,upperdir=/u,workdir=/w",
    );
    assert_eq!(
        options(
            &world,
            "lowerdir=/a:/b,upperdir=/u,workdir=/w,metacopy=on,volatile"
        ),
        ",lowerdir=/a:/b,upperdir=/u,workdir=/w,redirect_dir=on,metacopy=on,fsync=volatile",
    );
    assert_eq!(
        options(&world, "lowerdir+=/a,lowerdir+=/b,datadir+=/c"),
        ",lowerdir+=/a,lowerdir+=/b,datadir+=/c,redirect_dir=on",
    );
    // Without an upper layer there is nothing to choose.
    assert_eq!(
        options(
            &world,
            "lowerdir=/a:/b,index=on,volatile,redirect_dir=nofollow"
        ),
        ",lowerdir=/a:/b,redirect_dir=nofollow",
    );
}

#[test]
fn what_contradicts_itself_is_refused() {
    let world = world();
    let layers = "lowerdir=/a,upperdir=/u,workdir=/w";
    for wrong in [
        "",
        "upperdir=/u,workdir=/w",
        "lowerdir=/a",
        "lowerdir=/a,upperdir=/u",
        "lowerdir=/a::/b,upperdir=/u",
        "lowerdir=::/a",
        "lowerdir=/a:/b,workdir",
        "lowerdir=/a,upperdir=/u,workdir=/u",
        "lowerdir=/a,upperdir=/u,workdir=/u/in",
        "lowerdir=/a,upperdir=/u/in,workdir=/u",
        "lowerdir=/a:/b,frobnicate",
        "lowerdir=/a:/b,lowerdir+=/c",
        "datadir+=/a,lowerdir+=/b",
        &format!("{layers},index=maybe"),
        &format!("{layers},redirect_dir"),
        &format!("{layers},metacopy=on,redirect_dir=off"),
        &format!("{layers},userxattr,metacopy=on"),
        &format!("{layers},userxattr,redirect_dir=on"),
        &format!("{layers},nfs_export=on,index=off"),
        &format!("{layers},nfs_export=on,metacopy=on"),
    ] {
        let refused = overlay(&world, wrong).err();
        assert_eq!(refused, Some(Errno::EINVAL), "{wrong}");
    }
    assert_eq!(
        overlay(&world, "lowerdir=/a:/no").err(),
        Some(Errno::ENOENT)
    );
    for overlapping in [
        "lowerdir=/a:/a",
        "lowerdir=/a:/a/in",
        "lowerdir=/u/in,upperdir=/u,workdir=/w",
        "lowerdir=/u,upperdir=/u,workdir=/w",
    ] {
        let refused = overlay(&world, overlapping).err();
        assert_eq!(refused, Some(Errno::ELOOP), "{overlapping}");
    }
    // The upper layer may be in a lower one, where nothing looks at it.
    assert!(overlay(&world, "lowerdir=/a,upperdir=/a/in,workdir=/w").is_ok());
}

#[test]
fn only_an_administrator_follows_redirects() {
    let mut world = world();
    let mut user = Cred::root();
    user.effective = user.effective & !cred::CapSet::of(&[Capability::SysAdmin]);
    world.cred = std::sync::Arc::new(user);
    let layers = "lowerdir=/a,upperdir=/u,workdir=/w";
    for wrong in [
        "redirect_dir=on",
        "metacopy=on",
        "redirect_dir=follow",
        "verity=on",
    ] {
        let refused = overlay(&world, &format!("{layers},{wrong}")).err();
        assert_eq!(refused, Some(Errno::EPERM), "{wrong}");
    }
    // Without the privilege to write its attributes it does without.
    let mut asked = asked(&world, layers).unwrap();
    asked.settle(&world.cred).unwrap();
    assert_eq!(asked.config.redirect, Redirect::Follow);
    let shown = options(&world, layers);
    assert!(
        shown.ends_with(",redirect_dir=nofollow,uuid=null"),
        "{shown}"
    );
    assert!(options(&world, &format!("{layers},userxattr")).ends_with(",userxattr"));
}

#[test]
fn an_overlay_is_on_top_of_one_other_at_most() {
    let world = world();
    mkdirs(&world, &["/n", "/o"]);
    mount(&world, "/m", "lowerdir=/a:/b").unwrap();
    mount(&world, "/n", "lowerdir=/m:/c").unwrap();
    let refused = mount(&world, "/o", "lowerdir=/n:/c").err();
    assert_eq!(refused, Some(Errno::EINVAL));
    let refused = mount(&world, "/o", "lowerdir=/c,upperdir=/m,workdir=/w").err();
    assert_eq!(refused, Some(Errno::EINVAL));
}

#[test]
fn an_index_is_for_one_mount_and_one_set_of_layers() {
    let world = world();
    let layers = "lowerdir=/a,upperdir=/u,workdir=/w,index=on";
    mount(&world, "/m", layers).unwrap();
    assert_eq!(overlay(&world, layers).err(), Some(Errno::EBUSY));
    assert!(overlay(&world, "lowerdir=/b,upperdir=/u,workdir=/w").is_ok());
    unmount(&world, "/m");
    assert!(overlay(&world, layers).is_ok());
    let other = overlay(&world, "lowerdir=/b,upperdir=/u,workdir=/w,index=on");
    assert_eq!(other.err(), Some(Errno::ESTALE));
}

#[test]
fn layers_of_a_mount_that_did_not_care_are_not_mounted_again() {
    let world = world();
    let layers = "lowerdir=/a,upperdir=/u,workdir=/w";
    drop(overlay(&world, &format!("{layers},volatile")).unwrap());
    assert!(world.stat("/w/work/incompat/volatile/dirty").is_ok());
    assert_eq!(overlay(&world, layers).err(), Some(Errno::EINVAL));
    world.rename("/w/work/incompat", "/incompat", 0).unwrap();
    assert!(overlay(&world, layers).is_ok());
}

#[test]
fn an_overlay_keeps_its_number() {
    let world = world();
    let fsid = |options: &str| overlay(&world, options).unwrap().stats().unwrap().fsid;
    let layers = "lowerdir=/a,upperdir=/u,workdir=/w";
    let number = fsid(layers);
    assert_eq!(fsid(layers), number);
    let of_upper = world.vfs.root().filesystem().stats().unwrap().fsid;
    assert_eq!(fsid(&format!("{layers},uuid=null")), of_upper);
    assert_ne!(number, of_upper);
    // One that was in use before overlays had numbers goes without.
    mkdirs(&world, &["/v", "/x"]);
    setxattr(&world, "/v", "trusted.overlay.impure", b"y").unwrap();
    let old = "lowerdir=/a,upperdir=/v,workdir=/x";
    assert_eq!(fsid(old), of_upper);
    assert_ne!(fsid(&format!("{old},uuid=on")), of_upper);
}
