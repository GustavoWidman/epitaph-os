//! Random changes of an overlay and of a plain filesystem, which have to
//! look the same after each of them and after a mount anew. Now and then the
//! upper layer becomes a lower one, as when a container becomes an image.

mod common;

use std::sync::Arc;

use abi::{Errno, OpenFlags};
use common::{acl, mkdirs, mount, setxattr, survey, unmount, write_at, World};
use common::{ACCESS_ACL, DEFAULT_ACL};
use overlay::Overlay;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const NAMES: [&str; 4] = ["a", "b", "c", "d"];

/// A path of one to three components.
fn path(rng: &mut Rng) -> String {
    let depth = 1 + rng.below(3);
    (0..depth)
        .map(|_| format!("/{}", NAMES[rng.below(NAMES.len())]))
        .collect()
}

struct Case {
    options: &'static str,
    /// Whether a file of a lower layer may have more than one name.
    links: bool,
    /// Whether each layer is on a filesystem of its own.
    apart: bool,
}

struct Rig {
    world: World,
    case: Case,
    layers: usize,
    overlay: Option<Arc<Overlay>>,
    /// Where the changes go that are compared with those of `/plain`.
    root: &'static str,
}

impl Rig {
    fn new(case: Case, seed: u64) -> Rig {
        let world = World::new();
        mkdirs(&world, &["/plain", "/m", "/base"]);
        let mut rig = Rig {
            world,
            case,
            layers: 0,
            overlay: None,
            root: "/base",
        };
        // What the lowest layer has.
        let mut rng = Rng(seed);
        for _ in 0..150 {
            rig.step(&mut rng);
        }
        rig.root = "/m";
        rig.mount();
        rig.check("the first mount");
        rig
    }

    fn mount(&mut self) {
        let (world, top) = (&self.world, self.layers);
        let base = format!("/l{top}");
        if world.stat(&base).is_err() {
            world.mkdir(&base).unwrap();
            if self.case.apart {
                let fs = world.tmpfs(100 + top as u32);
                let place = world.lookup(&base).unwrap();
                world
                    .mounts
                    .mount(&place, fs, vfs::MountFlags::default())
                    .unwrap();
            }
            mkdirs(world, &[&format!("{base}/u"), &format!("{base}/w")]);
        }
        let lower: Vec<String> = (0..top).rev().map(|at| format!("/l{at}/u")).collect();
        let lower = [lower, vec!["/base".into()]].concat().join(":");
        let options = format!(
            "lowerdir={lower},upperdir={base}/u,workdir={base}/w{}",
            self.case.options
        );
        self.overlay = Some(mount(world, "/m", &options).unwrap());
    }

    fn unmount(&mut self) {
        self.overlay = None;
        unmount(&self.world, "/m");
    }

    /// Does the same on both sides, and checks that the same came of it.
    fn both(&self, what: &str, change: impl Fn(&World, &str) -> Result<(), Errno>) {
        let on_overlay = change(&self.world, self.root);
        if on_overlay == Err(Errno::EXDEV) {
            assert!(!self.case.options.contains("redirect_dir=on"), "{what}");
            return;
        }
        let on_plain = change(&self.world, "/plain");
        assert_eq!(on_overlay, on_plain, "{what}");
    }

    fn step(&self, rng: &mut Rng) -> String {
        let (one, other) = (path(rng), path(rng));
        let byte = [rng.next() as u8];
        let number = rng.below(20000);
        match rng.below(if self.case.links { 19 } else { 13 }) {
            0 | 1 => {
                let what = format!("mkdir {one}");
                self.both(&what, |world, root| world.mkdir(&format!("{root}{one}")));
                what
            }
            2 | 3 => {
                let what = format!("write {one}");
                self.both(&what, |world, root| {
                    let flags = OpenFlags::O_WRONLY | OpenFlags::O_CREAT | OpenFlags::O_TRUNC;
                    let fd = world.open(&format!("{root}{one}"), flags, 0o644)?;
                    world.file(fd).write(&byte.repeat(number))?;
                    world.files.close(fd)
                });
                what
            }
            4 => {
                let what = format!("write into {one}");
                self.both(&what, |world, root| {
                    write_at(world, &format!("{root}{one}"), &byte, number as u64)
                });
                what
            }
            5 => {
                let what = format!("unlink {one}");
                self.both(&what, |world, root| world.unlink(&format!("{root}{one}")));
                what
            }
            6 => {
                let what = format!("rmdir {one}");
                self.both(&what, |world, root| world.rmdir(&format!("{root}{one}")));
                what
            }
            7 | 8 => {
                let what = format!("rename {one} {other}");
                self.both(&what, |world, root| {
                    world.rename(&format!("{root}{one}"), &format!("{root}{other}"), 0)
                });
                what
            }
            9 => {
                let what = format!("exchange {one} {other}");
                self.both(&what, |world, root| {
                    let (one, other) = (format!("{root}{one}"), format!("{root}{other}"));
                    world.rename(&one, &other, vfs::RENAME_EXCHANGE)
                });
                what
            }
            10 => {
                let what = format!("chmod {one}");
                self.both(&what, |world, root| {
                    let found = world.lookup(&format!("{root}{one}"))?;
                    found.chmod(&world.cred, 0o600 + u32::from(byte[0] % 0o100))
                });
                what
            }
            11 => {
                let what = format!("setxattr {one}");
                self.both(&what, |world, root| {
                    world.lookup(&format!("{root}{one}"))?;
                    setxattr(world, &format!("{root}{one}"), "user.note", &byte)
                });
                what
            }
            12 => {
                let name = [ACCESS_ACL, DEFAULT_ACL][usize::from(byte[0] >> 7)];
                let what = format!("setxattr {one} {name}");
                let list = acl(0o640, byte[0].into(), u16::from(byte[0]) & 7);
                self.both(&what, |world, root| {
                    world.lookup(&format!("{root}{one}"))?;
                    setxattr(world, &format!("{root}{one}"), name, &list)
                });
                what
            }
            _ => {
                let what = format!("link {one} {other}");
                self.both(&what, |world, root| {
                    world.link(&format!("{root}{one}"), &format!("{root}{other}"))
                });
                what
            }
        }
    }

    fn check(&self, after: &str) {
        let plain = survey(&self.world, "/plain");
        let merged = survey(&self.world, "/m");
        for (path, seen) in &plain {
            let mut merged = merged.get(path).cloned();
            if let (Some(merged), false) = (&mut merged, self.case.links) {
                merged.nlink = seen.nlink;
            }
            assert_eq!(merged.as_ref(), Some(seen), "{path} after {after}");
        }
        for path in merged.keys() {
            assert!(plain.contains_key(path), "{path} is back after {after}");
        }
    }

    /// Nothing is left of what was made on the way.
    fn check_work(&self) {
        let base = format!("/l{}/w/work", self.layers);
        let left = self.world.list(&base);
        assert_eq!(left.len(), 2, "{left:?} is left in the work directory");
    }
}

fn churn(case: Case, seeds: u64) {
    let (options, links, apart) = (case.options, case.links, case.apart);
    for seed in 1..=seeds {
        let case = Case {
            options,
            links,
            apart,
        };
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut rig = Rig::new(case, rng.next() | 1);
        let mut log = Vec::new();
        for step in 1..=400 {
            rig.world.clock.advance(1);
            log.push(rig.step(&mut rng));
            if step % 10 == 0 || rng.below(20) == 0 {
                rig.check(&format!(
                    "seed {seed}: {:#?}",
                    &log[log.len().saturating_sub(30)..]
                ));
                rig.check_work();
            }
            if step % 40 == 0 {
                rig.unmount();
                // A name that only the index leads to a copy has none of it
                // in the layer.
                let commits = step % 80 == 0 && !links;
                rig.layers += usize::from(commits);
                rig.mount();
                log.push(format!("mount anew, with a new layer: {commits}"));
                rig.check(&format!(
                    "seed {seed}: {:#?}",
                    &log[log.len().saturating_sub(60)..]
                ));
            }
        }
    }
}

#[test]
fn defaults() {
    churn(
        Case {
            options: "",
            links: false,
            apart: false,
        },
        40,
    );
}

#[test]
fn layers_on_filesystems_of_their_own() {
    for options in ["", ",xino=on", ",xino=auto,redirect_dir=on"] {
        churn(
            Case {
                options,
                links: false,
                apart: true,
            },
            15,
        );
    }
}

#[test]
fn directories_that_move() {
    churn(
        Case {
            options: ",redirect_dir=on",
            links: false,
            apart: false,
        },
        40,
    );
}

#[test]
fn files_without_their_data() {
    churn(
        Case {
            options: ",redirect_dir=on,metacopy=on",
            links: false,
            apart: false,
        },
        40,
    );
}

#[test]
fn an_index_keeps_links_together() {
    for options in [",redirect_dir=on,index=on", ",metacopy=on,index=on"] {
        churn(
            Case {
                options,
                links: true,
                apart: false,
            },
            100,
        );
    }
}

/// Threads copy files up, move the directories they are in and remove them,
/// all at once: none waits forever, and what is there can be told.
#[test]
fn threads_at_once() {
    vfs::set_sleep(vfs::Sleep {
        wait: |_, _, _| {
            std::thread::yield_now();
            false
        },
        wake: |_| {},
    });
    let world = World::new();
    mkdirs(
        &world,
        &["/b", "/u", "/w", "/m", "/b/x", "/b/y", "/b/x/in", "/b/y/in"],
    );
    for dir in ["/b/x/in", "/b/y/in"] {
        for number in 0..40 {
            world.write_file(&format!("{dir}/{number}"), &[b'x'; 9000]);
        }
    }
    let options = "lowerdir=/b,upperdir=/u,workdir=/w,redirect_dir=on,metacopy=on";
    mount(&world, "/m", options).unwrap();
    std::thread::scope(|scope| {
        for thread in 1..=6u64 {
            let world = &world;
            scope.spawn(move || {
                let mut rng = Rng(thread.wrapping_mul(0x9e37_79b9_7f4a_7c15));
                for _ in 0..3000 {
                    let dir = ["/m/x/in", "/m/y/in", "/m/x", "/m/y"][rng.below(4)];
                    let other = ["/m/x/in", "/m/y/in"][rng.below(2)];
                    let file = format!("{dir}/{}", rng.below(40));
                    let to = format!("{other}/{}", rng.below(40));
                    // Any of them may fail, as another thread was there first.
                    let _ = match rng.below(9) {
                        0 => write_at(world, &file, b"y", 0),
                        8 => world
                            .open(&file, OpenFlags::O_WRONLY | OpenFlags::O_CREAT, 0o644)
                            .and_then(|fd| world.files.close(fd)),
                        1 => world.rename(&file, &to, 0),
                        2 => world.rename("/m/x/in", "/m/y/in", vfs::RENAME_EXCHANGE),
                        3 => world.rename("/m/x", "/m/y", vfs::RENAME_EXCHANGE),
                        4 => world.unlink(&file),
                        5 => world.link(&file, &to),
                        6 => world
                            .lookup(&file)
                            .and_then(|found| found.chmod(&world.cred, 0o600)),
                        _ => world.open(dir, OpenFlags::O_RDONLY, 0).and_then(|fd| {
                            let listed = common::world::getdents(&world.file(fd), 4096);
                            world.files.close(fd)?;
                            listed.map(drop)
                        }),
                    };
                }
            });
        }
    });
    let before = survey(&world, "/m");
    assert!(before.len() > 4);
    unmount(&world, "/m");
    mount(&world, "/m", options).unwrap();
    assert_eq!(survey(&world, "/m"), before);
}
