//! What a test disk was made of, so that a run takes the one that is there if
//! it would make the same, or puts only the programs that changed into it.
//!
//! Every boot gets a copy, so an image stays what it was. The file beside it
//! has hashes of all that went into it, which are written after the image and
//! removed before another one is made: an image that was cut off has none.
//! Nobody waits until the host's disk has an image, so one of an earlier start
//! of the host counts as lost.

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use cpio::Device;
use sha2::{Digest, Sha256};

use super::{write_file, Size};
use crate::tree::{read, Node, Tree};

/// Has `make` make the disk at `image` with `tree` and `size`, unless the one
/// that is there was made of the same. `esp` has the files that `make` puts on
/// an ESP, as [`add_esp`](super::add_esp) takes them.
pub(crate) fn make_once(
    image: &Path,
    tree: Tree,
    size: Size,
    esp: &[(&Path, &str)],
    make: impl FnOnce(Tree, Size) -> Result<(), String>,
) -> Result<(), String> {
    make_once_by(known_maker(), image, tree, size, esp, make, None)
}

/// As [`make_once`]. If the image that is there differs from the wanted one only
/// in what some of its [programs](is_program) hold, `replace` puts those into
/// it. They are a small part of an image, and change the most.
pub(crate) fn make_or_replace(
    image: &Path,
    tree: Tree,
    size: Size,
    make: impl FnOnce(Tree, Size) -> Result<(), String>,
    replace: Replace,
) -> Result<(), String> {
    make_once_by(known_maker(), image, tree, size, &[], make, Some(replace))
}

/// Puts files in place of those of the same paths in an image.
type Replace<'a> = &'a dyn Fn(&[(&str, &Node)]) -> Result<(), String>;

/// The programs of the tests, as their images have them.
fn is_program(path: &str) -> bool {
    path == "init" || path.starts_with("tests/") || path.starts_with("libexec/")
}

/// Without a `maker` there is no telling what made the image, or when.
fn make_once_by(
    maker: Option<&str>,
    image: &Path,
    tree: Tree,
    size: Size,
    esp: &[(&Path, &str)],
    make: impl FnOnce(Tree, Size) -> Result<(), String>,
    replace: Option<Replace>,
) -> Result<(), String> {
    let hashes = maker
        .map(|maker| Hashes::of(maker, &tree, &size, esp))
        .transpose()?;
    let expected = || hashes.as_ref().and_then(|hashes| hashes.text(image));
    let stamp = image.with_extension("stamp");
    let said = fs::read_to_string(&stamp).ok();
    let wanted = expected();
    if said.is_some() && said == wanted {
        eprintln!("unchanged: {}", image.display());
        return Ok(());
    }
    let changed = replace.and_then(|replace| {
        let paths = changed_programs(said.as_deref()?, wanted.as_deref()?)?;
        Some((replace, paths))
    });
    match fs::remove_file(&stamp) {
        Err(err) if err.kind() != ErrorKind::NotFound => {
            return Err(format!("failed to remove {}: {err}", stamp.display()));
        }
        _ => {}
    }
    match changed {
        Some((replace, paths)) => {
            let files: Vec<(&str, &Node)> = paths
                .iter()
                .filter_map(|path| Some((*path, tree.get(*path)?)))
                .collect();
            replace(&files)?;
            eprintln!("{} programs changed: {}", files.len(), image.display());
        }
        None => make(tree, size)?,
    }
    match expected() {
        Some(text) => write_file(&stamp, text.as_bytes()),
        None => Ok(()),
    }
}

/// The programs that `wanted` has with other hashes than `said`, both the text
/// of a stamp, if that is all they differ in.
fn changed_programs<'a>(said: &str, wanted: &'a str) -> Option<Vec<&'a str>> {
    let (mut said, mut wanted) = (said.lines(), wanted.lines());
    if said.next()? != wanted.next()? {
        return None;
    }
    let mut changed = Vec::new();
    loop {
        match (said.next(), wanted.next()) {
            (None, None) => return Some(changed),
            (Some(said), Some(wanted)) => {
                let ((old, path), (new, same)) = (said.split_once(' ')?, wanted.split_once(' ')?);
                if path != same {
                    return None;
                }
                if old != new {
                    changed.push(same);
                }
            }
            _ => return None,
        }
    }
}

fn known_maker() -> Option<&'static str> {
    static MAKER: OnceLock<Option<String>> = OnceLock::new();
    MAKER.get_or_init(maker).as_deref()
}

/// The program that makes the images, the tools that it does so with, and the
/// start of the host that they are from.
fn maker() -> Option<String> {
    let program = fs::read(env::current_exe().ok()?).ok()?;
    let tools = env::split_paths(&env::var_os("PATH")?)
        .find_map(|dir| dir.join("mke2fs").canonicalize().ok())?;
    let start = match env::consts::OS {
        "linux" => fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?,
        "macos" => {
            let output = Command::new("/usr/sbin/sysctl")
                .args(["-n", "kern.bootsessionuuid"])
                .output();
            String::from_utf8(output.ok()?.stdout).ok()?
        }
        _ => return None,
    };
    let start = Some(start.trim()).filter(|start| !start.is_empty())?;
    let program = hex(Sha256::digest(program));
    Some(format!("{program} {} {start}", tools.display()))
}

/// Of all that goes into an image.
struct Hashes {
    /// The paths of the programs and what each holds.
    programs: Vec<(String, String)>,
    /// All else, with the modes of the programs.
    rest: String,
}

impl Hashes {
    fn of(maker: &str, tree: &Tree, size: &Size, esp: &[(&Path, &str)]) -> Result<Self, String> {
        let mut hash = Sha256::new();
        let mut programs = Vec::new();
        // With its length, so that no two lists of parts are the same bytes.
        let mut add = |part: &[u8]| {
            hash.update((part.len() as u64).to_le_bytes());
            hash.update(part);
        };
        add(maker.as_bytes());
        let Size { inodes, fs_bytes } = size;
        add(format!("{inodes} {fs_bytes}").as_bytes());
        for (path, node) in tree {
            add(path.as_bytes());
            match node {
                Node::Directory { permissions } => {
                    add(format!("directory {permissions:o}").as_bytes());
                }
                Node::File { permissions, data } if is_program(path) => {
                    add(format!("program {permissions:o}").as_bytes());
                    programs.push((path.clone(), hex(Sha256::digest(data))));
                }
                Node::File { permissions, data } => {
                    add(format!("file {permissions:o}").as_bytes());
                    add(data);
                }
                Node::Symlink { target } => add(format!("link {target}").as_bytes()),
                Node::CharDevice {
                    permissions,
                    device,
                } => {
                    let Device { major, minor } = device;
                    add(format!("device {permissions:o} {major}:{minor}").as_bytes());
                }
            }
        }
        for (source, path) in esp {
            add(path.as_bytes());
            add(b"on the ESP");
            add(&read(source)?);
        }
        let rest = hex(hash.finalize());
        Ok(Self { programs, rest })
    }

    /// What the stamp of `image` has if that is as it was when it was made. Who
    /// writes to an image makes it another one.
    fn text(&self, image: &Path) -> Option<String> {
        let image = fs::metadata(image).ok()?;
        let (len, seconds, nanos) = (image.len(), image.mtime(), image.mtime_nsec());
        let mut text = format!("{} {len} {seconds}.{nanos:09}\n", self.rest);
        for (path, hash) in &self.programs {
            text += &format!("{hash} {path}\n");
        }
        Some(text)
    }
}

fn hex(hash: impl AsRef<[u8]>) -> String {
    hash.as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::disk::{
        debugfs, file_of, filesystem, fsck, replace_files, write_disk, GPT_BYTES, MIB,
    };

    fn size() -> Size {
        Size {
            inodes: 64,
            fs_bytes: 16 * MIB,
        }
    }

    fn tree() -> Tree {
        Tree::from([
            ("libexec".into(), Node::directory(0o755)),
            ("libexec/program".into(), Node::file(0o755, "a program")),
            ("libexec/link".into(), Node::symlink("program")),
        ])
    }

    /// A directory for the images of a test, which goes with it.
    struct Images(PathBuf);

    impl Images {
        fn new(name: &str) -> Self {
            let dir = env::temp_dir().join(format!("epitaph-stamp-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        /// Whether it takes a new image for these inputs. That holds nothing.
        fn is_made(&self, maker: &str, tree: Tree, size: Size, esp: &[(&Path, &str)]) -> bool {
            let image = self.0.join("disk.img");
            let mut is_made = false;
            let make = |_, _| {
                is_made = true;
                write_file(&image, b"an image")
            };
            make_once_by(Some(maker), &image, tree, size, esp, make, None).unwrap();
            is_made
        }
    }

    impl Drop for Images {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// As each run makes its disks, with real ones.
    #[test]
    fn only_the_disk_whose_input_changed_is_written() {
        let images = Images::new("written");
        let run = |programs: [&str; 2]| {
            ["disk", "nixos"]
                .map(|name| images.0.join(format!("{name}.img")))
                .into_iter()
                .zip(programs)
                .map(|(image, program)| {
                    let mut tree = tree();
                    tree.insert("libexec/program".into(), Node::file(0o755, program));
                    make_once(&image, tree, size(), &[], |tree, size| {
                        write_disk(&image, &tree, &size).map(drop)
                    })
                    .unwrap();
                    fsck(&image).unwrap();
                    // Whatever is written to a file or in its place shows here.
                    let file = fs::metadata(&image).unwrap();
                    (file.ino(), file.ctime(), file.ctime_nsec())
                })
                .collect::<Vec<_>>()
        };
        let first = run(["a program", "a program"]);
        assert_eq!(run(["a program", "a program"]), first);
        let second = run(["a program", "another one"]);
        assert_eq!(second[0], first[0]);
        assert_ne!(second[1], first[1]);
        assert_eq!(run(["a program", "another one"]), second);
    }

    /// The first image is made, and another that differs in its programs is the
    /// same file with those in it.
    #[test]
    fn programs_that_changed_go_into_the_image_that_is_there() {
        let images = Images::new("replaced");
        let image = images.0.join("disk.img");
        let zeros = [vec![1; 5000], vec![0; 9000]].concat();
        let run = |edit: &dyn Fn(&mut Tree)| {
            let mut tree = tree();
            tree.insert("init".into(), Node::file(0o755, "the runner"));
            tree.insert("etc".into(), Node::directory(0o755));
            tree.insert("etc/file".into(), Node::file(0o644, "a file"));
            edit(&mut tree);
            let mut is_made = false;
            let make = |tree: Tree, size: Size| {
                is_made = true;
                write_disk(&image, &tree, &size).map(drop)
            };
            let replace = |files: &[(&str, &Node)]| replace_files(&image, files);
            make_or_replace(&image, tree, size(), make, &replace).unwrap();
            fsck(&image).unwrap();
            is_made
        };
        let program = |data: &[u8]| Node::file(0o755, data);
        let holds = |path: &str, data: &[u8]| {
            let partition = images.0.join("partition");
            let whole = fs::read(&image).unwrap();
            write_file(&partition, &whole[GPT_BYTES as usize..]).unwrap();
            // debugfs copies a whole block of a file that is in its inode.
            let found = file_of(&partition, path, &images.0.join("copy")).unwrap();
            assert!(found.starts_with(data), "{path}");
            let commands = format!("stat {path}\n");
            let stat = debugfs(&filesystem(&image).unwrap(), false, &commands).unwrap();
            let size = format!("Size: {}\n", data.len());
            for part in ["Mode:  0755", "User:     0   Group:     0", &size] {
                assert!(stat.contains(part), "{part} of {stat}");
            }
        };
        assert!(run(&|_| {}));
        let edit = |tree: &mut Tree| {
            tree.insert("init".into(), program(b"another runner"));
            tree.insert("libexec/program".into(), program(&zeros));
        };
        assert!(!run(&edit));
        holds("/init", b"another runner");
        holds("/libexec/program", &zeros);
        assert!(!run(&edit));
        // What is no program, and a program more or with another mode, takes
        // a new image.
        let other: [&dyn Fn(&mut Tree); 3] = [
            &|tree| drop(tree.insert("etc/file".into(), Node::file(0o644, "b file"))),
            &|tree| drop(tree.insert("libexec/more".into(), program(b"more"))),
            &|tree| drop(tree.insert("init".into(), Node::file(0o700, "the runner"))),
        ];
        for edit in other {
            assert!(run(edit));
        }
    }

    #[test]
    fn whatever_goes_into_an_image_makes_it_another() {
        let changed = |path: &str, node| {
            let mut tree = tree();
            tree.insert(path.into(), node);
            tree
        };
        let program =
            |permissions, data: &str| changed("libexec/program", Node::file(permissions, data));
        let mut without = tree();
        without.remove("libexec/link");
        let trees = [
            ("data", program(0o755, "A program")),
            ("length", program(0o755, "a program ")),
            ("mode", program(0o4755, "a program")),
            (
                "kind",
                changed("libexec/program", Node::symlink("a program")),
            ),
            ("target", changed("libexec/link", Node::symlink("other"))),
            ("directory", changed("libexec", Node::directory(0o700))),
            ("more", changed("libexec/second", Node::file(0o755, ""))),
            ("less", without),
        ];
        let images = Images::new("another");
        for (name, tree) in trees {
            images.is_made("maker", self::tree(), size(), &[]);
            assert!(!images.is_made("maker", self::tree(), size(), &[]));
            assert!(images.is_made("maker", tree, size(), &[]), "{name}");
        }
        for (name, other) in [
            (
                "inodes",
                Size {
                    inodes: 65,
                    ..size()
                },
            ),
            (
                "bytes",
                Size {
                    fs_bytes: 17 * MIB,
                    ..size()
                },
            ),
        ] {
            images.is_made("maker", tree(), size(), &[]);
            assert!(images.is_made("maker", tree(), other, &[]), "{name}");
        }
        images.is_made("maker", tree(), size(), &[]);
        assert!(images.is_made("another", tree(), size(), &[]));
    }

    #[test]
    fn a_file_on_the_esp_makes_an_image_another() {
        let images = Images::new("esp");
        let kernel = images.0.join("kernel");
        write_file(&kernel, b"a kernel").unwrap();
        let is_made = |path| images.is_made("maker", tree(), size(), &[(&kernel, path)]);
        assert!(is_made("/EFI/linux"));
        assert!(!is_made("/EFI/linux"));
        assert!(is_made("/EFI/plain/linux"));
        write_file(&kernel, b"another kernel").unwrap();
        assert!(is_made("/EFI/plain/linux"));
        assert!(!is_made("/EFI/plain/linux"));
        assert!(images.is_made("maker", tree(), size(), &[]));
    }

    #[test]
    fn an_image_that_was_cut_off_is_made_again() {
        let images = Images::new("cut");
        let is_made = |maker| images.is_made(maker, tree(), size(), &[]);
        assert!(is_made("maker"));
        let image = images.0.join("disk.img");
        let killed = |_, _| Err("the maker was killed".into());
        let cut = make_once_by(Some("another"), &image, tree(), size(), &[], killed, None);
        assert!(cut.is_err());
        // The file is still the first one, but nobody can tell.
        assert!(is_made("maker"));
        assert!(!is_made("maker"));
    }

    #[test]
    fn an_image_that_changed_or_went_is_made_again() {
        let images = Images::new("changed");
        let is_made = || images.is_made("maker", tree(), size(), &[]);
        assert!(is_made());
        let image = images.0.join("disk.img");
        let file = fs::File::options().write(true).open(&image).unwrap();
        file.set_modified(std::time::UNIX_EPOCH).unwrap();
        assert!(is_made());
        assert!(!is_made());
        fs::remove_file(&image).unwrap();
        assert!(is_made());
    }

    #[test]
    fn without_a_known_maker_every_image_is_new() {
        let images = Images::new("unknown");
        let image = images.0.join("disk.img");
        for _ in 0..2 {
            let mut is_made = false;
            let make = |_, _| {
                is_made = true;
                write_file(&image, b"an image")
            };
            make_once_by(None, &image, tree(), size(), &[], make, None).unwrap();
            assert!(is_made);
        }
    }

    #[test]
    fn this_host_tells_what_makes_an_image() {
        assert!(maker().is_some());
    }
}
