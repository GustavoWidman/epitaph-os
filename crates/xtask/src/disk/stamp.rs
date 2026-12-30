//! What a test disk was made of, so that a run takes the one that is there if
//! it would make the same.
//!
//! Every boot gets a copy, so an image stays what it was. The file beside it
//! has a hash of all that went into it, which is written after the image and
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
    static MAKER: OnceLock<Option<String>> = OnceLock::new();
    let maker = MAKER.get_or_init(maker).as_deref();
    make_once_by(maker, image, tree, size, esp, make)
}

/// Without a `maker` there is no telling what made the image, or when.
fn make_once_by(
    maker: Option<&str>,
    image: &Path,
    tree: Tree,
    size: Size,
    esp: &[(&Path, &str)],
    make: impl FnOnce(Tree, Size) -> Result<(), String>,
) -> Result<(), String> {
    let hash = maker
        .map(|maker| hash(maker, &tree, &size, esp))
        .transpose()?;
    let expected = || hash.as_deref().and_then(|hash| text(hash, image));
    let stamp = image.with_extension("stamp");
    let said = fs::read_to_string(&stamp).ok();
    if said.is_some() && said == expected() {
        eprintln!("unchanged: {}", image.display());
        return Ok(());
    }
    match fs::remove_file(&stamp) {
        Err(err) if err.kind() != ErrorKind::NotFound => {
            return Err(format!("failed to remove {}: {err}", stamp.display()));
        }
        _ => {}
    }
    make(tree, size)?;
    match expected() {
        Some(text) => write_file(&stamp, text.as_bytes()),
        None => Ok(()),
    }
}

/// What the stamp of `image` has if that is as it was when it was made. Who
/// writes to an image makes it another one.
fn text(hash: &str, image: &Path) -> Option<String> {
    let image = fs::metadata(image).ok()?;
    let (len, seconds, nanos) = (image.len(), image.mtime(), image.mtime_nsec());
    Some(format!("{hash} {len} {seconds}.{nanos:09}\n"))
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

fn hash(maker: &str, tree: &Tree, size: &Size, esp: &[(&Path, &str)]) -> Result<String, String> {
    let mut hash = Sha256::new();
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
            Node::Directory { permissions } => add(format!("directory {permissions:o}").as_bytes()),
            Node::File { permissions, data } => {
                add(format!("file {permissions:o}").as_bytes());
                add(data);
            }
            Node::Symlink { target } => add(format!("link {target}").as_bytes()),
            Node::CharDevice {
                permissions,
                device,
            } => {
                add(format!("device {permissions:o} {}:{}", device.major, device.minor).as_bytes());
            }
        }
    }
    for (source, path) in esp {
        add(path.as_bytes());
        add(b"on the ESP");
        add(&read(source)?);
    }
    Ok(hex(hash.finalize()))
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
    use crate::disk::{fsck, write_disk, MIB};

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
            make_once_by(Some(maker), &image, tree, size, esp, |_, _| {
                is_made = true;
                write_file(&image, b"an image")
            })
            .unwrap();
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
        let cut = make_once_by(Some("another"), &image, tree(), size(), &[], |_, _| {
            Err("the maker was killed".into())
        });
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
            make_once_by(None, &image, tree(), size(), &[], |_, _| {
                is_made = true;
                write_file(&image, b"an image")
            })
            .unwrap();
            assert!(is_made);
        }
    }

    #[test]
    fn this_host_tells_what_makes_an_image() {
        assert!(maker().is_some());
    }
}
