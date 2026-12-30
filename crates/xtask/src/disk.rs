//! The data disk of the disk boot: a GPT whose one partition holds an ext4
//! filesystem with what the nix image's initramfs holds (busybox, the test
//! runner as `/init`, the tests under `/tests` and the nix store) and the
//! fixtures under `/fixtures` that the tests read.
//!
//! `/etc/fixtures` records what the tests check: `md5` the fixtures' hashes,
//! one `hash path` a line; `stat` the fields `mke2fs` gave some of them, one
//! path a line, as `path inode mode-in-hex uid gid size links blocks
//! mtime-seconds mtime-nanoseconds`, the nanoseconds in nine digits; and
//! `disk` the bytes of the disk and of its partition. MD5 is the fastest
//! hash busybox has, about a second for the 100 MiB fixture under TCG.
//!
//! `mke2fs -d` takes the files from an archive on its stdin; `debugfs` then
//! sets what the archive does not hold (an owner, an mtime with nanoseconds,
//! `user.*` extended attributes) and `e2fsck -D` indexes the large directory.

mod cairn;
mod stamp;

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write as _};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Output, Stdio};
use std::slice;
use std::thread;
use std::time::Duration;

use regex::Regex;

pub(crate) use self::stamp::make_once;
use self::stamp::make_or_replace;
use crate::image::{write_gpt, Partition};
use crate::initramfs::{packages_root, test_root, TestFile};
use crate::nix_store::{closure, registration, Store};
use crate::platform::Target;
use crate::tree::{read, write_archive, Node, Tree};
use crate::utils::{build_dir, copy_data, path_as_str, run_command, sync, unsynced};

pub(crate) const MIB: u64 = 1024 * 1024;
/// Where the partition starts, and the room after it for the backup GPT.
const GPT_BYTES: u64 = MIB;
const BLOCK_SIZE: u64 = 4096;
/// What `mke2fs` gets of an archive at once.
const ARCHIVE_BUFFER: usize = 1 << 20;
/// The GUID of a disk with a root partition, and of the ESP beside it. Random
/// ones would make each build of a disk another one.
const DISK_GUID: &str = "2d9a7c61-8e14-4f0b-a3d5-7b60c2e9f418";
const ESP_PARTUUID: &str = "c5a8e0b3-1f72-4d96-8b2c-e4730d5f9a16";
/// What a boot may name the root partition and its filesystem by.
pub(crate) const ROOT_PARTUUID: &str = "6f4c2f5e-3a0b-4d7c-9b1e-0a5d5c1f7e21";
pub(crate) const ROOT_UUID: &str = "b1d6f1a4-52c7-4c0e-8f43-9d2a6f0e7c35";
pub(crate) const ROOT_LABEL: &str = "epitaph-root";
/// Free space beyond what the files take, for the tests that write: a
/// file larger than the memory of the pressure boot, the crash tests and
/// the benchmarks.
const ROOM: u64 = 1024 * MIB;
/// Inodes beyond what the files take, for the tests that create files:
/// the benchmark that makes 10,000 of them, among others.
const SPARE_INODES: u64 = 16_384;
/// A disk with much free space has an inode for every this many bytes of it,
/// as `mke2fs` does when it is not told otherwise.
const BYTES_PER_INODE: u64 = 16 * 1024;
/// The tarball in `/fixtures` of the closure of the first program named
/// [`CLOSURE_PROGRAM`], which `disk::bench_untar` unpacks.
const CLOSURE_ARCHIVE: &str = "closure.tar";
const CLOSURE_PROGRAM: &str = "-coreutils-";
/// The size of a filesystem made empty, and of an ext4 one's journal: the
/// smallest that `mke2fs` makes, so that it is checkpointed often.
const EMPTY_BYTES: u64 = 64 * MIB;
const EMPTY_JOURNAL_MIB: u32 = 4;
const FEATURES: &str = "metadata_csum,64bit,extents,huge_file,dir_index,inline_data";
/// The bytes of an inode's `i_block`, which holds a file that is no longer.
const INLINE_ROOM: usize = 60;
/// The bytes of a whole inode, more than any file that Linux keeps in one:
/// such a file goes on among the inode's extended attributes.
const INODE_SIZE: usize = 256;
/// The inode flag of a file that keeps its data in the inode.
const INLINE_DATA: u32 = 0x1000_0000;
/// The inode flag of a file whose block array holds extents, and the first
/// words of one that holds none: the magic number, and room for four.
const EXTENTS: u32 = 0x8_0000;
const EMPTY_EXTENTS: [u64; 2] = [0xf30a, 4];

/// The words of `/fixtures/random`: the `index`th little-endian `u64` of the
/// file is `splitmix64(RANDOM_SEED + index)`. `userspace/tests/disk` computes
/// the same words.
const RANDOM_SEED: u64 = 0x6570_6974_6170_6800;
const RANDOM_BYTES: u64 = 100 * MIB;

/// `/fixtures/sparse`: holes, with islands of one repeated byte at
/// `(offset, length, byte)`.
const SPARSE_BYTES: u64 = 8 * MIB;
const ISLANDS: [(u64, u64, u8); 3] = [
    (0, 4096, b'H'),
    (3 * MIB + 100, 10_000, b'M'),
    (SPARSE_BYTES - 4096, 4096, b'T'),
];

/// Files in `/fixtures/dir`, each named `entry-<n>` and holding its name.
const DIR_ENTRIES: u32 = 10_000;
/// Links in the chain `/fixtures/links/hop-<n>`.
const HOPS: usize = 10;

/// `/fixtures/stat/known` and what `debugfs` sets on it.
const KNOWN_MODE: u32 = 0o640;
const KNOWN_UID: u32 = 1234;
const KNOWN_GID: u32 = 5678;
const KNOWN_MTIME: Duration = Duration::new(1_700_000_000, 123_456_789);

/// The fixtures `/etc/fixtures/md5` holds the hash of.
const HASHED: [&str; 7] = [
    "fixtures/random",
    "fixtures/sparse",
    "fixtures/files/empty",
    "fixtures/files/small",
    "fixtures/files/inline",
    "fixtures/files/block",
    "fixtures/stat/known",
];

/// The fixtures `/etc/fixtures/stat` holds the fields of.
const STATTED: [&str; 7] = [
    "fixtures",
    "fixtures/dir",
    "fixtures/random",
    "fixtures/sparse",
    "fixtures/links/slow",
    "fixtures/xattr/file",
    "fixtures/stat/known",
];

pub(crate) fn disk_image_path(target: Target) -> PathBuf {
    RootFs::Ext4.image_path(target)
}

/// What the partition of a data disk holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RootFs {
    Ext4,
    Cairn,
}

impl RootFs {
    /// The disk that [`build_disk`] makes with it.
    pub(crate) fn image_path(self, target: Target) -> PathBuf {
        match self {
            Self::Ext4 => build_dir(target).join("disk.img"),
            Self::Cairn => cairn::image_path(target),
        }
    }

    /// See [`set_etc`].
    pub(crate) fn set_etc(
        self,
        image: &Path,
        scratch: &Path,
        files: &[(&str, &[u8])],
    ) -> Result<(), String> {
        match self {
            Self::Ext4 => set_etc(image, scratch, files),
            Self::Cairn => cairn::set_etc(image, files),
        }
    }

    /// What `mount` calls it.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Cairn => "cairn",
        }
    }

    /// Makes a small empty filesystem that takes all of the disk at `image`.
    pub(crate) fn make_empty(self, image: &Path) -> Result<(), String> {
        match self {
            Self::Ext4 => make_filesystem(
                image,
                0,
                EMPTY_BYTES,
                &Tree::default(),
                &["-J", &format!("size={EMPTY_JOURNAL_MIB}")],
            )
            .map(drop),
            Self::Cairn => cairn::make_empty(image, EMPTY_BYTES),
        }
    }

    /// Checks the filesystem that a machine left as it powered off.
    pub(crate) fn fsck(self, image: &Path) -> Result<(), String> {
        match self {
            Self::Ext4 => fsck(image),
            Self::Cairn => cairn::fsck(image),
        }
    }

    /// Checks the filesystem that a killed machine left, and what recovery
    /// makes of a copy of it in `scratch`.
    pub(crate) fn recover_copy(self, image: &Path, scratch: &Path) -> Result<(), String> {
        match self {
            Self::Ext4 => recover_copy(image, scratch),
            Self::Cairn => cairn::recover_copy(image, scratch),
        }
    }

    /// Copies the files under `dir` to `scratch`.
    fn extract(self, image: &Path, dir: &str, scratch: &Path) -> Result<(), String> {
        fs::create_dir_all(scratch)
            .map_err(|err| format!("failed to create {}: {err}", scratch.display()))?;
        match self {
            Self::Ext4 => debugfs(
                &filesystem(image)?,
                false,
                &format!("rdump {dir} {}\n", path_as_str(scratch)?),
            )
            .map(drop),
            Self::Cairn => cairn::extract(image, dir, scratch),
        }
    }
}

/// Builds the disk of `target`: `runner` is its `/init`, each `(name, file)`
/// of `tests` is at `/tests/<name>`, each of `programs` likewise at
/// `/libexec/<name>`, and `store` is under `/nix/store`. The programs that the
/// variable of each `(variable, name)` of `tools` lists are at
/// `/nix/profile/<name>` as well.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_disk(
    target: Target,
    root: RootFs,
    deadline: Duration,
    runner: &Path,
    tests: &[TestFile],
    programs: &[(String, PathBuf)],
    store: &Store,
    tools: &[(&str, &str)],
) -> Result<PathBuf, String> {
    let image = root.image_path(target);
    let mut tree = test_root(target, "disk", deadline, runner, tests, store)?;
    // Only tests that choose util-linux should get its mount and umount.
    let always = [
        (target.disk_env(), "disk"),
        (target.filters_env(), "filter"),
    ];
    for (variable, name) in always.iter().chain(tools) {
        let programs = crate::nix_store::fetch(variable)?;
        crate::initramfs::add_store(&mut tree, &programs, &format!("nix/profile/{name}"))?;
    }
    add_fixtures(&mut tree);
    tree.insert(
        format!("fixtures/{CLOSURE_ARCHIVE}"),
        Node::file(0o644, closure_archive(store)?),
    );
    add_programs(&mut tree, programs)?;
    let size = Size::of(&tree, ROOM, None)?;
    tree.insert("etc/fixtures".into(), Node::directory(0o755));
    let disk = format!("{} {}\n", size.disk_bytes(), size.fs_bytes);
    tree.insert("etc/fixtures/disk".into(), Node::file(0o644, disk));
    let hashes = hashes(&tree)?;
    tree.insert("etc/fixtures/md5".into(), Node::file(0o644, hashes));
    match root {
        RootFs::Ext4 => make_or_replace(
            &image,
            tree,
            size,
            |tree, size| write_fixtures_disk(target, &image, tree, &size),
            &|files| replace_files(&image, files),
        )?,
        RootFs::Cairn => make_once(&image, tree, size, &[], |tree, size| {
            cairn::write_disk(&image, &tree, &size)
        })?,
    }
    Ok(image)
}

/// Makes the disk at `image` with `tree` and what the archive of that does not
/// have of the fixtures.
fn write_fixtures_disk(
    target: Target,
    image: &Path,
    tree: Tree,
    size: &Size,
) -> Result<(), String> {
    let fs = write_disk(image, &tree, size)?;
    drop(tree);

    debugfs(&fs, true, &edits())?;
    e2fsck(&fs, "-fyD", &[0, 1])?;
    let stats = STATTED
        .iter()
        .map(|path| stat(&fs, &format!("/{path}")))
        .collect::<Result<Vec<_>, _>>()?;
    check(&stats)?;
    let mut text = String::new();
    for stat in &stats {
        let _ = writeln!(text, "{}", stat.record());
    }
    let staged = build_dir(target).join("disk-stat");
    write_file(&staged, text.as_bytes())?;
    debugfs(
        &fs,
        true,
        &format!("cd /etc/fixtures\nwrite {} stat\n", path_as_str(&staged)?),
    )?;
    let _ = fs::remove_file(&staged);
    e2fsck(&fs, "-fn", &[0])
}

/// Free space on the disk of `cargo xtask run --with`. The host keeps no
/// blocks for it until something is written there.
const PACKAGES_ROOM: u64 = 8 * 1024 * MIB;

/// Builds the disk that `cargo xtask run --with` boots into, with the service
/// manager `manager`, `store` under `/nix/store` and the key `ssh_host_key`
/// for sshd, if it is to run.
pub(crate) fn build_packages_disk(
    target: Target,
    manager: &Path,
    store: &Store,
    ssh_host_key: Option<&Path>,
    disk_size: Option<u64>,
) -> Result<PathBuf, String> {
    let dir = build_dir(target);
    fs::create_dir_all(&dir).map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
    let image = dir.join("root.img");
    let tree = packages_root(target, manager, store, ssh_host_key)?;
    let size = Size::of(&tree, PACKAGES_ROOM, disk_size)?;
    write_disk(&image, &tree, &size)?;
    Ok(image)
}

pub(crate) fn store_image_path(target: Target, suite: &str) -> PathBuf {
    build_dir(target).join(format!("{suite}.img"))
}

/// Free space on the disk of a boot whose tests run nix, for what they
/// build.
const STORE_ROOM: u64 = 512 * MIB;

/// Builds the disk of a boot of `target` whose tests run nix, with `runner`,
/// `tests`, `programs` and `store` laid out as [`build_disk`] does. What nix
/// is to know of the store paths is in `/nix/registration`.
pub(crate) fn build_store_disk(
    target: Target,
    suite: &str,
    deadline: Duration,
    runner: &Path,
    tests: &[TestFile],
    programs: &[(String, PathBuf)],
    store: &Store,
) -> Result<PathBuf, String> {
    let image = store_image_path(target, suite);
    let mut tree = test_root(target, suite, deadline, runner, tests, store)?;
    add_programs(&mut tree, programs)?;
    tree.insert(
        "nix/registration".into(),
        Node::file(0o444, registration(&store.closure)?),
    );
    // LTP probes the subdirectory limit with up to 65,535 directories
    // alongside its filesystem image. Leave an inode for each of them.
    let room = if suite == "apps" { ROOM } else { STORE_ROOM };
    let size = Size::of(&tree, room, None)?;
    make_or_replace(
        &image,
        tree,
        size,
        |tree, size| {
            let fs = write_disk(&image, &tree, &size)?;
            e2fsck(&fs, "-fn", &[0])
        },
        &|files| replace_files(&image, files),
    )?;
    Ok(image)
}

/// Puts each `(name, file)` of `programs` at `/libexec/<name>`.
fn add_programs(tree: &mut Tree, programs: &[(String, PathBuf)]) -> Result<(), String> {
    tree.insert("libexec".into(), Node::directory(0o755));
    for (name, file) in programs {
        if let Some((dir, _)) = name.rsplit_once('/') {
            tree.insert(format!("libexec/{dir}"), Node::directory(0o755));
        }
        tree.insert(format!("libexec/{name}"), Node::file(0o755, read(file)?));
    }
    Ok(())
}

/// How large a filesystem is to be.
pub(crate) struct Size {
    inodes: u64,
    fs_bytes: u64,
}

impl Size {
    /// The requested filesystem size in bytes, or enough for `tree` with
    /// `room` bytes left. Extra space gets inodes for the files it may hold.
    pub(crate) fn of(tree: &Tree, room: u64, requested: Option<u64>) -> Result<Self, String> {
        let files = tree.len() as u64;
        let bytes: u64 = tree
            .values()
            .map(|node| match node {
                Node::File { data, .. } => data.len() as u64,
                _ => BLOCK_SIZE,
            })
            .map(|len| len.next_multiple_of(BLOCK_SIZE))
            .sum();
        // Allow a quarter of the contents for ext4 metadata.
        let minimum = (bytes + bytes / 4).next_multiple_of(MIB);
        let fs_bytes = requested.unwrap_or(minimum + room);
        let free = fs_bytes.checked_sub(minimum).ok_or_else(|| {
            format!(
                "--disk-size {}M is too small: the root filesystem needs at least {}M",
                fs_bytes / MIB,
                minimum / MIB
            )
        })?;
        let inodes = files + files / 4 + SPARE_INODES.max(free / BYTES_PER_INODE);
        if inodes > u64::from(u32::MAX) {
            return Err("root filesystem needs more inodes than ext4 supports".into());
        }
        Ok(Self { inodes, fs_bytes })
    }

    fn disk_bytes(&self) -> u64 {
        GPT_BYTES + self.fs_bytes + GPT_BYTES
    }
}

/// Makes the disk at `image`, a GPT whose one partition holds an ext4
/// filesystem with `tree` in it, and returns that filesystem as e2fsprogs
/// takes it.
pub(crate) fn write_disk(image: &Path, tree: &Tree, size: &Size) -> Result<String, String> {
    let _ = fs::remove_file(image);
    File::create(image)
        .and_then(|file| file.set_len(size.disk_bytes()))
        .map_err(|err| format!("failed to create {}: {err}", image.display()))?;
    write_table(image, 512)?;
    let inodes = size.inodes.to_string();
    make_filesystem(
        image,
        GPT_BYTES,
        size.fs_bytes,
        tree,
        // set_len leaves holes throughout the partition. The GPT touches
        // only its margins, so the inode tables and journal already read zero.
        &[
            "-U",
            ROOT_UUID,
            "-L",
            ROOT_LABEL,
            "-N",
            &inodes,
            "-E",
            // A seed that is not random gives the same tree the same disk.
            &format!("nodiscard,assume_storage_prezeroed=1,hash_seed={ROOT_UUID}"),
        ],
    )
}

/// Makes an ext4 filesystem with `tree` in it, in the `bytes` bytes of the
/// file `image` from `offset` on, with `options` for `mke2fs`, and returns it
/// as e2fsprogs takes it.
fn make_filesystem(
    image: &Path,
    offset: u64,
    bytes: u64,
    tree: &Tree,
    options: &[&str],
) -> Result<String, String> {
    let mut command = unsynced("mke2fs");
    command
        .args(["-q", "-F", "-t", "ext4", "-b", &BLOCK_SIZE.to_string()])
        .args(["-O", FEATURES])
        .args(options)
        .args(["-E", &format!("offset={offset},root_owner=0:0")])
        .args(["-d", "-"])
        .arg(image)
        .arg(format!("{}k", bytes / 1024));
    // The archive is as large as all files together, and nobody else reads it.
    let output = run_with_input(&mut command, |input| {
        write_archive(tree, BufWriter::with_capacity(ARCHIVE_BUFFER, input))?.flush()
    })?;
    if !output.status.success() {
        return Err(format!(
            "mke2fs of {} failed with {}: {}",
            image.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let fs = format!("{}?offset={offset}", path_as_str(image)?);
    debugfs(&fs, true, &lost_tails(tree))?;
    Ok(fs)
}

/// What `debugfs` is to mend after `mke2fs` filled a filesystem from `tree`.
fn lost_tails(tree: &Tree) -> String {
    tree.iter()
        .filter_map(|(path, node)| match node {
            Node::File { data, .. } => Some(lost_tail(path, data)),
            _ => None,
        })
        .collect()
}

/// What `debugfs` is to mend after e2fsprogs 1.47.3 or 1.47.4 wrote `data` to
/// the file at `path` of a filesystem with `inline_data`. They leave out the
/// blocks of zeros a file ends in without counting them in the file's size, and
/// keep a file of nothing else in the inode, where more than [`INLINE_ROOM`]
/// bytes do not fit: such a file becomes one hole.
fn lost_tail(path: &str, data: &[u8]) -> String {
    let block = BLOCK_SIZE as usize;
    let mut commands = String::new();
    let is_zeros = |data: &[u8]| data.iter().all(|&byte| byte == 0);
    if data.is_empty() || !is_zeros(&data[(data.len() - 1) / block * block..]) {
        return commands;
    }
    let mut set = |field: &str, value: u64| {
        let _ = writeln!(commands, "set_inode_field \"/{path}\" {field} {value:#x}");
    };
    set("size", data.len() as u64);
    if data.len() > INLINE_ROOM && is_zeros(data) {
        set("flags", u64::from(EXTENTS));
        for (at, word) in EMPTY_EXTENTS.into_iter().enumerate() {
            set(&format!("block[{at}]"), word);
        }
        let _ = writeln!(commands, "ea_rm \"/{path}\" system.data");
    }
    commands
}

/// Writes the GPT of the disk at `image`, in logical blocks of `block`
/// bytes, over any it has.
pub(crate) fn write_table(image: &Path, block: u64) -> Result<(), String> {
    let failed = |err| format!("failed to clear the GPT of {}: {err}", image.display());
    let file = File::options().write(true).open(image).map_err(failed)?;
    let len = file.metadata().map_err(failed)?.len();
    let zeros = vec![0; GPT_BYTES as usize];
    for at in [0, len - GPT_BYTES] {
        file.write_all_at(&zeros, at).map_err(failed)?;
    }
    write_gpt(
        image,
        block,
        Some(DISK_GUID),
        &[root_partition(len - GPT_BYTES)],
    )
}

fn root_partition(end: u64) -> Partition<'static> {
    Partition {
        name: "Epitaph root",
        kind: gpt::partition_types::LINUX_FS,
        start: GPT_BYTES,
        end,
        guid: Some(ROOT_PARTUUID),
    }
}

/// The label of the ESP of [`add_esp`].
const ESP_LABEL: &str = "EPITAPHESP";
const ESP_BYTES: u64 = 512 * MIB;

/// Gives the disk at `image`, as [`write_disk`] made it, an ESP after its
/// root, with each `(file, path)` of `files` at that path.
pub(crate) fn add_esp(image: &Path, files: &[(&Path, &str)]) -> Result<(), String> {
    let failed = |err| format!("failed to add an ESP to {}: {err}", image.display());
    let file = File::options().write(true).open(image).map_err(failed)?;
    let start = file.metadata().map_err(failed)?.len() - GPT_BYTES;
    let end = start + ESP_BYTES;
    // The backup GPT of the disk without the ESP.
    file.write_all_at(&vec![0; GPT_BYTES as usize], start)
        .map_err(failed)?;
    // mkfs.fat takes all that is left of the file.
    file.set_len(end).map_err(failed)?;
    run_command(
        Command::new("mkfs.fat")
            .args(["--invariant", "-F", "32", "-n", ESP_LABEL])
            // Clusters of 4 KiB. mkfs.fat goes by the size of the whole disk,
            // and with larger ones the ESP has too few of them for FAT32.
            .args(["-s", "8", "--offset"])
            .arg((start / 512).to_string())
            .arg(image),
        "format the ESP",
    )?;
    let fat = format!("{}@@{start}", path_as_str(image)?);
    let mut made = Vec::new();
    for (source, path) in files {
        for (at, _) in path.match_indices('/').skip(1) {
            let dir = format!("::{}", &path[..at]);
            if !made.contains(&dir) {
                run_command(
                    Command::new("mmd").args(["-i", &fat, &dir]),
                    &format!("make {dir} on the ESP"),
                )?;
                made.push(dir);
            }
        }
        run_command(
            Command::new("mcopy")
                .args(["-i", &fat, path_as_str(source)?])
                .arg(format!("::{path}")),
            &format!("copy {} to the ESP", source.display()),
        )?;
    }
    file.set_len(end + GPT_BYTES).map_err(failed)?;
    let esp = Partition {
        name: "ESP",
        kind: gpt::partition_types::EFI,
        start,
        end,
        guid: Some(ESP_PARTUUID),
    };
    write_gpt(image, 512, Some(DISK_GUID), &[root_partition(start), esp])
}

/// Puts the file `source` in place of the one at `path` on the ESP of the disk
/// at `image`, which it has from [`add_esp`].
pub(crate) fn replace_on_esp(image: &Path, source: &Path, path: &str) -> Result<(), String> {
    let len = fs::metadata(image)
        .map_err(|err| format!("failed to look at {}: {err}", image.display()))?
        .len();
    let start = len - GPT_BYTES - ESP_BYTES;
    run_command(
        Command::new("mcopy")
            .args(["-o", "-i", &format!("{}@@{start}", path_as_str(image)?)])
            .args([path_as_str(source)?, &format!("::{path}")]),
        &format!("copy {} to the ESP", source.display()),
    )
}

const SWAP_BYTES: u64 = 16 * MIB;

/// Gives the disk at `image`, as [`write_disk`] made it, a second partition
/// for swap, which holds nothing yet.
pub(crate) fn add_swap(image: &Path) -> Result<(), String> {
    let failed = |err| format!("failed to add swap to {}: {err}", image.display());
    let file = File::options().write(true).open(image).map_err(failed)?;
    let start = file.metadata().map_err(failed)?.len() - GPT_BYTES;
    let end = start + SWAP_BYTES;
    // The backup GPT of the disk without the partition.
    file.write_all_at(&vec![0; GPT_BYTES as usize], start)
        .and_then(|()| file.set_len(end + GPT_BYTES))
        .map_err(failed)?;
    let swap = Partition {
        name: "swap",
        kind: gpt::partition_types::LINUX_SWAP,
        start,
        end,
        guid: None,
    };
    write_gpt(image, 512, Some(DISK_GUID), &[root_partition(start), swap])
}

/// An independent log volume, retained while the system disk is replaced. It is
/// on the host's disk, as a benchmark times what the machine writes there.
pub(crate) fn journal_volume(image: &Path) -> Result<(), String> {
    let bytes = 128 * MIB;
    File::create(image)
        .and_then(|file| file.set_len(bytes + 2 * GPT_BYTES))
        .map_err(|e| e.to_string())?;
    let part = Partition {
        name: "journal",
        kind: gpt::partition_types::LINUX_FS,
        start: GPT_BYTES,
        end: GPT_BYTES + bytes,
        guid: None,
    };
    write_gpt(image, 512, None, &[part])?;
    make_filesystem(image, GPT_BYTES, bytes, &Tree::new(), &["-L", "journal"])?;
    sync(image)
}

/// The spare disk: an ext4 filesystem without a partition around it, in
/// which `/bad-read` has a block that does not read and `/bad-write` one
/// that does not write. Both are [`BAD_FILE_BLOCKS`] long, with the
/// trouble in block [`BAD_BLOCK`]. The test `disk_errors` uses it.
const SPARE_BYTES: u64 = 16 * MIB;
const BAD_FILE_BLOCKS: u64 = 16;
const BAD_BLOCK: usize = 9;

pub(crate) fn spare_image_path(target: Target) -> PathBuf {
    build_dir(target).join("spare.img")
}

/// The `blkdebug` configuration that fails the spare disk's bad blocks.
pub(crate) fn spare_faults_path(target: Target) -> PathBuf {
    build_dir(target).join("spare-faults.conf")
}

/// Builds the spare disk and its faults.
pub(crate) fn build_spare(target: Target) -> Result<(), String> {
    let image = spare_image_path(target);
    let content = pattern((BAD_FILE_BLOCKS * BLOCK_SIZE) as usize);
    let tree: Tree = ["bad-read", "bad-write"]
        .map(|name| (name.to_string(), Node::file(0o644, content.clone())))
        .into();
    let _ = fs::remove_file(&image);
    let fs = make_filesystem(&image, 0, SPARE_BYTES, &tree, &["-L", "spare"])?;
    let mut faults = String::new();
    for (name, event) in [("bad-read", "read_aio"), ("bad-write", "write_aio")] {
        let blocks = debugfs(&fs, false, &format!("blocks /{name}\n"))?;
        let block: u64 = blocks
            .split_whitespace()
            .filter_map(|block| block.parse().ok())
            .nth(BAD_BLOCK)
            .ok_or_else(|| format!("debugfs lists too few blocks of /{name}: {blocks}"))?;
        let _ = writeln!(
            faults,
            "[inject-error]\nevent = \"{event}\"\nerrno = \"5\"\nsector = \"{}\"",
            block * BLOCK_SIZE / 512
        );
    }
    write_file(&spare_faults_path(target), faults.as_bytes())
}

/// The ext4 filesystem on the disk at `image`, as e2fsprogs takes it.
fn filesystem(image: &Path) -> Result<String, String> {
    Ok(format!("{}?offset={GPT_BYTES}", path_as_str(image)?))
}

/// Makes an empty ext4 filesystem of `bytes` bytes in the new file `image`.
pub(crate) fn make_small(image: &Path, bytes: u64) -> Result<(), String> {
    make_with_journal(image, bytes, EMPTY_JOURNAL_MIB)
}

/// Makes an empty ext4 filesystem of `bytes` bytes in the new file `image`,
/// with a journal of `mib` MiB.
pub(crate) fn make_with_journal(image: &Path, bytes: u64, mib: u32) -> Result<(), String> {
    let journal = format!("size={mib}");
    make_filesystem(image, 0, bytes, &Tree::default(), &["-J", &journal]).map(drop)
}

/// Makes an empty FAT volume of `bytes` bytes in the new file `image`.
pub(crate) fn make_volume(image: &Path, bytes: u64) -> Result<(), String> {
    let file = File::create(image).and_then(|file| file.set_len(bytes));
    file.map_err(|err| format!("failed to create {}: {err}", image.display()))?;
    run_command(
        Command::new("mkfs.fat")
            .args(["-F", "16", "-s", "1", "-n", "VOLUME"])
            .arg(image),
        "format a FAT volume",
    )
}

/// Checks the FAT volume in the file `image`, which was unmounted.
pub(crate) fn fsck_volume(image: &Path) -> Result<(), String> {
    run_command(
        Command::new("fsck.fat").arg("-n").arg(image),
        "check a FAT volume",
    )
}

/// Checks the ext4 filesystem in the file `image` from `offset` on, which was
/// unmounted.
pub(crate) fn fsck_at(image: &Path, offset: u64) -> Result<(), String> {
    let fs = format!("{}?offset={offset}", path_as_str(image)?);
    e2fsck(&fs, "-fn", &[0])
}

/// The contents of the file `path` of the ext4 filesystem in the file `image`,
/// by way of `copy`.
pub(crate) fn file_of(image: &Path, path: &str, copy: &Path) -> Result<Vec<u8>, String> {
    let _ = fs::remove_file(copy);
    let command = format!("dump {path} {}\n", path_as_str(copy)?);
    debugfs(path_as_str(image)?, false, &command)?;
    let data = fs::read(copy).map_err(|err| format!("failed to read {}: {err}", copy.display()))?;
    let _ = fs::remove_file(copy);
    Ok(data)
}

/// A read-only fsck skips journal replay and can succeed on an unclean
/// shutdown. Check s_feature_incompat in the primary ext4 superblock too.
pub(crate) fn fsck(image: &Path) -> Result<(), String> {
    const INCOMPAT: u64 = GPT_BYTES + 1024 + 0x60;
    const RECOVER: u32 = 0x4;
    let mut features = [0; 4];
    File::open(image)
        .and_then(|file| file.read_exact_at(&mut features, INCOMPAT))
        .map_err(|err| format!("read ext4 superblock of {}: {err}", image.display()))?;
    if u32::from_le_bytes(features) & RECOVER != 0 {
        return Err(format!(
            "{}: ext4 still has needs_recovery set",
            image.display()
        ));
    }
    e2fsck(&filesystem(image)?, "-fn", &[0])
}

/// Only the write through the shared bind should have reached the disk.
pub(crate) fn check_beside(image: &Path) -> Result<(), String> {
    fsck(image)?;
    let contents = debugfs(
        &filesystem(image)?,
        false,
        "cat /srv/beside/written\nls -p /etc\n",
    )?;
    if !contents.lines().any(|line| line == "persistent") {
        return Err("missing shared write under /srv/beside".into());
    }
    if contents.contains("/beside-volatile/") {
        return Err("overlay write reached /etc on disk".into());
    }
    Ok(())
}

/// Recovers a copy of the filesystem on the disk at `image` with
/// `e2fsck -fy`, as after a crash, in `scratch`: replays its journal and
/// frees its orphans. Anything else it would fix, any question it answers
/// yes to, is damage, and fails, as does anything `e2fsck -fn` then finds.
/// The copy is the partition alone: e2fsck reopens the filesystem after a
/// replay without the offset into the disk.
pub(crate) fn recover_copy(image: &Path, scratch: &Path) -> Result<(), String> {
    let partition = scratch.join("partition.img");
    extract_partition(image, &partition)?;
    let fs = path_as_str(&partition)?.to_string();
    let output = unsynced("e2fsck")
        .args(["-fy", &fs])
        .output()
        .map_err(|err| format!("failed to start e2fsck: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Linux keeps the superblock's free counts only roughly and has them
    // from the group descriptors at mount: e2fsck correcting those totals
    // is no damage. Counts of a group are.
    let lines: Vec<&str> = stdout.lines().collect();
    let fixed: Vec<&str> = lines
        .iter()
        .enumerate()
        .filter(|(at, line)| {
            line.contains("? yes")
                && !(*at > 0
                    && ["Free blocks count wrong (", "Free inodes count wrong ("]
                        .iter()
                        .any(|total| lines[at - 1].starts_with(total)))
        })
        .map(|(_, line)| *line)
        .collect();
    let checked = if output.status.code().is_none_or(|code| code > 1) || !fixed.is_empty() {
        let lines: Vec<&str> = stdout
            .lines()
            .filter(|line| !line.trim().is_empty())
            .collect();
        Err(format!(
            "e2fsck -fy failed with {}: {}",
            output.status,
            lines[..lines.len().min(12)].join("; ")
        ))
    } else {
        e2fsck(&fs, "-fn", &[0])
    };
    let _ = fs::remove_file(&partition);
    checked
}

/// Copies the partition of the disk at `image` to `to`, leaving holes
/// where it is zeros.
fn extract_partition(image: &Path, to: &Path) -> Result<(), String> {
    let from =
        File::open(image).map_err(|err| format!("failed to open {}: {err}", image.display()))?;
    let len = from
        .metadata()
        .map_err(|err| format!("failed to stat {}: {err}", image.display()))?
        .len()
        - 2 * GPT_BYTES;
    File::create(to)
        .and_then(|out| copy_data(&from, GPT_BYTES..GPT_BYTES + len, &out))
        .map_err(|err| format!("failed to copy a partition to {}: {err}", to.display()))
}

/// Puts `files`, `(name, contents)`, in `/etc` of the filesystem on the
/// disk at `image`, in place of any there, before a boot that reads them.
/// `image` is the copy that the boot gets, and `scratch` a directory to
/// stage them in.
pub(crate) fn set_etc(image: &Path, scratch: &Path, files: &[(&str, &[u8])]) -> Result<(), String> {
    let fs = filesystem(image)?;
    for (name, contents) in files {
        let staged = scratch.join(name);
        write_file(&staged, contents)?;
        // `rm` fails for a name that is not there yet, which is fine.
        let _ = debugfs(&fs, true, &format!("rm /etc/{name}\n"));
        let written = format!("cd /etc\nwrite {} {name}\n", path_as_str(&staged)?);
        let tail = lost_tail(&format!("etc/{name}"), contents);
        debugfs(&fs, true, &(written + &tail))?;
    }
    Ok(())
}

/// Puts `files`, by their paths, in place of the files that the ext4 filesystem
/// on the disk at `image` has there.
fn replace_files(image: &Path, files: &[(&str, &Node)]) -> Result<(), String> {
    let fs = filesystem(image)?;
    let staged = image.with_extension("staged");
    for (path, node) in files {
        let Node::File { permissions, data } = node else {
            return Err(format!("/{path} is no file"));
        };
        let _ = fs::remove_file(&staged);
        write_file(&staged, data)?;
        // `write` takes the mode from the file.
        fs::set_permissions(&staged, fs::Permissions::from_mode(*permissions))
            .map_err(|err| format!("failed to set the mode of {}: {err}", staged.display()))?;
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let source = path_as_str(&staged)?;
        let tail = lost_tail(path, data);
        debugfs(
            &fs,
            true,
            &format!("cd /{dir}\nrm {name}\nwrite {source} {name}\n{tail}"),
        )?;
    }
    let _ = fs::remove_file(&staged);
    e2fsck(&fs, "-fn", &[0])
}

/// Gives the filesystem on the disk at `image`, the copy that a boot gets,
/// a new, empty journal of `mib` MiB in place of the one it has.
pub(crate) fn set_journal_size(image: &Path, mib: u32) -> Result<(), String> {
    let fs = filesystem(image)?;
    run_command(
        unsynced("tune2fs").args(["-O", "^has_journal", &fs]),
        &format!("remove the journal of {}", image.display()),
    )?;
    run_command(
        unsynced("tune2fs").args(["-J", &format!("size={mib}"), &fs]),
        &format!("give {} a journal of {mib} MiB", image.display()),
    )
}

/// The 64-bit FNV-1a hash of `data`, as `userspace/tests/disk` computes it.
pub(crate) fn fnv64(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Checks the files the guest wrote under each directory of `dir` against
/// the `MANIFEST` there, one `hash size path` line a file: each holds the
/// bytes it hashes to, and no other file is there. `scratch` is an empty
/// directory to copy them out to.
pub(crate) fn check_written(
    root: RootFs,
    image: &Path,
    dir: &str,
    scratch: &Path,
) -> Result<(), String> {
    root.extract(image, dir, scratch)?;
    let local = |path: &str| scratch.join(path.trim_start_matches('/'));
    let top = local(dir);
    let mut tests = fs::read_dir(&top)
        .map_err(|err| format!("{dir} did not reach the disk: {err}"))?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("failed to list {}: {err}", top.display()))?;
    tests.sort();
    if tests.is_empty() {
        return Err(format!("no test left files under {dir}"));
    }
    for test in tests {
        let manifest = format!("{dir}/{test}/MANIFEST");
        let text = fs::read_to_string(local(&manifest))
            .map_err(|err| format!("{manifest} did not reach the disk: {err}"))?;
        let mut listed = 0;
        // A manifest its inode holds is dumped with zeros after it.
        for line in text.trim_end_matches('\0').lines() {
            let mut fields = line.splitn(3, ' ');
            let (Some(hash), Some(size), Some(path)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(format!("{manifest} has a bad line: {line}"));
            };
            let mut data = fs::read(local(path)).map_err(|err| format!("{path}: {err}"))?;
            // debugfs dumps a file its inode holds with zeros up to the end
            // of a block.
            if let Ok(size @ ..INODE_SIZE) = size.parse::<usize>() {
                if data.len() as u64 == BLOCK_SIZE && data[size..].iter().all(|&byte| byte == 0) {
                    data.truncate(size);
                }
            }
            let got = format!("{:016x} {}", fnv64(&data), data.len());
            if got != format!("{hash} {size}") {
                return Err(format!(
                    "{path} on the disk has hash and size {got}, the guest wrote {hash} {size}"
                ));
            }
            listed += 1;
        }
        let found = count_files(&local(&format!("{dir}/{test}")))?;
        if found != listed + 1 {
            return Err(format!(
                "{dir}/{test} holds {} files besides MANIFEST, which lists {listed}",
                found - 1
            ));
        }
    }
    Ok(())
}

/// Checks the inodes `/meta/META` lists, one `path mode uid gid mtime
/// nanoseconds extra` line each, against what the filesystem on the disk
/// at `image` holds: `extra` is a symlink's target, a device's
/// `major:minor`, or `-`. `scratch` takes a dump of `/meta` for the
/// targets.
pub(crate) fn check_meta(image: &Path, scratch: &Path) -> Result<(), String> {
    let fs = filesystem(image)?;
    let list = debugfs(&fs, false, "cat /meta/META\n")?;
    // debugfs echoes each command it reads.
    let list: Vec<&str> = list
        .lines()
        .filter(|line| !line.starts_with("debugfs: "))
        .collect();
    if list.is_empty() {
        return Err("/meta/META did not reach the disk".to_string());
    }
    fs::create_dir_all(scratch)
        .map_err(|err| format!("failed to create {}: {err}", scratch.display()))?;
    debugfs(
        &fs,
        false,
        &format!("rdump /meta {}\n", path_as_str(scratch)?),
    )?;
    for line in list {
        let fields: Vec<&str> = line.splitn(7, ' ').collect();
        let [path, mode, uid, gid, mtime, nanos, extra] = fields[..] else {
            return Err(format!("/meta/META has a bad line: {line}"));
        };
        let stat = stat(&fs, path)?;
        let got = format!(
            "{:o} {} {} {} {}",
            stat.mode, stat.uid, stat.gid, stat.mtime, stat.mtime_nanos
        );
        if got != format!("{mode} {uid} {gid} {mtime} {nanos}") {
            return Err(format!(
                "{path} on the disk has mode, owner and mtime {got}, the guest set {mode} {uid} {gid} {mtime} {nanos}"
            ));
        }
        let got = match stat.mode & 0o170000 {
            0o120000 => fs::read_link(scratch.join(path.trim_start_matches('/')))
                .map_err(|err| format!("{path}: {err}"))?
                .to_string_lossy()
                .into_owned(),
            0o020000 | 0o060000 => stat.device.clone().unwrap_or_default(),
            _ => "-".to_string(),
        };
        if got != extra {
            return Err(format!(
                "{path} on the disk has {got}, the guest made {extra}"
            ));
        }
    }
    Ok(())
}

fn count_files(dir: &Path) -> Result<usize, String> {
    let mut count = 0;
    for entry in
        fs::read_dir(dir).map_err(|err| format!("failed to list {}: {err}", dir.display()))?
    {
        let path = entry
            .map_err(|err| format!("failed to list {}: {err}", dir.display()))?
            .path();
        if fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
            count += count_files(&path)?;
        } else {
            count += 1;
        }
    }
    Ok(count)
}

/// A tarball of the store closure of the coreutils program, with fixed owners
/// and times so that each build is the same.
fn closure_archive(store: &Store) -> Result<Vec<u8>, String> {
    let program = store
        .programs
        .iter()
        .find(|path| path.to_string_lossy().contains(CLOSURE_PROGRAM))
        .ok_or_else(|| format!("no nix program is named *{CLOSURE_PROGRAM}*"))?;
    let members: Vec<String> = closure(slice::from_ref(program))?
        .iter()
        .map(|path| path.to_string_lossy().trim_start_matches('/').to_string())
        .collect();
    let output = Command::new("tar")
        .args(["--create", "--file=-", "--sort=name"])
        .args(["--owner=0", "--group=0", "--numeric-owner"])
        .args(["--mtime=@1", "--format=gnu", "--directory=/"])
        .args(&members)
        .output()
        .map_err(|err| format!("failed to start tar: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "tar of the closure of {} failed with {}: {}",
            program.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

fn add_fixtures(tree: &mut Tree) {
    for dir in [
        "",
        "/dir",
        "/files",
        "/links",
        "/xattr",
        "/xattr/dir",
        "/stat",
    ] {
        tree.insert(format!("fixtures{dir}"), Node::directory(0o755));
    }
    let mut add = |path: &str, node| tree.insert(format!("fixtures/{path}"), node);

    add("random", Node::file(0o644, random(RANDOM_BYTES)));

    // `mke2fs` makes a block of zeros a hole.
    let mut sparse = vec![0; SPARSE_BYTES as usize];
    for (offset, length, byte) in ISLANDS {
        sparse[offset as usize..][..length as usize].fill(byte);
    }
    add("sparse", Node::file(0o644, sparse));

    for n in 0..DIR_ENTRIES {
        let name = format!("entry-{n}");
        add(&format!("dir/{name}"), Node::file(0o644, name));
    }

    // Sizes that `inline_data` keeps in the inode, in the inode and an
    // extended attribute, and in a block.
    add("files/empty", Node::file(0o644, []));
    add("files/small", Node::file(0o644, b"hello, ext4\n"));
    add("files/inline", Node::file(0o644, pattern(100)));
    add("files/block", Node::file(0o644, pattern(5000)));

    // A chain from `hop-9` to an absolute target, a relative link, and links
    // whose targets are too long for the inode: `medium` keeps its target as
    // inline data, `slow` in a block.
    add("links/hop-0", Node::symlink("/fixtures/files/small"));
    for hop in 1..HOPS {
        let target = format!("hop-{}", hop - 1);
        add(&format!("links/hop-{hop}"), Node::symlink(target));
    }
    add("links/relative", Node::symlink("../files/small"));
    add("links/medium", Node::symlink(padded_target(100)));
    add("links/slow", Node::symlink(padded_target(300)));

    add("xattr/file", Node::file(0o644, b"xattr\n"));
    add("xattr/link", Node::symlink("file"));

    add("stat/known", Node::file(KNOWN_MODE, b"known\n"));
}

/// What `debugfs` sets after `mke2fs`: the owner and mtime of the known
/// file (`mke2fs` drops the nanoseconds on some hosts, and stamps every
/// inode with `SOURCE_DATE_EPOCH` when it is set), and the extended
/// attributes: one in the inode, one too large for it, and one on a
/// directory. The xattr test of `userspace/tests/disk` checks these.
fn edits() -> String {
    let seconds = KNOWN_MTIME.as_secs();
    let extra = KNOWN_MTIME.subsec_nanos() << 2;
    let long = "0123456789".repeat(30);
    format!(
        "set_inode_field /fixtures/stat/known uid {KNOWN_UID}\n\
         set_inode_field /fixtures/stat/known gid {KNOWN_GID}\n\
         set_inode_field /fixtures/stat/known mtime @{seconds}\n\
         set_inode_field /fixtures/stat/known mtime_extra {extra}\n\
         ea_set /fixtures/xattr/file user.color blue\n\
         ea_set /fixtures/xattr/file user.empty \"\"\n\
         ea_set /fixtures/xattr/file user.long {long}\n\
         ea_set /fixtures/xattr/dir user.kind directory\n"
    )
}

/// Whether the filesystem holds the fixtures as the tests assume.
fn check(stats: &[Stat]) -> Result<(), String> {
    let find = |path: &str| stats.iter().find(|stat| stat.path == path).unwrap();
    const INDEX: u32 = 0x1000;
    if find("/fixtures/dir").flags & INDEX == 0 {
        return Err("e2fsck did not index /fixtures/dir".into());
    }
    if find("/fixtures/links/slow").flags & INLINE_DATA != 0 {
        return Err("/fixtures/links/slow keeps its target inline".into());
    }
    let known = find("/fixtures/stat/known");
    let want = (
        KNOWN_MODE,
        KNOWN_UID,
        KNOWN_GID,
        KNOWN_MTIME.as_secs() as i64,
        KNOWN_MTIME.subsec_nanos(),
    );
    let got = (
        known.mode & 0o7777,
        known.uid,
        known.gid,
        known.mtime,
        known.mtime_nanos,
    );
    if got != want {
        return Err(format!(
            "/fixtures/stat/known has mode, uid, gid and mtime {got:?}, not {want:?}"
        ));
    }
    Ok(())
}

/// `len` random bytes, a multiple of eight and the same each time. They are made
/// eight at a time, as xtask is compiled without optimization.
fn random(len: u64) -> Vec<u8> {
    let mut data = vec![0; len as usize];
    for (index, word) in (0..).zip(data.as_chunks_mut().0) {
        *word = splitmix64(RANDOM_SEED.wrapping_add(index)).to_le_bytes();
    }
    data
}

/// `len` bytes of printable text that tell their offsets apart.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| b'a' + (i % 26) as u8).collect()
}

/// A link target of `len` bytes that names `../files/small`.
fn padded_target(len: usize) -> String {
    let tail = "../files/small";
    format!("{}{tail}", "./".repeat((len - tail.len()) / 2))
}

pub(crate) fn splitmix64(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// `hash path` of each hashed fixture, with absolute guest paths.
fn hashes(tree: &Tree) -> Result<String, String> {
    let mut lines = String::new();
    for path in HASHED {
        let Some(Node::File { data, .. }) = tree.get(path) else {
            return Err(format!("/{path} is no fixture"));
        };
        let output = run_with_input(&mut Command::new("md5sum"), |mut input| {
            input.write_all(data)
        })?;
        let text = String::from_utf8_lossy(&output.stdout);
        let hash = text.split_whitespace().next();
        let hash = hash.filter(|_| output.status.success());
        let hash = hash.ok_or_else(|| format!("md5sum failed with {}", output.status))?;
        let _ = writeln!(lines, "{hash} /{path}");
    }
    Ok(lines)
}

/// The fields `debugfs` shows of one inode.
struct Stat {
    path: String,
    inode: u64,
    /// The type and permission bits, as `st_mode` holds them.
    mode: u32,
    flags: u32,
    uid: u32,
    gid: u32,
    size: u64,
    links: u64,
    /// 512-byte units, as `st_blocks` counts them on Linux: the inode's
    /// blocks and, for an inode that keeps its data inline, a unit for each
    /// 512 bytes of that data, so that the file does not look like a hole.
    blocks: u64,
    mtime: i64,
    mtime_nanos: u32,
    /// `major:minor` of a device inode.
    device: Option<String>,
}

impl Stat {
    fn record(&self) -> String {
        format!(
            "{} {} {:x} {} {} {} {} {} {} {:09}",
            self.path,
            self.inode,
            self.mode,
            self.uid,
            self.gid,
            self.size,
            self.links,
            self.blocks,
            self.mtime,
            self.mtime_nanos
        )
    }
}

fn stat(fs: &str, path: &str) -> Result<Stat, String> {
    let text = debugfs(fs, false, &format!("stat {path}\n"))?;
    let field = |pattern: &str| -> Result<regex::Captures<'_>, String> {
        Regex::new(pattern)
            .expect("a valid pattern")
            .captures(&text)
            .ok_or_else(|| format!("debugfs stat {path} shows no /{pattern}/: {text}"))
    };
    let number = |text: &str, radix| {
        u64::from_str_radix(text, radix).map_err(|err| format!("debugfs stat {path}: {err}"))
    };
    let head =
        field(r"Inode: (\d+)\s+Type: (\w+(?: special)?)\s+Mode:\s+(\d+)\s+Flags: 0x([0-9a-f]+)")?;
    let kind = match &head[2] {
        "regular" => 0o100000,
        "directory" => 0o040000,
        "symlink" => 0o120000,
        "FIFO" => 0o010000,
        "character special" => 0o020000,
        "block special" => 0o060000,
        "socket" => 0o140000,
        other => return Err(format!("{path} is a {other}")),
    };
    let owner = field(r"User:\s+(\d+)\s+Group:\s+(\d+).*Size: (\d+)")?;
    let links = field(r"Links: (\d+)\s+Blockcount: (\d+)")?;
    let mtime = field(r"mtime: 0x([0-9a-f]+):([0-9a-f]+)")?;
    let extra = number(&mtime[2], 16)? as u32;
    let flags = number(&head[4], 16)? as u32;
    let device = Regex::new(r"Device major/minor number: (\d+):(\d+)")
        .expect("a valid pattern")
        .captures(&text)
        .map(|numbers| -> Result<String, String> {
            Ok(format!(
                "{}:{}",
                number(&numbers[1], 10)?,
                number(&numbers[2], 10)?
            ))
        })
        .transpose()?;
    let size = number(&owner[3], 10)?;
    let inline = if flags & INLINE_DATA != 0 {
        size.div_ceil(512)
    } else {
        0
    };
    Ok(Stat {
        path: path.to_string(),
        inode: number(&head[1], 10)?,
        mode: kind | number(&head[3], 8)? as u32,
        flags,
        uid: number(&owner[1], 10)? as u32,
        gid: number(&owner[2], 10)? as u32,
        size,
        links: number(&links[1], 10)?,
        blocks: number(&links[2], 10)? + inline,
        // The low two bits of the extra field extend the signed seconds.
        mtime: i64::from(number(&mtime[1], 16)? as u32 as i32) + (i64::from(extra & 3) << 32),
        mtime_nanos: extra >> 2,
        device,
    })
}

/// Runs the `debugfs` commands `commands` on the filesystem `fs`, writable
/// if `write`, and returns what they print. `debugfs` exits 0 even when a
/// command fails, so anything on stderr past its banner is the error.
fn debugfs(fs: &str, write: bool, commands: &str) -> Result<String, String> {
    let mut command = unsynced("debugfs");
    if write {
        command.arg("-w");
    }
    let output = run_with_input(command.args(["-f", "-", fs]), |mut input| {
        input.write_all(commands.as_bytes())
    })?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let errors: Vec<&str> = stderr
        .lines()
        // `rdump` keeps owners only where the host lets it.
        .filter(|line| !line.starts_with("debugfs ") && !line.trim().is_empty())
        .filter(|line| {
            !line.ends_with("while changing ownership of")
                && !line.contains("while changing ownership of ")
        })
        .collect();
    if !output.status.success() || !errors.is_empty() {
        return Err(format!(
            "debugfs on {fs} failed with {}: {}",
            output.status,
            errors.join("; ")
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Runs `command` with what `send` writes to its stdin and collects what it
/// prints. If it fails, that says why it did not read all of its input.
fn run_with_input(
    command: &mut Command,
    send: impl FnOnce(ChildStdin) -> io::Result<()> + Send,
) -> Result<Output, String> {
    let name = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to start {name}: {err}"))?;
    let stdin = child.stdin.take().expect("piped stdin");
    // From a thread of its own: a child that prints as it reads would fill
    // its pipe and wait.
    let (sent, output) = thread::scope(|scope| {
        let writer = scope.spawn(move || send(stdin));
        let output = child.wait_with_output();
        (writer.join().expect("the writer does not panic"), output)
    });
    let output = output.map_err(|err| format!("failed to wait for {name}: {err}"))?;
    if output.status.success() {
        sent.map_err(|err| format!("failed to write to {name}: {err}"))?;
    }
    Ok(output)
}

/// Runs `e2fsck` with `flags` on `fs`, which passes if it exits with one of
/// `statuses`. Status 1 means it changed the filesystem, as `-D` asks it to.
fn e2fsck(fs: &str, flags: &str, statuses: &[i32]) -> Result<(), String> {
    let output = unsynced("e2fsck")
        .args(flags.split(' '))
        .arg(fs)
        .output()
        .map_err(|err| format!("failed to start e2fsck: {err}"))?;
    if output
        .status
        .code()
        .is_some_and(|code| statuses.contains(&code))
    {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    // Why it could not go on is there, and not among what it found.
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(format!(
        "e2fsck {flags} {fs} failed with {}: {}: {}",
        output.status,
        lines[..lines.len().min(12)].join("; "),
        stderr.trim()
    ))
}

pub(crate) fn write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    fs::write(path, data).map_err(|err| format!("failed to write {}: {err}", path.display()))
}

/// A separate EFI system partition keeps the root disk and its fixtures
/// identical across boots. Format just the partition, leaving both GPTs intact.
pub(crate) fn test_esp(image: &Path) -> Result<(), String> {
    let bytes = 64 * MIB;
    let file = File::create(image).map_err(|e| e.to_string())?;
    file.set_len(bytes + GPT_BYTES).map_err(|e| e.to_string())?;
    run_command(
        Command::new("mkfs.fat")
            .args(["-F", "32", "-n", "TESTESP", "-i", "ABCD1234", "--offset"])
            .arg((GPT_BYTES / 512).to_string())
            .arg(image),
        "format the test ESP",
    )?;
    file.set_len(bytes + 2 * GPT_BYTES)
        .map_err(|e| e.to_string())?;
    write_gpt(
        image,
        512,
        None,
        &[Partition {
            name: "Test ESP",
            kind: gpt::partition_types::EFI,
            start: GPT_BYTES,
            end: GPT_BYTES + bytes,
            guid: Some("ebecbf01-74dd-42c7-a22e-5d33bbe233af"),
        }],
    )
}

pub(crate) fn check_esp(work: &Path) -> Result<(), String> {
    let partition = work.join("esp.fat");
    extract_partition(&work.join("esp.img"), &partition)?;
    fsck_volume(&partition)?;
    let root = work.join("boot");
    fs::create_dir(&root).map_err(|e| e.to_string())?;
    run_command(
        Command::new("mcopy")
            .args(["-s", "-i"])
            .arg(&partition)
            .arg("::/*")
            .arg(&root),
        "read the ESP",
    )?;
    let payload = random(4 * MIB);
    for (name, want) in [
        (
            "loader/loader.conf",
            b"default generation-*.conf\n".as_slice(),
        ),
        (
            "loader/entries/generation-123.conf",
            b"title Generation 123\n",
        ),
        ("EFI/systemd/kernel.efi", &payload),
        ("EFI/BOOT/BOOT.EFI", &payload),
    ] {
        let got = fs::read(root.join(name)).map_err(|e| format!("ESP {name}: {e}"))?;
        if got != want {
            return Err(format!("ESP {name}: contents differ"));
        }
    }
    for name in ["obsolete", "loader/new-entry.tmp"] {
        if root.join(name).exists() {
            return Err(format!("ESP still has {name}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_size_includes_the_contents_and_their_metadata() {
        let tree = Tree::from([("file".into(), Node::file(0o644, vec![1; 4 * MIB as usize]))]);
        let size = |requested| Size::of(&tree, PACKAGES_ROOM, requested);
        assert_eq!(size(None).unwrap().fs_bytes, 5 * MIB + PACKAGES_ROOM);
        assert_eq!(size(Some(512 * MIB)).unwrap().fs_bytes, 512 * MIB);
        let error = size(Some(4 * MIB)).err().unwrap();
        assert!(error.contains("needs at least 5M"), "{error}");
    }

    #[test]
    fn a_large_root_has_inodes_and_leaves_free_space_sparse() {
        use std::os::unix::fs::MetadataExt as _;

        let tree = Tree::from([("file".into(), Node::file(0o644, b"hello"))]);
        let bytes = 16 * 1024 * MIB;
        let size = Size::of(&tree, PACKAGES_ROOM, Some(bytes)).unwrap();
        assert!(size.inodes >= 1_000_000);
        let image = std::env::temp_dir().join(format!("epitaph-root-{}.img", std::process::id()));
        write_disk(&image, &tree, &size).unwrap();
        let metadata = fs::metadata(&image).unwrap();
        fs::remove_file(&image).unwrap();
        assert_eq!(metadata.len(), bytes + 2 * GPT_BYTES);
        assert!(metadata.blocks() * 512 < 64 * MIB);
    }

    #[test]
    fn a_pending_journal_fails_even_when_read_only_fsck_passes() {
        let image =
            std::env::temp_dir().join(format!("epitaph-recovery-{}.img", std::process::id()));
        let tree = Tree::new();
        let size = Size::of(&tree, 32 * MIB, None).unwrap();
        let disk = write_disk(&image, &tree, &size).unwrap();
        fsck(&image).unwrap();
        debugfs(&disk, true, "feature needs_recovery\n").unwrap();
        e2fsck(&disk, "-fn", &[0]).unwrap();
        assert!(fsck(&image).unwrap_err().contains("needs_recovery"));
        fs::remove_file(image).unwrap();
    }

    /// Files that e2fsprogs writes in different ways.
    fn files() -> [(&'static str, Vec<u8>); 8] {
        let block = BLOCK_SIZE as usize;
        [
            ("empty", vec![]),
            ("inline", pattern(60)),
            ("zeros", vec![0; 100]),
            ("all-zeros", vec![0; 2 * block]),
            ("zero-tail", [pattern(block), vec![0; 8]].concat()),
            ("long-zero-tail", [pattern(10), vec![0; 3 * block]].concat()),
            ("case", pattern(5000)),
            ("CASE", pattern(5001)),
        ]
    }

    /// Fails unless the filesystem `fs` has `data` in its file `name`.
    fn check_file(fs: &str, name: &str, data: &[u8]) {
        let got = Command::new("debugfs")
            .args(["-R", &format!("cat \"/{name}\""), fs])
            .output()
            .unwrap();
        let stat = stat(fs, &format!("\"/{name}\"")).unwrap();
        assert_eq!(stat.size, data.len() as u64, "the size of /{name}");
        // debugfs prints a file that its inode holds with zeros after it.
        let mut got = got.stdout;
        if data.len() <= INLINE_ROOM {
            assert!(got[data.len()..].iter().all(|&byte| byte == 0), "/{name}");
            got.truncate(data.len());
        }
        assert!(got == *data, "/{name} differs");
    }

    #[test]
    fn a_filesystem_holds_what_its_tree_does() {
        let spaced = [pattern(1), vec![0; BLOCK_SIZE as usize]].concat();
        let files = [&files()[..], &[("a name with spaces", spaced)]].concat();
        let tree: Tree = files
            .iter()
            .map(|(name, data)| (name.to_string(), Node::file(0o640, data.clone())))
            .collect();
        let dir = std::env::temp_dir().join(format!("epitaph-disk-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let image = dir.join("fs.img");
        let fs = make_filesystem(&image, 0, 16 * MIB, &tree, &[]).unwrap();
        e2fsck(&fs, "-fn", &[0]).unwrap();
        for (name, data) in &files {
            check_file(&fs, name, data);
            let stat = stat(&fs, &format!("\"/{name}\"")).unwrap();
            assert_eq!((stat.mode, stat.uid, stat.gid), (0o100640, 0, 0), "/{name}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn files_put_in_etc_are_whole() {
        let dir = std::env::temp_dir().join(format!("epitaph-etc-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let image = dir.join("disk.img");
        let old = Node::file(0o644, pattern(3 * BLOCK_SIZE as usize));
        let tree = Tree::from([
            ("etc".into(), Node::directory(0o755)),
            ("etc/zero-tail".into(), old),
        ]);
        let size = Size::of(&tree, 32 * MIB, None).unwrap();
        let fs = write_disk(&image, &tree, &size).unwrap();
        let files = files();
        let given: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(name, data)| (*name, &data[..]))
            .collect();
        set_etc(&image, &dir, &given).unwrap();
        e2fsck(&fs, "-fn", &[0]).unwrap();
        for (name, data) in given {
            check_file(&fs, &format!("etc/{name}"), data);
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
