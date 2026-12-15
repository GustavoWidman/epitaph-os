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
//! `mke2fs -d` copies the staged files and their modes; `debugfs` then sets
//! what an unprivileged host cannot stage or `mke2fs` does not keep (an
//! owner, an mtime with nanoseconds, `user.*` extended attributes) and
//! `e2fsck -D` indexes the large directory.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write as _;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use regex::Regex;

use crate::image::{write_gpt, Partition};
use crate::initramfs::write_test_root;
use crate::nix_store::Store;
use crate::platform::Target;
use crate::utils::{build_dir, path_as_str, run_command};

const MIB: u64 = 1024 * 1024;
/// Where the partition starts, and the room after it for the backup GPT.
const GPT_BYTES: u64 = MIB;
const BLOCK_SIZE: u64 = 4096;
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
/// The tarball in `/fixtures` of the closure of the first program named
/// [`CLOSURE_PROGRAM`], which `disk::bench_untar` unpacks.
const CLOSURE_ARCHIVE: &str = "closure.tar";
const CLOSURE_PROGRAM: &str = "-coreutils-";
const FEATURES: &str = "metadata_csum,64bit,extents,huge_file,dir_index,inline_data";
/// What `debugfs` dumps of a file shorter than this that keeps its data in
/// the inode: the whole `i_block`.
const INLINE_DUMP: usize = 60;
/// The inode flag of a file that keeps its data in the inode.
const INLINE_DATA: u32 = 0x1000_0000;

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
    build_dir(target).join("disk.img")
}

/// Builds the disk of `target`: `runner` is its `/init`, each `(name, file)`
/// of `tests` is at `/tests/<name>`, each of `programs` likewise at
/// `/libexec/<name>`, and `store` is under `/nix/store`.
pub(crate) fn build_disk(
    target: Target,
    runner: &Path,
    tests: &[(String, PathBuf)],
    programs: &[(String, PathBuf)],
    store: &Store,
) -> Result<PathBuf, String> {
    let image = disk_image_path(target);
    let root = build_dir(target).join("disk-root");
    remove_tree(&root)?;
    write_test_root(target, "disk", runner, tests, Some(store), &root)?;
    write_fixtures(&root)?;
    write_closure_archive(&root.join("fixtures").join(CLOSURE_ARCHIVE), store)?;
    let libexec = root.join("libexec");
    fs::create_dir(&libexec)
        .map_err(|err| format!("failed to create {}: {err}", libexec.display()))?;
    for (name, file) in programs {
        let to = libexec.join(name);
        if let Some(dir) = to.parent() {
            fs::create_dir_all(dir)
                .map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
        }
        fs::copy(file, &to).map_err(|err| {
            format!(
                "failed to copy {} to {}: {err}",
                file.display(),
                to.display()
            )
        })?;
    }

    let (files, bytes) = measure(&root)?;
    let fs_bytes = (bytes + bytes / 4 + ROOM).next_multiple_of(MIB);
    let disk_bytes = GPT_BYTES + fs_bytes + GPT_BYTES;
    let records = root.join("etc").join("fixtures");
    fs::create_dir(&records)
        .map_err(|err| format!("failed to create {}: {err}", records.display()))?;
    write_file(
        &records.join("disk"),
        format!("{disk_bytes} {fs_bytes}\n").as_bytes(),
    )?;
    write_file(&records.join("md5"), &hashes(&root)?)?;

    let _ = fs::remove_file(&image);
    File::create(&image)
        .and_then(|file| file.set_len(disk_bytes))
        .map_err(|err| format!("failed to create {}: {err}", image.display()))?;
    write_table(&image, 512)?;
    let fs = format!("{}?offset={GPT_BYTES}", path_as_str(&image)?);
    run_command(
        Command::new("mke2fs")
            .args(["-q", "-F", "-t", "ext4", "-b", &BLOCK_SIZE.to_string()])
            .args(["-O", FEATURES, "-U", ROOT_UUID, "-L", ROOT_LABEL])
            .args(["-N", &(files + files / 4 + SPARE_INODES).to_string()])
            .args(["-E", &format!("offset={GPT_BYTES},root_owner=0:0")])
            .arg("-d")
            .arg(&root)
            .arg(&image)
            .arg(format!("{}k", fs_bytes / 1024)),
        &format!("make the ext4 filesystem of {}", image.display()),
    )?;
    remove_tree(&root)?;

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
    e2fsck(&fs, "-fn", &[0])?;
    Ok(image)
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
    let root = Partition {
        name: "Epitaph root",
        kind: gpt::partition_types::LINUX_FS,
        start: GPT_BYTES,
        end: len - GPT_BYTES,
        guid: Some(ROOT_PARTUUID),
    };
    write_gpt(image, block, &root)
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
    let root = build_dir(target).join("spare-root");
    remove_tree(&root)?;
    fs::create_dir_all(&root)
        .map_err(|err| format!("failed to create {}: {err}", root.display()))?;
    let content = pattern((BAD_FILE_BLOCKS * BLOCK_SIZE) as usize);
    for name in ["bad-read", "bad-write"] {
        write_file(&root.join(name), &content)?;
    }
    let _ = fs::remove_file(&image);
    run_command(
        Command::new("mke2fs")
            .args(["-q", "-F", "-t", "ext4", "-b", &BLOCK_SIZE.to_string()])
            .args(["-O", FEATURES, "-L", "spare", "-E", "root_owner=0:0", "-d"])
            .arg(&root)
            .arg(&image)
            .arg(format!("{}k", SPARE_BYTES / 1024)),
        &format!("make the ext4 filesystem of {}", image.display()),
    )?;
    remove_tree(&root)?;
    let mut faults = String::new();
    for (name, event) in [("bad-read", "read_aio"), ("bad-write", "write_aio")] {
        let blocks = debugfs(path_as_str(&image)?, false, &format!("blocks /{name}\n"))?;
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

/// `e2fsck -fn` of the filesystem on the disk at `image`, which passes if
/// it finds nothing to fix.
pub(crate) fn fsck(image: &Path) -> Result<(), String> {
    e2fsck(&filesystem(image)?, "-fn", &[0])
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
    let output = Command::new("e2fsck")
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
    let out = File::create(to)
        .and_then(|file| file.set_len(len).map(|()| file))
        .map_err(|err| format!("failed to create {}: {err}", to.display()))?;
    let mut chunk = vec![0u8; MIB as usize];
    let mut at = 0;
    while at < len {
        let n = chunk.len().min((len - at) as usize);
        from.read_exact_at(&mut chunk[..n], GPT_BYTES + at)
            .map_err(|err| format!("failed to read {}: {err}", image.display()))?;
        if chunk[..n].iter().any(|&byte| byte != 0) {
            out.write_all_at(&chunk[..n], at)
                .map_err(|err| format!("failed to write {}: {err}", to.display()))?;
        }
        at += n as u64;
    }
    Ok(())
}

/// Puts `files`, `(name, contents)`, in `/etc` of the filesystem on the
/// disk at `image`, in place of any there, before a boot that reads them.
/// `scratch` is a directory to stage them in.
pub(crate) fn set_etc(image: &Path, scratch: &Path, files: &[(&str, &[u8])]) -> Result<(), String> {
    let fs = filesystem(image)?;
    for (name, contents) in files {
        let staged = scratch.join(name);
        write_file(&staged, contents)?;
        // `rm` fails for a name that is not there yet, which is fine.
        let _ = debugfs(&fs, true, &format!("rm /etc/{name}\n"));
        debugfs(
            &fs,
            true,
            &format!("cd /etc\nwrite {} {name}\n", path_as_str(&staged)?),
        )?;
    }
    Ok(())
}

/// Gives the filesystem on the disk at `image` a new, empty journal of
/// `mib` MiB in place of the one it has.
pub(crate) fn set_journal_size(image: &Path, mib: u32) -> Result<(), String> {
    let fs = filesystem(image)?;
    run_command(
        Command::new("tune2fs").args(["-O", "^has_journal", &fs]),
        &format!("remove the journal of {}", image.display()),
    )?;
    run_command(
        Command::new("tune2fs").args(["-J", &format!("size={mib}"), &fs]),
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
pub(crate) fn check_written(image: &Path, dir: &str, scratch: &Path) -> Result<(), String> {
    fs::create_dir_all(scratch)
        .map_err(|err| format!("failed to create {}: {err}", scratch.display()))?;
    debugfs(
        &filesystem(image)?,
        false,
        &format!("rdump {dir} {}\n", path_as_str(scratch)?),
    )?;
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
        // A manifest its inode holds is dumped with its block array's NULs.
        for line in text.trim_end_matches('\0').lines() {
            let mut fields = line.splitn(3, ' ');
            let (Some(hash), Some(size), Some(path)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(format!("{manifest} has a bad line: {line}"));
            };
            let mut data = fs::read(local(path)).map_err(|err| format!("{path}: {err}"))?;
            // debugfs dumps a file its inode holds as all 60 bytes of the
            // inode's block array, whatever its size.
            if let Ok(size) = size.parse::<usize>() {
                if size < INLINE_DUMP && data.len() == INLINE_DUMP {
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

/// Writes to `archive` a tarball of the store closure of the coreutils
/// program, with fixed owners and times so that each build is the same.
fn write_closure_archive(archive: &Path, store: &Store) -> Result<(), String> {
    let program = store
        .programs
        .iter()
        .find(|path| path.to_string_lossy().contains(CLOSURE_PROGRAM))
        .ok_or_else(|| format!("no nix program is named *{CLOSURE_PROGRAM}*"))?;
    let output = Command::new("nix")
        .args(["path-info", "--recursive"])
        .arg(program)
        .output()
        .map_err(|err| format!("failed to start nix path-info: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "nix path-info failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let members: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|path| path.trim_start_matches('/').to_string())
        .collect();
    run_command(
        Command::new("tar")
            .args(["--create", "--file"])
            .arg(archive)
            .args(["--sort=name", "--owner=0", "--group=0", "--numeric-owner"])
            .args(["--mtime=@1", "--format=gnu", "--directory=/"])
            .args(&members),
        &format!("archive the closure of {}", program.display()),
    )
}

fn write_fixtures(root: &Path) -> Result<(), String> {
    let fixtures = root.join("fixtures");
    for dir in ["", "dir", "files", "links", "xattr", "xattr/dir", "stat"] {
        let dir = fixtures.join(dir);
        fs::create_dir_all(&dir)
            .map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
    }

    let random: Vec<u8> = (0..RANDOM_BYTES / 8)
        .flat_map(|index| splitmix64(RANDOM_SEED.wrapping_add(index)).to_le_bytes())
        .collect();
    write_file(&fixtures.join("random"), &random)?;

    // Only the islands are written: the rest stays a hole in the staged
    // file, and `mke2fs` keeps a block of zeros a hole too.
    let path = fixtures.join("sparse");
    let sparse = File::create(&path)
        .and_then(|file| file.set_len(SPARSE_BYTES).map(|()| file))
        .map_err(|err| format!("failed to create {}: {err}", path.display()))?;
    for (offset, length, byte) in ISLANDS {
        sparse
            .write_all_at(&vec![byte; length as usize], offset)
            .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    }

    for n in 0..DIR_ENTRIES {
        let name = format!("entry-{n}");
        write_file(&fixtures.join("dir").join(&name), name.as_bytes())?;
    }

    // Sizes that `inline_data` keeps in the inode, in the inode and an
    // extended attribute, and in a block.
    let files = fixtures.join("files");
    write_file(&files.join("empty"), b"")?;
    write_file(&files.join("small"), b"hello, ext4\n")?;
    write_file(&files.join("inline"), &pattern(100))?;
    write_file(&files.join("block"), &pattern(5000))?;

    // A chain from `hop-9` to an absolute target, a relative link, and links
    // whose targets are too long for the inode: `medium` keeps its target as
    // inline data, `slow` in a block.
    let links = fixtures.join("links");
    symlink("/fixtures/files/small", &links.join("hop-0"))?;
    for hop in 1..HOPS {
        symlink(
            &format!("hop-{}", hop - 1),
            &links.join(format!("hop-{hop}")),
        )?;
    }
    symlink("../files/small", &links.join("relative"))?;
    symlink(&padded_target(100), &links.join("medium"))?;
    symlink(&padded_target(300), &links.join("slow"))?;

    write_file(&fixtures.join("xattr").join("file"), b"xattr\n")?;
    symlink("file", &fixtures.join("xattr").join("link"))?;

    let known = fixtures.join("stat").join("known");
    write_file(&known, b"known\n")?;
    set_mode(&known, KNOWN_MODE)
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

/// `len` bytes of printable text that tell their offsets apart.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| b'a' + (i % 26) as u8).collect()
}

/// A link target of `len` bytes that names `../files/small`.
fn padded_target(len: usize) -> String {
    let tail = "../files/small";
    format!("{}{tail}", "./".repeat((len - tail.len()) / 2))
}

fn splitmix64(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// `hash path` of each hashed fixture, with absolute guest paths.
fn hashes(root: &Path) -> Result<Vec<u8>, String> {
    let output = Command::new("md5sum")
        .current_dir(root)
        .args(HASHED)
        .output()
        .map_err(|err| format!("failed to start md5sum: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "md5sum failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text
        .lines()
        .map(|line| line.replacen("  ", " /", 1) + "\n")
        .collect::<String>()
        .into_bytes())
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
    let mut command = Command::new("debugfs");
    if write {
        command.arg("-w");
    }
    let mut child = command
        .args(["-f", "-", fs])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to start debugfs: {err}"))?;
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(commands.as_bytes())
        .map_err(|err| format!("failed to send debugfs its commands: {err}"))?;
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed to wait for debugfs: {err}"))?;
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

/// Runs `e2fsck` with `flags` on `fs`, which passes if it exits with one of
/// `statuses`. Status 1 means it changed the filesystem, as `-D` asks it to.
fn e2fsck(fs: &str, flags: &str, statuses: &[i32]) -> Result<(), String> {
    let output = Command::new("e2fsck")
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
    Err(format!(
        "e2fsck {flags} {fs} failed with {}: {}",
        output.status,
        lines[..lines.len().min(12)].join("; ")
    ))
}

/// The entries under `dir` and the bytes their contents take in whole
/// blocks, holes included.
fn measure(dir: &Path) -> Result<(u64, u64), String> {
    let (mut files, mut bytes) = (0, 0);
    for entry in
        fs::read_dir(dir).map_err(|err| format!("failed to list {}: {err}", dir.display()))?
    {
        let path = entry
            .map_err(|err| format!("failed to list {}: {err}", dir.display()))?
            .path();
        let metadata = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed to stat {}: {err}", path.display()))?;
        files += 1;
        bytes += metadata.len().next_multiple_of(BLOCK_SIZE);
        if metadata.is_dir() {
            let (more_files, more_bytes) = measure(&path)?;
            files += more_files;
            bytes += more_bytes;
        }
    }
    Ok((files, bytes))
}

/// Removes `dir`, whose staged store directories may be read-only.
fn remove_tree(dir: &Path) -> Result<(), String> {
    fn open_up(dir: &Path) -> Result<(), String> {
        set_mode(dir, 0o700)?;
        for entry in
            fs::read_dir(dir).map_err(|err| format!("failed to list {}: {err}", dir.display()))?
        {
            let path = entry
                .map_err(|err| format!("failed to list {}: {err}", dir.display()))?
                .path();
            if fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
                open_up(&path)?;
            }
        }
        Ok(())
    }
    if fs::symlink_metadata(dir).is_err() {
        return Ok(());
    }
    open_up(dir)?;
    fs::remove_dir_all(dir).map_err(|err| format!("failed to remove {}: {err}", dir.display()))
}

fn write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    fs::write(path, data).map_err(|err| format!("failed to write {}: {err}", path.display()))
}

fn symlink(target: &str, path: &Path) -> Result<(), String> {
    std::os::unix::fs::symlink(target, path)
        .map_err(|err| format!("failed to link {} to {target}: {err}", path.display()))
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|err| format!("failed to set the mode of {}: {err}", path.display()))
}
