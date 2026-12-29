//! The Cairn comparison. Linux runs the userspace load from an initramfs
//! with the formatters, so the only disk in its statistics is the test disk.

use super::build::build_programs;
use crate::commands::build::{Compilers, Flavor};
use crate::commands::{drive_args, linux_command, DiskDevice, Drive, Machine, HEADLESS};
use crate::initramfs::{add_modules, test_root, TestFile};
use crate::platform::{Accel, Target};
use crate::tree::{write_archive, Node};
use crate::utils::{build_dir, run_command, workspace_root};
use crate::{linux_modules, nix_store};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::BufWriter;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

fn image(target: Target, dir: &Path) -> Result<(), String> {
    let bins = build_programs(
        &Compilers::new(target, Flavor::Release),
        &["runner", "cairn-loads"],
        false,
        false,
    )?
    .0;
    let store = nix_store::fetch_packages(
        target,
        &[
            "e2fsprogs.bin".into(),
            "xfsprogs.bin".into(),
            "btrfs-progs".into(),
        ],
    )?;
    let tests = [TestFile::File("loads".into(), bins.join("cairn-loads"))];
    let mut tree = test_root(
        target,
        "cairn",
        Duration::from_secs(180),
        &bins.join("runner"),
        &tests,
        &store,
    )?;
    let modules = linux_modules::modules(
        target,
        &["virtio_pci", "virtio_blk", "ext4", "xfs", "btrfs"],
    )?;
    add_modules(&mut tree, &modules);

    // Use one NAR even when the guest architecture changes.
    let output = Command::new("nix")
        .current_dir(workspace_root())
        .args([
            "build",
            "--inputs-from",
            ".",
            "--no-link",
            "--print-out-paths",
            "--max-jobs",
            "0",
            "nixpkgs#legacyPackages.aarch64-linux.vim.out",
        ])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err("cannot fetch the Vim store path".into());
    }
    let path = String::from_utf8(output.stdout).map_err(|e| e.to_string())?;
    println!("unpacking {}", path.trim());
    let nar = dir.join("store.nar");
    run_command(
        Command::new("nix-store")
            .arg("--dump")
            .arg(path.trim())
            .stdout(File::create(&nar).map_err(|e| e.to_string())?),
        "dump the store path",
    )?;
    tree.insert(
        "store.nar".into(),
        Node::file(0o444, crate::tree::read(&nar)?),
    );
    let file = File::create(dir.join("initrd")).map_err(|e| e.to_string())?;
    let writer = write_archive(&tree, BufWriter::new(file)).map_err(|e| e.to_string())?;
    writer.into_inner().map_err(|e| e.to_string())?;
    Ok(())
}

const SIDES: [&str; 5] = ["ext4", "xfs", "btrfs", "cairn", "memory"];
const LOADS: [&str; 8] = [
    "store",
    "small",
    "append",
    "prepare",
    "database",
    "drain",
    "remove",
    "unlink_store",
];

fn sample(machine: Machine, dir: &Path, side: &str, round: usize) -> Result<String, String> {
    let disk = dir.join("disk.raw");
    let host = matches!(side, "cairn" | "memory");
    let mut command = if host {
        let mut c = Command::new(workspace_root().join("target/release/examples/cairn"));
        c.arg(dir.join("store.nar"));
        if side == "cairn" {
            c.arg(&disk);
        }
        c
    } else {
        File::create(&disk)
            .and_then(|f| f.set_len(2 << 30))
            .map_err(|e| e.to_string())?;
        let drive = Drive {
            id: "test",
            image: &disk,
            faults: None,
            boots: false,
            flushes: true,
            limit: None,
        };
        let disks = drive_args(machine.target, DiskDevice::VirtioBlk, &[drive])?;
        let mut c = linux_command(
            machine,
            &dir.join("initrd"),
            &format!("cairn={side}"),
            &disks,
        )?;
        c.args(HEADLESS);
        c
    };
    let log = dir.join(format!("{side}-{round}.log"));
    let out = command
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| e.to_string())?;
    if side != "memory" {
        fs::remove_file(disk).map_err(|e| e.to_string())?;
    }
    fs::write(&log, &out.stdout).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.status.success()
        || (!host && !text.contains("EPT suite cairn end pass=1 fail=0 skip=0"))
    {
        return Err(format!("{side} failed, see {}\n{text}", log.display()));
    }
    Ok(text.into_owned())
}

pub(super) fn run(target: Target, accel: Accel, cpus: u32, rounds: u32) -> Result<(), String> {
    let dir = build_dir(target).join("cairn");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    image(target, &dir)?;
    run_command(
        Command::new("cargo").current_dir(workspace_root()).args([
            "build",
            "--locked",
            "--release",
            "-p",
            "cairn",
            "--example",
            "cairn",
        ]),
        "build the Cairn host benchmark",
    )?;
    let mut samples: BTreeMap<_, Vec<[u64; 7]>> = BTreeMap::new();
    for round in 0..rounds as usize {
        for i in 0..SIDES.len() {
            let side = SIDES[(i + round) % SIDES.len()];
            println!("{} of {rounds}, {side}", round + 1);
            let machine = Machine {
                target,
                accel,
                board: None,
                cpus,
                memory: "2G",
                memory_is_ready: true,
            };
            let log = sample(machine, &dir, side, round + 1)?;
            let mut total = [0; 7];
            for load in LOADS {
                let prefix = format!("cairn {load} ");
                let row = log
                    .lines()
                    .find_map(|s| s.strip_prefix(&prefix))
                    .ok_or_else(|| format!("missing {side} {load} measurement"))?;
                let values: Vec<u64> = row
                    .split_whitespace()
                    .map(str::parse)
                    .collect::<Result<_, _>>()
                    .map_err(|_| format!("invalid measurement: {row}"))?;
                let values: [u64; 7] = values
                    .try_into()
                    .map_err(|_| format!("short measurement: {row}"))?;
                // Add writeback within the same boot before taking medians.
                if load == "database" {
                    total = values;
                } else if load == "drain" {
                    if values[0] != total[0] {
                        return Err("database and drain operation counts differ".into());
                    }
                    for i in 1..7 {
                        total[i] += values[i];
                    }
                }
                samples.entry((load, side)).or_default().push(values);
            }
            samples
                .entry(("with_writeback", side))
                .or_default()
                .push(total);
        }
    }
    println!("load filesystem operations writes bytes flushes wall_ms cpu_ms cpu_us/op reads requests/op");
    for load in LOADS.into_iter().chain(["with_writeback"]) {
        for side in SIDES {
            let rows = &samples[&(load, side)];
            let median = |i: usize| {
                let mut column: Vec<_> = rows.iter().map(|r| r[i]).collect();
                column.sort_unstable();
                let mid = column.len() / 2;
                column[mid].midpoint(column[(column.len() - 1) / 2])
            };
            let [ops, writes, bytes, flushes, wall, cpu, reads] = std::array::from_fn(median);
            println!(
                "{load} {side} {ops} {writes} {bytes} {flushes} {:.3} {:.3} {:.3} {reads} {:.4}",
                wall as f64 / 1e6,
                cpu as f64 / 1e6,
                cpu as f64 / 1e3 / ops as f64,
                (reads + writes + flushes) as f64 / ops as f64
            );
        }
    }
    Ok(())
}
