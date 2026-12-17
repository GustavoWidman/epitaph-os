//! Build both sets of inputs from the same source. The runner starts
//! each program by execve, with a translator installed for the foreign set.
use crate::{
    initramfs::TestFile,
    platform::Target,
    utils::{build_dir, run_command, workspace_root},
};
use std::{fs, path::PathBuf, process::Command};

pub(super) fn build(target: Target) -> Result<PathBuf, String> {
    let dir = workspace_root().join("userspace/translator");
    run_command(
        Command::new(dir.join("build")).arg(target.as_str()),
        "build the translator",
    )?;
    Ok(dir
        .join("target")
        .join(target.linux_target())
        .join("release/translator"))
}

pub(super) fn programs(
    target: Target,
    files: &mut Vec<TestFile>,
    bench: bool,
) -> Result<(), String> {
    let guests = build_dir(target).join("test/guests");
    let source = workspace_root().join("tests/translate");
    let mut command = Command::new(source.join("build"));
    if bench {
        command.env("EPITAPH_TRANSLATE_BENCH", "1");
    }
    run_command(command.arg(&guests), "build translation inputs")?;
    if bench {
        benchmark(target, files)?;
    }
    files.push(TestFile::Tool("translator".into(), build(target)?));
    for arch in ["aarch64", "x86_64"] {
        for name in [
            "c", "rust", "std", "atomic", "clock", "signals", "threads", "code", "float", "files",
            "fault", "illegal", "library",
        ] {
            let file = format!("{name}-{arch}");
            files.push(TestFile::Tool(file.clone(), guests.join(file)));
        }
    }
    for file in ["lse-aarch64", "alignment-x86_64", "divide-x86_64"] {
        files.push(TestFile::Tool(file.into(), guests.join(file)));
    }
    Ok(())
}

pub(super) fn example(target: Target, name: &str) -> Result<PathBuf, String> {
    let dir = workspace_root().join("userspace/translator");
    run_command(
        Command::new("cargo").current_dir(&dir).args([
            "build",
            "--release",
            "--locked",
            "--example",
            name,
            "--target",
            target.linux_target(),
        ]),
        "build translator support program",
    )?;
    Ok(dir
        .join("target")
        .join(target.linux_target())
        .join("release/examples")
        .join(name))
}

pub(super) fn vectors(target: Target, files: &mut Vec<TestFile>) -> Result<(), String> {
    let program = example(target, "vectors")?;
    let count = std::env::var("EPITAPH_TRANSLATE_CASES")
        .unwrap_or_else(|_| "512".into())
        .parse::<usize>()
        .map_err(|e| e.to_string())?;
    let dir = build_dir(target).join("test");
    fs::create_dir_all(&dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    let config = dir.join("vector-count");
    fs::write(&config, format!("{count}\n")).map_err(|e| e.to_string())?;
    files.push(TestFile::Tool("vectors".into(), program));
    files.push(TestFile::Tool("vector-count".into(), config));
    files.push(TestFile::Tool(
        "x86_64.txt".into(),
        workspace_root().join("tests/translate/x86_64.txt"),
    ));
    Ok(())
}

/// A small closure for the dynamic loader tests and the commands script.
pub(super) fn commands(target: Target) -> Result<crate::nix_store::Store, String> {
    crate::nix_store::foreign(match target {
        Target::Aarch64 => "EPITAPH_TRANSLATED_X86_64",
        Target::X86_64 => "EPITAPH_TRANSLATED_AARCH64",
    })
}

fn benchmark(target: Target, files: &mut Vec<TestFile>) -> Result<(), String> {
    const ALL: &str = "sqlite zstd sha256sum bzip2 dense gzip links vm mandelbrot strings lua json aes-ctr sha256";
    let dir = build_dir(target).join("test/guests");
    let workloads = std::env::var("EPITAPH_TRANSLATE_WORK").unwrap_or_else(|_| ALL.into());
    let startup = matches!(workloads.trim(), "startup" | "script");
    if !startup
        && (workloads.trim().is_empty()
            || workloads
                .split_whitespace()
                .any(|w| w != "exits" && !ALL.split_whitespace().any(|name| name == w)))
    {
        return Err(format!("choose workloads from {ALL} exits"));
    }
    let config = dir.join("workloads");
    fs::write(&config, &workloads).map_err(|e| e.to_string())?;
    files.push(TestFile::Tool("workloads".into(), config));
    files.push(TestFile::Tool("timing".into(), example(target, "timing")?));
    if startup {
        for name in [
            "ticks-aarch64",
            "ticks-x86_64",
            "startup-aarch64",
            "startup-x86_64",
        ] {
            files.push(TestFile::Tool(name.into(), dir.join(name)));
        }
        return Ok(());
    }
    run_command(
        Command::new(workspace_root().join("tests/translate/packages")).arg(&dir),
        "fetch translation benchmark programs",
    )?;
    for arch in ["aarch64", "x86_64"] {
        for name in [
            "work", "kernel", "json", "busybox", "sqlite", "lua", "zstd", "openssl",
        ] {
            let file = format!("{name}-{arch}");
            let path = dir.join(&file);
            if path.is_file() {
                files.push(TestFile::Tool(file, path));
            }
        }
    }
    Ok(())
}
