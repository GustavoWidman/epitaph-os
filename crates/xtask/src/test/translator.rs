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

pub(super) fn programs(target: Target, files: &mut Vec<TestFile>) -> Result<(), String> {
    let guests = build_dir(target).join("test/guests");
    let source = workspace_root().join("tests/translate");
    run_command(
        Command::new(source.join("build")).arg(&guests),
        "build translation inputs",
    )?;
    files.push(TestFile::Tool("translator".into(), build(target)?));
    for arch in ["aarch64", "x86_64"] {
        for name in [
            "c", "rust", "std", "atomic", "clock", "signals", "threads", "code", "float", "files",
            "fault", "illegal",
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
    let config = build_dir(target).join("test/vector-count");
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
