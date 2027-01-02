//! What an installed machine takes of Epitaph: `kernel`, an EFI program with the
//! kernel in it, and the programs in `lib/epitaph`. See docs/installed.md.

use std::fs;
use std::path::{Path, PathBuf};

use clap::ValueEnum;

use super::build::{
    build_kernel, build_service_manager, build_translator, helpers, program_of, Compilers,
};
use crate::utils::copy_file;

/// A part of the package that builds without the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Part {
    Kernel,
    Init,
}

/// Builds `parts`, or all of them if it names none, and puts them in the
/// directory `dir`.
pub(crate) fn package(compilers: &Compilers, parts: &[Part], dir: &Path) -> Result<(), String> {
    let target = compilers.target;
    let programs = dir.join("lib/epitaph");
    let make = |dir: &Path| {
        fs::create_dir_all(dir).map_err(|err| format!("failed to create {}: {err}", dir.display()))
    };
    make(dir)?;
    let has = |part| parts.is_empty() || parts.contains(&part);
    if has(Part::Kernel) {
        let kernel = build_kernel(target, compilers.flavor)?;
        copy_file(&program_of(&kernel), &dir.join("kernel"))?;
    }
    if has(Part::Init) {
        let init = build_service_manager(compilers, &[])?;
        let mut files: Vec<(String, PathBuf)> = helpers(&init);
        files.push(("init".into(), init));
        files.push(("translator".into(), build_translator(compilers)?));
        make(&programs)?;
        for (name, file) in files {
            let to = programs.join(name);
            fs::copy(&file, &to)
                .map_err(|err| format!("failed to write {}: {err}", to.display()))?;
        }
    }
    Ok(())
}
