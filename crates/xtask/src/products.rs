//! What the compilers make for the boots, in a directory. `cargo xtask
//! products` fills it, and `cargo xtask test --products` boots from it without
//! a compiler, on this machine or on another one with the same files of the
//! repository. The disks and archives that hold the products are put together
//! where they boot. See docs/testing.md.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::{env, fs, process};

use crate::platform::Target;
use crate::utils::{copy_program, run_command, side_by_side, workspace_root};

/// The file of the directory that names the tree the products are of. The
/// last to be written, so that a directory without it is not complete.
const TREE: &str = "tree";
/// This program, for a machine that has no compiler.
const XTASK: &str = "xtask";
const COMPILERS: [&str; 2] = ["cargo", "rustc"];

static USE: OnceLock<Use> = OnceLock::new();
/// The Linux machine that is to boot what this run makes, if it is named.
static BOOTS_ON: OnceLock<Target> = OnceLock::new();

/// What this run does with a directory of products. Without one, the boots
/// take what the compilers make where they leave it.
enum Use {
    /// Adds what it lacks.
    Fill(PathBuf),
    /// Takes everything from it.
    Take(PathBuf),
}

/// Files that the compilers make together for one target.
pub(crate) struct Part {
    target: Target,
    name: String,
    /// Where they leave them.
    made: PathBuf,
    files: Vec<String>,
}

impl Part {
    pub(crate) fn new(
        target: Target,
        name: impl Into<String>,
        made: PathBuf,
        files: &[&str],
    ) -> Self {
        Self {
            target,
            name: name.into(),
            made,
            files: files.iter().map(|file| file.to_string()).collect(),
        }
    }

    /// The directory that has the files, once [`Part::make`] has returned.
    pub(crate) fn dir(&self) -> PathBuf {
        self.dir_in(USE.get())
    }

    fn dir_in(&self, products: Option<&Use>) -> PathBuf {
        match products {
            Some(Use::Take(products)) => self.within(products),
            _ => self.made.clone(),
        }
    }

    /// Has `make` make the files, unless the products are there already, and
    /// returns the directory that has them.
    pub(crate) fn make(
        &self,
        make: impl FnOnce() -> Result<(), String>,
    ) -> Result<PathBuf, String> {
        self.make_in(USE.get(), make)
    }

    fn make_in(
        &self,
        products: Option<&Use>,
        make: impl FnOnce() -> Result<(), String>,
    ) -> Result<PathBuf, String> {
        match products {
            None => make()?,
            Some(Use::Take(products)) => {
                if let Some(file) = self.missing(products) {
                    return Err(format!(
                        "{} is not among the products, and this run builds none: have \
                         `cargo xtask products` make them for the same tests",
                        file.display()
                    ));
                }
            }
            Some(Use::Fill(products)) => {
                if self.missing(products).is_some() {
                    make()?;
                    self.keep(products)?;
                }
            }
        }
        Ok(self.dir_in(products))
    }

    fn within(&self, products: &Path) -> PathBuf {
        products.join(self.target.as_str()).join(&self.name)
    }

    /// The first of the files that `products` has not.
    fn missing(&self, products: &Path) -> Option<PathBuf> {
        let dir = self.within(products);
        let mut files = self.files.iter().map(|file| dir.join(file));
        files.find(|file| !file.is_file())
    }

    fn keep(&self, products: &Path) -> Result<(), String> {
        let dir = self.within(products);
        create(&dir)?;
        for file in &self.files {
            copy_program(&self.made.join(file), &dir.join(file))?;
        }
        Ok(())
    }
}

/// Whether a directory of products is filled or taken from, which has every
/// test of a suite in the form that suits all of them together.
pub(crate) fn in_use() -> bool {
    USE.get().is_some()
}

/// Refuses to start `program`, which is to do `action`, if it is a compiler and
/// this run takes what compilers make from products.
pub(crate) fn permit(program: &OsStr, action: &str) -> Result<(), String> {
    permit_in(USE.get(), program, action)
}

fn permit_in(products: Option<&Use>, program: &OsStr, action: &str) -> Result<(), String> {
    match products {
        Some(Use::Take(products)) if COMPILERS.iter().any(|it| program == *it) => Err(format!(
            "cannot {action}: this run compiles nothing, and the products in {} have no place \
             for it",
            products.display()
        )),
        _ => Ok(()),
    }
}

/// Has this run take everything that a compiler makes from the directory
/// `dir`, which has to be of the files that the repository has.
pub(crate) fn take(dir: &Path) -> Result<(), String> {
    let dir = dir
        .canonicalize()
        .map_err(|err| format!("no products in {}: {err}", dir.display()))?;
    let made_of = made_of(&dir)?.ok_or_else(|| {
        format!(
            "the products in {} are not complete: `cargo xtask products` did not end there",
            dir.display()
        )
    })?;
    same_tree(&dir, &made_of, &tree()?)?;
    set(Use::Take(dir));
    Ok(())
}

/// Has `make` add what the directory `dir` lacks, and this program with it. Linux
/// on `boots_on` is to boot them, or else this machine.
pub(crate) fn fill(
    dir: &Path,
    boots_on: Option<Target>,
    make: impl FnOnce() -> Result<(), String> + Send,
) -> Result<(), String> {
    create(dir)?;
    let dir = dir
        .canonicalize()
        .map_err(|err| format!("failed to open {}: {err}", dir.display()))?;
    let before = tree()?;
    match made_of(&dir)? {
        Some(made_of) => {
            same_tree(&dir, &made_of, &before)?;
            fs::remove_file(dir.join(TREE)).map_err(|err| format!("{}: {err}", dir.display()))?;
        }
        None if is_empty(&dir)? => {}
        None => {
            return Err(format!(
                "{} is neither empty nor a complete directory of products: remove it first",
                dir.display()
            ))
        }
    }
    set(Use::Fill(dir.clone()));
    if let Some(target) = boots_on {
        assert!(BOOTS_ON.set(target).is_ok(), "one machine boots them");
    }
    side_by_side(vec![
        Box::new(make),
        Box::new(|| copy_program(&this_program(boots_on)?, &dir.join(XTASK))),
    ])?;
    let after = tree()?;
    if after != before {
        return Err(format!(
            "the repository changed from {before} to {after} while the products of it were made"
        ));
    }
    let file = dir.join(TREE);
    fs::write(&file, after + "\n").map_err(|err| format!("{}: {err}", file.display()))
}

/// The file of this program, for this machine or for Linux on `boots_on`.
fn this_program(boots_on: Option<Target>) -> Result<PathBuf, String> {
    let Some(target) = boots_on else {
        return env::current_exe().map_err(|err| format!("cannot find this program: {err}"));
    };
    let mut build = Command::new("cargo");
    build
        .current_dir(workspace_root())
        .args(["build", "--locked", "-p", "xtask"])
        .args(host_arguments());
    let action = format!("build xtask for Linux on {}", target.as_str());
    run_command(&mut build, &action)?;
    let dir = workspace_root().join("target").join(target.linux_target());
    Ok(dir.join("debug").join("xtask"))
}

/// What has cargo build a program for the machine that is to boot the products.
/// One for a machine that is named holds all its libraries, as that machine need
/// not have those of this one.
pub(crate) fn host_arguments() -> Vec<&'static str> {
    match BOOTS_ON.get() {
        Some(target) => vec!["--target", target.linux_target()],
        None => Vec::new(),
    }
}

fn set(which: Use) {
    assert!(USE.set(which).is_ok(), "one run has one set of products");
}

/// The tree that the products in `dir` are of, if they are complete.
fn made_of(dir: &Path) -> Result<Option<String>, String> {
    let file = dir.join(TREE);
    match fs::read_to_string(&file) {
        Ok(text) => Ok(Some(text.trim().to_string())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("failed to read {}: {err}", file.display())),
    }
}

fn same_tree(dir: &Path, made_of: &str, here: &str) -> Result<(), String> {
    if made_of == here {
        return Ok(());
    }
    Err(format!(
        "the products in {} are of the tree {made_of}, and {} has {here}: make them again",
        dir.display(),
        workspace_root().display()
    ))
}

/// The git tree of all files that the repository has and does not ignore, as
/// they are, committed or not. That of a clean checkout is its commit's.
fn tree() -> Result<String, String> {
    let index = env::temp_dir().join(format!("epitaph-index-{}", process::id()));
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(workspace_root())
            .env("GIT_INDEX_FILE", &index)
            .args(args)
            .output()
            .map_err(|err| format!("failed to start git: {err}"))?;
        match output.status.success() {
            true => Ok(String::from_utf8_lossy(&output.stdout).trim().to_string()),
            false => Err(format!(
                "git {} failed: {}",
                args[0],
                String::from_utf8_lossy(&output.stderr).trim()
            )),
        }
    };
    // With what the index knows of the files, git reads only changed ones.
    let known = Command::new("git")
        .current_dir(workspace_root())
        .args(["rev-parse", "--git-path", "index"])
        .output()
        .map_err(|err| format!("failed to start git: {err}"))?;
    let known = String::from_utf8_lossy(&known.stdout).trim().to_string();
    let result = fs::copy(workspace_root().join(known), &index)
        .map_err(|err| format!("failed to read the index of the repository: {err}"))
        .and_then(|_| git(&["add", "--all"]))
        .and_then(|_| git(&["write-tree"]));
    let _ = fs::remove_file(&index);
    result
}

fn create(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|err| format!("failed to create {}: {err}", dir.display()))
}

fn is_empty(dir: &Path) -> Result<bool, String> {
    fs::read_dir(dir)
        .map(|mut entries| entries.next().is_none())
        .map_err(|err| format!("failed to list {}: {err}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory for the test `name`, which is gone after it.
    struct Place(PathBuf);

    impl Place {
        fn new(name: &str) -> Self {
            let dir = env::temp_dir().join(format!("epitaph-products-{name}-{}", process::id()));
            create(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Two files that `make` leaves in `made`.
    fn part(place: &Place) -> (Part, impl Fn() -> Result<(), String>) {
        let made = place.0.join("made");
        create(&made).unwrap();
        let part = Part::new(Target::X86_64, "programs", made.clone(), &["a", "b"]);
        let make = move || {
            fs::write(made.join("a"), "first").unwrap();
            fs::write(made.join("b"), "second").unwrap();
            Ok(())
        };
        (part, make)
    }

    fn never() -> Result<(), String> {
        panic!("this runs a compiler");
    }

    #[test]
    fn products_are_made_once_and_taken_without_a_compiler() {
        let place = Place::new("once");
        let (part, make) = part(&place);
        let products = place.0.join("products");
        let (fill, take) = (Use::Fill(products.clone()), Use::Take(products.clone()));
        assert_eq!(part.make_in(None, &make).unwrap(), part.made);
        assert!(!products.exists());
        assert_eq!(part.make_in(Some(&fill), &make).unwrap(), part.made);
        part.make_in(Some(&fill), never).unwrap();
        fs::remove_dir_all(&part.made).unwrap();
        let dir = part.make_in(Some(&take), never).unwrap();
        assert_eq!(dir, products.join("x86_64/programs"));
        assert_eq!(fs::read(dir.join("a")).unwrap(), b"first");
        assert_eq!(fs::read(dir.join("b")).unwrap(), b"second");
    }

    #[test]
    fn a_missing_product_is_an_error_and_not_a_build() {
        let place = Place::new("missing");
        let (part, make) = part(&place);
        let products = place.0.join("products");
        part.make_in(Some(&Use::Fill(products.clone())), make)
            .unwrap();
        let missing = products.join("x86_64/programs/b");
        fs::remove_file(&missing).unwrap();
        let err = part.make_in(Some(&Use::Take(products)), never).unwrap_err();
        let begin = format!("{} is not among the products", missing.display());
        assert!(err.starts_with(&begin), "{err}");
    }

    #[test]
    fn a_run_from_products_starts_no_compiler() {
        let products = PathBuf::from("products");
        let (fill, take) = (Use::Fill(products.clone()), Use::Take(products));
        let cargo = |products| permit_in(products, OsStr::new("cargo"), "build a program");
        assert_eq!(cargo(None), Ok(()));
        assert_eq!(cargo(Some(&fill)), Ok(()));
        let err = cargo(Some(&take)).unwrap_err();
        assert!(err.starts_with("cannot build a program: "), "{err}");
        assert_eq!(permit_in(Some(&take), OsStr::new("nix"), "build"), Ok(()));
    }

    #[test]
    fn products_of_another_tree_or_of_none_are_refused() {
        let place = Place::new("tree");
        let refused = |dir: &Path| take(dir).unwrap_err();
        assert!(refused(&place.0.join("none")).starts_with("no products in "));
        assert!(refused(&place.0).contains(" are not complete: "));
        fs::write(place.0.join(TREE), "0123\n").unwrap();
        let err = refused(&place.0);
        assert!(err.contains(" are of the tree 0123, and "), "{err}");
        // Those that are here say nothing of the files they would be added to.
        let err = fill(&place.0, None, never).unwrap_err();
        assert!(err.contains(" are of the tree 0123, and "), "{err}");
        fs::remove_file(place.0.join(TREE)).unwrap();
        fs::write(place.0.join("file"), "").unwrap();
        let err = fill(&place.0, None, never).unwrap_err();
        assert!(err.contains(" is neither empty nor "), "{err}");
    }
}
