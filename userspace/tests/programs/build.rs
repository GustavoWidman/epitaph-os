//! One module per test, with its own imports, statics and private main.

mod standalone;

use std::env;
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let dir = "../cases/src/bin";
    println!("cargo:rerun-if-changed={dir}");
    println!("cargo:rerun-if-changed=standalone.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    let mut modules = String::new();
    let mut arms = String::new();
    for (i, path) in paths.iter().enumerate() {
        if path.is_dir() {
            copy_modules(path, &out.join(path.file_name().unwrap()));
        }
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let mut source = fs::read_to_string(path).unwrap();
        if standalone::required(&source) {
            continue;
        }
        // Appending a bridge preserves inner doc comments, file names and
        // line numbers, and lets each test use an ordinary private main.
        source.push_str("\npub(super) fn __run() -> impl std::process::Termination { main() }\n");
        let file = path.file_name().unwrap();
        fs::write(out.join(file), source).unwrap();
        let name = path.file_stem().unwrap();
        writeln!(modules, "#[path = {file:?}] mod test_{i};").unwrap();
        writeln!(
            arms,
            "{name:?} => std::process::Termination::report(test_{i}::__run()),"
        )
        .unwrap();
    }
    writeln!(
        modules,
        r#"fn dispatch(name: &str) -> ExitCode {{
    match name {{
        {arms}
        _ => panic!("unknown test {{name}}"),
    }}
}}"#
    )
    .unwrap();
    fs::write(out.join("dispatch.generated.rs"), modules).unwrap();
}

/// Puts the modules of a test, which are in a directory of its name, beside
/// the copy of the test.
fn copy_modules(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for module in fs::read_dir(from).unwrap() {
        let module = module.unwrap();
        fs::copy(module.path(), to.join(module.file_name())).unwrap();
    }
}
