//! Epitaph's service manager, and the tools that go with it. Which one runs
//! is in the name it is started by, unless it is the first process.

mod held;
mod interpreter;
mod namespaces;
mod pid1;
mod root;
mod sys;
mod tools;
mod users;
mod wire;

use std::process::ExitCode;

epitaph::native!();

fn main() -> ExitCode {
    // A service in its own PID namespace may also be PID 1.
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new(interpreter::FLAG)) {
        interpreter::run();
    }
    let mut arguments = std::env::args_os().map(|text| text.to_string_lossy().into_owned());
    let name = arguments.next().unwrap_or_default();
    let name = name.rsplit('/').next().unwrap_or_default();
    if std::process::id() == 1 {
        if name == root::NAME {
            root::run();
        }
        pid1::run();
    }
    let arguments: Vec<String> = arguments.collect();
    if name == pid1::GENERATORS {
        pid1::run_generators(&arguments);
    }
    if name == pid1::PAM_RESUME {
        pid1::resume_pam(&arguments);
    }
    match tools::find(name) {
        Some(tool) => ExitCode::from(tool(name, &arguments) as u8),
        None => {
            eprintln!("{name}: no tool of this name; it runs as the first process");
            ExitCode::FAILURE
        }
    }
}
