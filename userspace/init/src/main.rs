//! Epitaph's service manager, and the tools that go with it. Which one runs
//! is in the name it is started by, unless it is the first process.

mod held;
mod namespaces;
mod pid1;
mod sys;
mod tools;
mod users;
mod wire;

use std::process::ExitCode;

epitaph::native!();

fn main() -> ExitCode {
    if std::process::id() == 1 {
        pid1::run();
    }
    let mut arguments = std::env::args_os().map(|text| text.to_string_lossy().into_owned());
    let name = arguments.next().unwrap_or_default();
    let name = name.rsplit('/').next().unwrap_or_default();
    let arguments: Vec<String> = arguments.collect();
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
