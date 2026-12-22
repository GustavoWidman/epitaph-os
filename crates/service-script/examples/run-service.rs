//! Run a fixture in the environment and directory supplied by the test.
use std::{env, fs};
use unit::config::program::Program;

fn main() {
    service_script::default_sigpipe().unwrap();
    let data = fs::read_to_string(env::args_os().nth(1).unwrap()).unwrap();
    let program = Program::decode_in(&data, "", 1, "/").expect("invalid service program");
    let status = service_script::run(&program, env::vars_os()).unwrap_or_else(|error| {
        if !error.problem.is_empty() {
            eprintln!("{}", error.problem);
        }
        error.status
    });
    service_script::sys::exit(status);
}
