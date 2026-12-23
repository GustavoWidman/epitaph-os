//! The time from `execve` to the first instruction of a static program, and
//! to the end of `true` from coreutils.
use std::fs::{self, File};
use std::process::Command;

use super::tool::{self, Saved, Tool};
use super::{path, HOST, OTHER, OUT};

/// Has `startup.c` time `program`, whose environment is the one of `cmd`.
fn time(mut cmd: Command, kind: &str, mode: &str, program: &[String]) -> Option<u64> {
    let status = cmd
        .args([kind, mode])
        .args(program)
        .stdout(File::create(OUT).unwrap())
        .status()
        .unwrap();
    let output = fs::read(OUT).unwrap();
    match status.success() {
        true => Some(u64::from_le_bytes(output.try_into().unwrap())),
        false => {
            println!("{program:?}: {status}");
            None
        }
    }
}

fn native(kind: &str, program: String) -> u64 {
    let mut cmd = Command::new(path("startup", HOST));
    cmd.env_clear();
    time(cmd, kind, "off", &[program]).expect("a native program fails")
}

fn foreign(tool: &Tool, kind: &str, program: String) -> Option<u64> {
    let mut cmd = Command::new(path("startup", HOST));
    cmd.env_clear();
    tool.environment(&mut cmd);
    tool.forget();
    let mode = match tool.saved {
        Saved::Off => "off",
        Saved::Cold => "cold",
        Saved::Warm => "warm",
    };
    time(cmd, kind, mode, &tool.words(&program))
}

pub fn measure() -> Vec<String> {
    println!(
        "bench true_native {} ns",
        native("true", path("true", HOST))
    );
    println!(
        "bench entry_native {} ns",
        native("native", path("ticks", HOST))
    );
    let mut failed = Vec::new();
    for tool in tool::all(false) {
        tool.enter();
        let mut results = vec![("true", foreign(&tool, "true", path("true", OTHER)))];
        if tool.own {
            results.push(("entry", foreign(&tool, "entry", path("ticks", OTHER))));
        }
        for (name, time) in results {
            match time {
                Some(nanos) => println!("bench {name}_{} {nanos} ns", tool.name),
                None if tool.own => failed.push(format!("{name} {}", tool.name)),
                None => println!("{name} fails under {}", tool.name),
            }
        }
        tool.leave();
    }
    failed
}
