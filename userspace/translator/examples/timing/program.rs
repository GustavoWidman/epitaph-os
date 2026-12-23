//! Whole programs, from `execve` until their parent has waited for them.
use std::fs::{self, File};
use std::process::{Command, Stdio};

use super::tool::{self, Saved, Tool};
use super::{median, path, time, ERR, HOST, OTHER, OUT, RUNS};

/// Compiles the modules of a few packages of the standard library.
const PYTHON: &str = r#"
import glob, os
size = 0
for package in ("asyncio", "email", "http", "json", "unittest"):
    for path in sorted(glob.glob(os.path.join(os.path.dirname(os.__file__), package, "*.py"))):
        code = compile(open(path, "rb").read(), os.path.basename(path), "exec")
        size += len(code.co_code) + len(code.co_consts) + len(code.co_names)
print(size)
"#;

/// Sorts records, writes and parses them as JSON and searches the text.
const NODE: &str = r#"
let seed = 1, rows = [];
for (let i = 0; i < 100000; i++) {
  seed = (Math.imul(seed, 1103515245) + 12345) >>> 1;
  rows.push({ id: i, value: seed % 1000, name: "row" + seed });
}
rows.sort((a, b) => a.value - b.value || a.id - b.id);
const text = JSON.stringify(rows);
let sum = 0;
for (const row of JSON.parse(text)) sum = (Math.imul(sum, 31) + row.value + row.name.length) | 0;
console.log(text.length, sum, (text.match(/row\d*7"/g) || []).length);
"#;

fn arguments(name: &str, arch: &str) -> (&'static str, Vec<String>) {
    match name {
        "python3" => ("python3", vec!["-c".into(), PYTHON.into()]),
        "node" => ("node", vec!["-e".into(), NODE.into()]),
        "script" => {
            let program = path("true", arch);
            let loops = format!("for ((i=0;i<200;i++)); do {program}; done; echo $i");
            ("bash", vec!["--norc".into(), "-ec".into(), loops])
        }
        _ => unreachable!(),
    }
}

/// The microseconds that `cmd` takes, if it prints `answer`.
fn run(mut cmd: Command, answer: &mut Option<Vec<u8>>) -> Option<f64> {
    cmd.stdin(Stdio::null())
        .stdout(File::create(OUT).unwrap())
        .stderr(File::create(ERR).unwrap());
    let (status, elapsed) = time(&mut cmd);
    let output = fs::read(OUT).unwrap();
    if !status.success() || output.is_empty() || &output != answer.get_or_insert(output.clone()) {
        let errors = fs::read_to_string(ERR).unwrap_or_default();
        let errors: Vec<_> = errors.lines().take(12).collect();
        println!(
            "{cmd:?}: {status}, wrong or missing output: {}",
            errors.join(" | ")
        );
        return None;
    }
    Some(elapsed)
}

fn pair(name: &str, tool: &Tool) -> Option<[f64; 2]> {
    let native = || {
        let (program, arguments) = arguments(name, HOST);
        let mut cmd = Command::new(path(program, HOST));
        cmd.args(arguments);
        cmd
    };
    let foreign = || {
        let (program, arguments) = arguments(name, OTHER);
        let mut cmd = tool.command(&path(program, OTHER));
        cmd.args(arguments);
        cmd
    };
    let mut answer = None;
    let mut times = [[0.0; RUNS]; 2];
    run(native(), &mut answer).expect("the native program fails");
    tool.forget();
    if tool.saved == Saved::Warm {
        run(foreign(), &mut answer)?;
    }
    for run_number in 0..RUNS {
        times[0][run_number] = run(native(), &mut answer).expect("the native program fails");
        if tool.saved == Saved::Cold {
            tool.forget();
        }
        times[1][run_number] = run(foreign(), &mut answer)?;
    }
    Some(times.map(|mut samples| median(&mut samples)))
}

pub fn measure(names: &[&str]) -> Vec<String> {
    let mut failed = Vec::new();
    for tool in tool::all(false) {
        tool.enter();
        for name in names {
            match pair(name, &tool) {
                Some([native, foreign]) => {
                    println!("bench {name}_native {native:.0} us");
                    println!("bench {name}_{} {foreign:.0} us", tool.name);
                    println!(
                        "bench {name}_{}_ratio {:.4} ratio",
                        tool.name,
                        foreign / native
                    );
                }
                None if tool.own => failed.push(format!("{name} {}", tool.name)),
                None => println!("{name} fails under {}", tool.name),
            }
        }
        tool.leave();
    }
    failed
}
