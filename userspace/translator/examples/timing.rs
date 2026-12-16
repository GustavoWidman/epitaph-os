//! Compare cold process runs in one guest. Keep startup costs in the
//! measurement and refuse a time for any wrong or missing answer.

use std::fs::{self, File};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Instant;

const WORK: &[&str] = &[
    "integer",
    "compress",
    "hash",
    "sort",
    "vm",
    "parse",
    "memory",
    "recursion",
    "threads",
];
const HOST: &str = std::env::consts::ARCH;
const OTHER: &str = if cfg!(target_arch = "aarch64") {
    "x86_64"
} else {
    "aarch64"
};
const RUNS: usize = 3;

fn command(tool: &str, name: &str) -> Command {
    let mut cmd = if tool == "native" {
        Command::new(format!("/bin/work-{HOST}"))
    } else {
        let mut cmd = Command::new(tool);
        cmd.arg(format!("/bin/work-{OTHER}"));
        cmd
    };
    unsafe extern "C" {
        fn alarm(seconds: u32) -> u32;
    }
    // SAFETY: alarm is async-signal-safe. The timer follows the child
    // through exec, so a stuck guest cannot hide later measurements.
    unsafe {
        cmd.pre_exec(|| {
            alarm(2);
            Ok(())
        });
    }
    cmd.arg(name)
        .env("BOX64_NOBANNER", "1")
        .env("BOX64_LOG", "0")
        .env("FEX_ROOTFS", "/");
    cmd
}

fn time(tool: &str, name: &str, answer: &mut Vec<u8>) -> Option<f64> {
    let mut samples = [0.; RUNS];
    for elapsed in &mut samples {
        let mut cmd = command(tool, name);
        // An emulator may leave a server holding its output descriptors.
        // Time its main process, without waiting for a pipe to close.
        const OUT: &str = "/tmp/digest";
        const ERR: &str = "/tmp/diagnostics";
        cmd.stdin(Stdio::null())
            .stdout(File::create(OUT).unwrap())
            .stderr(File::create(ERR).unwrap());
        let start = Instant::now();
        let status = cmd.status().unwrap();
        *elapsed = start.elapsed().as_secs_f64() * 1e6;
        let result = fs::read(OUT).unwrap();
        if !status.success() || result.len() != 8 || (!answer.is_empty() && result != *answer) {
            let stderr = fs::read_to_string(ERR).unwrap_or_default();
            println!(
                "timing {name} {tool} {status} {}",
                stderr.lines().last().unwrap_or("missing or wrong digest")
            );
            return None;
        }
        if answer.is_empty() {
            *answer = result
        }
    }
    samples.sort_by(f64::total_cmp);
    Some(samples[RUNS / 2])
}

fn main() {
    let mut native = Vec::new();
    for &name in WORK {
        let mut answer = Vec::new();
        let micros = time("native", name, &mut answer).expect("native workload");
        native.push((name, micros, answer));
    }
    let mut tools = vec!["/bin/translator"];
    for path in [
        "/nix/profile/bin/qemu-x86_64",
        "/nix/profile/bin/box64",
        "/nix/profile/bin/FEX",
    ] {
        if std::path::Path::new(path).exists() {
            tools.push(path)
        }
    }
    for tool in tools {
        println!("timing {HOST} {tool}  workload native_us translated_us ratio");
        let mut ratios = Vec::new();
        for (name, base, answer) in &mut native {
            if let Some(elapsed) = time(tool, name, answer) {
                let ratio = elapsed / *base;
                println!("timing {HOST} {tool} {name} {base:.1} {elapsed:.1} {ratio:.2}");
                ratios.push((ratio, *name));
            } else {
                println!("timing {HOST} {tool} {name} {base:.1} - -")
            }
        }
        if !ratios.is_empty() {
            let mean = (ratios.iter().map(|(ratio, _)| ratio.ln()).sum::<f64>()
                / ratios.len() as f64)
                .exp();
            println!(
                "timing {HOST} {tool} geometric-mean {mean:.2} ({} programs)",
                ratios.len()
            );
        }
        if tool == "/bin/translator" {
            ratios.sort_by(|a, b| b.0.total_cmp(&a.0));
            for (_, name) in ratios.iter().take(2) {
                let result = command(tool, name)
                    .env("EPITAPH_TRANSLATE_PROFILE", "1")
                    .output()
                    .unwrap();
                assert!(result.status.success());
                println!(
                    "timing {HOST} profile {name} {}",
                    String::from_utf8_lossy(&result.stderr).trim()
                )
            }
        }
    }
}
