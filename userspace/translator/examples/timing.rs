//! Calibrate on the native executable, then give each tool identical
//! inputs. Keep startup and compilation visible alongside the total.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

const SHORT: &str = "integer compress hash sort vm parse memory recursion threads";
const LONG: &str = "gzip bzip2 sha256sum links dense vm";
const HOST: &str = std::env::consts::ARCH;
const OTHER: &str = if cfg!(target_arch = "aarch64") {
    "x86_64"
} else {
    "aarch64"
};
const RUNS: usize = 5;
const INPUT: &str = "/tmp/input";
const OUT: &str = "/tmp/digest";
const ERR: &str = "/tmp/diagnostics";
const ORDERED: &str = "translator-ordered";
const TRANSLATOR: &str = "/bin/translator";

struct Work<'a> {
    name: &'a str,
    count: usize,
}

impl Work<'_> {
    fn applet(&self) -> bool {
        matches!(self.name, "gzip" | "bzip2" | "sha256sum")
    }
    fn binary(&self) -> &str {
        match self.name {
            "zstd" | "xz" | "sqlite" | "lua" | "jq" | "json" | "rg" => self.name,
            "aes" | "sha" | "aes-ctr" | "sha256" => "openssl",
            "hello" | "mandelbrot" | "strings" => "kernel",
            _ if self.applet() => "busybox",
            _ => "work",
        }
    }
    fn input(&self) {
        if matches!(self.name, "jq" | "json" | "rg") {
            let mut input = File::create(INPUT).unwrap();
            let lines = if self.name != "rg" {
                r#"{"value":17,"tag":"blue"}
{"value":29,"tag":"red"}
"#
                .repeat(256)
            } else {
                "info 2026-01-01 successfully processed file\nwarn 2026-01-02 rejected item 12345\n"
                    .repeat(1024)
            };
            // Keep one match even for the zero-work startup sample.
            if self.name == "rg" {
                writeln!(input, "warn 2026-01-02 rejected item 0").unwrap();
            }
            for _ in 0..self.count {
                input.write_all(lines.as_bytes()).unwrap();
            }
        } else if self.applet() || matches!(self.name, "xz" | "zstd" | "aes-ctr" | "sha256") {
            let mut input = File::create(INPUT).unwrap();
            if self.name == "aes-ctr" {
                // An empty stream would have no ciphertext to compare.
                input.write_all(&[0]).unwrap();
            }
            let mut seed = 12345u32;
            let mut buf = [0u8; 65536];
            for _ in 0..self.count {
                // Repeated identical blocks make suffix sorting unusually
                // expensive. Keep the stream continuous across writes.
                for byte in &mut buf {
                    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    *byte = (seed >> 29) as u8;
                }
                input.write_all(&buf).unwrap()
            }
        }
    }
    fn command(&self, tool: &str) -> Command {
        let binary = self.binary();
        let mut cmd = if tool == "native" {
            Command::new(format!("/bin/{binary}-{HOST}"))
        } else {
            let mut cmd = Command::new(if tool == ORDERED { TRANSLATOR } else { tool });
            cmd.arg(format!("/bin/{binary}-{OTHER}"));
            cmd
        };
        unsafe extern "C" {
            fn alarm(seconds: u32) -> u32;
        }
        // Nested emulation can make a full workload take longer
        // than the normal per-child timeout. Keep the input fixed.
        let seconds = option_env!("EPITAPH_TRANSLATE_BENCH_SECONDS")
            .map(|s| s.parse::<u32>().expect("benchmark timeout in seconds"))
            .unwrap_or(30);
        assert!(seconds > 0);
        // SAFETY: alarm is async-signal-safe and survives exec.
        unsafe {
            cmd.pre_exec(move || {
                alarm(seconds);
                Ok(())
            });
        }
        match self.name {
            "lua" => {
                cmd.arg("-e").arg(format!(
                    "local x=0.375; for i=1,{} do for j=1,4096 do x=(1-x)*x*3.75 end end print(string.format('%.12g',x))",
                    self.count
                )).stdin(Stdio::null());
            }
            "json" => {
                cmd.stdin(File::open(INPUT).unwrap());
            }
            "jq" => {
                cmd.args(["-n", "reduce inputs as $row (0; . + $row.value)"])
                    .stdin(File::open(INPUT).unwrap());
            }
            "rg" => {
                cmd.args([
                    "--no-config",
                    "-j1",
                    "-c",
                    "^warn [0-9-]+ rejected item [0-9]+$",
                    "-",
                ])
                .stdin(File::open(INPUT).unwrap());
            }
            "aes-ctr" | "sha256" => {
                if self.name == "aes-ctr" {
                    cmd.args([
                        "enc",
                        "-aes-128-ctr",
                        "-nosalt",
                        "-K",
                        "000102030405060708090a0b0c0d0e0f",
                        "-iv",
                        "00112233445566778899aabbccddeeff",
                    ]);
                } else {
                    cmd.args(["dgst", "-sha256", "-binary"]);
                }
                cmd.env("OPENSSL_CONF", "/dev/null")
                    .stdin(File::open(INPUT).unwrap());
            }
            "aes" | "sha" => {
                cmd.args([
                    "speed",
                    "-elapsed",
                    "-mr",
                    "-seconds",
                    "1",
                    "-bytes",
                    "16384",
                    "-evp",
                    if self.name == "aes" {
                        "aes-128-ctr"
                    } else {
                        "sha256"
                    },
                ])
                .env("OPENSSL_CONF", "/dev/null")
                .stdin(Stdio::null());
            }
            "zstd" => {
                cmd.args(["-q", "--single-thread", "-c"])
                    .stdin(File::open(INPUT).unwrap());
            }
            "xz" => {
                cmd.args(["-0", "-T1", "-c"])
                    .stdin(File::open(INPUT).unwrap());
            }
            "sqlite" => {
                let rows = self.count * 4096;
                let query=format!("WITH RECURSIVE numbers(n) AS (VALUES(0) UNION ALL SELECT n+1 FROM numbers WHERE n<{rows}) SELECT sum((n*37)%65521) FROM numbers");
                cmd.args(["-batch", "-init", "/dev/null", ":memory:", &query])
                    .stdin(Stdio::null());
            }
            _ if self.applet() => {
                cmd.arg(self.name).stdin(File::open(INPUT).unwrap());
            }
            _ => {
                cmd.arg(self.name)
                    .arg(self.count.to_string())
                    .stdin(Stdio::null());
            }
        }
        if tool == ORDERED {
            cmd.env("EPITAPH_TRANSLATE_ORDERED", "1");
        }
        if matches!(tool, TRANSLATOR | ORDERED) {
            cmd.env("EPITAPH_TRANSLATE_COMPILE_TIME", "1");
        }
        cmd.env("BOX64_NOBANNER", "1")
            .env("BOX64_LOG", "0")
            .env("FEX_ROOTFS", "/");
        cmd
    }
    fn run(&self, tool: &str, answer: &mut Option<Vec<u8>>) -> Option<(f64, u64)> {
        let mut cmd = self.command(tool);
        // A server started by an emulator may inherit its descriptors.
        cmd.stdout(File::create(OUT).unwrap())
            .stderr(File::create(ERR).unwrap());
        let start = Instant::now();
        let status = cmd.status().unwrap();
        let elapsed = start.elapsed().as_secs_f64() * 1e6;
        let result = fs::read(OUT).unwrap();
        let stderr = fs::read_to_string(ERR).unwrap_or_default();
        if matches!(self.name, "aes" | "sha") && status.success() {
            let rate = String::from_utf8_lossy(&result)
                .lines()
                .find(|line| line.starts_with("+F:"))
                .and_then(|line| line.rsplit(':').next()?.parse::<f64>().ok())?;
            if rate > 0.0 {
                return Some((rate, 0));
            }
            return None;
        }
        if !status.success()
            || result.is_empty()
            || (self.binary() == "work" && result.len() != 8)
            || answer.as_ref().is_some_and(|a| a != &result)
        {
            println!(
                "timing {HOST} {} {tool} {status} wrong or missing output: {}",
                self.name,
                stderr.lines().take(12).collect::<Vec<_>>().join(" | ")
            );
            return None;
        }
        if answer.is_none() {
            *answer = Some(result);
        }
        #[cfg(feature = "profile")]
        for line in stderr.lines().filter(|line| line.starts_with("profile ")) {
            println!("timing {HOST} {} {line}", self.name);
        }
        let compile = stderr
            .lines()
            .find_map(|l| l.strip_prefix("compile_us=")?.parse().ok())
            .unwrap_or(0);
        Some((elapsed, compile))
    }
    fn median(&self, tool: &str, answer: &mut Option<Vec<u8>>) -> Option<(f64, u64)> {
        let mut total = [0.; RUNS];
        let mut compile = [0; RUNS];
        for i in 0..RUNS {
            (total[i], compile[i]) = self.run(tool, answer)?;
        }
        total.sort_by(f64::total_cmp);
        compile.sort_unstable();
        Some((total[RUNS / 2], compile[RUNS / 2]))
    }
}

/// Calibrate a new workload once, then keep identical inputs across runs.
/// Counts are for Arm hardware and an x86 VM under TCG, respectively.
fn fixed_count(name: &str) -> Option<usize> {
    let (arm, x86) = match name {
        "json" => (5120, 174),
        "lua" => (32768, 896),
        "aes-ctr" => (2560, 640),
        "sha256" => (3712, 768),
        "mandelbrot" => (49152, 2816),
        "strings" => (2304, 156),
        "sqlite" => (1536, 38),
        "zstd" => (1280, 146),
        "gzip" => (130, 21),
        "bzip2" => (128, 13),
        "sha256sum" => (2688, 384),
        "links" => (3328, 1664),
        "dense" => (1664, 128),
        "vm" => (1664, 512),
        _ => return None,
    };
    Some(if cfg!(target_arch = "aarch64") {
        arm
    } else {
        x86
    })
}

fn main() {
    let request = fs::read_to_string("/bin/workloads").unwrap();
    let short = request.starts_with("short");
    let names = match request.trim() {
        "" => LONG,
        "short" => SHORT,
        names => names.strip_prefix("short ").unwrap_or(names),
    };
    let mut tools = vec!["native", TRANSLATOR];
    if cfg!(target_arch = "aarch64") {
        tools.push(ORDERED);
    }
    for tool in [
        format!("/nix/profile/bin/qemu-{OTHER}"),
        "/nix/profile/bin/box64".into(),
        "/nix/profile/bin/FEX".into(),
    ] {
        if Path::new(&tool).exists() {
            tools.push(String::leak(tool))
        }
    }
    println!("timing {HOST} tool workload count startup_us total_us compile_us net_ratio");
    let mut ratios = vec![Vec::<f64>::new(); tools.len()];
    for name in names.split_ascii_whitespace() {
        let mut work = Work { name, count: 0 };
        if matches!(name, "aes" | "sha") {
            let mut answer = None;
            let mut native = None;
            for &tool in &tools {
                if let Some((rate, _)) = work.median(tool, &mut answer) {
                    let reference = *native.get_or_insert(rate);
                    println!(
                        "timing {HOST} {tool} {name} bytes_per_second={rate:.1} ratio={:.3}",
                        reference / rate
                    );
                } else if tool == "native" {
                    println!("timing {HOST} {name} unavailable");
                    break;
                }
            }
            continue;
        }
        if cfg!(feature = "profile") {
            work.count = fixed_count(name).unwrap_or(1);
            work.input();
            let mut answer = None;
            if work.run("native", &mut answer).is_some() {
                work.run(TRANSLATOR, &mut answer);
            }
            continue;
        }
        work.input();
        let mut answer = None;
        let startup: Vec<_> = tools
            .iter()
            .map(|tool| work.median(tool, &mut answer))
            .collect();
        if startup[0].is_none() {
            continue;
        }
        if name == "hello" {
            for (tool, sample) in tools.iter().zip(startup) {
                if let Some((elapsed, compile)) = sample {
                    println!(
                        "timing {HOST} {tool} hello startup_us={elapsed:.1} compile_us={compile}"
                    );
                }
            }
            continue;
        }
        let fixed = fixed_count(name);
        work.count = fixed.unwrap_or(1);
        let mut native;
        loop {
            work.input();
            answer = None;
            let Some((base, _)) = work.median("native", &mut answer) else {
                panic!("native {name}")
            };
            native = base - startup[0].unwrap().0;
            if short || fixed.is_some() || native >= 300000. {
                break;
            }
            let factor = (400000. / native.max(1.)).ceil().clamp(2., 128.) as usize;
            work.count *= factor;
            assert!(
                work.count
                    <= if matches!(work.binary(), "work" | "kernel" | "lua") {
                        1000000
                    } else {
                        8192
                    }
            );
        }
        for (i, &tool) in tools.iter().enumerate() {
            let Some((cold, _)) = startup[i] else {
                continue;
            };
            let (total, compile) = if i == 0 {
                (native + cold, 0)
            } else {
                let Some(sample) = work.median(tool, &mut answer) else {
                    continue;
                };
                sample
            };
            let ratio = if short {
                total / (native + startup[0].unwrap().0)
            } else {
                (total - cold) / native
            };
            println!(
                "timing {HOST} {tool} {name} {} {cold:.1} {total:.1} {compile} {ratio:.3}",
                work.count
            );
            ratios[i].push(ratio);
        }
    }
    for (tool, r) in tools.iter().zip(ratios) {
        if !r.is_empty() {
            let mean = (r.iter().map(|x| x.ln()).sum::<f64>() / r.len() as f64).exp();
            println!(
                "timing {HOST} {tool} geometric-mean {mean:.3} ({} programs)",
                r.len()
            )
        }
    }
}
