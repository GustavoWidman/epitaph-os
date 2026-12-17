//! Measure identical inputs in fresh processes, including code generation.
//! Compare every output and subtract each executable's own startup time.
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::time::Instant;

epitaph::native!();

const HOST: &str = std::env::consts::ARCH;
const OTHER: &str = if cfg!(target_arch = "aarch64") {
    "x86_64"
} else {
    "aarch64"
};
const RUNS: usize = 5;
const CACHE: &str = "EPITAPH_TRANSLATOR_CACHE";
const DIR: &str = "/tmp/timing-cache";
fn clear() {
    let _ = fs::remove_dir_all(DIR);
    std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700)
        .create(DIR)
        .unwrap();
}

const INPUT: &str = "/tmp/input";
const OUT: &str = "/tmp/digest";
const ERR: &str = "/tmp/diagnostics";
struct Work<'a> {
    name: &'a str,
    count: usize,
    warm: bool,
}

impl Work<'_> {
    fn applet(&self) -> bool {
        matches!(self.name, "gzip" | "bzip2" | "sha256sum")
    }
    fn binary(&self) -> &str {
        match self.name {
            "zstd" | "sqlite" | "lua" | "json" => self.name,
            "aes-ctr" | "sha256" => "openssl",
            "mandelbrot" | "strings" => "kernel",
            _ if self.applet() => "busybox",
            _ => "work",
        }
    }
    fn input(&self) {
        if self.name == "json" {
            let mut input = File::create(INPUT).unwrap();
            let lines = r#"{"value":17,"tag":"blue"}
{"value":29,"tag":"red"}
"#
            .repeat(256);
            for _ in 0..self.count {
                input.write_all(lines.as_bytes()).unwrap();
            }
        } else if self.applet() || matches!(self.name, "zstd" | "aes-ctr" | "sha256") {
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
    fn command(&self, arch: &str) -> Command {
        let mut cmd = Command::new(format!("/bin/{}-{arch}", self.binary()));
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
            "zstd" => {
                cmd.args(["-q", "--single-thread", "-c"])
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
        cmd.env("EPITAPH_TRANSLATE_LOG", "1").env(CACHE, DIR);
        cmd
    }
    fn run(&self, arch: &str, answer: &mut Option<Vec<u8>>) -> Option<f64> {
        let mut cmd = self.command(arch);
        cmd.stdout(File::create(OUT).unwrap())
            .stderr(File::create(ERR).unwrap());
        let start = Instant::now();
        let status = cmd.status().unwrap();
        let elapsed = start.elapsed().as_secs_f64() * 1e6;
        let result = fs::read(OUT).unwrap();
        let stderr = fs::read_to_string(ERR).unwrap_or_default();
        if !status.success()
            || result.is_empty()
            || (self.binary() == "work" && result.len() != 8)
            || answer.as_ref().is_some_and(|a| a != &result)
        {
            println!(
                "timing {HOST} {} {arch} {status} wrong or missing output: {}",
                self.name,
                stderr.lines().take(12).collect::<Vec<_>>().join(" | ")
            );
            return None;
        }
        if answer.is_none() {
            *answer = Some(result);
        }
        Some(elapsed)
    }

    fn pair(&self) -> Option<[f64; 2]> {
        self.input();
        let mut answer = None;
        let mut native = [0.0; RUNS];
        let mut foreign = [0.0; RUNS];
        clear();
        if self.warm {
            self.run(OTHER, &mut answer)?;
        }
        for (local, remote) in native.iter_mut().zip(&mut foreign) {
            *local = self.run(HOST, &mut answer)?;
            if !self.warm {
                clear();
            }
            *remote = self.run(OTHER, &mut answer)?;
        }
        Some([native, foreign].map(|mut samples| {
            samples.sort_by(f64::total_cmp);
            samples[RUNS / 2]
        }))
    }

    fn measure(&mut self) -> Option<()> {
        let [native_start, foreign_start] = self.pair()?;
        self.count = fixed_count(self.name)?;
        let [native, foreign] = self.pair()?;
        println!("{} count={} native_us={native:.1} start_us={native_start:.1} foreign_us={foreign:.1} start_us={foreign_start:.1}", self.name, self.count);
        if native <= native_start || foreign <= foreign_start {
            return None;
        }
        let ratio = (foreign - foreign_start) / (native - native_start);
        let mode = if self.warm { "warm" } else { "cold" };
        println!("bench translate_{}_{mode} {ratio:.5} ratio", self.name);
        Some(())
    }
}

/// Calibrate a new workload once, then keep identical inputs across runs.
/// Counts are for Arm hardware and an x86 VM under TCG, respectively.
fn fixed_count(name: &str) -> Option<usize> {
    let (arm, x86) = match name {
        "exits" => (100000, 10000),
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
    let file = File::open("/bin/translator").unwrap();
    epitaph::translation::install(Some(file.as_raw_fd())).unwrap();
    let request = fs::read_to_string("/bin/workloads").unwrap();
    if request.trim() == "script" {
        clear();
        for mode in ["cold", "warm"] {
            let start = Instant::now();
            let result = Command::new("/nix/profile/bin/bash")
                .args([
                    "--norc",
                    "-ec",
                    "for ((i=0;i<200;i++)); do /nix/profile/bin/true; done",
                ])
                .env(CACHE, DIR)
                .status()
                .unwrap();
            assert!(result.success());
            println!("bench script_{mode} {} us", start.elapsed().as_micros());
        }
        return;
    }
    if request.trim() == "startup" {
        clear();
        for mode in ["off", "cold", "warm"] {
            for (name, path, kind) in [
                ("native_entry", format!("/bin/ticks-{HOST}"), "native"),
                ("translated_entry", format!("/bin/ticks-{OTHER}"), "entry"),
                (
                    "translated_true",
                    "/nix/profile/bin/true".to_string(),
                    "true",
                ),
            ] {
                let output = Command::new(format!("/bin/startup-{HOST}"))
                    .args([path.as_str(), kind, mode])
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{name} {:?}", output.status);
                let nanos = u64::from_le_bytes(output.stdout.try_into().unwrap());
                println!("bench {name}_{mode} {nanos} ns");
            }
        }
        return;
    }
    let mut failed = Vec::new();
    for name in request.split_ascii_whitespace() {
        for warm in [false, true] {
            let mut work = Work {
                name,
                count: 0,
                warm,
            };
            if work.measure().is_none() {
                failed.push(name);
            }
            for path in [INPUT, OUT, ERR] {
                let _ = fs::remove_file(path);
            }
        }
    }
    assert!(failed.is_empty(), "failed workloads {failed:?}");
}
