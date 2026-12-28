//! Seeded random tests for `Manager::dispatch` and transient unit/property
//! translation in the simulated world.
//!
//! Set `EPITAPH_DBUS_CASES` to raise the per-test case count for longer runs,
//! and `EPITAPH_DBUS_SEED` to replay a single failing seed.

use crate::common::disk::Memory;
use crate::common::world::World;
use dbus::Value::{Array, Bool, Bytes, ObjectPath, Struct, Variant, I32, U32, U64};
use dbus::{field, Kind, Limits, Message, Signature, Value};
use unit::bus::path::{self, bus_label_escape, job_path, unit_path};
use unit::bus::{self, Caller, Dispatch, Error, ProcessId};
use unit::manager::{Action, Event, Process};
use unit::name::Name;
use unit::systemctl::Usage;
use unit::value::INFINITY;
use unit::words::Environment;

const DEFAULT_CASES: u64 = 1_000;

fn seeds(default_cases: u64) -> std::ops::Range<u64> {
    if let Ok(seed) = std::env::var("EPITAPH_DBUS_SEED") {
        if let Ok(seed) = seed.parse::<u64>() {
            let count = std::env::var("EPITAPH_DBUS_CASES")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1)
                .max(1);
            return seed..seed.saturating_add(count);
        }
    }
    let count = std::env::var("EPITAPH_DBUS_CASES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default_cases)
        .max(1);
    0..count
}

/// Print the test name and seed if a case unwinds with a panic, including
/// panics inside the code under test.
struct SeedGuard {
    test: &'static str,
    seed: u64,
}

impl SeedGuard {
    fn new(test: &'static str, seed: u64) -> Self {
        Self { test, seed }
    }
}

impl Drop for SeedGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "FAILURE in {} (replay with EPITAPH_DBUS_SEED={})",
                self.test, self.seed
            );
        }
    }
}

/// Deterministic xorshift64* generator seeded per test case.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        let state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut rng = Self(if state == 0 { 1 } else { state });
        let _ = rng.next_u64();
        let _ = rng.next_u64();
        rng
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    fn u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next_u64() % limit as u64) as usize
    }

    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }

    fn bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn s(text: impl Into<String>) -> Value {
    Value::String(text.into())
}

fn strings(items: Vec<String>) -> Value {
    Array("s".into(), items.into_iter().map(s).collect())
}

fn is_allowed_write_path(path: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "/run/systemd/transient/",
        "/run/systemd/system.control/",
        "/etc/systemd/system.control/",
    ];
    if path.contains('\0') || path.contains("//") || path.ends_with('/') {
        return false;
    }
    let Some(tail) = PREFIXES.iter().find_map(|p| path.strip_prefix(p)) else {
        return false;
    };
    if tail.is_empty() {
        return false;
    }
    let parts: Vec<&str> = tail.split('/').collect();
    if parts.len() > 2 {
        return false;
    }
    parts
        .iter()
        .all(|part| !part.is_empty() && *part != "." && *part != "..")
}

/// A subgroup passed to `Action::Adopt` must stay strictly inside the unit's
/// own cgroup: relative (not starting with `/`), normalized, and free of `..`.
fn is_allowed_subgroup(subgroup: &str) -> bool {
    !subgroup.is_empty()
        && !subgroup.starts_with('/')
        && !subgroup.ends_with('/')
        && !subgroup.contains('\0')
        && !subgroup.contains("//")
        && subgroup
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn wire_roundtrip(seed: u64, message: Message) -> Message {
    let limits = Limits {
        max_fds: 8,
        ..Limits::default()
    };
    let bytes = message
        .encode(limits)
        .unwrap_or_else(|e| panic!("seed {seed}: message failed to encode: {e:?}\n{message:?}"));
    Message::parse(&bytes, limits)
        .unwrap_or_else(|e| panic!("seed {seed}: encoded message failed to parse: {e:?}"))
}

fn base_world() -> World {
    World::new(&[
        (
            "worker.service",
            "[Unit]\nDefaultDependencies=no\nDescription=Worker\n[Service]\nExecStart=/daemon",
        ),
        (
            "notify.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=notify\nExecStart=/daemon",
        ),
        ("masked.service", ""),
        ("base.target", "[Unit]\nDefaultDependencies=no"),
        (
            "app.socket",
            "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/app",
        ),
        (
            "app.timer",
            "[Unit]\nDefaultDependencies=no\n[Timer]\nOnActiveSec=5s",
        ),
        (
            "srv.mount",
            "[Unit]\nDefaultDependencies=no\n[Mount]\nWhat=tmpfs\nWhere=/srv\nType=tmpfs",
        ),
        (
            "work.slice",
            "[Unit]\nDefaultDependencies=no\n[Slice]\nCPUWeight=200",
        ),
        (
            "deleg.slice",
            "[Unit]\nDefaultDependencies=no\n[Slice]\nDelegate=yes",
        ),
    ])
}

fn gen_text(rng: &mut Rng, max_len: usize) -> String {
    let pool = [
        'a', 'z', '0', '_', '-', '.', '/', '@', ':', '%', '$', '\\', '"', '\'', ' ', '\n', '\r',
        '\t', '*', '?', '[', ']', '!', '=', 'é',
    ];
    let len = rng.below(max_len + 1);
    (0..len).map(|_| *rng.pick(&pool)).collect()
}

fn gen_unit_names(rng: &mut Rng) -> Value {
    let count = rng.below(3);
    let names = (0..count).map(|_| Value::String(gen_unit_name(rng)));
    Array("s".into(), names.collect())
}

fn gen_unit_name(rng: &mut Rng) -> String {
    const CANDIDATES: &[&str] = &[
        "worker.service",
        "notify.service",
        "masked.service",
        "base.target",
        "app.socket",
        "app.timer",
        "srv.mount",
        "work.slice",
        "deleg.slice",
        "work-sub.slice",
        "tr0.service",
        "tr1.service",
        "tr2.slice",
        "tr-aux.slice",
        "tr0.scope",
        "tr1.scope",
        "inst@1.service",
        "tmpl@.service",
        "absent.service",
        "bad.scope",
        "x--y.slice",
        "-leading.slice",
        "-.slice",
        "..service",
        ".service",
        "../etc/passwd",
        "../../etc/shadow.service",
        "/etc/passwd.service",
        "a/b.service",
        "a\\x2fb.service",
        "..",
        "",
    ];
    match rng.below(11) {
        0..=6 => (*rng.pick(CANDIDATES)).to_string(),
        7 => format!("t{}.service", rng.below(8)),
        8 => format!("s{}-sub.slice", rng.below(6)),
        9 => format!("sc{}.scope", rng.below(6)),
        _ => {
            if rng.bool() {
                // Boundary around UNIT_NAME_MAX (255) and drop-in dir limit (253).
                let stem_len = rng.range(240, 260);
                format!("{}.service", "a".repeat(stem_len))
            } else {
                gen_text(rng, 24)
            }
        }
    }
}

fn gen_mode(rng: &mut Rng) -> String {
    const MODES: &[&str] = &[
        "replace",
        "replace-irreversibly",
        "fail",
        "isolate",
        "ignore-dependencies",
        "flush",
        "ignore-requirements",
        "triggering",
        "restart-dependencies",
        "",
        "invalid",
    ];
    if rng.one_in(6) {
        gen_text(rng, 16)
    } else {
        (*rng.pick(MODES)).to_string()
    }
}

fn gen_random_value(rng: &mut Rng, depth: usize) -> Value {
    let kind = if depth >= 3 {
        rng.below(12)
    } else {
        rng.below(16)
    };
    match kind {
        0 => Value::Byte(rng.u8()),
        1 => Bool(rng.bool()),
        2 => Value::I16(rng.u32() as i16),
        3 => Value::U16(rng.u32() as u16),
        4 => I32(match rng.below(6) {
            0 => i32::MIN,
            1 => -1,
            2 => 0,
            3 => 15,
            4 => 64,
            _ => rng.u32() as i32,
        }),
        5 => U32(match rng.below(5) {
            0 => 0,
            1 => 1,
            2 => i32::MAX as u32,
            3 => u32::MAX,
            _ => rng.u32(),
        }),
        6 => Value::I64(rng.next_u64() as i64),
        7 => U64(match rng.below(7) {
            0 => 0,
            1 => 1,
            2 => 10_000,
            3 => 10_001,
            4 => INFINITY - 1,
            5 => INFINITY,
            _ => rng.next_u64(),
        }),
        8 => Value::Double(f64::from_bits(rng.next_u64())),
        9 => s(gen_text(rng, 20)),
        10 => ObjectPath(if rng.bool() {
            "/".into()
        } else {
            format!("/a/{}", rng.u32() % 100)
        }),
        11 => Value::Signature(Signature::new(rng.pick(&["", "s", "a(sv)", "u", "v"])).unwrap()),
        12 => {
            let len = rng.below(16);
            Bytes((0..len).map(|_| rng.u8()).collect())
        }
        13 => {
            let count = rng.below(4);
            strings((0..count).map(|_| gen_text(rng, 16)).collect())
        }
        14 => Struct(vec![s(gen_text(rng, 10)), gen_random_value(rng, depth + 1)]),
        _ => Variant(Box::new(gen_random_value(rng, depth + 1))),
    }
}

fn gen_command_entry(rng: &mut Rng, extended: bool) -> Value {
    // Keep commands safe for the test simulator (avoid negative /sleep durations).
    const PATHS: &[&str] = &[
        "/true",
        "/false",
        "/daemon",
        "/absent",
        "/bin/echo",
        "../bin/sh",
        "/bad/",
        "",
        ".",
        "..",
        "-/daemon",
        "@/daemon",
        "/has space",
        "/has;semi",
        "/has'quote",
        "/has\nnewline",
        "rel/path",
    ];
    let path = if rng.one_in(5) {
        gen_text(rng, 18)
    } else {
        (*rng.pick(PATHS)).to_string()
    };
    let argc = rng.below(5);
    let mut argv = Vec::with_capacity(argc);
    for i in 0..argc {
        if i == 0 && rng.bool() {
            argv.push(path.clone());
        } else {
            argv.push(gen_text(rng, 16));
        }
    }
    let options = if extended {
        const FLAGS: &[&str] = &[
            "ignore-failure",
            "no-env-expand",
            "privileged",
            "no-setuid",
            "via-shell",
            "unknown-flag",
            "",
        ];
        let n = rng.below(4);
        let chosen = (0..n).map(|_| (*rng.pick(FLAGS)).to_string()).collect();
        strings(chosen)
    } else {
        Bool(rng.bool())
    };
    Struct(vec![s(path), strings(argv), options])
}

fn gen_device_allow(rng: &mut Rng) -> Value {
    const TARGETS: &[&str] = &[
        "/dev/null",
        "/dev/zero",
        "/dev/pts/0",
        "/run/systemd/inaccessible/chr",
        "/dev/../etc/passwd",
        "/etc/shadow",
        "char-pts",
        "block-sd*",
        "char-\nInject=yes",
        "char-a b",
        "block-%n",
        "char-a\"b",
        "",
    ];
    const RIGHTS: &[&str] = &["", "r", "w", "m", "rw", "rwm", "x", "rwmx", "\n"];
    let count = rng.below(4);
    let entries = (0..count)
        .map(|_| {
            let target = if rng.one_in(5) {
                gen_text(rng, 16)
            } else {
                (*rng.pick(TARGETS)).to_string()
            };
            let right = if rng.one_in(5) {
                gen_text(rng, 6)
            } else {
                (*rng.pick(RIGHTS)).to_string()
            };
            Struct(vec![s(target), s(right)])
        })
        .collect();
    Array("(ss)".into(), entries)
}

const PROPERTY_KEYS: &[&str] = &[
    "Description",
    "DefaultDependencies",
    "CollectMode",
    "Requires",
    "Wants",
    "After",
    "Before",
    "RequiresMountsFor",
    "AddRef",
    "Slice",
    "KillMode",
    "KillSignal",
    "SendSIGHUP",
    "RemainAfterExit",
    "GuessMainPID",
    "OOMPolicy",
    "Type",
    "User",
    "Group",
    "WorkingDirectory",
    "Environment",
    "ExecStart",
    "ExecStartEx",
    "PIDs",
    "RuntimeMaxUSec",
    "TimeoutStopUSec",
    "Delegate",
    "DelegateControllers",
    "DelegateSubgroup",
    "MemoryAccounting",
    "TasksAccounting",
    "IOAccounting",
    "IPAccounting",
    "CPUAccounting",
    "BlockIOAccounting",
    "MemoryMax",
    "MemoryHigh",
    "MemoryLow",
    "MemoryMin",
    "MemorySwapMax",
    "MemoryZSwapMax",
    "TasksMax",
    "StartupMemoryMax",
    "StartupMemoryHigh",
    "StartupMemoryLow",
    "StartupMemorySwapMax",
    "StartupMemoryZSwapMax",
    "CPUWeight",
    "IOWeight",
    "StartupCPUWeight",
    "StartupIOWeight",
    "CPUQuotaPerSecUSec",
    "CPUQuotaPeriodUSec",
    "AllowedCPUs",
    "AllowedMemoryNodes",
    "StartupAllowedCPUs",
    "StartupAllowedMemoryNodes",
    "DevicePolicy",
    "DeviceAllow",
    "UnknownProp",
    "../escape",
    "",
];

fn gen_pids(rng: &mut Rng, world: &World) -> Value {
    let n = rng.below(5);
    let mut list = Vec::with_capacity(n);
    for _ in 0..n {
        let pid = match rng.below(7) {
            0 => 0,
            1 => 1,
            2..=3 => world.processes.first().map_or(100, |p| p.pid as u32),
            4 => world.processes.last().map_or(101, |p| p.pid as u32),
            5 => u32::MAX,
            _ => rng.u32() % 500,
        };
        list.push(U32(pid));
    }
    Array("u".into(), list)
}

fn gen_subgroup_path(rng: &mut Rng) -> String {
    const PATHS: &[&str] = &[
        "",
        "/",
        "/worker",
        "/worker/one",
        "/a/b/c",
        "worker",
        "../escape",
        "/../other",
        "/a/../b",
        "/a/..",
        "/..",
        "/.",
        "/x/./y",
        "/a//b",
        "/a/",
        "/control",
        "/cgroup.procs",
        "/%t",
        "/a\nb",
    ];
    match rng.below(12) {
        0..=8 => (*rng.pick(PATHS)).to_string(),
        9 => format!("/{}", "a".repeat(256)),
        10 => format!("/{}", "a/".repeat(2050)),
        _ => gen_text(rng, 24),
    }
}

fn gen_property_pair(rng: &mut Rng, world: &World) -> Value {
    let key = if rng.one_in(10) {
        gen_text(rng, 20)
    } else {
        (*rng.pick(PROPERTY_KEYS)).to_string()
    };
    // Sometimes pair a known key with a completely wrong type.
    if rng.one_in(4) {
        return Struct(vec![s(key), Variant(Box::new(gen_random_value(rng, 0)))]);
    }
    let val = match key.as_str() {
        "Description" => s(gen_text(rng, 32)),
        "DefaultDependencies"
        | "AddRef"
        | "SendSIGHUP"
        | "RemainAfterExit"
        | "GuessMainPID"
        | "Delegate"
        | "MemoryAccounting"
        | "TasksAccounting"
        | "IOAccounting"
        | "IPAccounting"
        | "CPUAccounting"
        | "BlockIOAccounting" => Bool(rng.bool()),
        "CollectMode" => s(*rng.pick(&["inactive", "inactive-or-failed", "bad", ""])),
        "Requires" | "Wants" | "After" | "Before" => {
            let n = rng.below(4);
            strings((0..n).map(|_| gen_unit_name(rng)).collect())
        }
        "RequiresMountsFor" => {
            let paths = ["/", "/srv", "/a/../b", "relative", "/a\nb", "/data"];
            let n = rng.below(4);
            strings((0..n).map(|_| (*rng.pick(&paths)).to_string()).collect())
        }
        "Slice" => s(gen_unit_name(rng)),
        "KillMode" => s(*rng.pick(&["control-group", "mixed", "process", "none", "bad"])),
        "KillSignal" => I32(match rng.below(7) {
            0 => i32::MIN,
            1 => -1,
            2 => 0,
            3 => 15,
            4 => 34,
            5 => 64,
            _ => 65,
        }),
        "OOMPolicy" => s(*rng.pick(&["continue", "stop", "kill", "bad"])),
        "Type" => s(*rng.pick(&[
            "simple",
            "exec",
            "forking",
            "oneshot",
            "notify",
            "notify-reload",
            "idle",
            "dbus",
            "invalid",
        ])),
        "User" | "Group" => {
            let pool = [
                "root", "nobody", "1000", "a/b", "a:b", "a b", "a\nb", "%u", "",
            ];
            s(*rng.pick(&pool))
        }
        "WorkingDirectory" => {
            let pool = [
                "", "-", "~", "-/tmp", "/srv", "/a/../b", "rel", "/a\nb", "/%i",
            ];
            s(*rng.pick(&pool))
        }
        "Environment" => {
            let pool = [
                "A=1",
                "PATH=/bin",
                "EMPTY=",
                "QUOTE=\"a b\"",
                "SPEC=%n$HOME",
                "BAD NO EQUALS",
                "1BAD=x",
                "A=a\nb",
            ];
            let n = rng.below(4);
            strings((0..n).map(|_| (*rng.pick(&pool)).to_string()).collect())
        }
        "ExecStart" => {
            let n = rng.below(3);
            Array(
                "(sasb)".into(),
                (0..n).map(|_| gen_command_entry(rng, false)).collect(),
            )
        }
        "ExecStartEx" => {
            let n = rng.below(3);
            Array(
                "(sasas)".into(),
                (0..n).map(|_| gen_command_entry(rng, true)).collect(),
            )
        }
        "PIDs" => gen_pids(rng, world),
        "DelegateControllers" => {
            let pool = ["cpu", "memory", "pids", "io", "cpuset", "bogus", ""];
            let n = rng.below(4);
            strings((0..n).map(|_| (*rng.pick(&pool)).to_string()).collect())
        }
        "DelegateSubgroup" => {
            let pool = [
                "",
                "leader",
                "sub_1",
                "..",
                ".",
                "control",
                "a/b",
                "/abs",
                "cgroup.procs",
                "cpu.max",
                "%t",
                " lead",
                "trail ",
                "a\nb",
            ];
            s(*rng.pick(&pool))
        }
        "RuntimeMaxUSec"
        | "TimeoutStopUSec"
        | "MemoryMax"
        | "MemoryHigh"
        | "MemoryLow"
        | "MemoryMin"
        | "MemorySwapMax"
        | "MemoryZSwapMax"
        | "TasksMax"
        | "StartupMemoryMax"
        | "StartupMemoryHigh"
        | "StartupMemoryLow"
        | "StartupMemorySwapMax"
        | "StartupMemoryZSwapMax"
        | "CPUWeight"
        | "IOWeight"
        | "StartupCPUWeight"
        | "StartupIOWeight"
        | "CPUQuotaPerSecUSec"
        | "CPUQuotaPeriodUSec" => U64(match rng.below(10) {
            0 => 0,
            1 => 1,
            2 => 99,
            3 => 100,
            4 => 10_000,
            5 => 10_001,
            6 => 1 << 20,
            7 => INFINITY - 1,
            8 => INFINITY,
            _ => rng.next_u64(),
        }),
        "AllowedCPUs"
        | "AllowedMemoryNodes"
        | "StartupAllowedCPUs"
        | "StartupAllowedMemoryNodes" => {
            let len = rng.below(16);
            Bytes((0..len).map(|_| rng.u8()).collect())
        }
        "DevicePolicy" => s(*rng.pick(&["auto", "closed", "strict", "bad"])),
        "DeviceAllow" => gen_device_allow(rng),
        _ => gen_random_value(rng, 0),
    };
    Struct(vec![s(key), Variant(Box::new(val))])
}

fn gen_properties(rng: &mut Rng, world: &World, max_props: usize) -> Value {
    let n = rng.below(max_props + 1);
    Array(
        "(sv)".into(),
        (0..n).map(|_| gen_property_pair(rng, world)).collect(),
    )
}

fn gen_scope_properties(rng: &mut Rng, world: &World, max_props: usize) -> Value {
    let mut items = vec![Struct(vec![
        s("PIDs"),
        Variant(Box::new(gen_pids(rng, world))),
    ])];
    if rng.bool() {
        items.push(Struct(vec![s("Delegate"), Variant(Box::new(Bool(true)))]));
    }
    let n = rng.below(max_props + 1);
    for _ in 0..n {
        items.push(gen_property_pair(rng, world));
    }
    Array("(sv)".into(), items)
}

fn gen_aux_units(rng: &mut Rng, world: &World) -> Value {
    let n = rng.below(3);
    let items = (0..n)
        .map(|_| {
            let name = gen_unit_name(rng);
            let props = if name.ends_with(".scope") && rng.bool() {
                gen_scope_properties(rng, world, 4)
            } else {
                gen_properties(rng, world, 4)
            };
            Struct(vec![s(name), props])
        })
        .collect();
    Array("(sa(sv))".into(), items)
}

fn gen_object_path(rng: &mut Rng, world: &World) -> String {
    match rng.below(10) {
        0..=2 => path::MANAGER.to_string(),
        3 => "/org/freedesktop/systemd1/unit/self".to_string(),
        4 => {
            let name = gen_unit_name(rng);
            if let Some(valid) = Name::parse(&name) {
                if let ObjectPath(p) = unit_path(&valid) {
                    return p;
                }
            }
            format!("/org/freedesktop/systemd1/unit/{}", bus_label_escape(&name))
        }
        5 => {
            if let Some(job) = world.manager.jobs().first() {
                if let ObjectPath(p) = job_path(job.id) {
                    return p;
                }
            }
            format!("/org/freedesktop/systemd1/job/{}", rng.u32())
        }
        6 => "/org/freedesktop/DBus".to_string(),
        7 => (*rng.pick(&[
            "/",
            "/org",
            "/org/freedesktop",
            "/org/freedesktop/systemd1/unit",
            "/org/freedesktop/systemd1/job",
        ]))
        .to_string(),
        8 => format!("/org/freedesktop/systemd1/unit/_ff_{}", rng.u32() % 10),
        _ => format!("/random/path_{}", rng.u32() % 100),
    }
}

fn gen_interface(rng: &mut Rng) -> Option<String> {
    const INTERFACES: &[&str] = &[
        "org.freedesktop.systemd1.Manager",
        "org.freedesktop.systemd1.Unit",
        "org.freedesktop.systemd1.Service",
        "org.freedesktop.systemd1.Socket",
        "org.freedesktop.systemd1.Timer",
        "org.freedesktop.systemd1.Mount",
        "org.freedesktop.systemd1.Slice",
        "org.freedesktop.systemd1.Scope",
        "org.freedesktop.systemd1.Target",
        "org.freedesktop.systemd1.Job",
        "org.freedesktop.DBus.Properties",
        "org.freedesktop.DBus.Peer",
        "org.freedesktop.DBus.Introspectable",
        "org.freedesktop.DBus",
        "org.example.Unknown",
    ];
    if rng.one_in(4) {
        None
    } else {
        Some((*rng.pick(INTERFACES)).to_string())
    }
}

fn gen_member(rng: &mut Rng) -> String {
    const MEMBERS: &[&str] = &[
        "GetUnit",
        "LoadUnit",
        "GetUnitByPID",
        "GetJob",
        "GetJobAfter",
        "GetJobBefore",
        "GetAfter",
        "GetBefore",
        "StartTransientUnit",
        "AbandonScope",
        "AttachProcessesToUnit",
        "SetUnitProperties",
        "RefUnit",
        "UnrefUnit",
        "StartUnit",
        "StopUnit",
        "RestartUnit",
        "ReloadUnit",
        "TryRestartUnit",
        "ReloadOrRestartUnit",
        "KillUnit",
        "ResetFailedUnit",
        "ResetFailed",
        "ListUnits",
        "ListUnitsFiltered",
        "ListUnitsByPatterns",
        "ListUnitsByNames",
        "ListJobs",
        "EnableUnitFiles",
        "EnableUnitFilesWithFlags",
        "DisableUnitFiles",
        "DisableUnitFilesWithFlags",
        "DisableUnitFilesWithFlagsAndInstallInfo",
        "MaskUnitFiles",
        "UnmaskUnitFiles",
        "SetDefaultTarget",
        "GetDefaultTarget",
        "GetUnitFileState",
        "GetUnitFileLinks",
        "ReenableUnitFiles",
        "LinkUnitFiles",
        "PresetUnitFiles",
        "PresetUnitFilesWithMode",
        "PresetAllUnitFiles",
        "RevertUnitFiles",
        "AddDependencyUnitFiles",
        "ListUnitFiles",
        "ListUnitFilesByPatterns",
        "Subscribe",
        "Unsubscribe",
        "Reload",
        "Reexecute",
        "SetProperties",
        "Ref",
        "Unref",
        "Start",
        "Stop",
        "Restart",
        "TryRestart",
        "ReloadOrRestart",
        "Kill",
        "Abandon",
        "Cancel",
        "Get",
        "GetAll",
        "Set",
        "Ping",
        "GetMachineId",
        "Introspect",
        "AddMatch",
        "RemoveMatch",
        "NoSuchMethod",
    ];
    if rng.one_in(16) {
        format!("RandMethod_{}", rng.u32() % 100)
    } else {
        (*rng.pick(MEMBERS)).to_string()
    }
}

fn gen_args_for_member(rng: &mut Rng, member: &str, world: &World) -> Vec<Value> {
    // Regularly send mismatched argument signatures/arities to exercise validation.
    if rng.one_in(4) {
        let n = rng.below(5);
        return (0..n).map(|_| gen_random_value(rng, 0)).collect();
    }
    match member {
        "EnableUnitFiles" | "ReenableUnitFiles" | "LinkUnitFiles" | "PresetUnitFiles"
        | "MaskUnitFiles" => {
            vec![gen_unit_names(rng), Bool(rng.bool()), Bool(rng.bool())]
        }
        "DisableUnitFiles" | "UnmaskUnitFiles" => vec![gen_unit_names(rng), Bool(rng.bool())],
        "EnableUnitFilesWithFlags"
        | "DisableUnitFilesWithFlags"
        | "DisableUnitFilesWithFlagsAndInstallInfo" => {
            vec![gen_unit_names(rng), U64(rng.below(9) as u64)]
        }
        "SetDefaultTarget" | "GetUnitFileLinks" => vec![s(gen_unit_name(rng)), Bool(rng.bool())],
        "PresetUnitFilesWithMode" => vec![
            gen_unit_names(rng),
            s(*rng.pick(&["", "full", "enable-only", "disable-only", "x"])),
            Bool(rng.bool()),
            Bool(rng.bool()),
        ],
        "PresetAllUnitFiles" => vec![s("full"), Bool(rng.bool()), Bool(rng.bool())],
        "RevertUnitFiles" => vec![gen_unit_names(rng)],
        "AddDependencyUnitFiles" => vec![
            gen_unit_names(rng),
            s(gen_unit_name(rng)),
            s(*rng.pick(&["Wants", "Requires", "After"])),
            Bool(rng.bool()),
            Bool(rng.bool()),
        ],
        "ListUnitFilesByPatterns" => {
            let states = [s(*rng.pick(&["enabled", "static", ""]))];
            vec![Array("s".into(), states.into()), gen_unit_names(rng)]
        }
        "GetUnit" | "LoadUnit" | "RefUnit" | "UnrefUnit" | "ResetFailedUnit"
        | "GetUnitFileState" => {
            vec![s(gen_unit_name(rng))]
        }
        "GetUnitByPID" => {
            let pid = match rng.below(5) {
                0 => 0,
                1 => world.processes.first().map_or(100, |p| p.pid as u32),
                2 => i32::MAX as u32,
                3 => u32::MAX,
                _ => rng.u32(),
            };
            vec![U32(pid)]
        }
        "GetJob" | "GetJobAfter" | "GetJobBefore" => {
            let id = world
                .manager
                .jobs()
                .first()
                .filter(|_| rng.bool())
                .map_or_else(|| rng.u32(), |j| j.id);
            vec![U32(id)]
        }
        "StartTransientUnit" => {
            let name = gen_unit_name(rng);
            let props = if name.ends_with(".scope") && rng.bool() {
                gen_scope_properties(rng, world, 8)
            } else {
                gen_properties(rng, world, 8)
            };
            vec![s(name), s(gen_mode(rng)), props, gen_aux_units(rng, world)]
        }
        "AbandonScope" => vec![s(gen_unit_name(rng))],
        "AttachProcessesToUnit" => vec![
            s(gen_unit_name(rng)),
            s(gen_subgroup_path(rng)),
            gen_pids(rng, world),
        ],
        "SetUnitProperties" => vec![
            s(gen_unit_name(rng)),
            Bool(rng.bool()),
            gen_properties(rng, world, 6),
        ],
        "SetProperties" => vec![Bool(rng.bool()), gen_properties(rng, world, 6)],
        "StartUnit"
        | "StopUnit"
        | "RestartUnit"
        | "ReloadUnit"
        | "TryRestartUnit"
        | "ReloadOrRestartUnit" => vec![s(gen_unit_name(rng)), s(gen_mode(rng))],
        "Start" | "Stop" | "Restart" | "TryRestart" | "ReloadOrRestart" => {
            vec![s(gen_mode(rng))]
        }
        "Reload" if rng.bool() => vec![s(gen_mode(rng))],
        "KillUnit" => {
            let whom = *rng.pick(&[
                "main",
                "main-fail",
                "control",
                "control-fail",
                "all",
                "all-fail",
                "",
                "bad",
            ]);
            let sig = match rng.below(5) {
                0 => 15,
                1 => 9,
                2 => 0,
                3 => 65,
                _ => rng.u32() as i32,
            };
            vec![s(gen_unit_name(rng)), s(whom), I32(sig)]
        }
        "Kill" => {
            let whom = *rng.pick(&["main", "control", "all", "", "bad"]);
            vec![s(whom), I32(rng.u32() as i32)]
        }
        "ListUnitsFiltered" => {
            let pool = ["active", "inactive", "running", "loaded", "failed", "bad"];
            let n = if rng.one_in(25) { 260 } else { rng.below(5) };
            vec![strings(
                (0..n).map(|_| (*rng.pick(&pool)).to_string()).collect(),
            )]
        }
        "ListUnitsByPatterns" => {
            let states = ["active", "loaded", "running"];
            let pats = ["*.service", "w*", "[a-z]*", "[!a", "***?*", "\\*", ""];
            let ns = rng.below(4);
            let np = rng.below(5);
            vec![
                strings((0..ns).map(|_| (*rng.pick(&states)).to_string()).collect()),
                strings((0..np).map(|_| (*rng.pick(&pats)).to_string()).collect()),
            ]
        }
        "ListUnitsByNames" => {
            let n = rng.below(6);
            vec![strings((0..n).map(|_| gen_unit_name(rng)).collect())]
        }
        "Get" => {
            let iface = gen_interface(rng).unwrap_or_default();
            let prop = *rng.pick(&[
                "ActiveState",
                "Id",
                "Version",
                "MainPID",
                "Job",
                "Slice",
                "Unknown",
                "",
            ]);
            vec![s(iface), s(prop)]
        }
        "GetAll" => vec![s(gen_interface(rng).unwrap_or_default())],
        "Set" => vec![
            s(gen_interface(rng).unwrap_or_default()),
            s("ActiveState"),
            Variant(Box::new(gen_random_value(rng, 0))),
        ],
        "AddMatch" | "RemoveMatch" => vec![s(gen_text(rng, 24))],
        _ => Vec::new(),
    }
}

/// Units that want links with odd names too.
fn unit_files() -> Memory {
    let odd = "Alias=../out.service %i.service a/b.service other.service\nWantedBy=%i ../x.target";
    Memory::new(&[
        (
            "worker.service",
            "[Install]\nWantedBy=base.target\nAlias=w.service",
        ),
        ("notify.service", &format!("[Install]\n{odd}")),
        (
            "tmpl@.service",
            &format!("[Install]\nDefaultInstance=a\n{odd}"),
        ),
        (
            "app.socket",
            "[Install]\nWantedBy=sockets.target\nAlso=notify.service",
        ),
    ])
}

/// Whether the path is one of a link in a directory for units, or in a
/// directory of such a link's target there.
fn is_unit_link(path: &str) -> bool {
    let tail = ["/etc", "/run"].iter().find_map(|root| {
        let tail = path.strip_prefix(root)?;
        tail.strip_prefix("/systemd/system/")
            .or_else(|| tail.strip_prefix("/systemd/system.attached/"))
    });
    let Some(tail) = tail else {
        return false;
    };
    let fine = |part: &str| !part.is_empty() && part != "." && part != "..";
    match tail.split_once('/') {
        Some((directory, name)) => {
            let kind = [".wants", ".requires", ".upholds"];
            kind.iter().any(|kind| directory.ends_with(kind)) && fine(name) && !name.contains('/')
        }
        None => fine(tail),
    }
}

fn dispatch_and_check(
    seed: u64,
    world: &mut World,
    client: u64,
    pid: i32,
    call: Message,
) -> Message {
    let limits = Limits {
        max_fds: 8,
        ..Limits::default()
    };
    let call_len = call
        .encode(limits)
        .unwrap_or_else(|e| panic!("seed {seed}: call failed to encode: {e:?}"))
        .len();
    let call = wire_roundtrip(seed, call);
    let serial = call.header.serial;
    let live_pids: Vec<i32> = world.processes.iter().map(|p| p.pid).collect();
    let pidfds = world.pidfds.clone();
    let caller = Caller {
        client,
        pid,
        stream: &|_, _| None,
        resolve: &|id| {
            let pid = match id {
                ProcessId::Pid(pid) => pid,
                ProcessId::PidFd(index) => *pidfds
                    .get(index as usize)
                    .ok_or((Error::InvalidArgs, "No pidfd".into()))?,
            };
            if pid != 1 && !live_pids.contains(&pid) {
                return Err((Error::UnixProcessIdUnknown, "Missing process".into()));
            }
            Ok(Process { pid, pidfd: None })
        },
        uid: Some(0),
        owner: &|_| [None; 2],
        owns: &|_, _| unreachable!(),
        unit_of: &|m, pid| m.owner(pid).map(|id| m.name_of(id).clone()),
        environment: &Environment::new(),
        measure: &|_| (Usage::default(), 0),
    };
    let mut replies = Vec::new();
    let mut written_bytes = 0usize;
    match world.manager.dispatch(&call, &caller) {
        Dispatch::Reply(message) => {
            replies.push(wire_roundtrip(seed, message));
        }
        Dispatch::Event(event) => {
            let empty = matches!(event, Event::ResetFailed(_) | Event::DaemonReload);
            world.observe(event, |m, action| {
                match action {
                    Action::WriteUnit(file) => {
                        assert!(
                            is_allowed_write_path(&file.path),
                            "seed {seed}: disallowed write path {:?} from call {call:?}",
                            file.path
                        );
                        written_bytes += file.text.len();
                    }
                    Action::Adopt {
                        subgroup: Some(sub),
                        ..
                    } => {
                        assert!(
                            is_allowed_subgroup(sub),
                            "seed {seed}: disallowed Adopt subgroup {:?} from call {call:?}",
                            sub
                        );
                    }
                    _ => {}
                }
                match action {
                    Action::JobReply {
                        client: target,
                        result,
                    } if *target == client => {
                        replies.push(wire_roundtrip(
                            seed,
                            bus::reply(serial, result.clone().map(Some)),
                        ));
                    }
                    Action::Reply {
                        client: target,
                        result,
                    } if *target == client => {
                        replies.push(wire_roundtrip(
                            seed,
                            bus::reply(serial, result.clone().map(|()| None)),
                        ));
                    }
                    _ => {
                        for signal in m.bus_signals(action) {
                            let _ = wire_roundtrip(seed, signal);
                        }
                    }
                }
            });
            if empty {
                replies.push(wire_roundtrip(seed, bus::reply(serial, Ok(None))));
            }
        }
        Dispatch::Files(files) => {
            let disk = unit_files();
            let answer = world.manager.work(&files, &disk);
            for (link, _) in disk.links() {
                assert!(
                    is_unit_link(&link),
                    "seed {seed}: disallowed link {link:?} from call {call:?}"
                );
            }
            replies.push(wire_roundtrip(seed, answer.message));
        }
    }
    assert!(
        written_bytes <= call_len * 32 + 4096,
        "seed {seed}: wrote {written_bytes} bytes from {call_len}-byte call {call:?}"
    );
    assert_eq!(
        replies.len(),
        1,
        "seed {seed}: expected exactly one reply, got {} for call {call:?}",
        replies.len()
    );
    let reply = replies.pop().unwrap();
    assert!(
        matches!(reply.header.kind, Kind::MethodReturn | Kind::Error),
        "seed {seed}: unexpected reply kind {:?}",
        reply.header.kind
    );
    assert_eq!(
        reply.header.field(field::REPLY_SERIAL),
        Some(&U32(serial)),
        "seed {seed}: reply serial mismatch"
    );
    reply
}

#[test]
fn random_method_calls_and_write_confinement() {
    for seed in seeds(DEFAULT_CASES) {
        let _guard = SeedGuard::new("random_method_calls_and_write_confinement", seed);
        let mut rng = Rng::new(seed ^ 0x1357_9bdf_2468_ace0);
        let mut world = base_world();
        if rng.bool() {
            world.start("worker.service");
        }
        if rng.bool() {
            world.start("notify.service");
        }
        if rng.bool() {
            world.start("deleg.slice");
        }

        let steps = rng.range(4, 10);
        for step in 0..steps {
            let serial = (step as u32) + 1;
            let path = gen_object_path(&mut rng, &world);
            let member = gen_member(&mut rng);
            let args = gen_args_for_member(&mut rng, &member, &world);
            let mut call = Message::method_call(serial, &path, &member).body(args);
            if let Some(iface) = gen_interface(&mut rng) {
                call = call.interface(&iface);
            }
            let client = (rng.below(4) as u64) + 1;
            let pid = world
                .processes
                .first()
                .filter(|_| rng.bool())
                .map_or(100, |p| p.pid);
            let _ = dispatch_and_check(seed, &mut world, client, pid, call);

            if rng.one_in(6) {
                world.manager.disconnect(client);
            }
            if rng.one_in(6) {
                world.pass(1.0);
            } else {
                world.settle();
            }
        }
    }
}

#[test]
fn random_transient_and_property_calls() {
    for seed in seeds(DEFAULT_CASES) {
        let _guard = SeedGuard::new("random_transient_and_property_calls", seed);
        let mut rng = Rng::new(seed ^ 0xfedc_ba98_7654_3210);
        let mut world = base_world();
        world.start("worker.service");
        world.start("deleg.slice");

        for step in 0..8u32 {
            let serial = step + 1;
            let call = match rng.below(6) {
                0 => {
                    let name = gen_unit_name(&mut rng);
                    let props = if name.ends_with(".scope") && rng.bool() {
                        gen_scope_properties(&mut rng, &world, 8)
                    } else {
                        gen_properties(&mut rng, &world, 10)
                    };
                    Message::method_call(serial, path::MANAGER, "StartTransientUnit")
                        .interface("org.freedesktop.systemd1.Manager")
                        .body(vec![
                            s(name),
                            s(gen_mode(&mut rng)),
                            props,
                            gen_aux_units(&mut rng, &world),
                        ])
                }
                1 => {
                    // Explicitly exercise `.scope` transient creation with random PIDs.
                    let name = format!("sc{}.scope", rng.below(4));
                    Message::method_call(serial, path::MANAGER, "StartTransientUnit")
                        .interface("org.freedesktop.systemd1.Manager")
                        .body(vec![
                            s(name),
                            s(gen_mode(&mut rng)),
                            gen_scope_properties(&mut rng, &world, 6),
                            gen_aux_units(&mut rng, &world),
                        ])
                }
                2 => {
                    let target = if rng.bool() {
                        if rng.bool() {
                            "deleg.slice".to_string()
                        } else {
                            format!("sc{}.scope", rng.below(4))
                        }
                    } else {
                        gen_unit_name(&mut rng)
                    };
                    Message::method_call(serial, path::MANAGER, "AttachProcessesToUnit")
                        .interface("org.freedesktop.systemd1.Manager")
                        .body(vec![
                            s(target),
                            s(gen_subgroup_path(&mut rng)),
                            gen_pids(&mut rng, &world),
                        ])
                }
                3 => {
                    if rng.bool() {
                        let name = if rng.bool() {
                            format!("sc{}.scope", rng.below(4))
                        } else {
                            gen_unit_name(&mut rng)
                        };
                        Message::method_call(serial, path::MANAGER, "AbandonScope")
                            .interface("org.freedesktop.systemd1.Manager")
                            .body(vec![s(name)])
                    } else {
                        let scope_path =
                            format!("/org/freedesktop/systemd1/unit/sc{}_2escope", rng.below(4));
                        Message::method_call(serial, &scope_path, "Abandon")
                            .interface("org.freedesktop.systemd1.Scope")
                    }
                }
                4 => Message::method_call(serial, path::MANAGER, "SetUnitProperties")
                    .interface("org.freedesktop.systemd1.Manager")
                    .body(vec![
                        s(gen_unit_name(&mut rng)),
                        Bool(rng.bool()),
                        gen_properties(&mut rng, &world, 8),
                    ]),
                _ => {
                    let target = gen_object_path(&mut rng, &world);
                    Message::method_call(serial, &target, "SetProperties")
                        .interface("org.freedesktop.systemd1.Unit")
                        .body(vec![Bool(rng.bool()), gen_properties(&mut rng, &world, 8)])
                }
            };
            let client = (rng.below(3) as u64) + 1;
            let _ = dispatch_and_check(seed, &mut world, client, 100, call);
            world.settle();
        }

        // Reload and inspect all loaded units after arbitrary transient/property calls.
        let reload = Message::method_call(99, path::MANAGER, "Reload")
            .interface("org.freedesktop.systemd1.Manager");
        let _ = dispatch_and_check(seed, &mut world, 1, 100, reload);
        let list = Message::method_call(100, path::MANAGER, "ListUnits")
            .interface("org.freedesktop.systemd1.Manager");
        let _ = dispatch_and_check(seed, &mut world, 1, 100, list);
    }
}
