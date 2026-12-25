//! Every file under `/proc/sys` that takes another value goes on with that.

use alloc::{string::ToString, vec::Vec};

use handover::{parts::Setting, Bytes};

use crate::{
    percpu,
    procfs::settings::{changed, go_on, held, is_set, value, PATHS},
    test::{check, process::on_cpu, TestResult},
};

/// Each file but [`SAME`] and [`NOT_TRIED`] takes one of these that differs from
/// what it has.
const VALUES: [&str; 16] = [
    "0",
    "1",
    "2",
    "12",
    "30",
    "100",
    "4096",
    "8388608",
    "16777216",
    "0\t100",
    "2000\t3000",
    "100\t200\t300",
    "1\t2\t3\t4",
    "bfifo",
    "off",
    "/bin/another program",
];

/// These take values and stay as they are.
const SAME: [&str; 6] = [
    "kernel/panic_on_oops",
    "kernel/random/urandom_min_reseed_secs",
    "kernel/random/write_wakeup_threshold",
    "net/netfilter/nf_conntrack_buckets",
    "net/netfilter/nf_conntrack_count",
    "vm/nr_hugepages",
];

/// Nobody takes a change of these back, or the machine resets soon after one.
const NOT_TRIED: [&str; 4] = [
    "kernel/epitaph_trial",
    "kernel/epitaph_watchdog",
    "kernel/kexec_load_disabled",
    "kernel/unprivileged_bpf_disabled",
];

/// Nobody can write what these hold first: it stands for that there is none.
const NO_WAY_BACK: [&str; 3] = [
    "kernel/msg_next_id",
    "kernel/sem_next_id",
    "kernel/shm_next_id",
];

/// The same for these, but the file with the ratio in place of the bytes takes
/// them back.
const BY_ANOTHER: [&str; 2] = ["vm/dirty_background_bytes", "vm/dirty_bytes"];

fn is_in(path: &[u8], list: &[&str]) -> bool {
    list.iter().any(|other| other.as_bytes() == path)
}

fn setting(path: &[u8], value: Vec<u8>) -> Setting {
    Setting {
        path: Bytes(path.to_vec()),
        value: Bytes(value),
    }
}

/// What the next kernel gets of the file at `path`.
fn left(path: &[u8]) -> Result<Option<Setting>, &'static str> {
    let all = changed().map_err(|_| "the settings cannot be read")?;
    Ok(all.into_iter().find(|setting| setting.path.0 == path))
}

/// The value that `path` takes that differs from the first.
fn change(path: &[u8]) -> Result<Option<Setting>, &'static str> {
    for value in VALUES {
        go_on(&[setting(path, [value.as_bytes(), b"\n"].concat())]);
        if let Some(changed) = left(path)? {
            return Ok(Some(changed));
        }
    }
    Ok(None)
}

fn comes_back(path: &[u8]) -> TestResult {
    let Some(changed) = change(path)? else {
        crate::kprintln!("{} stays", path.escape_ascii());
        return check(is_in(path, &SAME), "a setting takes no other value");
    };
    let held = held(path).ok_or("nobody kept the first value")?;
    let first = setting(path, held);
    let others = VALUES.map(|value| setting(path, value.as_bytes().to_vec()));
    for other in core::iter::once(&first).chain(&others) {
        go_on(core::slice::from_ref(other));
        if left(path)?.as_ref() != Some(&changed) {
            break;
        }
    }
    let is_other = left(path)?.as_ref() != Some(&changed);
    go_on(core::slice::from_ref(&changed));
    let again = left(path)?;
    go_on(core::slice::from_ref(&first));
    let is_first = left(path)?.is_none();
    let stays = is_in(path, &NO_WAY_BACK) || is_in(path, &BY_ANOTHER);
    if !is_other || again.as_ref() != Some(&changed) || is_first == stays {
        crate::kprintln!(
            "{}: other {is_other}, again {:?}, first {is_first}",
            path.escape_ascii(),
            again.map(|setting| setting.value.0)
        );
        return Err("a setting does not come back");
    }
    Ok(())
}

/// The next kernel may take only the first of several numbers.
fn stays_whole_if_refused() -> TestResult {
    const PATH: &[u8] = b"kernel/sem";
    let refused = setting(PATH, b"100\t200\t300\t4000000000\n".to_vec());
    go_on(core::slice::from_ref(&refused));
    check(
        left(PATH)?.is_none(),
        "a value that is refused leaves a part",
    )
}

/// It never reads as what was set, but it must not pass for set.
fn a_refused_countdown_is_missed() -> TestResult {
    let watchdog = |value: &[u8]| setting(b"kernel/epitaph_watchdog", value.to_vec());
    let refused = watchdog(b"4000000000\n");
    go_on(core::slice::from_ref(&refused));
    check(!is_set(&refused), "a watchdog that is off passes for set")?;
    go_on(&[watchdog(b"1000\n")]);
    let runs = is_set(&watchdog(b"1001\n"));
    let is_missed = !is_set(&watchdog(b"0\n"));
    go_on(&[watchdog(b"0\n")]);
    check(runs, "a watchdog that runs does not pass for set")?;
    check(is_missed, "a watchdog that runs passes for off")
}

pub(super) fn settings_come_back() -> TestResult {
    on_cpu(percpu::this().id, || {
        stays_whole_if_refused()?;
        a_refused_countdown_is_missed()?;
        let paths = PATHS.split(|&byte| byte == b'\n');
        let paths = paths.filter(|path| path.first().is_some_and(|&byte| byte != 0));
        let paths: Vec<_> = paths.filter(|path| !is_in(path, &NOT_TRIED)).collect();
        check(paths.len() > 100, "there are few settings")?;
        let before = paths.iter().map(|path| Some(setting(path, value(path)?)));
        let before: Option<Vec<Setting>> = before.collect();
        let before = before.ok_or("a setting cannot be read")?;
        let results: Vec<TestResult> = paths.into_iter().map(comes_back).collect();
        take_back(&before)?;
        results.into_iter().collect()
    })
}

/// Gives the machine, which the tests after this one have as well, all that it
/// had `before`. One setting may have changed another, so all go at once.
fn take_back(before: &[Setting]) -> TestResult {
    go_on(before);
    let is_other = |setting: &&Setting| !is_set(setting) && !is_in(&setting.path.0, &NO_WAY_BACK);
    let mut others = before.iter().filter(is_other).peekable();
    let is_whole = others.peek().is_none();
    for Setting { path, value: held } in others {
        crate::kprintln!(
            "{} had {} and has {:?}",
            path.0.escape_ascii(),
            held.0.escape_ascii(),
            value(&path.0).map(|value| value.escape_ascii().to_string())
        );
    }
    check(is_whole, "a setting stays changed after the test")
}
