//! Translator cache trust policy, temp-file reaping, and flush lifecycle.
use cases::{
    identity::{become_user, become_user_with, capset, must, GROUP, USER},
    raw::{self, Sys},
    trace,
    translator::{
        cache_counts, installed_once, make_cache_dir, set_modified, snapshot_name, snapshots,
        CACHE, FOREIGN, LOG, STEM,
    },
};
use std::{
    fs,
    io::Read,
    os::{
        fd::FromRawFd,
        unix::{
            fs::{chown, symlink, PermissionsExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::Command,
};
epitaph::native!();

const DIR: &str = "/tmp/translations-trust";
const SMALL_ARG: &str = "123456789012345";

fn counts(path: &str, args: &[&str]) -> (usize, usize, usize) {
    cache_counts(DIR, path, args)
}

fn trust_and_lifecycle() {
    let small = format!("/bin/c-{FOREIGN}");
    let threads = format!("/bin/threads-{FOREIGN}");
    let named = |name| format!("{DIR}/{name}");
    let snapshot = named(snapshot_name(&small, &[SMALL_ARG]));
    let threaded_snapshot = named(snapshot_name(&threads, &["f"]));
    let assert_cache_off = |mut cmd: Command, label: &str| {
        let output = cmd.output().unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{label}: {} {log}", output.status);
        assert!(log.is_empty(), "{label}: expected cache off, got {log:?}");
    };

    // Differing real and effective uid/gid disable the cache without writing.
    make_cache_dir(DIR, 0o700);
    for (label, sys, ids) in [
        ("uid!=euid", Sys::setresuid, [1000u64, 0, 0]),
        ("gid!=egid", Sys::setresgid, [1000u64, 0, 0]),
    ] {
        let mut cmd = Command::new(&small);
        cmd.arg(SMALL_ARG).env(CACHE, DIR).env(LOG, "1");
        // SAFETY: pre_exec runs a single async-signal-safe raw syscall before exec.
        unsafe {
            cmd.pre_exec(move || {
                raw::call(sys, ids)
                    .map(|_| ())
                    .map_err(std::io::Error::from_raw_os_error)
            });
        }
        assert_cache_off(cmd, label);
        assert!(!Path::new(&snapshot).exists(), "{label} wrote snapshot");
    }

    // Setuid execution sets AT_SECURE and disables the cache.
    let suid = "/tmp/suid-c";
    fs::copy(&small, suid).unwrap();
    chown(suid, Some(0), Some(0)).unwrap();
    fs::set_permissions(suid, fs::Permissions::from_mode(0o4755)).unwrap();
    {
        let mut cmd = Command::new(suid);
        cmd.arg(SMALL_ARG).env(CACHE, DIR).env(LOG, "1");
        // SAFETY: pre_exec calls raw setresgid/setresuid before exec.
        unsafe {
            cmd.pre_exec(|| {
                raw::call(Sys::setresgid, [1000, 1000, 1000])
                    .and_then(|_| raw::call(Sys::setresuid, [1000, 1000, 1000]))
                    .map(|_| ())
                    .map_err(std::io::Error::from_raw_os_error)
            });
        }
        assert_cache_off(cmd, "AT_SECURE setuid");
        assert!(!Path::new(&snapshot).exists(), "AT_SECURE wrote snapshot");
    }
    fs::remove_file(suid).unwrap();

    // Group-writable, world-writable, and foreign-owned directories turn the cache off.
    for mode in [0o720, 0o702, 0o777] {
        make_cache_dir(DIR, mode);
        let mut cmd = Command::new(&small);
        cmd.arg(SMALL_ARG).env(CACHE, DIR).env(LOG, "1");
        assert_cache_off(cmd, &format!("dir mode {mode:o}"));
        assert!(!Path::new(&snapshot).exists());
    }
    make_cache_dir(DIR, 0o700);
    chown(DIR, Some(1000), Some(0)).unwrap();
    {
        let mut cmd = Command::new(&small);
        cmd.arg(SMALL_ARG).env(CACHE, DIR).env(LOG, "1");
        assert_cache_off(cmd, "dir owned by other user");
        assert!(!Path::new(&snapshot).exists());
    }

    // Symlink in final or intermediate component turns the cache off.
    make_cache_dir(DIR, 0o700);
    let sym_leaf = "/tmp/translations-leaf-link";
    let sym_parent = "/tmp/translations-parent-link";
    let _ = fs::remove_file(sym_leaf);
    let _ = fs::remove_file(sym_parent);
    symlink(DIR, sym_leaf).unwrap();
    symlink("/tmp", sym_parent).unwrap();
    for path in [
        sym_leaf.to_string(),
        format!("{sym_parent}/translations-trust"),
    ] {
        let mut cmd = Command::new(&small);
        cmd.arg(SMALL_ARG).env(CACHE, &path).env(LOG, "1");
        assert_cache_off(cmd, &format!("symlink dir {path}"));
        assert!(!Path::new(&snapshot).exists());
    }
    fs::remove_file(sym_leaf).unwrap();
    fs::remove_file(sym_parent).unwrap();

    // First EPITAPH_TRANSLATOR_CACHE entry wins even when empty.
    make_cache_dir(DIR, 0o700);
    {
        let prog = raw::text(&small);
        let arg0 = raw::text("c");
        let arg1 = raw::text(SMALL_ARG);
        let env0 = raw::text("EPITAPH_TRANSLATOR_CACHE=");
        let env1 = raw::text(&format!("EPITAPH_TRANSLATOR_CACHE={DIR}"));
        let env2 = raw::text("EPITAPH_TRANSLATE_LOG=1");
        let argv = [raw::at(&arg0), raw::at(&arg1), 0];
        let envp = [raw::at(&env0), raw::at(&env1), raw::at(&env2), 0];
        let mut cmd = Command::new(&small);
        // SAFETY: prog, argv and envp point to live NUL-terminated strings until execve.
        unsafe {
            cmd.pre_exec(move || {
                let res = raw::call(
                    Sys::execve,
                    [raw::at(&prog), argv.as_ptr() as u64, envp.as_ptr() as u64],
                );
                let _ = (&arg0, &arg1, &env0, &env1, &env2);
                res.map(|_| ()).map_err(std::io::Error::from_raw_os_error)
            });
        }
        assert_cache_off(cmd, "empty first env entry");
        assert!(!Path::new(&snapshot).exists());
    }

    // Snapshot file owned by another user, writable by group/other, or hard-linked is ignored.
    make_cache_dir(DIR, 0o700);
    let cold_small = counts(&small, &[SMALL_ARG]);
    assert!(cold_small.0 > 0, "expected generated units for {small}");
    chown(&snapshot, Some(1000), Some(0)).unwrap();
    assert_eq!(
        counts(&small, &[SMALL_ARG]).1,
        0,
        "foreign-owned snapshot loaded"
    );
    for mode in [0o620, 0o602] {
        fs::set_permissions(&snapshot, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            counts(&small, &[SMALL_ARG]).1,
            0,
            "mode {mode:o} snapshot loaded"
        );
    }
    let extra = format!("{DIR}/extra-link");
    fs::hard_link(&snapshot, &extra).unwrap();
    assert_eq!(counts(&small, &[SMALL_ARG]).1, 0, "nlink=2 snapshot loaded");
    fs::remove_file(&extra).unwrap();

    // Planted temporary files do not block publication. Stale ones (>1h old)
    // matching our exact pattern are removed while fresh ones and look-alikes survive.
    make_cache_dir(DIR, 0o700);
    for slot in ["tmp0", "tmp1", "tmp2", "tmp3", "tmp.0.0"] {
        fs::write(format!("{DIR}/{STEM}.{slot}"), b"planted").unwrap();
    }
    let old_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(7200) as i64;
    let old_tmp = format!("{DIR}/{STEM}.tmp.0000000000000001.0000000000000001");
    let fresh_tmp = format!("{DIR}/{STEM}.tmp.0000000000000002.0000000000000002");
    fs::write(&old_tmp, b"stale").unwrap();
    fs::write(&fresh_tmp, b"fresh").unwrap();
    set_modified(&old_tmp, old_secs);
    let wrong_stem = format!("{DIR}/units-other.tmp.0000000000000003.0000000000000003");
    let wrong_width = format!("{DIR}/{STEM}.tmp.000000000000004.0000000000000004");
    let non_hex = format!("{DIR}/{STEM}.tmp.000000000000000g.0000000000000005");
    let matching_dir = format!("{DIR}/{STEM}.tmp.0000000000000006.0000000000000006");
    let matching_sym = format!("{DIR}/{STEM}.tmp.0000000000000007.0000000000000007");
    for f in [&wrong_stem, &wrong_width, &non_hex] {
        fs::write(f, b"keep").unwrap();
        set_modified(f, old_secs);
    }
    fs::create_dir(&matching_dir).unwrap();
    set_modified(&matching_dir, old_secs);
    symlink(&fresh_tmp, &matching_sym).unwrap();
    set_modified(&matching_sym, old_secs);
    assert_eq!(counts(&small, &[SMALL_ARG]).1, 0);
    assert!(Path::new(&snapshot).exists());
    assert!(
        fs::symlink_metadata(&old_tmp).is_err(),
        "stale temp file was not reaped"
    );
    assert!(Path::new(&fresh_tmp).exists(), "fresh temp file was reaped");
    for (label, path) in [
        ("wrong stem", &wrong_stem),
        ("wrong hex width", &wrong_width),
        ("non-hex", &non_hex),
        ("matching dir", &matching_dir),
        ("matching symlink", &matching_sym),
    ] {
        assert!(
            fs::symlink_metadata(path).is_ok(),
            "reaper removed {label}: {path}"
        );
    }
    assert!(counts(&small, &[SMALL_ARG]).1 > cold_small.0 * 9 / 10);

    // Relative EPITAPH_TRANSLATOR_CACHE works normally, and is disabled when
    // getcwd is outside the chroot root (does not start with '/').
    let rel_dir = "/tmp/rel-cache";
    make_cache_dir(rel_dir, 0o700);
    let run_rel = || {
        let output = Command::new(&small)
            .arg(SMALL_ARG)
            .current_dir("/tmp")
            .env(CACHE, "rel-cache")
            .env(LOG, "1")
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "rel: {} {log}", output.status);
        assert!(log.contains("dirty=false"), "rel: {log:?}");
        log.rsplit_once("restored=")
            .unwrap()
            .1
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap()
    };
    assert_eq!(run_rel(), 0);
    assert_eq!(snapshots(rel_dir).len(), 1);
    assert!(run_rel() > cold_small.0 * 9 / 10);

    let jail = "/tmp/jail";
    let jail_cache = "/tmp/jail/rel-cache";
    make_cache_dir(jail, 0o700);
    make_cache_dir(jail_cache, 0o700);
    make_cache_dir(rel_dir, 0o700);
    let jail_bin = format!("{jail}/c");
    fs::copy(&small, &jail_bin).unwrap();
    fs::set_permissions(&jail_bin, fs::Permissions::from_mode(0o755)).unwrap();
    {
        let tmp_c = raw::text("/tmp");
        let jail_c = raw::text(jail);
        let prog = raw::text("/c");
        let arg0 = raw::text("c");
        let arg1 = raw::text(SMALL_ARG);
        let env0 = raw::text("EPITAPH_TRANSLATOR_CACHE=rel-cache");
        let env1 = raw::text("EPITAPH_TRANSLATE_LOG=1");
        let argv = [raw::at(&arg0), raw::at(&arg1), 0];
        let envp = [raw::at(&env0), raw::at(&env1), 0];
        let mut cmd = Command::new(&small);
        // SAFETY: all CStrings stay alive in the closure through chroot and execve.
        unsafe {
            cmd.pre_exec(move || {
                raw::call(Sys::chdir, [raw::at(&tmp_c)])
                    .and_then(|_| raw::call(Sys::chroot, [raw::at(&jail_c)]))
                    .and_then(|_| {
                        raw::call(
                            Sys::execve,
                            [raw::at(&prog), argv.as_ptr() as u64, envp.as_ptr() as u64],
                        )
                    })
                    .map(|_| {
                        let _ = (&arg0, &arg1, &env0, &env1);
                    })
                    .map_err(std::io::Error::from_raw_os_error)
            });
        }
        assert_cache_off(cmd, "chroot outside root");
        assert_eq!(fs::read_dir(jail_cache).unwrap().count(), 0);
        assert_eq!(fs::read_dir(rel_dir).unwrap().count(), 0);
    }
    fs::remove_dir_all(jail).unwrap();
    fs::remove_dir_all(rel_dir).unwrap();

    // No directory descriptor stays open across guest execution.
    make_cache_dir(DIR, 0o700);
    counts(&threads, &["f"]);

    // Replacing the cache directory before flush skips publication (dev/ino mismatch).
    make_cache_dir(DIR, 0o700);
    let backup = "/tmp/translations-trust-old";
    let _ = fs::remove_dir_all(backup);
    let replaced = Command::new(&threads)
        .args(["r", DIR, backup])
        .env(CACHE, DIR)
        .env(LOG, "1")
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&replaced.stderr);
    assert!(
        replaced.status.success(),
        "replace dir: {} {log}",
        replaced.status
    );
    assert!(log.contains("dirty=true"), "replace dir: {log:?}");
    assert_eq!(fs::read_dir(DIR).unwrap().count(), 0);
    assert_eq!(fs::read_dir(backup).unwrap().count(), 0);
    fs::remove_dir_all(backup).unwrap();

    // Changing effective uid before exit skips publication even when fsuid stays 0.
    make_cache_dir(DIR, 0o700);
    let dropped = Command::new(&threads)
        .arg("u")
        .env(CACHE, DIR)
        .env(LOG, "1")
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&dropped.stderr);
    assert!(
        dropped.status.success(),
        "euid drop: {} {log}",
        dropped.status
    );
    assert!(
        log.contains("dirty=true"),
        "expected skipped publish, got {log:?}"
    );
    assert_eq!(fs::read_dir(DIR).unwrap().count(), 0);

    departures(&threads);
    more_rights(&small);
    shared_descriptors(&threads);

    // Thread exits do not publish; exit_group and last-thread plain exit each
    // publish exactly once.
    for (label, args) in [
        ("exit_group", vec![threaded_snapshot.as_str()]),
        ("last_thread_exit", vec!["e", threaded_snapshot.as_str()]),
    ] {
        make_cache_dir(DIR, 0o700);
        let threaded = Command::new(&threads)
            .args(&args)
            .env(CACHE, DIR)
            .env(LOG, "1")
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&threaded.stderr);
        assert!(
            threaded.status.success(),
            "{label}: {} {log}",
            threaded.status
        );
        let flushes = log
            .lines()
            .filter(|line| line.starts_with("translator: generated="))
            .count();
        assert_eq!(flushes, 1, "{label}: got {log:?}");
        assert!(
            Path::new(&threaded_snapshot).exists(),
            "{label}: missing snapshot"
        );
        assert!(log.contains("dirty=false"), "{label}: {log:?}");
    }

    // cancel_exit via ptrace: canceling worker's SYS_exit(42) avoids seccomp's
    // LIMITED mode so main's plain exit skips flushing while worker is alive,
    // worker sees no snapshot, and worker's exit_group then flushes once.
    make_cache_dir(DIR, 0o700);
    let mut pipe_fds = [0i32; 2];
    raw::call(Sys::pipe2, [pipe_fds.as_mut_ptr() as u64, 0o2000000]).unwrap();
    let [rd, wr] = pipe_fds;
    let prog = raw::text(&threads);
    let arg0 = raw::text("threads");
    let arg1 = raw::text("c");
    let arg2 = raw::text(&threaded_snapshot);
    let env0 = raw::text(&format!("{CACHE}={DIR}"));
    let env1 = raw::text(&format!("{LOG}=1"));
    let pid = trace::traced(
        trace::O_TRACESYSGOOD | trace::O_TRACECLONE | trace::O_EXITKILL,
        || {
            let argv = [raw::at(&arg0), raw::at(&arg1), raw::at(&arg2), 0];
            let envp = [raw::at(&env0), raw::at(&env1), 0];
            raw::call(Sys::dup3, [wr as u64, 2, 0]).unwrap();
            raw::call(
                Sys::execve,
                [raw::at(&prog), argv.as_ptr() as u64, envp.as_ptr() as u64],
            )
            .unwrap();
            127
        },
    );
    raw::call(Sys::close, [wr as u64]).unwrap();
    // SAFETY: rd is a newly created pipe read descriptor owned here.
    let mut stderr = unsafe { fs::File::from_raw_fd(rd) };
    let guest_nr_exit: u64 = if FOREIGN == "x86_64" { 60 } else { 93 };
    trace::ptrace(trace::CONT, pid, 0, 0).unwrap();
    let mut cancelled = false;
    loop {
        let mut status: i32 = 0;
        let tid = raw::call(
            Sys::wait4,
            [u64::MAX, &raw mut status as u64, trace::WALL as u64, 0],
        )
        .unwrap() as trace::Pid;
        if status & 0x7f == 0 {
            let code = (status >> 8) & 0xff;
            assert_eq!(code, 0, "cancel_exit tid={tid} exited {code}");
            if tid == pid {
                break;
            }
            continue;
        }
        assert_eq!(
            status & 0xff,
            0x7f,
            "cancel_exit tid={tid} status={status:#x}"
        );
        let sig = (status >> 8) & 0xff;
        let event = status >> 16;
        let mut inject = 0u64;
        if event == 0 && sig == trace::SIGTRAP | 0x80 && tid != pid && !cancelled {
            let info = trace::call_info(tid);
            if info.op == 1 && info.data[0] == guest_nr_exit && info.data[1] == 42 {
                trace::set_number(tid, -1);
                cancelled = true;
            }
        } else if event == 0 && sig != trace::SIGTRAP && sig != trace::SIGSTOP {
            inject = sig as u64;
        }
        let req = if tid != pid && !cancelled {
            trace::SYSCALL
        } else {
            trace::CONT
        };
        let _ = trace::ptrace(req, tid, 0, inject);
    }
    assert!(cancelled, "cancel_exit: never intercepted SYS_exit(42)");
    let mut log = String::new();
    stderr.read_to_string(&mut log).unwrap();
    let flushes = log
        .lines()
        .filter(|line| line.starts_with("translator: generated="))
        .count();
    assert_eq!(flushes, 1, "cancel_exit: got {log:?}");
    assert!(log.contains("dirty=false"), "cancel_exit: {log:?}");
    assert!(
        Path::new(&threaded_snapshot).exists(),
        "cancel_exit: missing snapshot"
    );
}

/// A program that became someone else, or whose paths lead elsewhere, writes
/// nothing at its end. A filter would refuse it too, and does not end the
/// program for it.
fn departures(threads: &str) {
    for how in ["u", "g", "e", "c", "n", "p", "k", "s"] {
        make_cache_dir(DIR, 0o700);
        let mut command = Command::new(threads);
        command.args(["w", how]).env(CACHE, DIR).env(LOG, "1");
        let output = command.output().unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{how}: {} {log}", output.status);
        // The kernel refuses the log line as well once there is a filter.
        if how != "s" {
            assert!(log.contains("dirty=true"), "{how}: {log:?}");
        }
        assert_eq!(fs::read_dir(DIR).unwrap().count(), 0, "{how}");
    }
}

/// Every process of a user can write to their directory. A program that may do
/// more than those, or whose memory they may not see, does not read it.
fn more_rights(small: &str) {
    const PROGRAM: &str = "/tmp/translations-program";
    const PR_CAP_AMBIENT: u64 = 47;
    const AMBIENT_RAISE: u64 = 2;
    const CAP_KILL: u64 = 5;
    fs::copy(small, PROGRAM).unwrap();
    make_cache_dir(DIR, 0o700);
    chown(DIR, Some(USER), Some(GROUP)).unwrap();
    let run = |mode: u32, ambient: bool| {
        fs::set_permissions(PROGRAM, fs::Permissions::from_mode(mode)).unwrap();
        let mut command = Command::new(PROGRAM);
        command.arg(SMALL_ARG).env(CACHE, DIR).env(LOG, "1");
        // SAFETY: the closure only makes system calls.
        unsafe {
            command.pre_exec(move || {
                if !ambient {
                    become_user(USER, GROUP, &[]);
                    return Ok(());
                }
                let kill = 1 << CAP_KILL;
                become_user_with(USER, GROUP, &[], kill);
                must(capset(kill, kill, kill), "capset");
                let raise = [PR_CAP_AMBIENT, AMBIENT_RAISE, CAP_KILL, 0, 0];
                must(raw::call(Sys::prctl, raise), "PR_CAP_AMBIENT_RAISE");
                Ok(())
            });
        }
        let output = command.output().unwrap();
        let log = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{} {log}", output.status);
        log
    };
    for (what, mode, ambient) in [
        ("with a capability", 0o755, true),
        ("that its user may not read", 0o711, false),
    ] {
        assert_eq!(run(mode, ambient), "", "a program {what}");
        assert_eq!(fs::read_dir(DIR).unwrap().count(), 0, "a program {what}");
    }
    assert!(run(0o755, false).contains("dirty=false"));
    assert_eq!(snapshots(DIR).len(), 1);
    // Also with something there to read.
    assert_eq!(run(0o755, true), "");
    fs::remove_file(PROGRAM).unwrap();
}

/// A thread that closes descriptors it did not open, and opens files under
/// their numbers, neither gets the translations into its own file nor keeps
/// them out of theirs.
fn shared_descriptors(threads: &str) {
    const VICTIM: &str = "/tmp/translations-victim";
    for round in 0..16 {
        make_cache_dir(DIR, 0o700);
        fs::write(VICTIM, b"").unwrap();
        let mut command = Command::new(threads);
        command.args(["t", VICTIM]).env(CACHE, DIR);
        let status = command.status().unwrap();
        assert!(status.success(), "round {round}: {status}");
        assert_eq!(fs::metadata(VICTIM).unwrap().len(), 0, "round {round}");
        assert_eq!(snapshots(DIR).len(), 1, "round {round}");
        assert_eq!(fs::read_dir(DIR).unwrap().count(), 1, "round {round}");
    }
    fs::remove_file(VICTIM).unwrap();
}

fn main() {
    installed_once(|| {
        trust_and_lifecycle();
        fs::remove_dir_all(DIR).unwrap();
    });
}
