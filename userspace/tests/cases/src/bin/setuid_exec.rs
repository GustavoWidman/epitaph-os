// standalone: Executes a copy of itself.
//! Set-user-ID and set-group-ID programs: the ids they start with, what
//! keeps them from it, and what others may no longer do to them.

use std::fs;

use cases::identity::{
    all_caps, become_user, expect, install, must, report_if_asked, run, Identity,
    PR_SET_NO_NEW_PRIVS,
};
use cases::raw::{at, call, text, Sys, EACCES, EPERM, KEEP};
use cases::{fail, sys};

const PROGRAM: &str = "/tmp/setuid-program";
const MOUNT: &str = "/tmp/setuid-mount";
const MS_NOSUID: u64 = 2;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_REMOUNT: u64 = 32;
const CLONE_FS: u64 = 0x200;
const SIGCHLD: u64 = 17;

fn user() {
    become_user(1000, 1000, &[]);
}

fn ids_of(identity: &Identity) -> ([u32; 4], [u32; 4]) {
    (identity.uids, identity.gids)
}

fn ids() {
    let all = all_caps();
    let start = |uid, gid, mode| {
        install(PROGRAM, uid, gid, mode);
        must(run(PROGRAM, user), &format!("a {mode:o} program"))
    };
    let plain = start(0, 0, 0o755);
    expect(ids_of(&plain), ([1000; 4], [1000; 4]), "a plain program");
    expect(
        (plain.secure, plain.dumpable),
        (false, 1),
        "a plain program",
    );

    let root = start(0, 0, 0o4755);
    expect(root.uids, [1000, 0, 0, 0], "a set-user-ID program of root");
    expect(root.gids, [1000; 4], "its groups");
    expect((root.permitted, root.effective), (all, all), "its sets");
    expect((root.secure, root.dumpable), (true, 0), "its privileges");

    let other = start(1001, 0, 0o4755);
    expect(
        other.uids,
        [1000, 1001, 1001, 1001],
        "another user's program",
    );
    expect((other.permitted, other.secure), (0, true), "its privileges");

    let group = start(0, 50, 0o2755);
    expect(group.uids, [1000; 4], "a set-group-ID program");
    expect(group.gids, [1000, 50, 50, 50], "its groups");
    expect((group.secure, group.dumpable), (true, 0), "its privileges");
    // Without the group's execute bit the mode means something else.
    let lock = start(0, 50, 0o2745);
    expect(lock.gids, [1000; 4], "a set-group-ID file without execute");

    // Root running another user's program keeps capabilities it may take up.
    install(PROGRAM, 1000, 1000, 0o4755);
    let down = must(run(PROGRAM, || {}), "a user's program run by root");
    expect(down.uids, [0, 1000, 1000, 1000], "a program run by root");
    expect((down.permitted, down.effective), (all, 0), "its sets");
}

fn what_holds_them_back() {
    install(PROGRAM, 0, 0, 0o4755);
    let held = must(
        run(PROGRAM, || {
            must(call(Sys::prctl, [PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0]), "prctl");
            user();
        }),
        "a program under no_new_privs",
    );
    expect(held.uids, [1000; 4], "ids under no_new_privs");
    expect((held.no_new_privs, held.secure), (true, false), "its flags");
    expect(held.permitted, 0, "its capabilities");

    // Another process that shares the root and working directory could
    // change them under the program.
    let shared = must(
        run(PROGRAM, || {
            user();
            let sharer = must(call(Sys::clone, [CLONE_FS | SIGCHLD, 0, 0, 0, 0]), "clone");
            if sharer != 0 {
                let status = sys::wait(sharer as i32);
                // SAFETY: plain call, and nothing here is left to clean up.
                unsafe { sys::_exit(i32::from(status != 0)) };
            }
        }),
        "a program with a shared root",
    );
    expect(shared.uids, [1000; 4], "ids with a shared root");
    expect(shared.permitted, 0, "capabilities with a shared root");
}

/// A script's own bits say nothing; its interpreter's do.
fn scripts() {
    install(PROGRAM, 0, 0, 0o755);
    let script = "/tmp/setuid-script";
    let done = fs::write(script, format!("#!{PROGRAM} report-identity\n"));
    if done.is_err() {
        fail("cannot write the script");
    }
    let chmod = |path: &str, mode: u64| {
        let path = text(path);
        must(
            call(Sys::fchmodat, [cases::raw::CWD, at(&path), mode]),
            "chmod",
        );
    };
    chmod(script, 0o4755);
    let plain = must(run(script, user), "a set-user-ID script");
    expect(plain.uids, [1000; 4], "a set-user-ID script");
    chmod(PROGRAM, 0o4755);
    let through = must(run(script, user), "a script with such an interpreter");
    expect(through.uids, [1000, 0, 0, 0], "a set-user-ID interpreter");
    let _ = fs::remove_file(script);
}

/// Execute permission is all a program needs, and one its user cannot read
/// is one its user cannot look into.
fn unreadable() {
    install(PROGRAM, 0, 0, 0o711);
    let hidden = must(run(PROGRAM, user), "an unreadable program");
    expect(hidden.dumpable, 0, "dumpable of an unreadable program");
    install(PROGRAM, 0, 0, 0o744);
    expect(run(PROGRAM, user).err(), Some(EACCES), "without execute");
    install(PROGRAM, 0, 0, 0o644);
    expect(
        run(PROGRAM, || {}).err(),
        Some(EACCES),
        "root without execute",
    );
}

fn mounts() {
    let _ = fs::create_dir(MOUNT);
    let (source, target, kind) = (text("tmpfs"), text(MOUNT), text("tmpfs"));
    let mount = |flags: u64| {
        let args = [at(&source), at(&target), at(&kind), flags, 0];
        must(call(Sys::mount, args), "mount");
    };
    mount(MS_NOSUID);
    let program = format!("{MOUNT}/program");
    install(&program, 0, 0, 0o4755);
    let held = must(run(&program, user), "a program on a nosuid mount");
    expect(held.uids, [1000; 4], "ids on a nosuid mount");
    expect(held.secure, false, "AT_SECURE on a nosuid mount");
    mount(MS_REMOUNT);
    let free = must(run(&program, user), "a program after the remount");
    expect(free.uids, [1000, 0, 0, 0], "ids without nosuid");
    mount(MS_REMOUNT | MS_NOEXEC | MS_NODEV);
    expect(run(&program, || {}).err(), Some(EACCES), "with noexec");

    let null = text(&format!("{MOUNT}/null"));
    let node = [cases::raw::CWD, at(&null), 0o020666, 0x103];
    must(call(Sys::mknodat, node), "mknod");
    let open = || call(Sys::openat, [cases::raw::CWD, at(&null), 0, 0]);
    expect(open(), Err(EACCES), "a device on a nodev mount");
    let shown = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let line = shown.lines().find(|line| line.contains(MOUNT));
    let options = line.and_then(|line| line.split(' ').nth(3)).unwrap_or("");
    let listed: Vec<&str> = options.split(',').collect();
    if !listed.contains(&"nodev") || !listed.contains(&"noexec") || listed.contains(&"nosuid") {
        fail(format!("/proc/mounts shows {line:?}"));
    }
    mount(MS_REMOUNT);
    must(open(), "a device without nodev");
    must(call(Sys::umount2, [at(&target), 2]), "umount");
    let _ = fs::remove_dir(MOUNT);
}

/// What a process that runs as root for a user is safe from.
fn protection() {
    install(PROGRAM, 0, 0, 0o4755);
    cases::identity::isolated(|| {
        user();
        // A user may not take up what only the program has.
        let up = call(Sys::setresuid, [KEEP, 0, KEEP].map(u64::from));
        expect(up, Err(EPERM), "setresuid to root");
    });
}

fn main() {
    report_if_asked();
    ids();
    what_holds_them_back();
    scripts();
    unreadable();
    mounts();
    protection();
    let _ = fs::remove_file(PROGRAM);
}
