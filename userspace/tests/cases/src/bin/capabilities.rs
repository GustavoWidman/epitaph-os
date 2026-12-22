// standalone: Executes a copy of itself.
//! The capability sets: what a change of user ids does to them, what
//! `capset` and `prctl` allow, and what `execve` leaves of them.

use cases::identity::{
    all_caps, cap, capset, expect, install, isolated, must, report_if_asked, run, Identity,
    CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_FSETID, CAP_KILL,
    CAP_NET_BIND_SERVICE, CAP_NET_RAW, CAP_SETPCAP, CAP_SETUID, PR_SET_KEEPCAPS,
};
use cases::raw::{at, call, text, Sys, EINVAL, EPERM, KEEP};
use cases::sys;

const PR_GET_KEEPCAPS: u64 = 7;
const PR_CAPBSET_READ: u64 = 23;
const PR_CAPBSET_DROP: u64 = 24;
const PR_GET_SECUREBITS: u64 = 27;
const PR_SET_SECUREBITS: u64 = 28;
const PR_CAP_AMBIENT: u64 = 47;
const AMBIENT_IS_SET: u64 = 1;
const AMBIENT_RAISE: u64 = 2;
const AMBIENT_LOWER: u64 = 3;
const AMBIENT_CLEAR_ALL: u64 = 4;
const CLONE_FS: u64 = 0x200;
const SIGCHLD: u64 = 17;
const SECBIT_NOROOT: u64 = 1;
const SECBIT_NOROOT_LOCKED: u64 = 2;
const SECBIT_NO_SETUID_FIXUP: u64 = 4;

const VERSION_3: u32 = 0x2008_0522;
const PROGRAM: &str = "/tmp/capabilities-program";

fn prctl<const N: usize>(args: [u64; N]) -> Result<u64, i32> {
    call(Sys::prctl, args)
}

fn setresuid(real: u32, effective: u32, saved: u32) {
    let ids = [real, effective, saved].map(u64::from);
    must(call(Sys::setresuid, ids), "setresuid");
}

/// Permitted, effective, ambient.
fn sets() -> (u64, u64, u64) {
    let identity = Identity::own();
    (identity.permitted, identity.effective, identity.ambient)
}

fn changes_of_user() {
    let all = all_caps();
    isolated(|| {
        expect(sets(), (all, all, 0), "root's sets");
        expect(Identity::own().bounding, all, "the bounding set");
        setresuid(KEEP, 1000, KEEP);
        expect(sets(), (all, 0, 0), "with the effective id away from root");
        setresuid(KEEP, 0, KEEP);
        expect(sets(), (all, all, 0), "with the effective id back at root");
        setresuid(1000, 1000, 1000);
        expect(sets(), (0, 0, 0), "with every id away from root");
    });
    isolated(|| {
        must(prctl([PR_SET_KEEPCAPS, 1]), "PR_SET_KEEPCAPS");
        expect(prctl([PR_GET_KEEPCAPS]), Ok(1), "PR_GET_KEEPCAPS");
        expect(
            prctl([PR_SET_KEEPCAPS, 2]),
            Err(EINVAL),
            "PR_SET_KEEPCAPS 2",
        );
        setresuid(1000, 1000, 1000);
        expect(sets(), (all, 0, 0), "kept past root");
        let kept = cap(CAP_SETUID) | cap(CAP_KILL);
        must(capset(kept, kept, 0), "capset");
        expect(sets(), (kept, kept, 0), "after capset");
        setresuid(1001, 1001, 1001);
        expect(sets(), (kept, kept, 0), "from one user to another");
    });
    isolated(|| {
        let files = [
            CAP_CHOWN,
            CAP_DAC_OVERRIDE,
            CAP_DAC_READ_SEARCH,
            CAP_FOWNER,
            CAP_FSETID,
            9,
            27,
            32,
        ];
        let files = files.iter().fold(0, |set, &one| set | cap(one));
        must(call(Sys::setfsuid, [1000]), "setfsuid");
        expect(sets(), (all, all & !files, 0), "after setfsuid 1000");
        must(call(Sys::setfsuid, [0]), "setfsuid");
        expect(sets(), (all, all, 0), "after setfsuid 0");
    });
    isolated(|| {
        let fixup = [PR_SET_SECUREBITS, SECBIT_NO_SETUID_FIXUP];
        must(prctl(fixup), "PR_SET_SECUREBITS");
        setresuid(1000, 1000, 1000);
        expect(sets(), (all, all, 0), "with SECBIT_NO_SETUID_FIXUP");
    });
}

fn changes_of_sets() {
    let all = all_caps();
    let (kill, setuid) = (cap(CAP_KILL), cap(CAP_SETUID));
    isolated(|| {
        expect(
            capset(kill, setuid, 0),
            Err(EPERM),
            "effective not permitted",
        );
        must(capset(kill, kill | setuid, 0), "capset");
        expect(sets(), (kill | setuid, kill, 0), "after capset");
        expect(
            capset(0, all, 0),
            Err(EPERM),
            "capset of more than permitted",
        );
        // Without CAP_SETPCAP only what is permitted becomes inheritable.
        expect(
            capset(kill, kill, cap(CAP_CHOWN)),
            Err(EPERM),
            "inheritable not permitted",
        );
        must(capset(kill, kill, kill), "capset of an inheritable one");
        expect(Identity::own().inheritable, kill, "inheritable");

        expect(
            prctl([PR_CAPBSET_DROP, CAP_KILL.into()]),
            Err(EPERM),
            "PR_CAPBSET_DROP without CAP_SETPCAP",
        );
        expect(
            prctl([PR_SET_SECUREBITS, SECBIT_NOROOT]),
            Err(EPERM),
            "PR_SET_SECUREBITS without CAP_SETPCAP",
        );
    });
    isolated(|| {
        let read = |capability: u32| prctl([PR_CAPBSET_READ, capability.into()]);
        expect(read(CAP_KILL), Ok(1), "PR_CAPBSET_READ");
        must(prctl([PR_CAPBSET_DROP, CAP_KILL.into()]), "PR_CAPBSET_DROP");
        expect(read(CAP_KILL), Ok(0), "PR_CAPBSET_READ after the drop");
        expect(read(64), Err(EINVAL), "PR_CAPBSET_READ past the last");
        expect(Identity::own().bounding, all & !kill, "the bounding set");
        // What left the bounding set cannot become inheritable.
        let others = all & !kill;
        expect(
            capset(others, others, kill),
            Err(EPERM),
            "inheritable outside the bounding set",
        );
    });
    isolated(|| {
        let ambient = |operation, capability: u32| {
            prctl([PR_CAP_AMBIENT, operation, capability.into(), 0, 0])
        };
        expect(
            ambient(AMBIENT_RAISE, CAP_KILL),
            Err(EPERM),
            "ambient but not inheritable",
        );
        must(capset(all, all, kill | setuid), "capset");
        must(ambient(AMBIENT_RAISE, CAP_KILL), "PR_CAP_AMBIENT_RAISE");
        must(ambient(AMBIENT_RAISE, CAP_SETUID), "PR_CAP_AMBIENT_RAISE");
        expect(ambient(AMBIENT_IS_SET, CAP_KILL), Ok(1), "IS_SET");
        must(ambient(AMBIENT_LOWER, CAP_SETUID), "PR_CAP_AMBIENT_LOWER");
        expect(Identity::own().ambient, kill, "the ambient set");
        must(capset(all, all, 0), "capset");
        expect(Identity::own().ambient, 0, "ambient without inheritable");
        must(capset(all, all, kill), "capset");
        must(ambient(AMBIENT_RAISE, CAP_KILL), "PR_CAP_AMBIENT_RAISE");
        must(ambient(AMBIENT_CLEAR_ALL, 0), "PR_CAP_AMBIENT_CLEAR_ALL");
        expect(Identity::own().ambient, 0, "after CLEAR_ALL");
        must(ambient(AMBIENT_RAISE, CAP_KILL), "PR_CAP_AMBIENT_RAISE");
        setresuid(1000, 1000, 1000);
        expect(sets(), (0, 0, 0), "ambient past root");
    });
    isolated(|| {
        let locked = SECBIT_NOROOT | SECBIT_NOROOT_LOCKED;
        must(prctl([PR_SET_SECUREBITS, locked]), "PR_SET_SECUREBITS");
        expect(prctl([PR_GET_SECUREBITS]), Ok(locked), "PR_GET_SECUREBITS");
        expect(
            prctl([PR_SET_SECUREBITS, SECBIT_NOROOT_LOCKED]),
            Err(EPERM),
            "a change of a locked bit",
        );
    });
}

/// The versions of the header, and whose sets `capget` reads.
fn headers() {
    let all = all_caps();
    let header = [0u32; 2];
    let address = header.as_ptr() as u64;
    expect(call(Sys::capget, [address, 0]), Ok(0), "capget to probe");
    // SAFETY: the kernel wrote the version it prefers there.
    let preferred = unsafe { header.as_ptr().read_volatile() };
    expect(preferred, VERSION_3, "the preferred version");
    let data = [0u32; 6];
    let read = |header: [u32; 2]| {
        let result = call(Sys::capget, [header.as_ptr() as u64, data.as_ptr() as u64]);
        // SAFETY: `data` is as long as the newest version needs.
        result.map(|_| unsafe { data.as_ptr().cast::<[u32; 6]>().read_volatile() })
    };
    expect(read([0, 0]), Err(EINVAL), "capget of an unknown version");
    let low = all as u32;
    let high = (all >> 32) as u32;
    expect(
        read([VERSION_3, 1]),
        Ok([low, low, 0, high, high, 0]),
        "capget of init",
    );
    expect(read([VERSION_3, 999_999]), Err(3), "capget of nobody");
    expect(
        call(
            Sys::capset,
            [[VERSION_3, 1].as_ptr() as u64, data.as_ptr() as u64],
        ),
        Err(EPERM),
        "capset of another",
    );
}

/// `struct vfs_cap_data` revision 2.
fn file_caps(permitted: u64, inheritable: u64, effective: bool) -> [u32; 5] {
    [
        0x0200_0000 | u32::from(effective),
        permitted as u32,
        inheritable as u32,
        (permitted >> 32) as u32,
        (inheritable >> 32) as u32,
    ]
}

fn set_file_caps(value: &[u32]) -> Result<u64, i32> {
    let (path, name) = (text(PROGRAM), text("security.capability"));
    let len = size_of_val(value) as u64;
    call(
        Sys::setxattr,
        [at(&path), at(&name), value.as_ptr() as u64, len, 0],
    )
}

fn programs() {
    let all = all_caps();
    let (raw, kill, bind) = (cap(CAP_NET_RAW), cap(CAP_KILL), cap(CAP_NET_BIND_SERVICE));
    let user = || setresuid(1000, 1000, 1000);
    let sets_of = |identity: &Identity| (identity.permitted, identity.effective, identity.ambient);
    install(PROGRAM, 0, 0, 0o755);

    let plain = must(run(PROGRAM, user), "a plain program");
    expect(sets_of(&plain), (0, 0, 0), "a user's program");
    expect(plain.secure, false, "AT_SECURE of a plain program");
    let root = must(run(PROGRAM, || {}), "root's program");
    expect(sets_of(&root), (all, all, 0), "root's program");
    let noroot = must(
        run(PROGRAM, || {
            must(prctl([PR_SET_SECUREBITS, SECBIT_NOROOT]), "securebits");
        }),
        "root's program with SECBIT_NOROOT",
    );
    expect(sets_of(&noroot), (0, 0, 0), "with SECBIT_NOROOT");
    let bounded = must(
        run(PROGRAM, || {
            must(prctl([PR_CAPBSET_DROP, CAP_KILL.into()]), "drop");
        }),
        "root's program, bounded",
    );
    expect(
        sets_of(&bounded),
        (all & !kill, all & !kill, 0),
        "root's program, bounded",
    );

    // Root's program gets back what root gave up, unless another process
    // could change its root and working directory under it.
    let give_up = || must(capset(raw, raw, 0), "capset");
    let regained = run(PROGRAM, || {
        give_up();
    });
    let regained = must(regained, "a program of root with less");
    expect(sets_of(&regained), (all, all, 0), "what root gave up");
    let shared = run(PROGRAM, || {
        give_up();
        let sharer = must(call(Sys::clone, [CLONE_FS | SIGCHLD, 0, 0, 0, 0]), "clone");
        if sharer != 0 {
            let status = sys::wait(sharer as i32);
            // SAFETY: plain call, and nothing here is left to clean up.
            unsafe { sys::_exit(i32::from(status != 0)) };
        }
    });
    let shared = must(shared, "a program of root with a shared root");
    expect(shared.uids, [0; 4], "root's ids with a shared root");
    expect(sets_of(&shared), (raw, raw, 0), "with a shared root");

    // Kept capabilities do not outlive `execve`, but ambient ones do.
    let keep = |ambient: bool| {
        move || {
            must(prctl([PR_SET_KEEPCAPS, 1]), "PR_SET_KEEPCAPS");
            user();
            must(capset(bind, bind, bind), "capset");
            if ambient {
                let raise = [
                    PR_CAP_AMBIENT,
                    AMBIENT_RAISE,
                    CAP_NET_BIND_SERVICE.into(),
                    0,
                    0,
                ];
                must(prctl(raise), "PR_CAP_AMBIENT_RAISE");
            }
        }
    };
    let kept = must(run(PROGRAM, keep(false)), "a program after KEEPCAPS");
    expect(sets_of(&kept), (0, 0, 0), "after KEEPCAPS");
    expect(kept.inheritable, bind, "inheritable after KEEPCAPS");
    let ambient = must(run(PROGRAM, keep(true)), "a program with ambient");
    expect(sets_of(&ambient), (bind, bind, bind), "with ambient");
    expect(ambient.secure, false, "AT_SECURE with ambient");

    expect(set_file_caps(&[0, 0]), Err(EINVAL), "a malformed attribute");
    must(set_file_caps(&file_caps(raw, 0, true)), "file capabilities");
    let filed = must(run(PROGRAM, user), "a program with file capabilities");
    expect(sets_of(&filed), (raw, raw, 0), "file capabilities");
    expect(filed.secure, true, "AT_SECURE with file capabilities");
    let both = must(run(PROGRAM, keep(true)), "ambient and file capabilities");
    expect(
        sets_of(&both),
        (raw, raw, 0),
        "file capabilities end ambient",
    );
    let no_room = run(PROGRAM, || {
        must(prctl([PR_CAPBSET_DROP, CAP_NET_RAW.into()]), "drop");
        user();
    });
    expect(no_room, Err(EPERM), "more than the bounding set allows");

    must(
        set_file_caps(&file_caps(raw, 0, false)),
        "file capabilities",
    );
    let dormant = must(run(PROGRAM, user), "not effective");
    expect(sets_of(&dormant), (raw, 0, 0), "not effective");
    must(
        set_file_caps(&file_caps(0, bind, true)),
        "file capabilities",
    );
    let inherited = must(run(PROGRAM, keep(false)), "an inheritable one");
    expect(sets_of(&inherited), (bind, bind, 0), "inherited");
    let nothing = must(run(PROGRAM, user), "nothing to inherit");
    expect(sets_of(&nothing), (0, 0, 0), "nothing to inherit");

    // A new owner or new contents take them away.
    for change in [
        || std::os::unix::fs::chown(PROGRAM, Some(0), None),
        || {
            let file = std::fs::OpenOptions::new().append(true).open(PROGRAM)?;
            std::io::Write::write_all(&mut &file, b"x")
        },
    ] {
        must(set_file_caps(&file_caps(raw, 0, true)), "file capabilities");
        if let Err(err) = change() {
            cases::fail(format!("cannot change the program: {err}"));
        }
        let name = text("security.capability");
        let left = call(Sys::getxattr, [at(&text(PROGRAM)), at(&name), 0, 0]);
        expect(left, Err(cases::raw::ENODATA), "file capabilities left");
    }
    let _ = std::fs::remove_file(PROGRAM);
}

fn main() {
    report_if_asked();
    changes_of_user();
    changes_of_sets();
    isolated(headers);
    programs();
    // CAP_SETPCAP lets a thread make inheritable what is in its bounding
    // set alone.
    isolated(|| {
        let setpcap = cap(CAP_SETPCAP);
        must(capset(setpcap, setpcap, 0), "capset");
        must(capset(setpcap, setpcap, cap(CAP_CHOWN)), "capset");
        expect(Identity::own().inheritable, cap(CAP_CHOWN), "inheritable");
    });
}
