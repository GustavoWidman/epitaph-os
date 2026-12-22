//! Exercise storage policy with a private tree on the guest filesystem.
use super::run;
use journal::access::Access;
use journal::config::{Config, Mode};
use journal::directory::Target;
use journal::store::{Location, Settings, Store};
use journal::{format::Error, WriteError};
use std::fs::{self, File};
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::Path;
use unit::journal::{Identity, Origin, Sender};
use unit::manager::Clock;

fn sender(uid: u32) -> Origin {
    Origin::Process(Sender {
        uid,
        pid: 2,
        gid: 100,
    })
}

fn clock(i: u64) -> Clock {
    Clock {
        realtime: 1_800_000_000_000_000 + i,
        monotonic: i,
    }
}

fn write(store: &mut Store, i: u64, priority: u8, origin: Origin, target: Target) {
    let marker = format!("MESSAGE=store-{i}");
    let result = store
        .append(
            i,
            clock(i),
            priority,
            origin,
            [marker.as_bytes(), b"COREDUMP_UID=1001"],
        )
        .unwrap();
    assert_eq!(result.target, target);
    result.maintenance.unwrap();
}

fn check(path: &Path, group: u32, mode: u32) {
    let m = path.metadata().unwrap();
    assert_eq!(
        (m.uid(), m.gid(), m.mode() & 0o7777),
        (0, group, mode),
        "{path:?}"
    );
}

pub fn test(dir: &Path, reader: &str, identity: &Identity) {
    let access = Access::read(Path::new("/"));
    let group = access.group.unwrap();
    migration(dir, reader, identity, access);
    let mut config = Config {
        // The pressure cases use repeated bytes to hit exact file limits.
        compress: None,
        storage: Mode::Auto,
        sync_interval: 100,
        ..Config::default()
    };
    config.system.max_size = Some(1 << 20);
    let mut settings = Settings {
        machine: identity.machine,
        boot: identity.boot,
        config,
        access,
    };
    let root = File::open(dir).unwrap();
    let machine = identity.machine.to_string();
    let open = |where_, settings| Store::open(&root, where_, settings, clock(0).realtime).unwrap();
    assert!(open(Location::Persistent, settings.clone()).is_none());
    assert!(!dir.join("var").exists());
    settings.config.storage = Mode::None;
    assert!(open(Location::Runtime, settings.clone()).is_none());
    settings.config.storage = Mode::Volatile;
    assert!(open(Location::Persistent, settings.clone()).is_none());
    let mut runtime = open(Location::Runtime, settings.clone()).unwrap();
    write(&mut runtime, 1, 2, sender(1000), Target::System);
    runtime.sync(clock(1).realtime).unwrap();
    let run_dir = dir.join("run/log/journal").join(&machine);
    assert_eq!(fs::read_dir(&run_dir).unwrap().count(), 1);
    check(&run_dir.join("system.journal"), group, 0o640);
    drop(runtime);
    settings.config.storage = Mode::Persistent;
    let base = dir.join("var/log/journal");
    let tree = base.join(&machine);
    fs::create_dir_all(&tree).unwrap();
    let mut newer = fs::read(run_dir.join("system.journal")).unwrap();
    newer[12] |= 128;
    fs::write(tree.join("system.journal"), &newer).unwrap();
    let mut store = open(Location::Persistent, settings.clone()).unwrap();
    let saved = fs::read_dir(&tree).unwrap().next().unwrap().unwrap().path();
    assert_eq!(saved.extension().unwrap(), "journal~");
    assert_eq!(fs::read(&saved).unwrap(), newer);
    check(&base, group, 0o2755);
    check(&tree, group, 0o2755);
    let system = tree.join("system.journal");
    let user = |uid| tree.join(format!("user-{uid}.journal"));
    write(&mut store, 2, 3, Origin::Unknown, Target::System);
    write(&mut store, 3, 5, sender(1000), Target::User(1000));
    assert_eq!(store.wait(clock(3)), Some(99));
    assert_eq!(fs::read(&system).unwrap()[16], 1);
    store.poll(clock(102)).unwrap();
    assert_eq!(fs::read(user(1000)).unwrap()[16], 0);
    write(&mut store, 103, 3, sender(1001), Target::User(1001));
    write(&mut store, 104, 2, sender(0xef01), Target::System);
    assert_eq!(fs::read(user(1001)).unwrap()[16], 0);
    assert_eq!(fs::read(&system).unwrap()[16], 0);
    assert!(store.take_acl_warning().is_none());
    store.rotate(clock(105).realtime).unwrap();
    assert!(!system.exists() && !user(1000).exists() && !user(1001).exists());
    write(&mut store, 106, 4, Origin::Manager, Target::System);
    write(&mut store, 107, 4, sender(1000), Target::User(1000));
    write(&mut store, 108, 2, sender(1001), Target::User(1001));
    let too_big = format!("MESSAGE={}", "x".repeat(1 << 20));
    assert!(matches!(
        store.append(109, clock(109), 4, Origin::Unknown, [too_big.as_bytes()]),
        Err(WriteError::Format(Error::Full))
    ));
    write(&mut store, 110, 2, Origin::Unknown, Target::System);
    store.sync(clock(110).realtime).unwrap();
    for entry in fs::read_dir(&tree).unwrap() {
        let path = entry.unwrap().path();
        if path == saved {
            assert_eq!(fs::read(&path).unwrap(), newer);
            continue;
        }
        check(&path, group, 0o640);
        let file = format!("--file={}", path.display());
        assert!(run(reader, &[&file, "-o", "cat"]).starts_with(b"store-"));
        run(reader, &[&file, "--verify"]);
    }
    drop(store);
    rollover(dir, settings.clone());
    overlap(dir, settings.clone(), reader);
    pressure(dir, settings.clone());
    let mut private = settings.clone();
    private.access.group = None;
    let isolated = dir.join("isolated");
    fs::create_dir(&isolated).unwrap();
    let other = File::open(&isolated).unwrap();
    let mut protected = Store::open(&other, Location::Persistent, private, 1)
        .unwrap()
        .unwrap();
    write(&mut protected, 1, 2, sender(1000), Target::System);
    assert!(protected.take_acl_warning().is_some());
    let tree = isolated.join("var/log/journal").join(&machine);
    assert_eq!(fs::read_dir(&tree).unwrap().count(), 1);
    check(&tree.join("system.journal"), 0, 0o600);
    drop(protected);
    let linked = dir.join("linked");
    fs::create_dir(&linked).unwrap();
    symlink(dir.join("var"), linked.join("var")).unwrap();
    assert!(Store::open(
        &File::open(linked).unwrap(),
        Location::Persistent,
        settings.clone(),
        1
    )
    .is_err());
    inherited_acl(dir, settings.clone());
    // Set up two dirty files while user ACLs can still be installed.
    let failures = dir.join("failed-closes");
    fs::create_dir(&failures).unwrap();
    let mut dirty = Store::open(
        &File::open(&failures).unwrap(),
        Location::Persistent,
        settings.clone(),
        1,
    )
    .unwrap()
    .unwrap();
    write(&mut dirty, 1, 5, Origin::Manager, Target::System);
    write(&mut dirty, 2, 5, sender(1000), Target::User(1000));
    deny(libc::SYS_fsetxattr);
    let fallback = dir.join("fallback");
    fs::create_dir(&fallback).unwrap();
    let root = File::open(&fallback).unwrap();
    let mut store = Store::open(&root, Location::Persistent, settings.clone(), 1)
        .unwrap()
        .unwrap();
    write(&mut store, 1, 2, sender(1000), Target::System);
    assert_eq!(
        store.take_acl_warning().unwrap().kind(),
        std::io::ErrorKind::Unsupported
    );
    let tree = fallback.join("var/log/journal").join(&machine);
    assert_eq!(fs::read_dir(&tree).unwrap().count(), 1);
    check(&tree.join("system.journal"), group, 0o640);

    // Both workers inherit this filter. Failure of the oldest data
    // fence must neither acknowledge rotation nor detach the other.
    deny(libc::SYS_fdatasync);
    assert_eq!(
        dirty.rotate(clock(3).realtime).unwrap_err().raw_os_error(),
        Some(libc::EOPNOTSUPP)
    );
    assert_eq!(dirty.stats().archive_joins, 2);
    let tree = failures.join("var/log/journal").join(machine);
    assert_eq!(fs::read_dir(&tree).unwrap().count(), 2);
    for entry in fs::read_dir(&tree).unwrap() {
        let file = entry.unwrap().path();
        assert_eq!(file.extension().unwrap(), "journal~");
        assert_eq!(fs::read(file).unwrap()[16], 1);
    }

    // A bad archive must survive takeover and the initial vacuum without
    // disabling persistent storage. An unreadable active file must fail.
    let bad = dir.join("unreadable");
    let tree = bad
        .join("var/log/journal")
        .join(identity.machine.to_string());
    fs::create_dir_all(&tree).unwrap();
    let root = File::open(bad).unwrap();
    let archive = tree.join(format!(
        "system@{}-{:016x}-{:016x}.journal",
        identity.boot,
        1,
        clock(1).realtime
    ));
    fs::copy(run_dir.join("system.journal"), &archive).unwrap();
    let inode = archive.metadata().unwrap().ino();
    deny(libc::SYS_read);
    assert_eq!(
        fs::read(&archive).unwrap_err().raw_os_error(),
        Some(libc::EOPNOTSUPP)
    );
    let reopen = || {
        Store::open(
            &root,
            Location::Persistent,
            settings.clone(),
            clock(4).realtime,
        )
    };
    assert!(reopen().unwrap().is_some());
    assert_eq!(archive.metadata().unwrap().ino(), inode);
    fs::rename(archive, tree.join("system.journal")).unwrap();
    assert!(matches!(reopen(), Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP)));
}

// The final cases restrict only this test process and its workers.
fn deny(syscall: libc::c_long) {
    let insn = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let mut filters = [
        insn(0x20, 0, 0, 0), // seccomp_data.nr
        insn(0x15, 0, 1, syscall as u32),
        insn(
            0x06,
            0,
            0,
            libc::SECCOMP_RET_ERRNO | libc::EOPNOTSUPP as u32,
        ),
        insn(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let program = libc::sock_fprog {
        len: filters.len() as u16,
        filter: filters.as_mut_ptr(),
    };
    // SAFETY: the filter and instructions remain live through installation.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        assert_eq!(
            libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program),
            0
        );
    }
}

// Force several automatic rotations inside one unpublished batch. Check
// the oldest fence at the bound and the remaining fences at publication.
fn overlap(dir: &Path, mut settings: Settings, reader: &str) {
    let base = dir.join("overlap");
    fs::create_dir(&base).unwrap();
    let root = File::open(&base).unwrap();
    let tree = base
        .join("var/log/journal")
        .join(settings.machine.to_string());
    settings.config.max_file_age = 1;
    let mut store = Store::open(&root, Location::Persistent, settings.clone(), 1)
        .unwrap()
        .unwrap();
    for n in 1..=4 {
        let field = format!("MESSAGE=overlap-{n}");
        store
            .append_in_batch(n, clock(2 * n), 5, Origin::Manager, [field.as_bytes()])
            .unwrap()
            .maintenance
            .unwrap();
        assert_eq!(store.stats().rotations, n - 1);
        assert_eq!(store.stats().archive_joins, n.saturating_sub(3));
    }
    assert_eq!(store.stats().spare_misses, 3);
    store.post_change(clock(9).realtime).unwrap();
    assert_eq!(store.stats().archive_joins, 3);
    store.sync(clock(10).realtime).unwrap();
    let mut messages = Vec::new();
    for entry in fs::read_dir(&tree).unwrap() {
        let path = entry.unwrap().path();
        let state = if path.ends_with("system.journal") {
            0
        } else {
            2
        };
        assert_eq!(fs::read(&path).unwrap()[16], state);
        let file = format!("--file={}", path.display());
        run(reader, &[&file, "--verify"]);
        messages.push(run(reader, &[&file, "-o", "cat"]));
    }
    messages.sort();
    assert_eq!(
        messages,
        (1..=4)
            .map(|n| format!("overlap-{n}\n").into_bytes())
            .collect::<Vec<_>>()
    );
}

fn rollover(dir: &Path, mut settings: Settings) {
    let base = dir.join("rollover");
    fs::create_dir(&base).unwrap();
    let root = File::open(&base).unwrap();
    let tree = base
        .join("var/log/journal")
        .join(settings.machine.to_string());
    settings.config.storage = Mode::Persistent;
    settings.config.system.max_files = Some(2);
    settings.config.retention = 0;
    let mut store = Store::open(&root, Location::Persistent, settings.clone(), 1)
        .unwrap()
        .unwrap();
    for i in 1..=4 {
        write(&mut store, i, 5, Origin::Manager, Target::System);
        store.rotate(clock(i).realtime).unwrap();
        assert_eq!(fs::read_dir(&tree).unwrap().count(), i.min(2) as usize);
    }
    // A foreign file counts toward the limit but cannot be reclaimed.
    let foreign = tree.join("kept.journal");
    fs::write(&foreign, b"foreign").unwrap();
    store.rotate(clock(5).realtime).unwrap();
    assert_eq!(fs::read_dir(&tree).unwrap().count(), 2);
    assert_eq!(fs::read(foreign).unwrap(), b"foreign");
}

fn pressure(dir: &Path, mut settings: Settings) {
    let base = dir.join("pressure");
    fs::create_dir(&base).unwrap();
    let root = File::open(&base).unwrap();
    let tree = base
        .join("var/log/journal")
        .join(settings.machine.to_string());
    settings.config.system.keep_free = Some(u64::MAX);
    settings.config.system.max_files = Some(2);
    settings.config.retention = 10;
    settings.config.split_uid = false;
    let mut store = Store::open(&root, Location::Persistent, settings.clone(), 1)
        .unwrap()
        .unwrap();
    let time = |n| Clock {
        realtime: n,
        monotonic: n,
    };
    let value = format!("MESSAGE={}", "x".repeat(600 * 1024));
    let error = store
        .append(1, time(1), 4, sender(1000), [value.as_bytes()])
        .unwrap_err();
    assert!(
        matches!(error,WriteError::Io(ref e) if e.raw_os_error()==Some(libc::ENOSPC)),
        "{error:?}"
    );
    let result = store
        .append(2, time(2), 4, sender(1000), [b"MESSAGE=small".as_slice()])
        .unwrap();
    assert_eq!(result.target, Target::System);
    result.maintenance.unwrap();
    store.rotate(3).unwrap();
    assert_eq!(store.wait(time(3)), Some(10));
    store.poll(time(13)).unwrap();
    assert_eq!(fs::read_dir(&tree).unwrap().count(), 0);
    drop(store);
    settings.config.storage = Mode::Auto;
    settings.config.system.max_files = Some(100);
    settings.config.retention = 0;
    settings.config.split_uid = true;
    let mut store = Store::open(&root, Location::Persistent, settings.clone(), 14)
        .unwrap()
        .unwrap();
    for i in 0..65 {
        let uid = 2000 + i;
        write(&mut store, 20 + i as u64, 5, sender(uid), Target::User(uid));
    }
    assert!(!tree.join("user-2000.journal").exists());
    assert!(tree.join("user-2001.journal").exists());
    assert!(tree.join("user-2064.journal").exists());
    assert_eq!(fs::read_dir(&tree).unwrap().count(), 65);
    store.sync(clock(90).realtime).unwrap();
}

// The administrator grants an additional reader through the parent.
// The user journal must keep this grant when adding its own named entry.
fn inherited_acl(dir: &Path, settings: Settings) {
    use std::os::fd::AsRawFd;
    let base = dir.join("admin");
    fs::create_dir(&base).unwrap();
    let root = File::open(&base).unwrap();
    let mut store = Store::open(&root, Location::Persistent, settings.clone(), 1)
        .unwrap()
        .unwrap();
    let tree = base
        .join("var/log/journal")
        .join(settings.machine.to_string());
    let fd = File::open(&tree).unwrap();
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (1u16, 7u16, u32::MAX),
        (2, 4, 1003),
        (4, 5, u32::MAX),
        (16, 5, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perm.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    // SAFETY: fd, xattr name and complete ACL remain live across fsetxattr.
    let rc = unsafe {
        libc::fsetxattr(
            fd.as_raw_fd(),
            c"system.posix_acl_default".as_ptr(),
            acl.as_ptr().cast(),
            acl.len(),
            0,
        )
    };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    write(&mut store, 1, 2, sender(1000), Target::User(1000));
    write(&mut store, 2, 2, Origin::Manager, Target::System);
    store.rotate(3).unwrap();
}

fn migration(dir: &Path, reader: &str, id: &Identity, access: Access) {
    let base = dir.join("migration");
    fs::create_dir(&base).unwrap();
    let root = File::open(&base).unwrap();
    let settings = Settings {
        machine: id.machine,
        boot: id.boot,
        access,
        config: Config::default(),
    };
    let open = |location| {
        Store::open_for_flush(&root, location, settings.clone(), clock(0).realtime)
            .unwrap()
            .unwrap()
    };
    let mut runtime = open(Location::Runtime);
    write(&mut runtime, 1, 6, sender(1000), Target::System);
    runtime.rotate(clock(2).realtime).unwrap();
    let run_dir = base.join("run/log/journal").join(id.machine.to_string());
    let src = fs::read_dir(&run_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = fs::read(&src).unwrap();
    let query = |p: &Path| {
        run(
            reader,
            &[
                &format!("--file={}", p.display()),
                "--show-cursor",
                "-o",
                "cat",
            ],
        )
    };
    let cursor = query(&src);
    assert!(cursor.starts_with(b"store-1\n-- cursor: "));
    assert!(!base.join("var").exists());
    let mut persistent = open(Location::Persistent);
    let name = src.file_name().unwrap().to_str().unwrap();
    let target = base.join("var/log/journal").join(id.machine.to_string());
    let dest = target.join(name);
    // A different inode at the archive name must never be replaced.
    fs::write(&dest, b"collision").unwrap();
    let retained = runtime.migrate(&mut persistent, clock(3).realtime).unwrap();
    assert_eq!(retained, [name]);
    assert_eq!(fs::read(&dest).unwrap(), b"collision");
    assert_eq!(query(&src), cursor);
    fs::remove_file(&dest).unwrap();
    // An interrupted copy can be retried, as can a crash after publish.
    let tmp = target.join(format!(".copy-{name}.tmp"));
    fs::write(&tmp, b"incomplete").unwrap();
    // The initrd can use a separate sequence domain within this boot.
    let mut inherited = bytes.clone();
    inherited[72] ^= 1;
    let domain = unit::journal::Id::from_bytes(inherited[72..88].try_into().unwrap()).unwrap();
    let other = name.replace(&id.boot.to_string(), &domain.to_string());
    assert_ne!(other, name);
    fs::write(run_dir.join(&other), &inherited).unwrap();
    let unrelated = run_dir.join("unrelated.journal");
    fs::write(&unrelated, &bytes).unwrap();
    let retained = runtime.migrate(&mut persistent, clock(4).realtime).unwrap();
    assert_eq!(retained, ["unrelated.journal"]);
    assert_eq!(query(&unrelated), cursor);
    assert!(!run_dir.join(&other).exists());
    let moved = target.join(other);
    assert_eq!(fs::read(&moved).unwrap(), inherited);
    assert!(query(&moved).starts_with(format!("store-1\n-- cursor: s={domain};").as_bytes()));
    run(
        reader,
        &["--verify", &format!("--file={}", moved.display())],
    );
    assert!(!src.exists() && !tmp.exists());
    assert_eq!(fs::read(&dest).unwrap(), bytes);
    assert_eq!(query(&dest), cursor);
    let inode = dest.metadata().unwrap().ino();
    fs::write(&src, &bytes).unwrap();
    // Both names are visible if the writer died before removing the source.
    // A reader merging the two directories must return the cursor once.
    assert_eq!(
        run(
            reader,
            &[
                &format!("--file={}", src.display()),
                &format!("--file={}", dest.display()),
                "--show-cursor",
                "-o",
                "cat",
            ],
        ),
        cursor,
    );
    let retained = runtime.migrate(&mut persistent, clock(5).realtime).unwrap();
    assert_eq!(retained, ["unrelated.journal"]);
    assert!(!src.exists());
    assert_eq!(dest.metadata().unwrap().ino(), inode);
    run(reader, &["--verify", &format!("--file={}", dest.display())]);
}
