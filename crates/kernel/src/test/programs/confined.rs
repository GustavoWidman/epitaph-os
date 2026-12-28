//! The Landlock domains that the next kernel gets.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::iter;

use abi::{AtFlags, Errno, OpenFlags, AT_FDCWD};
use cred::Cred;
use handover::Record;
use landlock::{Domain, Fs, Handled, Net, Object, Ruleset, Scope};
use vfs::{Caller, FdTable, FsContext, OpenFile, Vfs};

use super::{
    check_found, copy_of, page,
    process::{arrive_all, first, leaves, left, Damage, Order},
    room, Next, Program,
};
use crate::{
    kexec::programs::Programs,
    log,
    test::{
        check,
        process::{as_root, Lone},
        TestResult,
    },
};

const READ: Fs = Fs::LANDLOCK_ACCESS_FS_READ_FILE;
const WRITE: Fs = Fs::LANDLOCK_ACCESS_FS_WRITE_FILE;
const PORT: u16 = 443;
/// The file that somebody within both rulesets opened.
const IN_BOTH: i32 = 0;
/// That of somebody within the outer one twice.
const TWICE: i32 = 1;

fn open(vfs: &Vfs, domain: &Domain, name: &[u8], flags: OpenFlags) -> Result<Arc<OpenFile>, Errno> {
    let mut cred = Cred::root();
    cred.domain = Some(domain.clone());
    let (fs, files, cred) = (FsContext::new(vfs.root()), FdTable::new(0), Arc::new(cred));
    let caller = Caller {
        fs: &fs,
        files: &files,
        cred: &cred,
    };
    vfs.open(&caller, AT_FDCWD, name, flags, 0)
}

/// Two files whose openers may read what is in a directory and one file that
/// has lost its name, and write to another. One of them may send no signals.
fn open_all(vfs: &Vfs, files: &FdTable) -> Result<(), Errno> {
    const NAMES: [(&[u8], Fs); 3] = [(b"/dir", READ), (b"/gone", READ), (b"/written", WRITE)];
    let handled = |fs, net, scoped| Handled { fs, net, scoped };
    let limits = handled(READ | WRITE, Net::LANDLOCK_ACCESS_NET_BIND_TCP, Scope(0));
    let mut outer = Ruleset::new(limits, |_| ())?;
    let signals = handled(Fs(0), Net(0), Scope::LANDLOCK_SCOPE_SIGNAL);
    let inner = Ruleset::new(signals, |_| ())?;
    as_root(vfs, |caller| {
        vfs.mkdirat(caller, AT_FDCWD, b"/dir", 0o700)?;
        let flags = OpenFlags::O_RDWR | OpenFlags::O_CREAT;
        for name in [&b"/dir/read"[..], b"/gone", b"/written"] {
            vfs.open(caller, AT_FDCWD, name, flags, 0o600)?;
        }
        for (name, rights) in NAMES {
            let path = vfs.lookup(caller, AT_FDCWD, name, AtFlags::empty())?;
            let (object, pin) = path.object();
            outer.allow_beneath(object, path.is_dir(), pin, rights)?;
        }
        outer.allow_port(PORT.into(), Net::LANDLOCK_ACCESS_NET_BIND_TCP)?;
        vfs.unlinkat(caller, AT_FDCWD, b"/gone", AtFlags::empty())
    })?;
    let one = Domain::enter(None, &outer)?;
    let both = Domain::enter(Some(&one), &inner)?;
    let twice = Domain::enter(Some(&one), &outer)?;
    files.insert(open(vfs, &both, b"/dir/read", OpenFlags::O_RDONLY)?, true)?;
    files.insert(open(vfs, &twice, b"/written", OpenFlags::O_WRONLY)?, true)?;
    Ok(())
}

/// Has the domains in `record` in the order in which credentials and then
/// sockets name them. Those are in their own already.
pub fn put_in_order(record: &mut Record) {
    let (mut layers, mut rulesets) = <(Order, Order)>::default();
    let outer: BTreeMap<_, _> = record
        .layers
        .iter()
        .map(|own| (own.number, own.outer))
        .collect();
    let of_credentials = record.credentials.iter_mut().map(|own| &mut own.domain);
    let of_sockets = record.unix_sockets.iter_mut().map(|own| &mut own.domain);
    for domain in of_credentials.chain(of_sockets) {
        let mut all: Vec<u32> =
            iter::successors(Some(*domain), |last| outer.get(last).copied()).collect();
        all.iter_mut().rev().for_each(|number| layers.put(number));
        layers.put(domain);
    }
    for layer in &mut record.layers {
        layers.put(&mut layer.number);
        layers.put(&mut layer.outer);
    }
    record.layers.sort_unstable_by_key(|layer| layer.number);
    let of_layers = record.layers.iter_mut().map(|layer| &mut layer.ruleset);
    of_layers.for_each(|number| rulesets.put(number));
    let own = record.rulesets.iter_mut().map(|own| &mut own.number);
    own.for_each(|number| rulesets.put(number));
    record.rulesets.sort_unstable_by_key(|own| own.number);
    let rules = record.landlock_rules.iter_mut().map(|own| &mut own.ruleset);
    rules.for_each(|number| rulesets.put(number));
    record.landlock_rules.sort_by_key(|own| own.ruleset);
}

pub fn domains_come_back() -> TestResult {
    let program = Program::new()?;
    let files = FdTable::new(vfs::DEFAULT_NOFILE);
    open_all(&program.vfs, &files).map_err(|_| "there are no domains")?;
    let lone = first(&program, files)?;
    let left = || {
        let holding = left(&lone, &program.vfs);
        holding.map_err(|_| "the process cannot be kept")
    };
    let holding = left().and_then(|holding| {
        // That checks whether the parts of the record fit together, too.
        let programs = Programs::leave(holding, &mut page()?, &room(u64::MAX));
        drop(programs.map_err(|_| "leaving the process failed")?);
        left()
    });
    lone.end();
    let holding = holding?;
    let record = holding.record();
    let outer: Vec<_> = record.layers.iter().map(|layer| layer.outer).collect();
    check(outer == [0, 1, 1], "other layers")?;
    check(record.rulesets.len() == 2, "rules are there twice")?;
    let rules = record.landlock_rules.iter().map(|rules| rules.files.len());
    check(rules.sum::<usize>() == 3, "other rules")?;
    come_back(record)?;
    takes_no_other(record)
}

fn come_back(record: &Record) -> TestResult {
    let (arrived, next) = arrive_all(record).map_err(|_| "it cannot be made")?;
    let Next { mut files, vfs } = next;
    let entered = arrived.enter(record, &mut files).map_err(|error| {
        log!(Error, "ktest: {error}");
        "it has no place"
    })?;
    drop(files);
    let task = { entered }.threads.pop().ok_or("no thread")?;
    let lone = Lone::of(task);
    let files = lone.thread().live_files().expect("it has not ended");
    let result = leaves(&lone, record, &vfs).and_then(|()| limits(&vfs, &files));
    drop(files);
    lone.end();
    result
}

fn limits(vfs: &Vfs, files: &FdTable) -> TestResult {
    let domain = |number| {
        let file = files.get(number).map_err(|_| "a file is not there")?;
        let domain = file.opener().and_then(|opener| opener.domain.clone());
        Ok::<_, &'static str>((file, domain.ok_or("nothing limits who opened a file")?))
    };
    let (read, both) = domain(IN_BOTH)?;
    let (written, twice) = domain(TWICE)?;
    let truncate = Fs::LANDLOCK_ACCESS_FS_TRUNCATE;
    check(
        read.has_rights(READ | truncate) && written.has_rights(WRITE),
        "other rights on a file",
    )?;
    for domain in [&both, &twice] {
        let opens = |name, flags| open(vfs, domain, name, flags).map(drop);
        let (reads, writes) = (OpenFlags::O_RDONLY, OpenFlags::O_WRONLY);
        check(opens(b"/dir/read", reads) == Ok(()), "it cannot read")?;
        check(opens(b"/written", writes) == Ok(()), "it cannot write")?;
        let too_much = [opens(b"/dir/read", writes), opens(b"/written", reads)];
        check(too_much == [Err(Errno::EACCES); 2], "it may do too much")?;
        let binds = |port| domain.allows_port(Net::LANDLOCK_ACCESS_NET_BIND_TCP, port);
        check(binds(PORT) && !binds(PORT + 1), "it has other ports")?;
        // Nothing has that name.
        let none = domain.allowed(READ, [Object(0, 0)]);
        check(none == Fs(0), "a rule on nothing")?;
    }
    let signals = Scope::LANDLOCK_SCOPE_SIGNAL;
    check(
        both.keeps_from(Some(&twice), signals) && !twice.keeps_from(Some(&both), signals),
        "it reaches others",
    )?;
    // They have the outermost layer in common.
    check(
        core::ptr::eq(&*both.layers()[0], &*twice.layers()[0]),
        "a layer is there twice",
    )
}

/// Each of these is refused.
fn takes_no_other(record: &Record) -> TestResult {
    let wrong: [Damage; 4] = [
        ("a rule on no file", |record| {
            record.landlock_rules[0].files[0].file = 1 << 20
        }),
        ("a right that there is not", |record| {
            record.landlock_rules[0].files[0].rights = 1 << 63
        }),
        ("rules of no ruleset", |record| {
            record.landlock_rules[0].ruleset = 9
        }),
        ("somebody in no domain", |record| {
            let mut all = record.credentials.iter_mut();
            let confined = all.find(|own| own.domain != 0);
            confined.expect("who opened a file").domain = 9;
        }),
    ];
    check_found(record, &wrong)?;
    wrong.iter().try_for_each(|(what, change)| {
        let mut record = copy_of(record);
        change(&mut record);
        let is_refused = arrive_all(&record).is_err();
        if !is_refused {
            log!(Error, "ktest: takes {what}");
        }
        check(is_refused, "it takes limits that it cannot")
    })
}
