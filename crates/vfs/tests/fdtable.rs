#[path = "all/common/mod.rs"]
mod common;

use std::alloc;
use std::collections::BTreeMap;
use std::ptr::NonNull;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;

use abi::{OpenFlags, AT_FDCWD};
use common::*;
use vfs::{Errno, FdTable, Reserved, Whence, NR_OPEN};

/// A world with `/null`, whose driver counts releases, and `/f`.
fn world() -> World {
    let world = World::new();
    world
        .vfs
        .mknodat(&world.caller(), AT_FDCWD, b"/null", 0o020666, NULL_DEV)
        .unwrap();
    world.write_file("/f", b"0123456789");
    world
}

fn releases(world: &World) -> usize {
    world.special.releases.load(Ordering::Relaxed)
}

/// The descriptors that `table` has open, in order.
fn open_in(table: &FdTable) -> Vec<i32> {
    let mut next = 0;
    let open = std::iter::from_fn(|| {
        let fd = table.next_open(next)?;
        next = fd as usize + 1;
        Some(fd)
    });
    open.collect()
}

#[test]
fn descriptors_are_allocated_lowest_first() {
    let world = world();
    let fds: Vec<_> = (0..4)
        .map(|_| world.open("/f", RDONLY, 0).unwrap())
        .collect();
    assert_eq!(fds, [0, 1, 2, 3]);
    world.files.close(1).unwrap();
    world.files.close(2).unwrap();
    assert_eq!(world.open("/f", RDONLY, 0), Ok(1));
    assert_eq!(world.open("/f", RDONLY, 0), Ok(2));
    assert_eq!(world.open("/f", RDONLY, 0), Ok(4));
    assert_eq!(world.files.close(9), Err(Errno::EBADF));
    assert_eq!(world.files.close(-1), Err(Errno::EBADF));
    assert_eq!(world.files.get(9).err(), Some(Errno::EBADF));
}

#[test]
fn freed_descriptors_below_the_open_ones_come_back_first() {
    let world = world();
    for fd in 0..8 {
        assert_eq!(world.open("/f", RDONLY, 0), Ok(fd));
    }
    assert_eq!(world.files.dup_min(0, 20, false), Ok(20));
    assert_eq!(
        world.open("/f", RDONLY, 0),
        Ok(8),
        "dup_min left 8..20 free"
    );
    world.files.close_range(2, 4, false).unwrap();
    assert_eq!(world.open("/f", RDONLY, 0), Ok(2));
    world.files.close(0).unwrap();
    assert_eq!(world.open("/f", RDONLY, 0), Ok(0));
    assert_eq!(world.open("/f", RDONLY, 0), Ok(3));
    assert_eq!(world.files.dup2(0, 5), Ok(5));
    world.files.set_cloexec(1, true).unwrap();
    world.files.close_on_exec();
    assert_eq!(world.open("/f", RDONLY, 0), Ok(1));
    assert_eq!(world.open("/f", RDONLY, 0), Ok(4));
    assert_eq!(world.open("/f", RDONLY, 0), Ok(9));
}

#[test]
fn a_look_at_the_files_keeps_none_open() {
    let world = world();
    let table = &world.files;
    let null = world.open("/null", RDWR, 0).unwrap();
    for fd in [1, 63, 64, 300] {
        table.dup2(null, fd).unwrap();
    }
    for count in 1..=6 {
        let (mut seen, mut next) = (0, Some(0));
        while let Some(first) = next {
            let before = seen;
            next = table.look_at(first, count, |file| {
                assert!(file.path().is_some());
                seen += 1;
            });
            assert!((1..=count).contains(&(seen - before)));
        }
        assert_eq!(seen, 5);
    }
    assert_eq!(table.look_at(301, 1, |_| unreachable!()), None);
    let _reserved = table.reserve().unwrap();
    assert_eq!(table.look_at(2, 1, |_| unreachable!()), Some(63));
    table.close_range(0, u32::MAX, false).unwrap();
    assert_eq!(releases(&world), 1);
}

#[test]
fn dup_shares_the_open_file_description() {
    let world = world();
    let fd = world.open("/f", RDONLY, 0).unwrap();
    let copy = world.files.dup(fd).unwrap();
    assert_eq!(copy, fd + 1);
    let mut buf = [0; 4];
    world.file(fd).read(&mut buf).unwrap();
    assert_eq!(world.file(copy).seek(0, Whence::Cur), Ok(4));
    world.file(copy).set_status_flags(OpenFlags::O_NONBLOCK);
    assert!(world.file(fd).nonblocking());
    // The descriptor flag is per descriptor.
    world.files.set_cloexec(fd, true).unwrap();
    assert_eq!(world.files.cloexec(copy), Ok(false));
}

#[test]
fn dup2_semantics() {
    let world = world();
    let file = world.open("/f", RDONLY, 0).unwrap();
    let null = world.open("/null", RDWR, 0).unwrap();
    assert_eq!(world.files.dup2(file, file), Ok(file));
    assert_eq!(world.files.dup2(7, 7), Err(Errno::EBADF));
    assert_eq!(world.files.dup2(7, file), Err(Errno::EBADF));
    world.files.set_cloexec(null, true).unwrap();
    // Replacing a descriptor closes what it held.
    assert_eq!(world.files.dup2(file, null), Ok(null));
    assert_eq!(releases(&world), 1);
    assert_eq!(world.files.cloexec(null), Ok(false));
    assert_eq!(world.files.dup2(file, 100), Ok(100));
    assert_eq!(world.files.dup2(file, 1024), Err(Errno::EBADF));
    assert_eq!(world.files.dup2(file, -1), Err(Errno::EBADF));
    // A gap below a dup2 target stays free.
    assert_eq!(world.open("/f", RDONLY, 0), Ok(2));
}

#[test]
fn dup3_semantics() {
    let world = world();
    let fd = world.open("/f", RDONLY, 0).unwrap();
    assert_eq!(
        world.files.dup3(fd, fd, OpenFlags::empty()),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        world.files.dup3(fd, 5, OpenFlags::O_NONBLOCK),
        Err(Errno::EINVAL)
    );
    assert_eq!(world.files.dup3(fd, 5, OpenFlags::O_CLOEXEC), Ok(5));
    assert_eq!(world.files.cloexec(5), Ok(true));
    assert_eq!(
        world.files.dup3(9, 6, OpenFlags::empty()),
        Err(Errno::EBADF)
    );
}

#[test]
fn f_dupfd_takes_a_minimum() {
    let world = world();
    let fd = world.open("/f", RDONLY, 0).unwrap();
    assert_eq!(world.files.dup_min(fd, 10, false), Ok(10));
    assert_eq!(world.files.dup_min(fd, 10, true), Ok(11));
    assert_eq!(world.files.cloexec(11), Ok(true));
    assert_eq!(world.files.dup_min(fd, 0, false), Ok(1));
    assert_eq!(world.files.dup_min(fd, -1, false), Err(Errno::EINVAL));
    assert_eq!(world.files.dup_min(fd, 1024, false), Err(Errno::EINVAL));
}

#[test]
fn the_nofile_limit_caps_descriptors() {
    let world = world();
    world.files.set_limit(3);
    for fd in 0..3 {
        assert_eq!(world.open("/f", RDONLY, 0), Ok(fd));
    }
    assert_eq!(world.open("/f", RDONLY, 0), Err(Errno::EMFILE));
    assert_eq!(world.files.dup(0), Err(Errno::EMFILE));
    assert_eq!(world.files.dup_min(0, 2, false), Err(Errno::EMFILE));
    assert_eq!(world.files.limit(), 3);
}

#[test]
fn close_on_exec_closes_only_marked_descriptors() {
    let world = world();
    let kept = world.open("/null", RDONLY, 0).unwrap();
    let closed = world
        .open("/null", RDONLY | OpenFlags::O_CLOEXEC, 0)
        .unwrap();
    assert_eq!(world.files.cloexec(closed), Ok(true));
    world.files.close_on_exec();
    assert!(world.files.get(kept).is_ok());
    assert_eq!(world.files.get(closed).err(), Some(Errno::EBADF));
    assert_eq!(releases(&world), 1);
}

#[test]
fn a_forked_table_is_separate_but_shares_descriptions() {
    let world = world();
    let fd = world.open("/null", RDONLY, 0).unwrap();
    let file = world.open("/f", RDONLY, 0).unwrap();
    let child: FdTable = world.files.fork().unwrap();
    child.close(fd).unwrap();
    assert!(world.files.get(fd).is_ok());
    assert_eq!(releases(&world), 0);
    child.get(file).unwrap().read(&mut [0; 3]).unwrap();
    assert_eq!(world.file(file).seek(0, Whence::Cur), Ok(3));
    assert_eq!(child.insert(world.file(file), false), Ok(fd));
    world.files.close(fd).unwrap();
    assert_eq!(releases(&world), 1);
}

/// Random calls, each checked against what a plain map of the open
/// descriptors says it has to do.
#[test]
fn many_calls_leave_the_descriptors_a_plain_map_has() {
    const LIMIT: i32 = 5000;
    let world = world();
    let file = world.open("/f", RDONLY, 0).unwrap();
    let file = world.file(file);
    let table = FdTable::new(LIMIT as u32);
    let mut open = BTreeMap::new();
    let mut kept = BTreeMap::new();
    let mut state = 7_u64;
    let mut below = |end: i32| {
        state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(99);
        ((state >> 33) % end as u64) as i32
    };
    type Open = BTreeMap<i32, bool>;
    type Kept<'a> = BTreeMap<i32, Reserved<'a>>;
    let free_from = |open: &Open, kept: &Kept, min: i32| {
        (min..LIMIT)
            .find(|fd| !open.contains_key(fd) && !kept.contains_key(fd))
            .ok_or(Errno::EMFILE)
    };
    for step in 0..40_000 {
        // Mostly low ones, as programs have them.
        let reach = [20, 20, 70, 70, 300, LIMIT][below(6) as usize];
        let (fd, other, cloexec) = (below(reach), below(reach), below(2) == 0);
        let known = open.get(&fd).copied();
        match below(14) {
            0..=2 => {
                let got = table.insert(file.clone(), cloexec);
                assert_eq!(got, free_from(&open, &kept, 0), "insert in step {step}");
                open.insert(got.unwrap(), cloexec);
            }
            3..=5 => {
                let closed = open.remove(&fd).map(|_| ()).ok_or(Errno::EBADF);
                assert_eq!(table.close(fd), closed, "close in step {step}");
            }
            6 => {
                let got = table.dup_min(fd, other, cloexec);
                let wanted = known.ok_or(Errno::EBADF);
                let wanted = wanted.and_then(|_| free_from(&open, &kept, other));
                assert_eq!(got, wanted, "dup_min in step {step}");
                open.extend(got.map(|new| (new, cloexec)));
            }
            7 if fd != other => {
                let wanted = known.ok_or(Errno::EBADF).and_then(|_| match &kept {
                    kept if kept.contains_key(&other) => Err(Errno::EBUSY),
                    _ => Ok(other),
                });
                assert_eq!(table.dup2(fd, other), wanted, "dup2 in step {step}");
                open.extend(wanted.map(|new| (new, false)));
            }
            8 => {
                let marked = known.map(|_| ()).ok_or(Errno::EBADF);
                assert_eq!(table.set_cloexec(fd, cloexec), marked);
                open.extend(marked.map(|()| (fd, cloexec)));
            }
            9 if below(10) == 0 => {
                let (first, last) = (fd.min(other), fd.max(other));
                table
                    .close_range(first as u32, last as u32, cloexec)
                    .unwrap();
                match cloexec {
                    true => open.range_mut(first..=last).for_each(|one| *one.1 = true),
                    false => open.retain(|fd, _| !(first..=last).contains(fd)),
                }
            }
            10 if below(50) == 0 => {
                table.close_on_exec();
                open.retain(|_, cloexec| !*cloexec);
            }
            11 if kept.len() < 8 => {
                let one = table.reserve().unwrap();
                let number = one.number();
                assert_eq!(Ok(number), free_from(&open, &kept, 0), "step {step}");
                kept.insert(number, one);
            }
            12 => {
                let first = kept.range(fd..).next().map(|(&fd, _)| fd);
                let one = first.and_then(|fd| kept.remove(&fd));
                if let Some(one) = one.filter(|_| other % 3 != 0) {
                    open.insert(one.fill(file.clone(), cloexec), cloexec);
                }
            }
            _ => {
                assert_eq!(table.cloexec(fd), known.ok_or(Errno::EBADF));
                assert_eq!(table.get(fd).is_ok(), known.is_some());
            }
        }
        if step % 500 == 0 {
            let copy = table.fork().unwrap();
            for table in [&table, &copy] {
                let files = open_in(table);
                assert_eq!(files, open.keys().copied().collect::<Vec<_>>());
                assert!(files.iter().all(|fd| table.cloexec(*fd) == Ok(open[fd])));
            }
            // The copy has none of them reserved.
            let next = copy.insert(file.clone(), false);
            assert_eq!(next, free_from(&open, &BTreeMap::new(), 0));
        }
    }
    drop(kept);
    let shared = Arc::strong_count(&file);
    drop(table);
    assert_eq!(Arc::strong_count(&file), shared - open.len());
}

#[test]
fn a_reserved_descriptor_is_neither_free_nor_open() {
    let world = world();
    let table = FdTable::new(3);
    let file = world.file(world.open("/f", RDONLY, 0).unwrap());
    assert_eq!(table.insert(file.clone(), false), Ok(0));
    let reserved = table.reserve().unwrap();
    assert_eq!(reserved.number(), 1);
    assert_eq!(table.get(1).err(), Some(Errno::EBADF));
    assert_eq!(table.close(1), Err(Errno::EBADF));
    assert_eq!(table.set_cloexec(1, true), Err(Errno::EBADF));
    assert_eq!(table.dup2(0, 1), Err(Errno::EBUSY));
    assert_eq!(table.dup2(1, 0), Err(Errno::EBADF));
    table.close_range(1, 1, false).unwrap();
    assert_eq!(table.insert(file.clone(), false), Ok(2));
    assert_eq!(table.reserve().err(), Some(Errno::EMFILE));
    assert_eq!(open_in(&table).len(), 2);
    assert_eq!(reserved.fill(file.clone(), true), 1);
    assert_eq!(table.cloexec(1), Ok(true));

    table.close(1).unwrap();
    drop(table.reserve().unwrap());
    assert_eq!(table.insert(file, false), Ok(1));
    assert_eq!(table.cloexec(1), Ok(false));
}

#[test]
fn a_descriptor_is_found_wherever_it_is() {
    let world = world();
    let table = FdTable::new(u32::MAX);
    let file = world.open("/f", RDONLY, 0).unwrap();
    let file = world.file(file);
    let reach = NR_OPEN.load(Ordering::Relaxed) as i32;
    let around = |fd: i32| [fd - 1, fd, fd + 1];
    let fds = (4..20).flat_map(|bit| around(1 << bit));
    let fds: Vec<i32> = fds.chain([0, reach - 1]).collect();
    for &fd in &fds {
        assert_eq!(table.get(fd).err(), Some(Errno::EBADF), "{fd}");
        assert_eq!(table.insert_at(fd, file.clone(), false), Ok(fd));
        assert!(Arc::ptr_eq(&table.get(fd).unwrap(), &file), "{fd}");
    }
    let past = table.insert_at(reach, file.clone(), false);
    assert_eq!(past, Err(Errno::EMFILE));
    for fd in [reach, i32::MAX, i32::MIN, -1] {
        assert_eq!(table.get(fd).err(), Some(Errno::EBADF), "{fd}");
    }
    assert_eq!(open_in(&table).len(), fds.len());
}

/// Others who open, close and replace descriptors never have a thread see
/// its own gone or another file in its place.
#[test]
fn threads_find_their_descriptors_while_others_come_and_go() {
    const THREADS: usize = 4;
    let world = world();
    let table = FdTable::new(1024);
    let file = world.file(world.open("/f", RDONLY, 0).unwrap());
    let own: Vec<_> = (0..THREADS)
        .map(|_| world.file(world.open("/f", RDONLY, 0).unwrap()))
        .collect();
    let replaced = table.insert(file.clone(), false).unwrap();
    thread::scope(|scope| {
        for mine in &own {
            scope.spawn(|| {
                let fd = table.insert(mine.clone(), false).unwrap();
                for _ in 0..20_000 {
                    let other = table.insert(file.clone(), false).unwrap();
                    assert!(Arc::ptr_eq(&table.get(other).unwrap(), &file));
                    assert!(Arc::ptr_eq(&table.get(fd).unwrap(), mine));
                    assert!(table.get(replaced).is_ok());
                    table.dup2(fd, replaced).unwrap();
                    table.close(other).unwrap();
                }
            });
        }
    });
    assert_eq!(open_in(&table).len(), 1 + THREADS);
}

/// Slot 1 is the only free number. A lookup may miss it, see a new open,
/// or see a duplicate of slot 0. A reference acquired before a close must
/// keep that description alive even when the number is used again.
#[test]
fn open_close_dup_and_lookup_race_for_the_same_slot() {
    const ROUNDS: usize = 10_000;
    let world = world();
    world.write_file("/other", b"other");
    let table = &world.files;
    table.set_limit(2);
    assert_eq!(world.open("/f", RDONLY, 0), Ok(0));
    let source = world.file(0);
    let other = world.stat("/other").unwrap().ino;
    let start = std::sync::Barrier::new(4);
    let first = table.reserve().unwrap();
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut initial = Some(first);
            start.wait();
            for round in 0..ROUNDS {
                let reserved = match initial.take().map_or_else(|| table.reserve(), Ok) {
                    Ok(slot) => slot,
                    Err(Errno::EMFILE) => {
                        assert!(matches!(table.close(1), Ok(()) | Err(Errno::EBADF)));
                        continue;
                    }
                    Err(err) => panic!("reserve failed: {err:?}"),
                };
                assert_eq!(reserved.number(), 1);
                let file = world
                    .vfs
                    .open(&world.caller(), AT_FDCWD, b"/other", RDONLY, 0)
                    .unwrap();
                assert_eq!(table.get(1).err(), Some(Errno::EBADF));
                assert_eq!(table.dup2(0, 1), Err(Errno::EBUSY));
                if round % 5 != 0 {
                    assert_eq!(reserved.fill(file, true), 1);
                }
            }
        });
        scope.spawn(|| {
            start.wait();
            for round in 0..ROUNDS {
                let result = if round % 2 == 0 {
                    table.dup2(0, 1)
                } else {
                    table.dup3(0, 1, OpenFlags::O_CLOEXEC)
                };
                assert!(matches!(result, Ok(1) | Err(Errno::EBUSY)));
            }
        });
        scope.spawn(|| {
            start.wait();
            for round in 0..ROUNDS {
                if round % 2 == 0 {
                    table.close_range(1, 1, false).unwrap();
                } else {
                    assert!(matches!(table.close(1), Ok(()) | Err(Errno::EBADF)));
                }
            }
        });
        scope.spawn(|| {
            start.wait();
            for _ in 0..ROUNDS {
                let held = match table.get(1) {
                    Ok(file) => file,
                    Err(Errno::EBADF) => continue,
                    Err(err) => panic!("lookup failed: {err:?}"),
                };
                let expected = if Arc::ptr_eq(&held, &source) {
                    (source.stat().ino, 10)
                } else {
                    (other, 5)
                };
                thread::yield_now();
                let stat = held.stat();
                assert_eq!((stat.ino, stat.size), expected);
            }
        });
    });
    table.close_range(1, u32::MAX, false).unwrap();
    assert_eq!(table.dup(0), Ok(1));
    assert!(Arc::ptr_eq(&table.get(1).unwrap(), &source));
}

#[test]
fn ranges_and_forks_keep_holes_and_reservations_across_bitmap_words() {
    let world = world();
    let table = &world.files;
    let source = world.open("/f", RDONLY, 0).unwrap();
    for fd in [62, 63, 64, 65, 127, 128, 129, 511, 512, 513] {
        table.dup2(source, fd).unwrap();
    }
    let pending = table.reserve().unwrap();
    assert_eq!(pending.number(), 1);
    table.close_range(63, 128, true).unwrap();
    for fd in [62, 63, 64, 65, 127, 128, 129, 511, 512, 513] {
        assert_eq!(table.cloexec(fd), Ok((63..=128).contains(&fd)));
    }
    let child = table.fork().unwrap();
    child.close_on_exec();
    assert_eq!(child.dup_min(source, 63, false), Ok(63));
    assert_eq!(child.dup(source), Ok(1));
    table.close_range(1, 128, false).unwrap();
    assert_eq!(table.dup(source), Ok(2));
    assert_eq!(table.dup2(source, 1), Err(Errno::EBUSY));
    assert_eq!(pending.fill(world.file(source), false), 1);
    for fd in [62, 63, 64, 65, 127, 128] {
        assert_eq!(table.get(fd).err(), Some(Errno::EBADF));
    }
    for fd in [129, 511, 512, 513] {
        assert!(table.get(fd).is_ok());
    }
    table.close_range(129, u32::MAX, false).unwrap();
    assert_eq!(open_in(table).len(), 3);
}

#[test]
fn closing_many_descriptors_releases_each_file_once() {
    let world = world();
    for fd in 0..80 {
        assert_eq!(world.open("/null", RDONLY, 0), Ok(fd));
    }
    world.files.close_range(7, 74, false).unwrap();
    assert_eq!(releases(&world), 68);
    assert_eq!(open_in(&world.files).len(), 12);
    world.files.close_range(0, u32::MAX, false).unwrap();
    assert_eq!(releases(&world), 80);
}

#[test]
fn fork_while_new_descriptor_runs_are_made() {
    let world = world();
    let table = FdTable::new(1 << 17);
    let file = world.file(world.open("/f", RDONLY, 0).unwrap());
    assert_eq!(table.insert(file.clone(), false), Ok(0));
    let start = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        scope.spawn(|| {
            for bit in 4..17 {
                start.wait();
                assert_eq!(table.dup_min(0, 1 << bit, true), Ok(1 << bit));
            }
        });
        for bit in 4..17 {
            start.wait();
            let copy = table.fork().unwrap();
            let fd = 1 << bit;
            match copy.get(fd) {
                Ok(found) => {
                    assert!(Arc::ptr_eq(&found, &file));
                    assert_eq!(copy.cloexec(fd), Ok(true));
                }
                Err(Errno::EBADF) => assert_eq!(copy.dup_min(0, fd, false), Ok(fd)),
                Err(err) => panic!("lookup failed: {err:?}"),
            }
        }
    });
}

/// Reads the next byte of the file open as descriptor 0 of `table`.
fn read_byte(table: &Arc<FdTable>) -> usize {
    table.for_call(0).unwrap().read(&mut [0]).unwrap()
}

/// How many bytes two threads read one by one, each through its own `table`,
/// until there are no more.
fn read_together(tables: [&Arc<FdTable>; 2]) -> usize {
    let start = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        let readers = tables.map(|table| {
            scope.spawn(|| {
                start.wait();
                let bytes = std::iter::repeat_with(|| read_byte(table));
                bytes.take_while(|&read| read == 1).count()
            })
        });
        readers.into_iter().map(|it| it.join().unwrap()).sum()
    })
}

#[test]
fn calls_that_share_an_offset_take_turns() {
    const SIZE: usize = 60_000;
    let world = world();
    world.write_file("/long", &[7; SIZE]);
    let table = Arc::new(FdTable::new(vfs::DEFAULT_NOFILE));
    let fd = world.open("/long", RDONLY, 0).unwrap();
    table.insert(world.file(fd), false).unwrap();
    world.files.close(fd).unwrap();
    // Two threads that share the table.
    let theirs = table.clone();
    assert_eq!(read_together([&table, &theirs]), SIZE);
    drop(theirs);
    // A copy of the table, as after `fork`.
    table.for_call(0).unwrap().seek(0, Whence::Set).unwrap();
    let copy = Arc::new(table.fork().unwrap());
    assert_eq!(read_together([&table, &copy]), SIZE);
    drop(copy);
    // Nobody but one thread: the offset goes on from call to call.
    let moved = table.for_call(0).unwrap().seek(-2, Whence::Cur);
    assert_eq!(moved, Ok(SIZE as u64 - 2));
    assert_eq!([(); 3].map(|()| read_byte(&table)), [1, 1, 0]);
}

#[test]
fn without_memory_for_more_places_nothing_changes() {
    thread_local! {
        static ROOM: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    }
    // SAFETY: the memory is the global allocator's.
    unsafe {
        asked::set_source(|layout| {
            let start = ROOM.get().then(|| alloc::alloc(layout));
            start.and_then(NonNull::new)
        })
    }
    let world = world();
    let table = FdTable::new(1 << 20);
    let file = world.file(world.open("/f", RDONLY, 0).unwrap());
    assert_eq!(table.insert(file.clone(), false), Ok(0));
    let many = 1 << 19;
    assert_eq!(table.dup2(0, many), Ok(many));
    let held = Arc::strong_count(&file);

    ROOM.set(false);
    assert_eq!(table.dup2(0, 100_000), Err(Errno::ENOMEM));
    assert_eq!(table.dup_min(0, 100_000, false), Err(Errno::ENOMEM));
    assert_eq!(table.fork().err(), Some(Errno::ENOMEM));
    // Descriptors that have their places need no memory.
    assert_eq!(table.dup2(0, many + 1), Ok(many + 1));
    table.close(many + 1).unwrap();
    ROOM.set(true);

    assert_eq!(open_in(&table), [0, many]);
    assert_eq!(Arc::strong_count(&file), held);
    assert_eq!(table.dup_min(0, 100_000, false), Ok(100_000));
    assert_eq!(open_in(&table.fork().unwrap()), [0, 100_000, many]);
    table.close_range(1, u32::MAX, false).unwrap();
    assert_eq!(open_in(&table), [0]);
}
