use std::collections::BTreeMap;

use alloc::sync::Arc;

use super::{
    devices::{Filter, Hook, Program, Sharing},
    *,
};

const ALL: Controllers = Controllers::CPU
    .with(Controllers::MEMORY)
    .with(Controllers::PIDS);
const ONE: Members = Members {
    processes: 1,
    threads: 1,
    resting: 0,
};

/// A tree whose handles are the numbers.
fn tree() -> Tree<Id> {
    Tree::new(ROOT, ALL)
}

fn make(tree: &mut Tree<Id>, parent: Id, name: &str) -> Id {
    tree.create(parent, name.as_bytes(), |id| id).unwrap()
}

fn read(tree: &Tree<Id>, id: Id, file: File) -> String {
    tree.read(id, file).unwrap().unwrap()
}

fn write(tree: &mut Tree<Id>, id: Id, file: File, text: &str) -> Result<Effect> {
    tree.write(id, file, text.as_bytes())
}

fn give(tree: &mut Tree<Id>, id: Id, text: &str) -> Result<Effect> {
    write(tree, id, File::SubtreeControl, text)
}

fn events(tree: &Tree<Id>, id: Id) -> (u32, u32) {
    let text = read(tree, id, File::Events);
    let numbers: Vec<u32> = text
        .split_whitespace()
        .filter_map(|word| word.parse().ok())
        .collect();
    (numbers[0], numbers[1])
}

#[test]
fn files_are_found_by_their_names() {
    for (index, file) in File::all().enumerate() {
        assert_eq!(file as usize, index);
        assert_eq!(File::named(file.name().as_bytes()), Some(file));
    }
}

#[test]
fn paths_name_every_group_from_the_root() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    assert_eq!(tree.path(ROOT, ROOT), Some(b"/".to_vec()));
    assert_eq!(tree.path(b, ROOT), Some(b"/a/b".to_vec()));
    assert_eq!(tree.create(a, b"b", |id| id), Err(Errno::EEXIST));
    assert_eq!(tree.create(a, b"x\ny", |id| id), Err(Errno::EINVAL));
    assert!(tree.is_within(b, a) && !tree.is_within(a, b));
    let c = make(&mut tree, a, "c");
    assert_eq!(tree.common(b, c), a);
    assert_eq!(tree.common(b, a), a);
    assert_eq!(tree.common(ROOT, c), ROOT);
}

#[test]
fn paths_from_a_group_lead_up_and_down() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    let c = make(&mut tree, ROOT, "c");
    assert_eq!(tree.path(a, a), Some(b"/".to_vec()));
    assert_eq!(tree.path(b, a), Some(b"/b".to_vec()));
    assert_eq!(tree.path(ROOT, b), Some(b"/../..".to_vec()));
    assert_eq!(tree.path(c, b), Some(b"/../../c".to_vec()));
    tree.hold(b);
    tree.remove(a, b"b").unwrap();
    assert_eq!(tree.path(b, a), Some(b"/b (deleted)".to_vec()));
    assert_eq!(tree.path(a, b), Some(b"/..".to_vec()));
    assert_eq!(tree.count(), 4);
    tree.let_go(b);
    assert_eq!(tree.count(), 3);
    assert_eq!(tree.path(b, ROOT), None);
    assert!(!tree.is_within(b, a));
}

#[test]
fn the_root_lacks_what_acts_on_a_part_of_the_system() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    for file in [File::Events, File::Freeze, File::Kill, File::Type] {
        assert!(!tree.has(ROOT, file) && tree.has(a, file));
    }
    assert!(!tree.has(a, File::PidsMax));
    give(&mut tree, ROOT, "+pids\n").unwrap();
    assert!(tree.has(a, File::PidsMax) && !tree.has(ROOT, File::PidsMax));
    assert_eq!(tree.read(a, File::Kill), Err(Errno::EINVAL));
}

#[test]
fn controllers_go_down_one_group_at_a_time() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    assert_eq!(read(&tree, ROOT, File::Controllers), "cpu memory pids\n");
    assert_eq!(read(&tree, a, File::Controllers), "");
    assert_eq!(give(&mut tree, a, "+pids"), Err(Errno::ENOENT));
    assert_eq!(give(&mut tree, ROOT, "+foo"), Err(Errno::EINVAL));
    assert_eq!(give(&mut tree, ROOT, "pids"), Err(Errno::EINVAL));
    assert_eq!(
        give(&mut tree, ROOT, ""),
        Ok(Effect::Control(Controllers::NONE, Controllers::NONE))
    );
    let new = Controllers::PIDS.with(Controllers::CPU);
    assert_eq!(
        give(&mut tree, ROOT, "+pids  +cpu\n"),
        Ok(Effect::Control(new, Controllers::NONE))
    );
    assert_eq!(read(&tree, ROOT, File::SubtreeControl), "cpu pids\n");
    give(&mut tree, a, "+pids").unwrap();
    assert_eq!(read(&tree, b, File::Controllers), "pids\n");
    assert_eq!(give(&mut tree, ROOT, "-pids"), Err(Errno::EBUSY));
    // The last word about a controller counts.
    give(&mut tree, a, "+pids -pids").unwrap();
    assert_eq!(read(&tree, a, File::SubtreeControl), "");
    give(&mut tree, ROOT, "-pids").unwrap();
    assert!(!tree.has(a, File::PidsMax));
}

#[test]
fn a_group_that_gives_whole_process_controllers_hosts_none() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    give(&mut tree, ROOT, "+pids +memory").unwrap();
    assert_eq!(tree.check_host(a), Ok(()));
    tree.join(a, ONE);
    assert_eq!(give(&mut tree, a, "+memory"), Err(Errno::EBUSY));
    tree.leave(a, ONE);
    give(&mut tree, a, "+memory").unwrap();
    assert_eq!(tree.check_host(a), Err(Errno::EBUSY));
    assert_eq!(tree.check_host(b), Ok(()));
    assert_eq!(tree.check_host(ROOT), Ok(()));
}

#[test]
fn a_group_that_shares_its_threads_spoils_its_children() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    let c = make(&mut tree, b, "c");
    give(&mut tree, ROOT, "+pids +memory").unwrap();
    give(&mut tree, a, "+pids").unwrap();
    assert_eq!(tree.check_host(a), Ok(()));
    tree.join(a, ONE);
    let kind = |tree: &Tree<Id>, id| read(tree, id, File::Type);
    assert_eq!(kind(&tree, a), "domain threaded\n");
    assert_eq!(kind(&tree, b), "domain invalid\n");
    assert_eq!(kind(&tree, c), "domain invalid\n");
    assert_eq!(tree.check_host(c), Err(Errno::EOPNOTSUPP));
    assert_eq!(give(&mut tree, b, "+pids"), Err(Errno::EOPNOTSUPP));
    assert_eq!(give(&mut tree, a, "+memory"), Err(Errno::EOPNOTSUPP));
    tree.leave(a, ONE);
    assert_eq!(kind(&tree, a), "domain\n");
    // Once a child has a process, its parent competes with it.
    tree.join(c, ONE);
    assert_eq!(tree.check_host(a), Err(Errno::EBUSY));
    assert_eq!(
        write(&mut tree, a, File::Type, "threaded"),
        Err(Errno::EOPNOTSUPP)
    );
    assert_eq!(
        write(&mut tree, a, File::Type, "domain"),
        Err(Errno::EINVAL)
    );
}

#[test]
fn populated_reaches_every_group_above_once() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    let c = make(&mut tree, a, "c");
    tree.take_changed();
    tree.join(b, ONE);
    assert_eq!(tree.take_changed(), [(b, File::Events), (a, File::Events)]);
    tree.join(c, ONE);
    assert_eq!(tree.take_changed(), [(c, File::Events)]);
    tree.leave(b, ONE);
    assert_eq!(tree.take_changed(), [(b, File::Events)]);
    assert_eq!(events(&tree, a), (1, 0));
    tree.leave(c, ONE);
    assert_eq!(tree.take_changed(), [(c, File::Events), (a, File::Events)]);
    assert_eq!(events(&tree, a), (0, 0));
}

#[test]
fn a_group_is_frozen_once_every_thread_below_rests() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    let two = Members { threads: 2, ..ONE };
    tree.join(b, two);
    tree.take_changed();
    assert_eq!(write(&mut tree, a, File::Freeze, "1\n"), Ok(Effect::Freeze));
    assert!(tree.freezing(b));
    assert_eq!(read(&tree, b, File::Freeze), "0\n");
    tree.rest(b, true);
    assert!(tree.take_changed().is_empty());
    assert!(!tree.is_settled(b));
    tree.rest(b, true);
    assert!(tree.is_settled(b));
    assert_eq!(tree.take_changed(), [(b, File::Events), (a, File::Events)]);
    // One that a signal kills goes while it rests.
    let resting = Members {
        processes: 0,
        threads: 1,
        resting: 1,
    };
    tree.leave(b, resting);
    assert!(tree.take_changed().is_empty());
    // A group made in a frozen one is frozen, and a process that comes in
    // is not until it rests.
    let c = make(&mut tree, b, "c");
    assert_eq!(events(&tree, c), (0, 1));
    tree.join(c, ONE);
    assert_eq!((events(&tree, c), events(&tree, a)), ((1, 0), (1, 0)));
    tree.rest(c, true);
    assert_eq!(events(&tree, a), (1, 1));
    tree.take_changed();
    write(&mut tree, b, File::Freeze, "1").unwrap();
    write(&mut tree, a, File::Freeze, "0").unwrap();
    assert!(tree.freezing(c) && !tree.freezing(a));
    assert_eq!(tree.take_changed(), [(a, File::Events)]);
    write(&mut tree, b, File::Freeze, "0").unwrap();
    assert_eq!((events(&tree, b), events(&tree, c)), ((1, 0), (1, 0)));
    for text in ["2", "-1"] {
        assert_eq!(write(&mut tree, a, File::Freeze, text), Err(Errno::ERANGE));
    }
    assert_eq!(write(&mut tree, a, File::Freeze, "x"), Err(Errno::EINVAL));
}

#[test]
fn the_tightest_limit_above_stops_a_fork_and_counts_it() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    give(&mut tree, ROOT, "+pids").unwrap();
    give(&mut tree, a, "+pids").unwrap();
    write(&mut tree, a, File::PidsMax, "2").unwrap();
    tree.charge(b).unwrap();
    tree.charge(b).unwrap();
    tree.take_changed();
    assert_eq!(tree.charge(b), Err(Errno::EAGAIN));
    assert_eq!(
        tree.take_changed(),
        [(a, File::PidsEventsLocal), (a, File::PidsEvents)]
    );
    let count = |tree: &Tree<Id>, id, file| read(tree, id, file);
    assert_eq!(count(&tree, b, File::PidsCurrent), "2\n");
    assert_eq!(count(&tree, b, File::PidsEvents), "max 0\n");
    assert_eq!(count(&tree, a, File::PidsEvents), "max 1\n");
    write(&mut tree, b, File::PidsMax, "0").unwrap();
    assert_eq!(tree.charge(b), Err(Errno::EAGAIN));
    assert_eq!(count(&tree, a, File::PidsEvents), "max 2\n");
    assert_eq!(count(&tree, a, File::PidsEventsLocal), "max 1\n");
    assert_eq!(count(&tree, b, File::PidsEventsLocal), "max 1\n");
    // Moving in goes over any limit, and shows in the peak.
    tree.charge_moved(b, 3);
    assert_eq!(count(&tree, a, File::PidsCurrent), "5\n");
    tree.uncharge(b, 5);
    assert_eq!(count(&tree, a, File::PidsCurrent), "0\n");
    assert_eq!(count(&tree, a, File::PidsPeak), "5\n");
    for text in ["-1", "4194305", "x", "", "1 2"] {
        assert_eq!(write(&mut tree, a, File::PidsMax, text), Err(Errno::EINVAL));
    }
    write(&mut tree, a, File::PidsMax, " 0x10\n").unwrap();
    assert_eq!(count(&tree, a, File::PidsMax), "16\n");
    write(&mut tree, a, File::PidsMax, "max\n").unwrap();
    assert_eq!(count(&tree, a, File::PidsMax), "max\n");
    // A controller that comes back starts afresh.
    give(&mut tree, a, "-pids").unwrap();
    give(&mut tree, ROOT, "-pids").unwrap();
    give(&mut tree, ROOT, "+pids").unwrap();
    assert_eq!(count(&tree, a, File::PidsPeak), "0\n");
    assert_eq!(count(&tree, a, File::PidsEvents), "max 0\n");
}

#[test]
fn limits_on_the_shape_stop_new_groups() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    write(&mut tree, a, File::MaxDepth, "0").unwrap();
    assert_eq!(tree.create(a, b"b", |id| id), Err(Errno::EAGAIN));
    write(&mut tree, a, File::MaxDepth, "1").unwrap();
    let b = make(&mut tree, a, "b");
    assert_eq!(tree.create(b, b"c", |id| id), Err(Errno::EAGAIN));
    write(&mut tree, a, File::MaxDepth, "max").unwrap();
    write(&mut tree, ROOT, File::MaxDescendants, "2").unwrap();
    assert_eq!(tree.create(b, b"c", |id| id), Err(Errno::EAGAIN));
    assert_eq!(read(&tree, ROOT, File::MaxDescendants), "2\n");
    assert_eq!(
        write(&mut tree, a, File::MaxDepth, "-1"),
        Err(Errno::ERANGE)
    );
    assert_eq!(
        write(&mut tree, a, File::MaxDepth, "9999999999"),
        Err(Errno::ERANGE)
    );
}

#[test]
fn a_line_of_groups_ends_at_the_deepest_level() {
    let mut tree = tree();
    let mut line = vec![ROOT];
    for _ in 0..MAX_LEVELS {
        line.push(make(&mut tree, line[line.len() - 1], "d"));
    }
    let deepest = line[line.len() - 1];
    assert_eq!(tree.create(deepest, b"d", |id| id), Err(Errno::EAGAIN));
    // Whatever the groups above say.
    write(&mut tree, line[1], File::MaxDepth, "2000").unwrap();
    assert_eq!(tree.create(deepest, b"d", |id| id), Err(Errno::EAGAIN));
    // There is still room beside it.
    make(&mut tree, line[line.len() - 2], "e");
}

#[test]
fn a_removed_group_stays_while_something_is_counted_in_it() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    tree.charge(b).unwrap();
    tree.join(b, ONE);
    assert_eq!(tree.remove(a, b"b"), Err(Errno::EBUSY));
    assert_eq!(tree.remove(ROOT, b"a"), Err(Errno::EBUSY));
    assert_eq!(tree.remove(ROOT, b"c"), Err(Errno::ENOENT));
    tree.leave(b, ONE);
    let start = tree.start(b).unwrap();
    assert_eq!(tree.remove(a, b"b"), Err(Errno::EBUSY));
    assert!(!tree.started(start));
    tree.remove(a, b"b").unwrap();
    assert!(tree.is_removed(b));
    assert_eq!(tree.path(b, ROOT), Some(b"/a/b (deleted)".to_vec()));
    assert_eq!(tree.start(b), Err(Errno::ENODEV));
    assert_eq!(tree.check_host(b), Err(Errno::ENODEV));
    assert_eq!(tree.read(b, File::Events), Err(Errno::ENODEV));
    assert_eq!(
        read(&tree, ROOT, File::Stat),
        "nr_descendants 1\nnr_subsys_cpu 1\nnr_subsys_memory 1\nnr_subsys_pids 1\n\
         nr_dying_descendants 1\nnr_dying_subsys_cpu 0\nnr_dying_subsys_memory 0\n\
         nr_dying_subsys_pids 0\n"
    );
    tree.remove(ROOT, b"a").unwrap();
    assert_eq!(tree.groups.len(), 3);
    tree.uncharge(b, 1);
    assert_eq!(tree.groups.len(), 1);
}

#[test]
fn a_line_of_groups_is_forgotten_with_the_last() {
    const DEPTH: u32 = MAX_LEVELS as u32;
    let mut tree = tree();
    let mut line = vec![ROOT];
    for _ in 0..DEPTH {
        line.push(make(&mut tree, line[line.len() - 1], "d"));
    }
    let deepest = line.pop().unwrap();
    tree.charge(deepest).unwrap();
    line.iter()
        .rev()
        .for_each(|&above| tree.remove(above, b"d").unwrap());
    let root = tree.group(ROOT);
    assert_eq!((root.descendants, root.removed_descendants), (0, DEPTH));
    tree.uncharge(deepest, 1);
    assert_eq!(tree.group(ROOT).removed_descendants, 0);
    assert_eq!(tree.count(), 1);
}

#[test]
fn members_are_named_by_one_number() {
    assert_eq!(member(b" 12\n"), Ok(12));
    assert_eq!(member(b"0"), Ok(0));
    for bad in [&b""[..], b"-1", b"1 2", b"x", b"99999999999", b"0x"] {
        assert_eq!(member(bad), Err(Errno::EINVAL), "{bad:?}");
    }
}

/// What a tree must say of itself, worked out from its members alone.
fn check(tree: &Tree<Id>, members: &BTreeMap<u32, (Id, bool)>, charges: &BTreeMap<Id, u64>) {
    for &id in tree.groups.keys() {
        let group = tree.group(id);
        assert!(!group.removed || group.removed_descendants > 0 || group.pids.current > 0);
        let is_below = |other: Id| other != id && tree.is_within(other, id);
        let (removed, live): (Vec<Id>, Vec<Id>) = (tree.groups.keys())
            .filter(|&&other| is_below(other))
            .partition(|&&other| tree.group(other).removed);
        let counted = (group.descendants, group.removed_descendants);
        assert_eq!(counted, (live.len() as u32, removed.len() as u32));
        let common = |other| tree.upward(id).find(|&at| tree.is_within(other, at));
        for &other in tree.groups.keys() {
            assert_eq!(Some(tree.common(id, other)), common(other));
        }
        if id == ROOT || group.removed {
            continue;
        }
        let below: Vec<bool> = members
            .values()
            .filter(|(at, _)| tree.is_within(*at, id))
            .map(|&(_, resting)| resting)
            .collect();
        let freezing = tree.upward(id).any(|id| tree.group(id).freeze);
        let frozen = tree.downward(id).iter().all(|&id| {
            let mut own = members.values().filter(|(at, _)| *at == id);
            tree.freezing(id) && own.all(|&(_, resting)| resting)
        });
        assert_eq!(tree.freezing(id), freezing);
        let expected = (u32::from(!below.is_empty()), u32::from(frozen));
        assert_eq!(events(tree, id), expected, "{:?}", tree.path(id, ROOT));
        let charged: u64 = charges
            .iter()
            .filter(|(&at, &count)| count > 0 && tree.is_within(at, id))
            .map(|(_, count)| count)
            .sum();
        assert_eq!(group.pids.current, charged);
    }
}

/// Random work on a tree, against what its members say it must show.
#[test]
fn counts_agree_with_the_members_whatever_happens() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    for _ in 0..40 {
        let mut tree = tree();
        let mut live = vec![ROOT];
        let mut members: BTreeMap<u32, (Id, bool)> = BTreeMap::new();
        let mut charges: BTreeMap<Id, u64> = BTreeMap::new();
        let mut next = 0;
        for _ in 0..300 {
            let at = live[random(live.len())];
            let picked = members
                .keys()
                .nth(random(members.len().max(1)))
                .copied()
                .and_then(|key| Some((key, *members.get(&key)?)));
            match random(9) {
                0 | 1 if live.len() < 12 => {
                    next += 1;
                    live.push(make(&mut tree, at, &next.to_string()));
                }
                2 if at != ROOT => {
                    let parent = tree.group(at).parent.unwrap();
                    let name = tree.group(at).name.clone();
                    let empty = !members.values().any(|(of, _)| tree.is_within(*of, at))
                        && tree.group(at).children.is_empty();
                    assert_eq!(tree.remove(parent, &name).is_ok(), empty);
                    if empty {
                        live.retain(|&id| id != at);
                    }
                }
                3 | 4 => {
                    next += 1;
                    tree.charge(at).unwrap();
                    tree.join(at, ONE);
                    members.insert(next, (at, false));
                    *charges.entry(at).or_default() += u64::from(at != ROOT);
                }
                5 => {
                    if let Some((key, (of, resting))) = picked {
                        let resting = u32::from(resting);
                        tree.leave(of, Members { resting, ..ONE });
                        members.remove(&key);
                        // Half of them are never reaped.
                        if random(2) == 0 && of != ROOT {
                            *charges.get_mut(&of).unwrap() -= 1;
                            tree.uncharge(of, 1);
                        }
                    }
                }
                6 => {
                    if let Some((key, (of, resting))) = picked {
                        let moved = Members {
                            resting: resting.into(),
                            ..ONE
                        };
                        tree.leave(of, moved);
                        tree.charge_moved(at, 1);
                        tree.join(at, moved);
                        tree.uncharge(of, 1);
                        if of != ROOT {
                            *charges.get_mut(&of).unwrap() -= 1;
                        }
                        if at != ROOT {
                            *charges.entry(at).or_default() += 1;
                        }
                        members.insert(key, (at, resting));
                    }
                }
                7 if at != ROOT => {
                    let text = ["0", "1"][random(2)];
                    write(&mut tree, at, File::Freeze, text).unwrap();
                }
                _ => {
                    if let Some((key, (of, resting))) = picked {
                        tree.rest(of, !resting);
                        members.insert(key, (of, !resting));
                    }
                }
            }
            check(&tree, &members, &charges);
        }
    }
}

#[test]
fn the_cpu_controller_comes_and_goes() {
    let mut tree = tree();
    let top = make(&mut tree, ROOT, "top");
    let low = make(&mut tree, top, "low");
    // Every group says what it used, and only the caller knows.
    assert_eq!(tree.read(top, File::CpuStat), Ok(None));
    assert_eq!(tree.nearest_with(low, Controllers::CPU), None);
    assert!(!tree.has(top, File::CpuMax));

    let given = Effect::Control(Controllers::CPU, Controllers::NONE);
    assert_eq!(give(&mut tree, ROOT, "+cpu"), Ok(given));
    assert_eq!(tree.nearest_with(low, Controllers::CPU), Some(top));
    assert_eq!(tree.nearest_with(ROOT, Controllers::CPU), None);
    assert_eq!(read(&tree, top, File::CpuMax), "max 100000\n");
    assert_eq!(
        write(&mut tree, top, File::CpuMax, "5000 20000\n"),
        Ok(Effect::Cpu)
    );
    assert_eq!(
        write(&mut tree, top, File::CpuWeightNice, "5"),
        Ok(Effect::Cpu)
    );
    assert_eq!(read(&tree, top, File::CpuWeight), "33\n");
    assert_eq!(tree.cpu(top).limit.quota, Some(5000));
    assert_eq!(
        write(&mut tree, top, File::CpuWeight, "0"),
        Err(Errno::ERANGE)
    );

    give(&mut tree, top, "+cpu").unwrap();
    assert_eq!(tree.nearest_with(low, Controllers::CPU), Some(low));
    assert_eq!(give(&mut tree, ROOT, "-cpu"), Err(Errno::EBUSY));
    give(&mut tree, top, "-cpu").unwrap();
    let taken = Effect::Control(Controllers::NONE, Controllers::CPU);
    assert_eq!(give(&mut tree, ROOT, "-cpu"), Ok(taken));
    // It begins again when it comes back.
    give(&mut tree, ROOT, "+cpu").unwrap();
    assert_eq!(tree.cpu(top), cpu::Settings::DEFAULT);
    assert_eq!(tree.within(top), [top, low]);
}

#[test]
fn what_memory_limits_do_is_told_above() {
    use memory::Event;

    let mut tree = tree();
    give(&mut tree, ROOT, "+memory").unwrap();
    let a = make(&mut tree, ROOT, "a");
    give(&mut tree, a, "+memory").unwrap();
    let b = make(&mut tree, a, "b");
    assert_eq!(
        write(&mut tree, b, File::MemoryMax, "8k"),
        Ok(Effect::Memory)
    );
    assert_eq!(read(&tree, b, File::MemoryMax), "8192\n");
    assert_eq!(read(&tree, b, File::MemoryHigh), "max\n");
    for file in [File::MemoryLow, File::MemoryMin] {
        assert_eq!(read(&tree, b, file), "0\n");
        assert_eq!(write(&mut tree, b, file, "1M"), Ok(Effect::Memory));
        assert_eq!(read(&tree, b, file), "1048576\n");
        assert_eq!(write(&mut tree, b, file, "max"), Ok(Effect::Memory));
        assert_eq!(read(&tree, b, file), "max\n");
    }
    assert_eq!(
        write(&mut tree, b, File::MemoryReclaim, "1M"),
        Ok(Effect::Reclaim(256))
    );
    assert_eq!(tree.read(b, File::MemoryReclaim), Err(Errno::EINVAL));
    tree.take_changed();

    tree.count_memory_event(b, Event::Max);
    let told = [
        (b, File::MemoryEventsLocal),
        (b, File::MemoryEvents),
        (a, File::MemoryEvents),
    ];
    assert_eq!(tree.take_changed(), told);
    assert!(read(&tree, a, File::MemoryEvents).contains("\nmax 1\n"));
    tree.count_memory_event(b, Event::Low);
    assert!(read(&tree, a, File::MemoryEvents).starts_with("low 1\nhigh 0\n"));
    assert!(read(&tree, a, File::MemoryEventsLocal).contains("\nmax 0\n"));

    // The settings and the counts begin again with the controller.
    give(&mut tree, a, "-memory").unwrap();
    give(&mut tree, a, "+memory").unwrap();
    assert_eq!(read(&tree, b, File::MemoryMax), "max\n");
    assert!(read(&tree, b, File::MemoryEvents).contains("\nmax 0\n"));
    assert_eq!(read(&tree, b, File::MemoryLow), "0\n");
}

#[test]
fn the_topmost_group_that_asks_ends_as_a_whole() {
    let mut tree = tree();
    let mut above = ROOT;
    let [a, b, c] = ["a", "b", "c"].map(|name| {
        give(&mut tree, above, "+memory").unwrap();
        above = make(&mut tree, above, name);
        above
    });
    assert_eq!(tree.ends_whole(c, a), None);
    assert_eq!(
        write(&mut tree, b, File::MemoryOomGroup, "2"),
        Err(Errno::EINVAL)
    );
    write(&mut tree, b, File::MemoryOomGroup, "1").unwrap();
    assert_eq!(tree.ends_whole(c, a), Some(b));
    assert_eq!(
        tree.ends_whole(c, c),
        None,
        "not past the limit's own group"
    );
    write(&mut tree, a, File::MemoryOomGroup, "1").unwrap();
    assert_eq!(tree.ends_whole(c, a), Some(a));
    assert_eq!(tree.ends_whole(c, b), Some(b));
}

/// A loaded program that allows everything.
fn filter(id: u32) -> Arc<Filter> {
    let allow = [[0xb7, 0, 0, 0, 1, 0, 0, 0], [0x95, 0, 0, 0, 0, 0, 0, 0]];
    let instructions = allow.map(bpf::device::Instruction::decode);
    Arc::new(Filter {
        id,
        program: Program::Device(bpf::device::Program::check(instructions.to_vec()).unwrap()),
        name: [0; 16],
        uid: 0,
        loaded: 0,
    })
}

#[test]
fn programs_run_for_a_group_and_those_below() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    let [one, two, three] = [1, 2, 3].map(filter);
    let run = |tree: &Tree<Id>, id| -> Vec<u32> {
        let all = tree.effective_filters(id, Hook::Device);
        all.iter().map(|filter| filter.id).collect()
    };
    let several = Sharing::Several;
    assert!(run(&tree, b).is_empty());
    tree.attach_filter(a, Hook::Device, one.clone(), None, several, 0)
        .unwrap();
    tree.attach_filter(a, Hook::Device, two.clone(), None, several, 0)
        .unwrap();
    tree.attach_filter(b, Hook::Device, three.clone(), None, several, 0)
        .unwrap();
    assert_eq!(run(&tree, b), [3, 1, 2]);
    assert_eq!(run(&tree, a), [1, 2]);
    assert!(run(&tree, ROOT).is_empty());

    let mut again = |filter: &Arc<Filter>, old| {
        tree.attach_filter(a, Hook::Device, filter.clone(), old, several, 0)
    };
    assert_eq!(again(&one, None), Err(Errno::EINVAL));
    assert_eq!(again(&three, Some(&three)), Err(Errno::ENOENT));
    assert_eq!(again(&two, Some(&one)), Err(Errno::EINVAL));
    assert_eq!(again(&one, Some(&one)), Ok(()));
    assert_eq!(again(&three, Some(&one)), Ok(()));
    assert_eq!(run(&tree, a), [3, 2]);

    assert_eq!(
        tree.detach_filter(a, Hook::Device, None, 0),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        tree.detach_filter(a, Hook::Device, Some(&one), 0),
        Err(Errno::ENOENT)
    );
    let known = tree.filters(a, Hook::Device).unwrap().revision;
    assert_eq!(
        tree.detach_filter(a, Hook::Device, Some(&two), known),
        Ok(())
    );
    let late = tree.detach_filter(a, Hook::Device, Some(&three), known);
    assert_eq!(late, Err(Errno::ESTALE));
    assert_eq!(run(&tree, b), [3, 3]);
    tree.remove(a, b"b").unwrap();
    assert_eq!(tree.filters(b, Hook::Device).unwrap_err(), Errno::ENODEV);
}

#[test]
fn a_program_alone_allows_none_below() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    let [one, two] = [1, 2].map(filter);
    let sharing = |tree: &Tree<Id>| tree.filters(a, Hook::Device).unwrap().sharing;
    let attach = |tree: &mut Tree<Id>, id, filter: &Arc<Filter>, sharing| {
        tree.attach_filter(id, Hook::Device, filter.clone(), None, sharing, 0)
    };
    attach(&mut tree, a, &one, Sharing::Alone).unwrap();
    for each in [Sharing::Alone, Sharing::Overridable, Sharing::Several] {
        assert_eq!(attach(&mut tree, b, &two, each), Err(Errno::EPERM));
    }
    let other = attach(&mut tree, a, &two, Sharing::Several);
    assert_eq!(other, Err(Errno::EPERM));
    attach(&mut tree, a, &two, Sharing::Alone).unwrap();
    assert_eq!(tree.effective_filters(b, Hook::Device)[0].id, 2);

    tree.detach_filter(a, Hook::Device, None, 0).unwrap();
    assert_eq!(
        tree.detach_filter(a, Hook::Device, None, 0),
        Err(Errno::ENOENT)
    );
    attach(&mut tree, a, &one, Sharing::Overridable).unwrap();
    assert_eq!(sharing(&tree).flags(), 1);
    attach(&mut tree, b, &two, Sharing::Alone).unwrap();
    let run = tree.effective_filters(b, Hook::Device);
    assert_eq!(run.iter().map(|filter| filter.id).collect::<Vec<_>>(), [2]);
}

#[test]
fn a_group_takes_so_many_programs() {
    let mut tree = tree();
    let mut attach =
        |id| tree.attach_filter(ROOT, Hook::Device, filter(id), None, Sharing::Several, 0);
    assert!((0..64).all(|id| attach(id) == Ok(())));
    assert_eq!(attach(64), Err(Errno::E2BIG));
    assert_eq!(Sharing::from_flags(3), Err(Errno::EINVAL));
}

#[test]
fn a_link_holds_a_program_beside_others() {
    let mut tree = tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    let [one, two] = [1, 2].map(filter);
    let hook = Hook::Device;
    let run = |tree: &Tree<Id>, id| -> Vec<u32> {
        let all = tree.effective_filters(id, hook);
        all.iter().map(|filter| filter.id).collect()
    };
    let several = Sharing::Several;
    tree.attach_link(a, hook, one.clone(), 7, 0).unwrap();
    tree.attach_link(a, hook, one.clone(), 8, 2).unwrap();
    let late = tree.attach_link(a, hook, one.clone(), 9, 2);
    assert_eq!(late, Err(Errno::ESTALE));
    tree.attach_filter(a, hook, one.clone(), None, several, 0)
        .unwrap();
    assert_eq!(run(&tree, b), [1, 1, 1]);

    // Only the link lets go of what it holds.
    tree.detach_filter(a, hook, Some(&one), 0).unwrap();
    let again = tree.detach_filter(a, hook, Some(&one), 0);
    assert_eq!(again, Err(Errno::ENOENT));
    tree.replace_link(a, hook, two.clone(), 7).unwrap();
    assert_eq!(run(&tree, b), [2, 1]);
    assert_eq!(tree.filters(a, hook).unwrap().sharing, several);
    tree.detach_link(a, hook, 7).unwrap();
    assert_eq!(tree.detach_link(a, hook, 7), Err(Errno::ENOENT));
    let gone = tree.replace_link(a, hook, one.clone(), 7);
    assert_eq!(gone, Err(Errno::ENOENT));
    tree.detach_link(a, hook, 8).unwrap();
    assert!(run(&tree, b).is_empty());

    // A link shares, so it stays out where programs do not.
    tree.attach_filter(a, hook, one.clone(), None, Sharing::Overridable, 0)
        .unwrap();
    let beside = tree.attach_link(a, hook, two.clone(), 9, 0);
    assert_eq!(beside, Err(Errno::EPERM));
    tree.attach_link(b, hook, two.clone(), 9, 0).unwrap();
    assert_eq!(run(&tree, b), [2]);
    tree.remove(a, b"b").unwrap();
    assert_eq!(tree.detach_link(b, hook, 9), Err(Errno::ENODEV));
}

#[test]
fn programs_go_on_under_another_kernel() {
    let hook = Hook::Device;
    let make_both = || {
        let mut tree = tree();
        let a = make(&mut tree, ROOT, "a");
        let b = make(&mut tree, a, "b");
        (tree, a, b)
    };
    let (mut tree, a, b) = make_both();
    let [one, two, three] = [1, 2, 3].map(filter);
    let attach = |tree: &mut Tree<Id>, id, filter: &Arc<Filter>| {
        tree.attach_filter(id, hook, filter.clone(), None, Sharing::Several, 0)
    };
    for (id, filter) in [(a, &one), (a, &two), (b, &three)] {
        attach(&mut tree, id, filter).unwrap();
    }
    tree.detach_filter(a, hook, Some(&one), 0).unwrap();
    attach(&mut tree, a, &one).unwrap();
    let (mut next, ..) = make_both();
    for id in [a, b] {
        let kept = tree.kept_filters(id, hook).unwrap();
        let attached = tree.filters(id, hook).unwrap();
        let numbers: Vec<u32> = attached.filters.iter().map(|filter| filter.id).collect();
        assert!(kept.numbers().eq(numbers));
        let (sharing, revision) = (attached.sharing, attached.revision);
        assert_eq!((kept.sharing, kept.revision), (sharing, revision));
        next.go_on_with_filters(id, hook, attached).unwrap();
    }
    let ids = |tree: &Tree<Id>| -> Vec<u32> {
        let filters = tree.effective_filters(b, hook).into_iter();
        filters.map(|filter| filter.id).collect()
    };
    assert_eq!(ids(&next), [3, 2, 1]);
    for tree in [&mut tree, &mut next] {
        let own = tree.filters(a, hook).unwrap();
        assert_eq!((own.sharing, own.revision), (Sharing::Several, 5));
        assert_eq!(attach(tree, a, &one), Err(Errno::EINVAL));
        tree.detach_filter(a, hook, Some(&two), 5).unwrap();
        assert_eq!(ids(tree), [3, 1]);
    }

    let unfit = tree.filters(a, hook).unwrap();
    let unfit = next.go_on_with_filters(b, Hook::Ingress, unfit);
    assert_eq!(unfit, Err(Errno::EINVAL));
    tree.attach_link(a, hook, two, 7, 0).unwrap();
    assert_eq!(tree.kept_filters(a, hook).unwrap_err(), Errno::EBUSY);
}

#[test]
fn a_program_fits_the_hook_it_was_made_for() {
    use bpf::socket::Kind;
    let kinds = [
        Kind::Create,
        Kind::Release,
        Kind::Bind4,
        Kind::Bind6,
        Kind::Connect4,
        Kind::Connect6,
        Kind::Send4,
        Kind::Send6,
    ];
    let hooks = kinds.map(Hook::Socket).into_iter();
    let hooks: Vec<Hook> = hooks
        .chain([Hook::Ingress, Hook::Egress, Hook::Device])
        .collect();
    assert_eq!(Hook::all().count(), hooks.len());
    assert!(Hook::all().all(|hook| hooks.contains(&hook)));
    let allow = [[0xb7, 0, 0, 0, 1, 0, 0, 0], [0x95, 0, 0, 0, 0, 0, 0, 0]];
    let allow = allow.map(bpf::device::Instruction::decode).to_vec();
    let mut tree = tree();
    for (nth, kind) in kinds.into_iter().enumerate() {
        let program = bpf::socket::Program::check(allow.clone(), kind, |_| None).unwrap();
        let program = Program::Socket(program);
        for &hook in &hooks {
            assert_eq!(program.fits(hook), hook == Hook::Socket(kind));
        }
        let filter = Arc::new(Filter {
            id: nth as u32,
            program,
            name: [0; 16],
            uid: 0,
            loaded: 0,
        });
        let hook = Hook::Socket(kind);
        tree.attach_filter(ROOT, hook, filter, None, Sharing::Alone, 0)
            .unwrap();
    }
    // Each hook has a list of its own.
    for hook in hooks {
        let count = usize::from(matches!(hook, Hook::Socket(_)));
        assert_eq!(tree.effective_filters(ROOT, hook).len(), count);
    }
    let unfit = bpf::socket::Program::check(allow, Kind::Filter, |_| None).unwrap();
    assert!(!Program::Socket(unfit).fits(Hook::Socket(Kind::Filter)));
}

/// A tree of a machine with four CPUs, whose groups can have some of them.
fn cpuset_tree() -> Tree<Id> {
    let mut tree = Tree::new(ROOT, ALL.with(Controllers::CPUSET)).with_cpus(0b1111);
    give(&mut tree, ROOT, "+cpuset").unwrap();
    tree
}

#[test]
fn cpus_are_some_of_those_of_the_group_above() {
    let mut tree = cpuset_tree();
    let a = make(&mut tree, ROOT, "a");
    give(&mut tree, a, "+cpuset").unwrap();
    let b = make(&mut tree, a, "b");
    let both = |tree: &Tree<Id>| {
        [a, b].map(|id| {
            let text = read(tree, id, File::CpusetCpusEffective);
            assert_eq!(text, cpuset::list(tree.cpus(id)));
            text
        })
    };
    assert_eq!(both(&tree), ["0-3\n", "0-3\n"]);
    assert_eq!(
        write(&mut tree, b, File::CpusetCpus, "1-2"),
        Ok(Effect::Cpus)
    );
    assert_eq!(both(&tree), ["0-3\n", "1-2\n"]);
    assert_eq!(
        write(&mut tree, a, File::CpusetCpus, "2-3"),
        Ok(Effect::Cpus)
    );
    assert_eq!(both(&tree), ["2-3\n", "2\n"]);
    // Nothing that the group asks for is there, so it has all there is.
    assert_eq!(write(&mut tree, a, File::CpusetCpus, "3"), Ok(Effect::Cpus));
    assert_eq!(both(&tree), ["3\n", "3\n"]);
    assert_eq!(read(&tree, b, File::CpusetCpus), "1-2\n");
    assert_eq!(
        write(&mut tree, a, File::CpusetCpus, "\n"),
        Ok(Effect::Cpus)
    );
    assert_eq!(both(&tree), ["0-3\n", "1-2\n"]);
    assert_eq!(read(&tree, a, File::CpusetCpus), "\n");
    // A new group begins with what the one above has.
    let c = make(&mut tree, b, "c");
    assert_eq!(tree.cpus(c), 0b0110);
    assert_eq!(
        write(&mut tree, b, File::CpusetCpus, "2,1"),
        Ok(Effect::Nothing)
    );
}

#[test]
fn groups_without_cpuset_use_what_the_nearest_above_has() {
    let mut tree = cpuset_tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, a, "b");
    write(&mut tree, a, File::CpusetCpus, "1").unwrap();
    assert!(!tree.has(b, File::CpusetCpusEffective));
    assert_eq!(tree.cpus(b), 0b0010);
    write(&mut tree, a, File::CpusetCpus, "0-1").unwrap();
    give(&mut tree, a, "+cpuset").unwrap();
    write(&mut tree, b, File::CpusetCpus, "0").unwrap();
    assert_eq!(tree.cpus(b), 0b0001);
    give(&mut tree, a, "-cpuset").unwrap();
    assert_eq!(tree.cpus(b), 0b0011);
    give(&mut tree, a, "+cpuset").unwrap();
    assert_eq!(read(&tree, b, File::CpusetCpus), "\n");
}

#[test]
fn a_group_asks_for_what_there_is_or_for_nothing() {
    let mut tree = cpuset_tree();
    let a = make(&mut tree, ROOT, "a");
    tree.join(a, ONE);
    for (file, effect) in [
        (File::CpusetCpus, Effect::Cpus),
        (File::CpusetMems, Effect::Nothing),
    ] {
        assert_eq!(write(&mut tree, a, file, "0"), Ok(effect));
        assert_eq!(read(&tree, a, file), "0\n");
        assert_eq!(write(&mut tree, a, file, ""), Ok(effect));
        assert_eq!(read(&tree, a, file), "\n");
    }
    assert_eq!(
        write(&mut tree, a, File::CpusetCpus, "4"),
        Err(Errno::ERANGE)
    );
    assert_eq!(
        write(&mut tree, a, File::CpusetMems, "1"),
        Err(Errno::EINVAL)
    );
}

#[test]
fn the_root_only_shows_what_the_machine_has() {
    let mut tree = cpuset_tree();
    let a = make(&mut tree, ROOT, "a");
    for file in File::all().filter(|file| file.controller() == Controllers::CPUSET) {
        let shown = match file {
            File::CpusetCpusEffective => Some("0-3\n"),
            File::CpusetMemsEffective => Some("0\n"),
            _ => None,
        };
        assert_eq!(tree.has(ROOT, file), shown.is_some(), "{file:?}");
        assert!(tree.has(a, file));
        if let Some(shown) = shown {
            assert_eq!(read(&tree, ROOT, file), shown);
            assert_eq!(write(&mut tree, ROOT, file, "0"), Err(Errno::EINVAL));
        }
    }
}

#[test]
fn exclusive_cpus_go_down_and_to_one_group() {
    let mut tree = cpuset_tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, ROOT, "b");
    give(&mut tree, a, "+cpuset").unwrap();
    let c = make(&mut tree, a, "c");
    let exclusive =
        |tree: &mut Tree<Id>, id, text| write(tree, id, File::CpusetCpusExclusive, text);
    exclusive(&mut tree, c, "1-2").unwrap();
    let effective = File::CpusetCpusExclusiveEffective;
    assert_eq!(read(&tree, c, effective), "\n");
    exclusive(&mut tree, a, "2-3").unwrap();
    assert_eq!(read(&tree, a, effective), "2-3\n");
    assert_eq!(read(&tree, c, effective), "2\n");
    assert_eq!(read(&tree, c, File::CpusetCpusExclusive), "1-2\n");
    assert_eq!(exclusive(&mut tree, b, "0,3"), Err(Errno::EINVAL));
    exclusive(&mut tree, b, "0").unwrap();
    // No group takes all that another asks for.
    exclusive(&mut tree, b, "").unwrap();
    write(&mut tree, b, File::CpusetCpus, "0-1").unwrap();
    assert_eq!(exclusive(&mut tree, a, "0-1"), Err(Errno::EINVAL));
    // One may ask for less than another has for its own.
    write(&mut tree, b, File::CpusetCpus, "3").unwrap();
    exclusive(&mut tree, b, "1").unwrap();
    assert_eq!(tree.cpus(a), 0b1111);
}

#[test]
fn a_partition_is_an_invalid_one() {
    let mut tree = cpuset_tree();
    let a = make(&mut tree, ROOT, "a");
    let b = make(&mut tree, ROOT, "b");
    give(&mut tree, a, "+cpuset").unwrap();
    let c = make(&mut tree, a, "c");
    let file = File::CpusetCpusPartition;
    assert_eq!(read(&tree, a, file), "member\n");
    assert_eq!(write(&mut tree, a, file, "leaf"), Err(Errno::EINVAL));
    tree.take_changed();
    assert_eq!(write(&mut tree, a, file, "root\n"), Ok(Effect::Nothing));
    assert_eq!(tree.take_changed(), [(a, file)]);
    let empty = "invalid (cpuset.cpus and cpuset.cpus.exclusive are empty)\n";
    assert_eq!(read(&tree, a, file), format!("root {empty}"));
    write(&mut tree, a, file, "isolated").unwrap();
    assert_eq!(read(&tree, a, file), format!("isolated {empty}"));
    write(&mut tree, a, File::CpusetCpus, "0-1").unwrap();
    assert_eq!(
        read(&tree, a, file),
        "isolated invalid (Parent unable to distribute cpu downstream)\n"
    );
    write(&mut tree, b, File::CpusetCpus, "1").unwrap();
    assert_eq!(
        read(&tree, a, file),
        "isolated invalid (Cpu list in cpuset.cpus not exclusive)\n"
    );
    write(&mut tree, c, File::CpusetCpus, "0").unwrap();
    write(&mut tree, c, file, "root").unwrap();
    assert_eq!(
        read(&tree, c, file),
        "root invalid (Invalid cpu list in cpuset.cpus.exclusive)\n"
    );
    write(&mut tree, a, file, "member").unwrap();
    assert_eq!(read(&tree, a, file), "member\n");
}

#[test]
fn weights_of_disks_go_with_the_controller_and_the_disk() {
    let mut tree: Tree<Id> = Tree::new(ROOT, ALL.with(Controllers::IO));
    let a = make(&mut tree, ROOT, "a");
    assert_eq!(read(&tree, ROOT, File::Controllers), "cpu io memory pids\n");
    assert!(tree.has(ROOT, File::IoStat) && !tree.has(ROOT, File::IoWeight));
    assert!(!tree.has(a, File::IoStat));
    give(&mut tree, ROOT, "+io").unwrap();
    assert!(tree.has(a, File::IoStat));
    assert_eq!(read(&tree, a, File::IoWeight), "default 100\n");
    write(&mut tree, a, File::IoWeight, "default 300\n").unwrap();
    write(&mut tree, a, File::IoWeight, "8:0 20").unwrap();
    write(&mut tree, a, File::IoWeight, "8:16 30").unwrap();
    assert_eq!(write(&mut tree, a, File::IoWeight, "0"), Err(Errno::EINVAL));
    tree.forget_disk((8, 0));
    assert_eq!(read(&tree, a, File::IoWeight), "default 300\n8:16 30\n");
    give(&mut tree, ROOT, "-io").unwrap();
    give(&mut tree, ROOT, "+io").unwrap();
    assert_eq!(read(&tree, a, File::IoWeight), "default 100\n");
    // A group with processes gives it to none below it.
    tree.join(a, ONE);
    assert_eq!(give(&mut tree, a, "+io"), Err(Errno::EBUSY));
}

/// Programs know a file by its inode number, which follows from its place in
/// the list and stays the same under the next kernel.
#[test]
fn new_files_come_after_all_others() {
    let known = [
        "cgroup.controllers",
        "cgroup.events",
        "cgroup.freeze",
        "cgroup.kill",
        "cgroup.max.depth",
        "cgroup.max.descendants",
        "cgroup.pressure",
        "cgroup.procs",
        "cgroup.stat",
        "cgroup.subtree_control",
        "cgroup.threads",
        "cgroup.type",
        "cpu.max",
        "cpu.pressure",
        "cpu.stat",
        "cpu.weight",
        "cpu.weight.nice",
        "cpuset.cpus",
        "cpuset.cpus.effective",
        "cpuset.cpus.exclusive",
        "cpuset.cpus.exclusive.effective",
        "cpuset.cpus.partition",
        "cpuset.mems",
        "cpuset.mems.effective",
        "io.pressure",
        "memory.current",
        "memory.events",
        "memory.events.local",
        "memory.high",
        "memory.low",
        "memory.max",
        "memory.min",
        "memory.oom.group",
        "memory.peak",
        "memory.pressure",
        "memory.reclaim",
        "memory.stat",
        "memory.swap.current",
        "memory.swap.events",
        "memory.swap.max",
        "memory.swap.peak",
        "pids.current",
        "pids.events",
        "pids.events.local",
        "pids.max",
        "pids.peak",
        "io.stat",
        "io.weight",
    ];
    let names = File::all().map(File::name);
    assert!(names.take(known.len()).eq(known));
    for (at, file) in File::all().enumerate() {
        assert_eq!(file as usize, at);
    }
}
