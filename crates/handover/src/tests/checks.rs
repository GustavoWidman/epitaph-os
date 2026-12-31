use alloc::{string::ToString, vec, vec::Vec};
use std::time::{Duration, Instant};

use super::{parse, read, sample, written as bytes_of, Whole};
use crate::{parts::*, section::Section, Bytes, Record};

/// What the checks say of a record after `change`.
fn after(change: impl FnOnce(&mut Record)) -> alloc::string::String {
    let mut record = sample::x86();
    change(&mut record);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

#[test]
fn the_samples_fit() {
    for record in sample::both() {
        assert_eq!(sample::check(&record), Ok(()));
    }
}

#[test]
fn numbers_name_one_object() {
    let twice = after(|record| record.spaces.push(record.spaces[1].clone()));
    assert_eq!(twice, "address space: numbers out of order");
    let none = after(|record| record.terminals[0].number = 0);
    assert_eq!(none, "terminal: numbers out of order");
}

type Damage = fn(&mut Record);

#[test]
fn what_is_named_is_there() {
    let cases: [(&str, Damage); 37] = [
        ("address space: no such object", |record| {
            record.spaces[0].mappings[0].object = 99
        }),
        ("pages: no such address space", |record| {
            record.runs.insert(
                3,
                Runs {
                    owner: Owner::Space(9),
                    runs: vec![],
                },
            )
        }),
        ("file: no such terminal", |record| {
            let To::Line(line) = &mut record.files[0].to else {
                unreachable!()
            };
            line.terminal = 5;
        }),
        ("file: no such pipe", |record| {
            record.files[1].to = To::Pipe(End {
                pipe: 2,
                alone_since: None,
            })
        }),
        ("file: no such eventfd", |record| {
            record.files[1].to = To::EventFd(3)
        }),
        ("file: no such timerfd", |record| {
            record.files[1].to = To::TimerFd(0)
        }),
        ("file: no such epoll", |record| {
            record.files[1].to = To::Epoll(3)
        }),
        ("interests: no such epoll", |record| {
            record.interests[1].epoll = 3
        }),
        ("interests: no such file", |record| {
            record.interests[1].interests[0].file = 99
        }),
        ("interests: interests out of order", |record| {
            record.interests[0].interests.swap(0, 1)
        }),
        ("interests: interests out of order", |record| {
            record.interests[0].interests[1].file = 4
        }),
        ("interests: interests out of order", |record| {
            record.interests.swap(0, 1)
        }),
        (
            "interests: epolls in a circle, or too many in one another",
            |record| record.interests[1].interests[0].file = 9,
        ),
        (
            "interests: epolls in a circle, or too many in one another",
            |record| record.interests[1].interests[0].file = 10,
        ),
        ("interests: no such process", |record| {
            record.interests[0].interests[3].signals_of = 7
        }),
        ("interests: signals of a file that has none", |record| {
            record.interests[0].interests[0].signals_of = 1
        }),
        ("file: a pidfd of nobody", |record| {
            record.files[10].to = To::PidFd(72)
        }),
        ("file: a pidfd of nobody", |record| {
            record.files[10].to = To::PidFd(0)
        }),
        (
            "something that is gone: a serial number that is not its own",
            |record| record.gone[1].serial = 90,
        ),
        (
            "something that is gone: a serial number that is not its own",
            |record| record.machine.next_serial = 89,
        ),
        (
            "something that is gone: a serial number that is not its own",
            |record| record.threads[2].serial = 71,
        ),
        ("something that is gone: numbers out of order", |record| {
            record.gone[0].serial = 0
        }),
        ("machine: no such file", |record| {
            record.machine.translator = 99
        }),
        ("process: no such address space", |record| {
            record.processes[0].space = 3
        }),
        ("process: no such terminal", |record| {
            record.processes[0].terminal = 5
        }),
        ("process: no such process", |record| {
            record.processes[0].parent = 7
        }),
        ("process: no such process", |record| {
            record.processes[0].tracer = 7
        }),
        ("process: no such credentials", |record| {
            record.processes[2].credentials = 3
        }),
        ("process: no such handlers", |record| {
            record.processes[0].handlers = 2
        }),
        ("process: no such thread", |record| {
            record.processes[1].mother = 3
        }),
        ("descriptors: no such file", |record| {
            record.descriptors[0].descriptors[3].file = 99
        }),
        ("thread: no such credentials", |record| {
            record.threads[0].credentials = 3
        }),
        ("thread: no such places", |record| {
            record.threads[1].places = 2
        }),
        ("thread: no such table", |record| {
            record.threads[1].descriptors = 2
        }),
        ("thread: no such thread", |record| {
            record.threads[2].goes_on = GoesOn::BehindChild(3)
        }),
        ("thread: no such process", |record| {
            record.threads[1].process = 7
        }),
        ("address space: a shared mapping of nothing", |record| {
            record.spaces[0].mappings[4].object = 0
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
}

#[test]
fn the_first_process_is_there() {
    let wanted = "record: no first process";
    assert_eq!(after(|record| record.processes.clear()), wanted);
    let ended = after(|record| record.processes[0].life = Life::Ended(0));
    assert_eq!(ended, wanted);
}

#[test]
fn files_go_on_without_a_program() {
    let without = |change: fn(&mut Record)| {
        let all = sample::x86();
        let mut record = Record {
            objects: all.objects,
            runs: all.runs,
            disk_filesystems: all.disk_filesystems,
            cairn_volumes: all.cairn_volumes,
            memory_filesystems: all.memory_filesystems,
            memory_inodes: all.memory_inodes,
            memory_names: all.memory_names,
            memory_attributes: all.memory_attributes,
            // An autofs has a program behind it.
            kernel_filesystems: vec![KernelFilesystem {
                shows: Shows::All,
                ..all.kernel_filesystems[0].clone()
            }],
            user_namespaces: all.user_namespaces,
            // So do an overlay and message queues.
            mounted_filesystems: all.mounted_filesystems[..4].to_vec(),
            named_files: all.named_files[..12].to_vec(),
            mounts: all.mounts[..4].to_vec(),
            next_numbers: all.next_numbers,
            ..Record::of_machine(all.machine, all.clock)
        };
        record
            .runs
            .retain(|at| matches!(at.owner, Owner::Object(_)));
        change(&mut record);
        let checked = record.check_without_programs(&mut sample::kept());
        checked.map_err(|error| error.to_string())
    };
    assert_eq!(without(|_| {}), Ok(()));
    let wrong = |change| without(change).unwrap_err();
    let of_a_program: [fn(&mut Record); 68] = [
        |record| record.spaces = sample::x86().spaces,
        |record| record.pipes = sample::x86().pipes,
        |record| record.eventfds = sample::x86().eventfds,
        |record| record.timerfds = sample::x86().timerfds,
        |record| record.tcp_sockets = sample::x86().tcp_sockets,
        |record| record.tcp_connections = sample::x86().tcp_connections,
        |record| record.tcp_closed = sample::x86().tcp_closed,
        |record| record.waiting = sample::x86().waiting,
        |record| record.epolls = sample::x86().epolls,
        |record| record.interests = sample::x86().interests,
        |record| record.native_queues = sample::x86().native_queues,
        |record| record.handles = sample::x86().handles,
        |record| record.queue_events = sample::x86().queue_events,
        |record| record.io_rings = sample::x86().io_rings,
        |record| record.packet_rings = sample::x86().packet_rings,
        |record| record.timers = sample::x86().timers,
        |record| record.gone = sample::x86().gone,
        |record| record.unix_sockets = sample::x86().unix_sockets,
        |record| record.messages = sample::x86().messages,
        |record| record.autofs = sample::x86().autofs,
        |record| record.autofs_files = sample::x86().autofs_files,
        |record| record.log = sample::x86().log,
        |record| record.requests = sample::x86().requests,
        |record| record.log_readers = sample::x86().log_readers,
        |record| record.groups = sample::x86().groups,
        |record| record.control_groups = sample::x86().control_groups,
        |record| record.group_files = sample::x86().group_files,
        |record| record.group_disks = sample::x86().group_disks,
        |record| record.payers = sample::x86().payers,
        |record| record.swapped_pages = sample::x86().swapped_pages,
        |record| record.group_openings = sample::x86().group_openings,
        |record| record.udp_sockets = sample::x86().udp_sockets,
        |record| record.raw_sockets = sample::x86().raw_sockets,
        |record| record.packet_sockets = sample::x86().packet_sockets,
        |record| record.tun_queues = sample::x86().tun_queues,
        |record| record.frames = sample::x86().frames,
        |record| record.netlink_sockets = sample::x86().netlink_sockets,
        |record| record.notices = sample::x86().notices,
        |record| record.datagrams = sample::x86().datagrams,
        |record| record.sent_datagrams = sample::x86().sent_datagrams,
        |record| record.view_times = sample::x86().view_times,
        |record| record.apart_trees = sample::x86().apart_trees,
        |record| record.tree_holders = sample::x86().tree_holders,
        |record| record.bpf_numbers = sample::x86().bpf_numbers,
        |record| record.bpf_maps = sample::x86().bpf_maps,
        |record| record.bpf_programs = sample::x86().bpf_programs,
        |record| record.group_programs = sample::x86().group_programs,
        |record| record.socket_filters = sample::x86().socket_filters,
        |record| record.socket_programs = sample::x86().socket_programs,
        |record| record.socket_attributes = sample::x86().socket_attributes,
        |record| record.further_options = sample::x86().further_options,
        |record| record.frame_marks = sample::x86().frame_marks,
        |record| record.terminals = sample::x86().terminals,
        |record| record.pseudo_terminals = sample::x86().pseudo_terminals,
        |record| record.ipc = sample::x86().ipc,
        |record| record.segments = sample::x86().segments,
        |record| record.semaphore_sets = sample::x86().semaphore_sets,
        |record| record.message_queues = sample::x86().message_queues,
        |record| record.semaphore_undos = sample::x86().semaphore_undos,
        |record| record.semaphore_waits = sample::x86().semaphore_waits,
        |record| record.queue_directories = sample::x86().queue_directories,
        |record| record.posix_queues = sample::x86().posix_queues,
        |record| record.loop_disks = sample::x86().loop_disks,
        |record| record.memory_disks = sample::x86().memory_disks,
        |record| record.memory_frames = sample::x86().memory_frames,
        |record| record.lower_disks = sample::x86().lower_disks,
        |record| record.mapped_disks = sample::x86().mapped_disks,
        |record| record.mapped_targets = sample::x86().mapped_targets,
    ];
    for change in of_a_program {
        assert_eq!(wrong(change), "record: something of a program");
    }
    let twice = wrong(|record| record.runs[2].runs[0].frame = 0x161);
    assert_eq!(twice, "pages: a frame that was not kept, or is there twice");
    let inode = wrong(|record| inodes(record)[1].links = 1);
    assert_eq!(inode, "memory inodes: not as many links as names");
    let autofs = wrong(|record| {
        let all = sample::x86().kernel_filesystems.into_iter();
        let is_autofs = |own: &KernelFilesystem| own.kind.0 == b"autofs";
        record.kernel_filesystems.extend(all.filter(is_autofs));
    });
    assert_eq!(autofs, "kernel filesystem: an autofs without its state");
}

#[test]
fn mappings_do_not_meet() {
    const PLACE: &str = "address space: a mapping out of place";
    let mapping =
        |change: fn(&mut Mapping)| after(move |record| change(&mut record.spaces[0].mappings[1]));
    assert_eq!(mapping(|at| at.start -= 0x1000), PLACE);
    assert_eq!(mapping(|at| at.end = at.start), PLACE);
    assert_eq!(mapping(|at| at.end = 0x9000_0000), PLACE);
    let part = "address space: a mapping of a part of a page";
    assert_eq!(mapping(|at| at.end += 1), part);
    let far = "address space: a mapping past the end of all pages";
    assert_eq!(mapping(|at| at.first_page = u64::MAX), far);
    let ring = "address space: the mark of a ring on what is none";
    for at in [2, 4, 6] {
        let marked = after(|record| record.spaces[0].mappings[at].marks = Marks::OF_RING);
        assert_eq!(marked, ring);
    }
    let private = after(|record| record.spaces[0].mappings[5].is_shared = false);
    assert_eq!(private, ring);
}

#[test]
fn pages_have_a_place() {
    let run = |runs: usize, at: usize, change: fn(&mut Run)| {
        after(move |record| change(&mut record.runs[runs].runs[at]))
    };
    let order = "pages: pages out of order";
    assert_eq!(run(0, 1, |run| run.page = 0x402), order);
    assert_eq!(run(0, 1, |run| run.count = 0), order);
    // The first pages of the second part follow those of the first.
    assert_eq!(run(1, 0, |run| run.page = 0x502), order);
    let outside = "pages: a page outside the mappings";
    assert_eq!(run(0, 0, |run| run.page = 0x3ff), outside);
    assert_eq!(run(0, 2, |run| run.count = 4), outside);
    let shared = after(|record| record.runs[2].runs[1].page = 0x6_1000);
    assert_eq!(shared, "pages: a page of its own in a shared mapping");
    let past = "pages: a page past the end of its object";
    assert_eq!(run(5, 0, |run| run.count = 4), past);
    let far = "pages: a run past the end of all pages";
    assert_eq!(run(1, 2, |run| run.page = u64::MAX), far);
    let owners = after(|record| record.runs.swap(0, 4));
    assert_eq!(owners, "pages: owners out of order");
}

#[test]
fn frames_have_one_owner() {
    let run = |runs: usize, at: usize, change: fn(&mut Run)| {
        after(move |record| change(&mut record.runs[runs].runs[at]))
    };
    let free = "pages: a frame that was not kept, or is there twice";
    assert_eq!(run(5, 0, |run| run.frame = 0x10f), free);
    assert_eq!(run(5, 0, |run| run.frame = 0x1ff), free);
    assert_eq!(run(5, 0, |run| run.frame = 0), free);
    let far = "pages: a run past the end of all pages";
    assert_eq!(run(5, 0, |run| run.frame = u64::MAX), far);
    let guard = "pages: a guard with a frame";
    assert_eq!(run(1, 1, |run| run.frame = 0x1f0), guard);
    let object = "pages: a marked page of an object";
    assert_eq!(run(5, 0, |run| run.marks = RunMarks::GUARD), object);
    assert_eq!(run(5, 0, |run| run.marks = RunMarks::COPIED), object);
}

/// Both address spaces have frame 0x120.
#[test]
fn copied_frames_have_several_owners() {
    let marks = |marks: [RunMarks; 2]| {
        after(move |record| {
            record.runs[0].runs[1].marks = marks[0];
            record.runs[2].runs[0].marks = marks[1];
        })
    };
    let (own, copied) = (RunMarks::default(), RunMarks::COPIED);
    let twice = "pages: a frame that was not kept, or is there twice";
    assert_eq!(marks([copied, copied]), "fits");
    assert_eq!(marks([copied, own]), twice);
    assert_eq!(marks([own, own]), twice);
    let lost = after(|record| {
        record.runs[0].runs[1].frame = 0x1ff;
        record.runs[2].runs[0].frame = 0x200;
    });
    assert_eq!(lost, twice);
}

#[test]
fn copied_frames_are_told_once() {
    let runs = [
        (5, 3, true),
        (6, 1, true),
        (7, 4, true),
        (20, 1, true),
        (9, 9, false),
    ];
    let runs = runs.map(|(frame, count, is_copied)| Run {
        page: 0,
        frame,
        count,
        marks: match is_copied {
            true => RunMarks::COPIED,
            false => RunMarks::default(),
        },
    });
    let frames = crate::copied_frames(runs.into_iter()).unwrap();
    assert_eq!(
        frames.into_iter().flatten().collect::<Vec<_>>(),
        [5, 6, 7, 8, 9, 10, 20]
    );
}

#[test]
fn a_setting_is_there_once() {
    let settings = |change: fn(&mut Vec<Setting>)| after(|record| change(&mut record.settings));
    let why = "setting: paths out of order";
    assert_eq!(settings(|all| all.swap(0, 1)), why);
    assert_eq!(settings(|all| all[1] = all[0].clone()), why);
    assert_eq!(settings(|all| all[0].path.0.clear()), why);
}

#[test]
fn a_clock_goes_on() {
    let wanted = "clock: a clock that stands still";
    assert_eq!(after(|record| record.clock.nanos_per_tick = 0), wanted);
    let boot = after(|record| record.clock.boot_nanos_per_tick = 0);
    assert_eq!(boot, wanted);
}

/// The file that has the tree of mounts that is in no namespace.
fn holder_of(record: &mut Record) -> &mut File {
    let number = record.tree_holders[0].file;
    let mut files = record.files.iter_mut();
    files.find(|file| file.number == number).unwrap()
}

/// Leaves out the tree of mounts that is in no namespace, and who has it.
fn without_apart_trees(record: &mut Record) {
    let holder = record.tree_holders[0].file;
    record.files.retain(|file| file.number != holder);
    record.apart_trees.clear();
    record.tree_holders.clear();
    record.mounts.retain(|mount| mount.tree != Some(9));
}

/// Leaves out the sockets, but not the files that lead to them.
fn without_sockets(record: &mut Record) {
    record.unix_sockets.clear();
    record.messages.clear();
    let has_socket = |one: &Waiting| one.holder == Holder::unix(one.holder.number);
    record.waiting.retain(|one| !has_socket(one));
}

/// The PID namespace with this `number`.
fn numbers(record: &mut Record, number: u32) -> &mut Numbers {
    match &mut record.namespaces[number as usize - 1].kind {
        Kind::Numbers(numbers) => numbers,
        _ => panic!("no PID namespace"),
    }
}

#[test]
fn everybody_has_a_number_in_each_pid_namespace() {
    const NOBODY: &str = "namespace: a number of nobody";
    let cases: [(&str, Damage); 41] = [
        ("namespace: one before its parent", |record| {
            numbers(record, 3).parent = 3
        }),
        ("namespace: no such namespace", |record| {
            numbers(record, 4).parent = 2
        }),
        (
            "namespace: one of a user namespace that its parent is not of",
            |record| record.namespaces[3].owner = INITIAL,
        ),
        ("namespace: no such number or signal", |record| {
            numbers(record, 3).next = 0
        }),
        ("namespace: no such number or signal", |record| {
            numbers(record, 3).next = MOST_NUMBERS + 2
        }),
        ("namespace: no such number or signal", |record| {
            numbers(record, 3).reboot = 65
        }),
        ("namespace: ids or numbers that there are not", |record| {
            numbers(record, 3).all.swap(0, 1)
        }),
        ("namespace: ids or numbers that there are not", |record| {
            numbers(record, 3).all[0][0] = 0
        }),
        ("namespace: ids or numbers that there are not", |record| {
            numbers(record, 3).all[1][1] = MOST_NUMBERS
        }),
        ("namespace: ids or numbers that there are not", |record| {
            numbers(record, 3).all[1][0] = 2
        }),
        ("namespace: a number that is there twice", |record| {
            numbers(record, 3).all[1][1] = 1
        }),
        (
            "namespace: somebody whom its parent does not know",
            |record| numbers(record, 3).all.truncate(1),
        ),
        ("namespace: one that ended before it started", |record| {
            numbers(record, 4).has_started = false
        }),
        ("namespace: somebody before the first process", |record| {
            numbers(record, 3).has_started = false
        }),
        ("namespace: no first process", |record| {
            numbers(record, 3).all[0][1] = 2
        }),
        ("namespace: no first process", |record| {
            numbers(record, 4).is_closed = false;
            numbers(record, 4).all.clear()
        }),
        (NOBODY, |record| numbers(record, 3).all.push([4, 7])),
        ("process: no such namespace", |record| {
            record.processes[1].namespace = 2
        }),
        ("process: no such namespace", |record| {
            record.processes[1].namespace = 9
        }),
        ("process: one without a number", |record| {
            record.processes[1].namespace = 4
        }),
        ("process: one without a number", |record| {
            record.processes[0].namespace = 3
        }),
        ("process: one that outlives its namespace", |record| {
            numbers(record, 3).is_closed = true
        }),
        ("thread: one without a number", |record| {
            let model = record.threads[1].clone();
            record.threads.push(Thread { tid: 9, ..model })
        }),
        ("thread: one whose children go around it", |record| {
            record.views[0].processes = INITIAL
        }),
        ("view: no such namespace", |record| {
            record.views[0].processes = 5
        }),
        ("view: no such namespace", |record| {
            record.views[1].groups = 4
        }),
        ("namespace: no such control group", |record| {
            record.namespaces[4].kind = Kind::Groups(77)
        }),
        ("something that is gone: no such namespace", |record| {
            record.gone[0].namespace = 5
        }),
        (
            "something that is gone: another number than it had",
            |record| record.gone[0].namespace = 3,
        ),
        (
            "something that is gone: another number than it had",
            |record| ended(&mut record.gone[0]).unwrap().numbers[1] = 0,
        ),
        ("opening of a control group: no such namespace", |record| {
            record.group_openings[0].namespace = 4
        }),
        ("kernel filesystem: no such namespace", |record| {
            record.kernel_filesystems[0].shows = Shows::Processes(5)
        }),
        (ODD, |record| {
            record.kernel_filesystems[0].shows = Shows::Processes(INITIAL)
        }),
        (ODD, |record| {
            record.kernel_filesystems[0].shows = Shows::Groups(7)
        }),
        (ODD, |record| {
            record.kernel_filesystems[0].shows = Shows::Interfaces(7)
        }),
        (ODD, |record| {
            of_interfaces(record).shows = Shows::Interfaces(INITIAL)
        }),
        ("kernel filesystem: no such namespace", |record| {
            of_interfaces(record).shows = Shows::Interfaces(6)
        }),
        ("kernel filesystem: no such namespace", |record| {
            let own = of_interfaces(record);
            own.kind = Bytes(NFS_CONTROL.to_vec());
            own.shows = Shows::Interfaces(6)
        }),
        (ODD, |record| {
            record.kernel_filesystems[1].shows = Shows::Processes(3)
        }),
        (ODD, |record| {
            of_groups(record).shows = Shows::Groups(Group::ROOT)
        }),
        ("kernel filesystem: no such control group", |record| {
            of_groups(record).shows = Shows::Groups(77)
        }),
    ];
    const ODD: &str = "kernel filesystem: one that shows what others of its kind do not";
    fn of_interfaces(record: &mut Record) -> &mut KernelFilesystem {
        let all = &mut record.kernel_filesystems;
        let own = all.iter_mut().find(|own| own.kind.0 == DEVICES);
        own.expect("one with interfaces")
    }
    fn of_groups(record: &mut Record) -> &mut KernelFilesystem {
        let mut all = record.kernel_filesystems.iter_mut();
        all.find(|own| own.kind.0 == CONTROL_GROUPS).unwrap()
    }
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "case {at}");
    }
    // The leader of a group may be outside, or be gone and have its number.
    let grouped = |group, all: Vec<[i32; 2]>| {
        after(move |record| {
            record.processes[1].group = group;
            numbers(record, 3).all = all;
        })
    };
    assert_eq!(grouped(1, vec![[2, 1], [3, 4]]), "fits");
    assert_eq!(grouped(9, vec![[2, 1], [3, 4], [9, 3]]), "fits");
    assert_eq!(grouped(1, vec![[2, 1], [3, 4], [9, 3]]), NOBODY);
}

#[test]
fn pid_namespaces_are_not_too_deep() {
    let nested = |count: u32| {
        after(move |record| {
            without_numbers(record);
            without_apart_trees(record);
            let model = record.namespaces[2].clone();
            record
                .processes
                .iter_mut()
                .for_each(|own| own.namespace = INITIAL);
            record
                .gone
                .iter_mut()
                .for_each(|own| own.namespace = INITIAL);
            for gone in &mut record.gone {
                ended(gone).into_iter().for_each(|own| own.numbers.clear());
            }
            let all = (0..count).map(|at| {
                let mut own = Namespace {
                    number: 9 + at,
                    inode: u64::from(1 + at),
                    ..model.clone()
                };
                if let Kind::Numbers(numbers) = &mut own.kind {
                    numbers.parent = match at {
                        0 => INITIAL,
                        at => 8 + at,
                    };
                }
                own
            });
            record.namespaces.extend(all);
        })
    };
    assert_eq!(nested(32), "fits");
    assert_eq!(nested(33), "namespace: one that is too deep");
}

/// How `gone` ended, if it is a process.
fn ended(gone: &mut Gone) -> Option<&mut Ended> {
    match &mut gone.was {
        Was::Process(ended) => Some(ended),
        Was::Thread(_) => None,
    }
}

/// Nobody has a number in a PID namespace any more.
fn without_numbers(record: &mut Record) {
    for own in &mut record.namespaces {
        if let Kind::Numbers(numbers) = &mut own.kind {
            numbers.all.clear();
            (numbers.has_started, numbers.is_closed) = (false, false);
        }
    }
}

/// The first process and more, whose parents these are.
fn family(record: &mut Record, parents: impl IntoIterator<Item = i32>) {
    let (process, thread) = (record.processes[0].clone(), record.threads[0].clone());
    let registers = record.x86_registers[0].clone();
    record.processes.clear();
    record.threads.clear();
    record.semaphore_waits.clear();
    record.timers.clear();
    // The pidfds are of others, and so are the senders.
    let is_kept = |file: &File| !matches!(file.to, To::PidFd(_) | To::Unix(_));
    record.files.retain(is_kept);
    without_sockets(record);
    for message in record.notices.iter_mut().flat_map(|some| &mut some.notices) {
        message.sender = None;
    }
    record.gone.clear();
    without_numbers(record);
    record.x86_registers.clear();
    for (pid, parent) in (1..).zip(parents) {
        record.processes.push(Process {
            pid,
            parent,
            mother: 0,
            pending: Vec::new(),
            serial: 0,
            ..process.clone()
        });
        record.threads.push(Thread {
            tid: pid,
            process: pid,
            goes_on: GoesOn::InUserMode,
            serial: 0,
            ..thread.clone()
        });
        record.x86_registers.push(X86Registers {
            thread: pid,
            ..registers.clone()
        });
    }
}

#[test]
fn parents_make_no_circle() {
    let family = |parents| after(move |record| family(record, parents));
    assert_eq!(family([0, 1, 1]), "fits");
    assert_eq!(family([0, 3, 1]), "fits");
    let circle = "process: a process above itself";
    assert_eq!(family([1, 1, 1]), circle);
    assert_eq!(family([0, 3, 2]), circle);
    assert_eq!(family([0, 1, 3]), circle);
}

/// Way less than it takes if the steps come to the square of the processes, and
/// way more than a slow machine needs for one step of each.
const NOT_LONG: Duration = Duration::from_secs(10);
const MANY: i32 = 40_000;

#[test]
fn a_long_line_of_processes_is_gone_up_once() {
    let mut record = sample::x86();
    family(&mut record, 0..MANY);
    let start = Instant::now();
    assert_eq!(sample::check(&record), Ok(()));
    assert!(start.elapsed() < NOT_LONG, "{:?}", start.elapsed());
}

#[test]
fn many_may_wait_for_a_child_each() {
    let mut record = sample::x86();
    family(&mut record, 0..3 * MANY);
    let last = record.threads.len() - 1;
    for thread in &mut record.threads[..last] {
        thread.goes_on = GoesOn::BehindChild(thread.tid + 1);
    }
    let start = Instant::now();
    assert_eq!(sample::check(&record), Ok(()));
    assert!(start.elapsed() < NOT_LONG, "{:?}", start.elapsed());
}

#[test]
fn a_thread_has_no_number_of_another_process() {
    let swapped = after(|record| {
        family(record, [0, 1, 1]);
        (record.threads[1].process, record.threads[2].process) = (3, 2);
    });
    assert_eq!(swapped, "thread: the number of another process");
}

#[test]
fn who_ended_has_nothing_left() {
    let life = |place: usize, life: Life| {
        after(move |record| {
            record.processes[place].space = u32::from(life == Life::Runs);
            record.processes[place].life = life;
            record.processes[place].control_group = Group::ROOT;
        })
    };
    let ended = "process: one that ended with a thread";
    assert_eq!(life(1, Life::Ended(0)), ended);
    let runs = "process: a process without a thread";
    assert_eq!(life(2, Life::Runs), runs);
    let memory = after(|record| record.processes[2].space = 2);
    assert_eq!(memory, "process: one that ended with memory");
    let parent = after(|record| record.processes[1].parent = 3);
    assert_eq!(parent, "process: a parent that ended");
}

#[test]
fn a_child_lets_one_other_go_on() {
    let waits = |place: usize, child| {
        after(move |record| record.threads[place].goes_on = GoesOn::BehindChild(child))
    };
    assert_eq!(waits(0, 2), "thread: two that wait for one child");
    assert_eq!(waits(2, 4), "thread: one that waits for itself");
}

#[test]
fn signals_have_numbers() {
    let wanted = "process: no such signal";
    let cases: [Damage; 4] = [
        |record| record.processes[1].exit_signal = 65,
        |record| record.processes[1].death_signal = 65,
        |record| record.processes[1].life = Life::Stopped(65),
        |record| record.processes[1].news = News::Stopped(65),
    ];
    for change in cases {
        assert_eq!(after(change), wanted);
    }
}

#[test]
fn tables_are_in_order() {
    let twice = |record: &mut Record| {
        let handlers = &mut record.handlers[0].handlers;
        handlers.push(handlers[0].clone());
    };
    assert_eq!(after(twice), "signal handlers: handlers out of order");
    let none = after(|record| record.handlers[0].handlers[0].signal = 65);
    assert_eq!(none, "signal handlers: a handler of no signal");
    let descriptors = after(|record| record.descriptors[0].descriptors.swap(0, 1));
    assert_eq!(descriptors, "descriptors: descriptors out of order");
}

#[test]
fn consoles_are_what_a_kernel_can_have() {
    let fails = |change: &dyn Fn(&mut Consoles, &mut Vec<VirtualConsole>), wanted: &str| {
        let found = after(|record| {
            let all = record.consoles.as_mut().unwrap();
            change(all, &mut record.virtual_consoles);
        });
        assert_eq!(found, wanted);
    };
    let wanted = "virtual consoles: no such console";
    fails(&|all, _| all.front = 0, wanted);
    fails(&|all, _| all.front = 64, wanted);
    fails(&|all, _| all.shows_log = 64, wanted);
    let wanted = "virtual consoles: a key that repeats at once";
    fails(&|all, _| all.repeat[1] = 0, wanted);
    let keys = |change: &dyn Fn(&mut Keymap), wanted| {
        fails(&|all, _| change(all.keys.as_mut().unwrap()), wanted);
    };
    let wanted = "virtual consoles: keys out of order";
    keys(&|keys| keys.tables.push(keys.tables[0].clone()), wanted);
    keys(&|keys| keys.texts.push(keys.texts[0].clone()), wanted);
    let wanted = "virtual consoles: another number of keys";
    keys(&|keys| keys.tables[0].symbols.truncate(255), wanted);
    keys(&|keys| keys.accents = vec![[1, 2, 3]; 256], wanted);

    let wanted = "virtual console: no such console";
    fails(&|_, own| own[0].number = 0, wanted);
    fails(&|_, own| own[1].number = 64, wanted);
    let wanted = "virtual console: consoles out of order";
    fails(&|_, own| own.swap(0, 1), wanted);
    let wanted = "virtual console: no mode of a keyboard";
    fails(&|_, own| own[0].mode = 5, wanted);
    fails(&|_, own| own[0].meta = 5, wanted);
    let wanted = "virtual console: a lamp that no keyboard has";
    fails(&|_, own| own[0].locks = 8, wanted);
    fails(&|_, own| own[0].lamps = Some(8), wanted);
    let font = |change: &dyn Fn(&mut ConsoleFont), wanted| {
        fails(&|_, own| change(own[1].font.as_mut().unwrap()), wanted);
    };
    let wanted = "virtual console: a font of another size";
    font(&|font| font.width = 33, wanted);
    font(&|font| font.height = 0, wanted);
    let wanted = "virtual console: a part of a character";
    font(&|font| font.glyphs.0.truncate(7), wanted);
    font(&|font| font.glyphs.0.clear(), wanted);
    let wanted = "virtual console: characters out of order";
    font(&|font| font.characters.swap(0, 1), wanted);

    let without = after(|record| record.consoles = None);
    assert_eq!(without, "virtual console: none is in front");
}

#[test]
fn a_virtual_console_has_a_screen() {
    fn page(record: &mut Record) -> &mut ScreenPage {
        &mut record.screens[0].page
    }

    fn sequence(record: &mut Record) -> &mut Sequence {
        &mut record.screens[0].sequence
    }
    let cases: [Wrong; 35] = [
        ("terminal: a virtual console without its screen", |record| {
            record.screens.clear()
        }),
        ("terminal: a line with a screen", |record| {
            record.terminals[3].device = 0x440
        }),
        (
            "terminal: a virtual console that is there twice",
            |record| {
                record.terminals[0].device = Terminal::of_console(2);
                let own = Screen {
                    terminal: 1,
                    ..record.screens[0].clone()
                };
                record.screens.insert(0, own);
            },
        ),
        ("screen: numbers out of order", |record| {
            record.screens.push(record.screens[0].clone())
        }),
        ("screen: no such terminal", |record| {
            let own = Screen {
                terminal: 9,
                ..record.screens[0].clone()
            };
            record.screens.push(own);
        }),
        ("screen: a screen of another size", |record| {
            record.screens[0].rows = 0
        }),
        ("screen: a screen of another size", |record| {
            record.screens[0].columns = 1 << 16
        }),
        ("screen: a screen of another size", |record| {
            record.screens[0].columns = 1 << 15;
            record.screens[0].rows = 33;
        }),
        ("screen: rows that cannot scroll", |record| {
            page(record).region = [1, 1]
        }),
        ("screen: rows that cannot scroll", |record| {
            page(record).region = [0, 3]
        }),
        ("screen: a cursor outside the screen", |record| {
            page(record).cursor.column = 80
        }),
        ("screen: a cursor outside the screen", |record| {
            let hidden = record.screens[0].hidden.as_mut();
            hidden.unwrap().saved.row = 2;
        }),
        ("screen: tab stops out of order", |record| {
            record.screens[0].tabs.swap(0, 1)
        }),
        ("screen: tab stops out of order", |record| {
            record.screens[0].tabs[2] = 80
        }),
        ("screen: no such color", |record| {
            record.screens[0].usual.foreground = 256
        }),
        ("screen: no such color", |record| {
            page(record).cursor.style.background = 2 << 24
        }),
        ("screen: no such color", |record| {
            record.screens[0].underline = Some(16)
        }),
        ("screen: no such color", |record| record.screens[0].dim = 16),
        (
            "screen: a control sequence with more numbers than it can have",
            |record| sequence(record).place = 16,
        ),
        (
            "screen: a control sequence with more numbers than it can have",
            |record| sequence(record).within = Within::Color,
        ),
        ("screen: no such characters", |record| {
            sequence(record).mapping = 13
        }),
        ("screen: no part of a character", |record| {
            sequence(record).character = Bytes(vec![0xff])
        }),
        ("screen: no part of a character", |record| {
            sequence(record).character = Bytes(b"a".into())
        }),
        ("text on a screen: texts out of order", |record| {
            record.screen_texts.swap(0, 1)
        }),
        ("text on a screen: no such screen", |record| {
            record.screen_texts[2].terminal = 5
        }),
        (
            "text on a screen: text of a page that is not there",
            |record| record.screens[0].hidden = None,
        ),
        ("text on a screen: text without a line", |record| {
            record.screen_texts[0].lines.clear()
        }),
        ("text on a screen: another number of columns", |record| {
            record.screen_texts[0].lines[0] = 81
        }),
        ("text on a screen: a run without a cell", |record| {
            record.screen_texts[0].runs[0].cells = 0
        }),
        ("text on a screen: text that is no UTF-8", |record| {
            record.screen_texts[0].text = Bytes(vec![0xff, 0xff])
        }),
        (
            "text on a screen: another number of characters than it has cells",
            |record| record.screen_texts[1].lines[0] = 4,
        ),
        // Whoever has the other page has no lines above that.
        ("screen: another number of lines", |record| {
            record.screen_texts[0].lines.insert(0, 0)
        }),
        ("screen: another number of lines", |record| {
            record.screen_texts[1].lines = vec![0; Screen::HISTORY + 1];
            record.screen_texts[1].lines[0] = 5;
        }),
        (
            "screen: a page that shows lines that it does not have",
            |record| page(record).scrolled = 1,
        ),
        // Nobody wrote on either page.
        ("fits", |record| {
            record.screens[0].hidden.as_mut().unwrap().scrolled = 0;
            record.screen_texts.clear();
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "{at}");
    }
}

/// A line of any length that a console has is in a section, whatever each cell
/// looks like.
#[test]
fn a_section_has_room_for_the_longest_line() {
    let cells = Screen::SIDE as usize;
    let text = ScreenText {
        terminal: 4,
        is_hidden: false,
        lines: vec![Screen::SIDE],
        runs: vec![
            TextRun {
                cells: 1,
                style: TextStyle::USUAL,
            };
            cells
        ],
        text: Bytes("\u{1f600}".repeat(cells).into()),
    };
    let mut record = sample::x86();
    record.screen_texts = vec![text];
    assert!(record.write(Whole::default()).is_ok());
}

#[test]
fn who_controls_a_console_is_there() {
    fn control(record: &mut Record) -> &mut ConsoleControl {
        record.console_control.as_mut().unwrap()
    }

    fn controller(record: &mut Record) -> &mut ConsoleController {
        control(record).modes[0].controller.as_mut().unwrap()
    }
    let cases: [Wrong; 7] = [
        (
            "control of virtual consoles: consoles out of order",
            |record| control(record).modes.swap(0, 1),
        ),
        ("control of virtual consoles: no such console", |record| {
            control(record).modes[1].number = 64
        }),
        ("control of virtual consoles: no such console", |record| {
            controller(record).pending = Some(0)
        }),
        ("control of virtual consoles: no such process", |record| {
            controller(record).pid = 99
        }),
        (
            "control of virtual consoles: files out of order",
            |record| {
                let hearers = &mut control(record).hearers;
                hearers.push(hearers[0]);
            },
        ),
        ("control of virtual consoles: no such file", |record| {
            control(record).hearers.push(999)
        }),
        (
            "control of virtual consoles: a file that tells of nothing",
            |record| control(record).hearers.insert(0, 1),
        ),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "{at}");
    }
}

#[test]
fn disks_and_their_partitions_are_in_order() {
    let wanted = "settings of a disk: partitions out of order";
    for partitions in [&[0, 3][..], &[3, 1], &[3, 3]] {
        let mut record = sample::x86();
        record.disk_settings[0].protected_partitions = partitions.into();
        let checked = record.check_filesystems();
        assert_eq!(checked.unwrap_err().to_string(), wanted, "{partitions:?}");
    }
    let before = after(|record| {
        let mut disk = record.disk_settings[0].clone();
        disk.place.0 = b"devices/pci0000:00/0000:00:02.0".into();
        record.disk_settings.push(disk);
    });
    assert_eq!(before, "settings of a disk: disks out of order");
    // Two buses of USB may have a port with the same number.
    let same = after(|record| {
        let disk = record.disk_settings[0].clone();
        record.disk_settings.push(disk);
    });
    assert_eq!(same, "fits");
}

#[test]
fn a_file_without_a_name_is_there_once() {
    let wanted = "disk filesystem: files out of order";
    let twice = |record: &mut Record| {
        let files = &mut record.disk_filesystems[0].unnamed;
        files.push(files[1].clone());
    };
    assert_eq!(after(twice), wanted);
    let none = after(|record| record.disk_filesystems[0].number = 0);
    assert_eq!(none, "disk filesystem: numbers out of order");
}

#[test]
fn the_files_of_a_fat_volume_have_numbers() {
    fn with(change: impl Fn(&mut DiskFilesystem, &mut FatVolume)) -> String {
        after(|record| {
            let filesystem = &mut record.disk_filesystems[0];
            let file = |position, inode| NumberedFile { position, inode };
            let mut fat = FatVolume {
                table: 512,
                last_inode: 7,
                files: vec![file(0, 7), file(64, 2), file(4096, 5)],
            };
            filesystem.is_frozen = false;
            filesystem.unnamed.clear();
            change(filesystem, &mut fat);
            filesystem.fat = Some(fat);
            record.disk_inodes.clear();
        })
    }
    assert_eq!(with(|_, _| ()), "fits");
    assert_eq!(with(|_, fat| fat.files.clear()), "fits");
    let wanted = "disk filesystem: files out of order";
    assert_eq!(with(|_, fat| fat.files[1].position = 0), wanted);
    let wanted = "disk filesystem: no such numbers";
    assert_eq!(with(|_, fat| fat.files[1].inode = 5), wanted);
    assert_eq!(with(|_, fat| fat.files[1].inode = 1), wanted);
    assert_eq!(with(|_, fat| fat.last_inode = 6), wanted);
    let wanted = "disk filesystem: a FAT volume with what none has";
    assert_eq!(with(|filesystem, _| filesystem.is_frozen = true), wanted);
    let with_a_file = with(|filesystem, _| {
        filesystem.unnamed.push(UnnamedFile {
            inode: 2,
            generation: 0,
            is_linkable: false,
        });
    });
    assert_eq!(with_a_file, wanted);
}

#[test]
fn the_disks_of_filesystems_fit_together() {
    fn with_two(change: impl Fn(&mut DiskFilesystem)) -> String {
        after(|record| {
            let mut other = record.disk_filesystems[0].clone();
            other.number = 100;
            (other.partition, other.device) = (2, other.device + 1);
            change(&mut other);
            record.disk_filesystems.push(other);
        })
    }
    assert_eq!(with_two(|_| ()), "fits");
    let same = with_two(|other| other.device -= 1);
    assert_eq!(same, "disk filesystem: a disk that another one is on");
    let whole = with_two(|other| {
        (other.partition, other.device) = (0, other.disk_device);
        other.is_protected = false;
    });
    let wanted = "disk filesystem: a disk that has another one on a partition";
    assert_eq!(whole, wanted);
    let wanted = "disk filesystem: a disk that is two";
    assert_eq!(with_two(|other| other.disk_device += 16), wanted);
    assert_eq!(
        with_two(|other| other.disk = Bytes(b"vdb".to_vec())),
        wanted
    );
    assert_eq!(with_two(|other| other.is_disk_protected = true), wanted);
    let alone = after(|record| record.disk_filesystems[0].partition = 0);
    assert_eq!(alone, "disk filesystem: a partition that is its disk");
    let whole = after(|record| {
        let filesystem = &mut record.disk_filesystems[0];
        (filesystem.partition, filesystem.device) = (0, filesystem.disk_device);
    });
    assert_eq!(whole, "disk filesystem: a partition that is none");
}

#[test]
fn huge_pages_are_of_their_filesystem() {
    let huge = "memory filesystem: huge pages where there are none, or none";
    let other = after(|record| record.memory_filesystems[0].kind = Bytes(b"hugetlbfs".to_vec()));
    assert_eq!(other, huge);
    let of_huge = || HugePages {
        most: Some(3),
        least: None,
    };
    let other = after(|record| record.memory_filesystems[0].huge = Some(of_huge()));
    assert_eq!(other, huge);
    let right = after(|record| {
        let filesystem = &mut record.memory_filesystems[0];
        filesystem.kind = Bytes(b"hugetlbfs".to_vec());
        filesystem.huge = Some(of_huge());
    });
    assert_eq!(right, "fits");
}

#[test]
fn a_filesystem_is_synchronous_in_a_known_way() {
    let other = after(|record| record.disk_filesystems[0].synchrony |= 0x10);
    assert_eq!(other, "disk filesystem: no such synchrony");
    let other = after(|record| record.memory_filesystems[0].synchrony |= 0x10);
    assert_eq!(other, "memory filesystem: no such synchrony");
}

#[test]
fn a_pipe_has_room_for_its_bytes() {
    let size = "pipe: a size that no pipe has";
    assert_eq!(after(|record| record.pipes[1].size = 0), size);
    assert_eq!(after(|record| record.pipes[1].size = 0x800), size);
    assert_eq!(after(|record| record.pipes[1].size = 0x3000), size);
    let full = after(|record| record.pipes[1].waiting = 0x1_0001);
    assert_eq!(full, "pipe: more bytes than it has room for");
    let twice = after(|record| record.pipes[1].number = 1);
    assert_eq!(twice, "pipe: numbers out of order");
}

/// The one with the highest number is around all others, or within them.
#[test]
fn epolls_may_be_in_one_another_so_deep() {
    let nested = |count: u32, is_last_outside: bool| {
        after(|record| {
            let numbers = 1..=count;
            record.epolls = (numbers.clone())
                .map(|number| Epoll { number, user: 0 })
                .collect();
            let file = |number| File {
                number,
                flags: 2,
                notice: None,
                to: To::Epoll(number),
            };
            record.files = numbers.clone().map(file).collect();
            record.machine.translator = 0;
            record.tcp_sockets.clear();
            record.udp_sockets.clear();
            record.raw_sockets.clear();
            record.packet_sockets.clear();
            record.tun_queues.clear();
            record.tun_devices.clear();
            record.made_interfaces.clear();
            record.bridge_ports.clear();
            record.bridge_stations.clear();
            record.wireguard_devices.clear();
            record.wireguard_peers.clear();
            record.wireguard_prefixes.clear();
            record.transmit_queues.clear();
            record.multicast_routers.clear();
            record.group_reports.clear();
            (record.interfaces).retain(|at| at.number == 1 || at.card.is_some());
            record.frames.clear();
            record.netlink_sockets.clear();
            record.notices.clear();
            record.datagrams.clear();
            record.sent_datagrams.clear();
            record.socket_filters.clear();
            record.socket_programs.clear();
            record.socket_attributes.clear();
            record.further_options.clear();
            record.frame_marks.clear();
            without_sockets(record);
            record.nfs_opens.clear();
            record.nfs_locks.clear();
            super::nfsd::clear(record);
            super::fuse::take_away(record);
            record.locks.clear();
            record.leases.clear();
            record.watches.clear();
            record.heard.clear();
            record.tcp_connections.clear();
            without_apart_trees(record);
            let stay = [Holder::pipe(0).kind, Holder::messages(0).kind];
            record.waiting.retain(|at| stay.contains(&at.holder.kind));
            record.unread.clear();
            record.terminals.truncate(1);
            record.pseudo_terminals.clear();
            record.screens.clear();
            record.screen_texts.clear();
            record.console_control = None;
            record.autofs[0].daemon = None;
            record.autofs[0].requests.clear();
            record.packet_filter.clear();
            record.legacy_tables.clear();
            record.tracked_connections.clear();
            super::native::remove(record);
            super::rings::remove(record);
            record.log_readers.clear();
            record.group_openings.clear();
            record.mapped_files.clear();
            record.loop_disks.clear();
            record.mapped_disks.clear();
            record.mapped_targets.clear();
            record.segments.clear();
            record.posix_queues.clear();
            record.spaces[1]
                .mappings
                .retain(|mapping| !mapping.is_shared);
            for table in &mut record.descriptors {
                table.descriptors.clear();
            }
            let within = |epoll: u32| match is_last_outside {
                true => epoll - 1,
                false => epoll + 1,
            };
            let interests = |epoll| Interests {
                epoll,
                interests: vec![Interest {
                    descriptor: 3,
                    file: within(epoll),
                    events: 1,
                    data: 0,
                    signals_of: 0,
                }],
            };
            let around = numbers.filter(|&epoll| (1..=count).contains(&within(epoll)));
            record.interests = around.map(interests).collect();
        })
    };
    for is_last_outside in [true, false] {
        assert_eq!(nested(5, is_last_outside), "fits");
        let wanted = "interests: epolls in a circle, or too many in one another";
        assert_eq!(nested(6, is_last_outside), wanted);
        assert_eq!(nested(9, is_last_outside), wanted);
    }
}

#[test]
fn a_unix_socket_has_one_file() {
    let wanted = "UNIX socket: an open one without a file, or the other way round";
    let none = after(|record| record.files[13].to = To::EventFd(1));
    assert_eq!(none, wanted);
    let two = after(|record| record.files[3].to = To::Unix(1));
    assert_eq!(two, "file: another one of the same socket");
    let other = after(|record| record.files[3].to = To::Unix(8));
    assert_eq!(other, "file: no such socket");
    // Neither has one, one as it is closed and one as nobody has accepted it.
    for number in [3, 7] {
        let changed = after(|record| record.files[3].to = To::Unix(number));
        assert_eq!(changed, wanted);
    }
}

#[test]
fn a_connection_has_two_ends() {
    let socket = |at: usize, change: fn(&mut UnixSocket)| {
        after(move |record| change(&mut record.unix_sockets[at]))
    };
    let role = |at, change| socket(at, change);
    let one = "UNIX socket: a connection with one end";
    assert_eq!(role(1, |at| at.role = Role::Unconnected), one);
    assert_eq!(role(1, |at| at.role = Role::Connected(2)), one);
    let nobody = "UNIX socket: no such socket";
    assert_eq!(role(5, |at| at.role = Role::Connected(8)), nobody);
    let kinds = "UNIX socket: two of another kind";
    assert_eq!(role(5, |at| at.role = Role::Connected(1)), kinds);
    // Datagrams may go to one that sends its own to somebody else.
    assert_eq!(role(5, |at| at.role = Role::Connected(6)), "fits");
    let datagrams = "UNIX socket: a connection of one that makes none";
    let gone = |at: &mut UnixSocket| at.role = Role::Disconnected(UnixAddress::Unnamed);
    assert_eq!(role(5, gone), datagrams);
    let name = "UNIX socket: one that is found by no name";
    assert_eq!(socket(1, |at| at.is_found = true), name);
    assert_eq!(socket(5, |at| at.bound = None), name);
    assert_eq!(socket(5, |at| at.address = UnixAddress::Unnamed), name);
    let lost = "UNIX socket: the file of one that nobody finds";
    assert_eq!(socket(5, |at| at.is_found = false), lost);
    let place = |at: &mut UnixSocket| at.bound.as_mut().expect("it has one").file = 99;
    assert_eq!(socket(5, place), "UNIX socket: no such file");
    let nowhere = "UNIX socket: no such namespace";
    assert_eq!(socket(0, |at| at.net = 7), "fits");
    assert_eq!(socket(0, |at| at.net = 6), nowhere);
    assert_eq!(socket(0, |at| at.net = 8), nowhere);
}

#[test]
fn a_connection_waits_at_one_listener() {
    let wanted = "UNIX socket: connections that do not wait at one listener";
    let pending = |pending: Vec<u32>| {
        after(move |record| {
            record.unix_sockets[3].role = Role::Listening(Listening {
                backlog: 1,
                pending,
            })
        })
    };
    assert_eq!(pending(vec![3]), "fits");
    for wrong in [vec![], vec![3, 3], vec![5], vec![9]] {
        assert_eq!(pending(wrong), wanted);
    }
}

#[test]
fn messages_have_a_socket() {
    let some = |at: usize, change: fn(&mut Messages)| {
        after(move |record| change(&mut record.messages[at]))
    };
    let order = "messages: messages out of order";
    assert_eq!(after(|record| record.messages.swap(0, 1)), order);
    assert_eq!(some(1, |some| some.messages.clear()), order);
    assert_eq!(some(1, |some| some.socket = 8), "messages: no such socket");
    let closed = "messages: messages for one that takes none";
    assert_eq!(some(1, |some| some.socket = 7), closed);
    assert_eq!(some(0, |some| some.socket = 4), closed);
    let bytes = "waiting bytes: not the bytes of the messages";
    assert_eq!(some(0, |some| some.messages[0].len = 5), bytes);
    assert_eq!(some(0, |some| some.socket = 2), bytes);
    let file = some(0, |some| some.messages[1].files[0] = 99);
    assert_eq!(file, "messages: no such file");
    let taken = "messages: a message that is taken";
    assert_eq!(some(0, |some| some.messages[0].taken = 4), taken);
    assert_eq!(some(1, |some| some.messages[0].taken = 1), taken);
    let sender = |to| after(move |record| record.messages[1].messages[0].sent_by = to);
    assert_eq!(sender(7), "fits");
    assert_eq!(sender(8), "messages: no such socket");
    let stream = "messages: a sender that sends no datagrams";
    assert_eq!(sender(1), stream);
}

#[test]
fn senders_are_known() {
    let peer = after(|record| {
        let peer = record.unix_sockets[0].peer.as_mut();
        peer.expect("it has one").sender.process = 72;
    });
    assert_eq!(peer, "UNIX socket: a sender whom nobody knows");
    let message = after(|record| {
        let sender = record.messages[0].messages[1].sender.as_mut();
        sender.expect("it has one").process = 0;
    });
    assert_eq!(message, "messages: a sender whom nobody knows");
}

#[test]
fn only_a_timer_that_stands_still_has_periods_pass() {
    let wanted = "timerfd: periods that no pause can have had";
    let running = after(|record| record.timerfds[0].countdown.phase = Phase::Running);
    assert_eq!(running, wanted);
    let once = after(|record| record.timerfds[0].countdown.interval = 0);
    assert_eq!(once, wanted);
}

#[test]
fn a_timer_belongs_to_a_process() {
    let timer = |at: usize, change: fn(&mut ProcessTimer)| {
        after(move |record| change(&mut record.timers[at]))
    };
    let order = "timer: timers out of order";
    assert_eq!(after(|record| record.timers.swap(0, 1)), order);
    assert_eq!(timer(1, |it| it.id = 0), order);
    assert_eq!(timer(0, |it| it.id = -1), "timer: no such id");
    let next = after(|record| record.processes[0].next_timer = -1);
    assert_eq!(next, "process: no such id of a timer");
    assert_eq!(timer(3, |it| it.process = 7), "timer: no such process");
    let ended = "timer: one of a process that ended";
    assert_eq!(timer(3, |it| it.process = 3), ended);
    let relative = "timer: a clock that knows no other times";
    assert_eq!(timer(1, |it| it.is_relative = true), relative);
    let none = "timer: no such signal";
    assert_eq!(timer(2, |it| it.signal = 65), none);
    assert_eq!(timer(2, |it| it.signal = 0), none);
    let of = |of: fn() -> Worker| {
        after(move |record| {
            record.timers[2].clock = TimerClock::Cpu(CpuTime {
                of: of(),
                kind: TimeKind::All,
            });
        })
    };
    assert_eq!(of(|| Worker::Process(3)), "fits");
    assert_eq!(of(|| Worker::Process(4)), "timer: no such process");
    assert_eq!(of(|| Worker::Thread(4)), "fits");
    assert_eq!(of(|| Worker::Thread(3)), "timer: no such thread");
    let tells = |tells: fn() -> TimerTells| after(move |record| record.timers[2].tells = tells());
    assert_eq!(tells(|| TimerTells::Thread(1)), "fits");
    assert_eq!(tells(|| TimerTells::Ended(77)), "fits");
    let other = "timer: a thread of another process";
    assert_eq!(tells(|| TimerTells::Thread(2)), other);
    assert_eq!(tells(|| TimerTells::Thread(3)), "timer: no such thread");
    let nobody = "timer: one that stands still for nobody";
    assert_eq!(tells(|| TimerTells::Nobody), nobody);
    let early = timer(3, |it| it.is_unsent = true);
    assert_eq!(early, "timer: a signal before its time");
}

#[test]
fn a_timer_waits_for_one_signal() {
    let wanted = "timer: a signal that its timer did not send";
    let cases: [Damage; 7] = [
        |record| {
            let signal = record.processes[0].pending[1].clone();
            record.processes[0].pending.push(signal);
        },
        // It waits for a thread as well.
        |record| record.processes[0].pending[1].info[16] = 3,
        |record| record.processes[0].pending[1].info[16] = 1,
        |record| record.processes[0].pending[1].info[0] = 35,
        |record| record.timers[0].is_unsent = true,
        |record| {
            let countdown = &mut record.timers[0].countdown;
            (countdown.phase, countdown.passed) = (Phase::Running, 0);
        },
        |record| {
            let signal = record.processes[0].pending[1].clone();
            record.processes[1].pending.push(signal);
        },
    ];
    for change in cases {
        assert_eq!(after(change), wanted);
    }
    // A handler that nobody has drops the signal, and the timer stays where it
    // is.
    let dropped = after(|record| record.processes[0].pending.truncate(1));
    assert_eq!(dropped, "fits");
}

#[test]
fn a_thread_has_registers_of_one_kind() {
    let wanted = "record: not the registers of its threads";
    assert_eq!(after(|record| record.x86_registers.clear()), wanted);
    assert_eq!(after(|record| record.x86_registers[0].thread = 2), wanted);
    let both = |record: &mut Record| {
        record.aarch64_registers = sample::aarch64().aarch64_registers;
    };
    assert_eq!(after(both), wanted);
}

#[test]
fn a_filesystem_in_memory_is_whole() {
    let cases: [(&str, Damage); 35] = [
        ("memory filesystem: numbers out of order", |record| {
            record.memory_filesystems[0].number = 0
        }),
        (
            "memory filesystem: the number of another filesystem",
            |record| record.disk_filesystems[0].number = 2,
        ),
        ("memory inodes: no such filesystem", |record| {
            let mut other = record.memory_inodes[0].clone();
            other.filesystem = 7;
            record.memory_inodes.push(other);
        }),
        ("memory inodes: inodes out of order", |record| {
            inodes(record).swap(1, 2)
        }),
        ("memory inodes: inodes out of order", |record| {
            let again = record.memory_inodes[0].clone();
            record.memory_inodes.push(again);
        }),
        ("memory inodes: no root directory", |record| {
            record.memory_filesystems[0].root = 2
        }),
        ("memory inodes: no root directory", |record| {
            record.memory_filesystems[0].root = 6
        }),
        ("memory inodes: a number that is still free", |record| {
            record.memory_filesystems[0].next_inode = 7
        }),
        ("memory inodes: no such permissions", |record| {
            inodes(record)[1].mode = 0o10000
        }),
        ("memory inodes: no such flags", |record| {
            inodes(record)[1].flags = 0x8
        }),
        ("memory inodes: no such seals", |record| {
            inodes(record)[1].node = MemoryNode::File(MemoryFile {
                len: 0,
                seals: 0x40,
                object: 0,
            })
        }),
        ("memory inodes: a name to come for what has one", |record| {
            inodes(record)[1].is_linkable = true
        }),
        ("memory inodes: a name to come for what has one", |record| {
            inodes(record)[5].is_linkable = true
        }),
        ("memory inodes: a time past its second", |record| {
            inodes(record)[1].changed.nanos = 1_000_000_000
        }),
        ("memory inodes: no such directory", |record| {
            inodes(record)[1].above = 2
        }),
        ("memory inodes: no such object", |record| {
            inodes(record)[1].node = file(9)
        }),
        ("memory inodes: two files with one object", |record| {
            inodes(record)[4].node = file(4)
        }),
        (
            "memory inodes: an object that is no file in memory",
            |record| inodes(record)[4].node = file(1),
        ),
        ("memory inodes: not as many links as names", |record| {
            inodes(record)[1].links = 1
        }),
        ("memory inodes: not as many links as names", |record| {
            inodes(record)[0].links = 2
        }),
        ("memory inodes: a root below another directory", |record| {
            inodes(record)[0].above = 3
        }),
        ("memory inodes: names in a removed directory", |record| {
            names(record, 1)[1].directory = 7;
            names(record, 1)[1].cookie = 0;
        }),
        ("memory names: names out of order", |record| {
            names(record, 0).swap(0, 1)
        }),
        ("memory names: names out of order", |record| {
            record.memory_names.swap(0, 1)
        }),
        ("memory names: no name of a file", |record| {
            names(record, 0)[0].name.0 = b"..".to_vec()
        }),
        ("memory names: no name of a file", |record| {
            names(record, 0)[0].name.0 = b"a/b".to_vec()
        }),
        ("memory names: no name of a file", |record| {
            names(record, 0)[0].name.0 = vec![b'x'; 256]
        }),
        ("memory names: no such directory", |record| {
            names(record, 1)[1].directory = 4
        }),
        ("memory names: a cookie that is still free", |record| {
            names(record, 0)[1].cookie = 5
        }),
        ("memory names: no such inode", |record| {
            names(record, 0)[1].inode = 6
        }),
        (
            "memory names: a directory with another one above",
            |record| inodes(record)[2].above = 7,
        ),
        ("memory names: a name that is there twice", |record| {
            names(record, 1)[1].name.0 = b"b".to_vec()
        }),
        ("memory attributes: attributes out of order", |record| {
            record.memory_attributes[0].attributes.swap(0, 1)
        }),
        ("memory attributes: no such inode", |record| {
            record.memory_attributes[0].attributes[2].inode = 6
        }),
        ("memory attributes: no name of an attribute", |record| {
            record.memory_attributes[0].attributes[2].name.0.clear()
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
}

fn inodes(record: &mut Record) -> &mut Vec<MemoryInode> {
    &mut record.memory_inodes[0].inodes
}

fn names(record: &mut Record, section: usize) -> &mut Vec<MemoryName> {
    &mut record.memory_names[section].names
}

/// Of the second mount.
fn place(record: &mut Record) -> &mut Place {
    record.mounts[1].place.as_mut().unwrap()
}

fn next(record: &mut Record) -> &mut NextNumbers {
    record.next_numbers.as_mut().unwrap()
}

fn file(object: u32) -> MemoryNode {
    MemoryNode::File(MemoryFile {
        len: 0,
        seals: 0,
        object,
    })
}

#[test]
fn names_lead_to_files() {
    let cases: [(&str, Damage); 31] = [
        (
            "kernel filesystem: the number of another filesystem",
            |record| record.kernel_filesystems[0].number = 2,
        ),
        ("mounted filesystem: no such filesystem", |record| {
            record.mounted_filesystems[2].filesystem = 4
        }),
        ("mounted filesystem: no such user namespace", |record| {
            record.mounted_filesystems[2].owner = 3
        }),
        ("mounted filesystem: numbers out of order", |record| {
            record.mounted_filesystems[1].number = 1
        }),
        ("named file: numbers out of order", |record| {
            record.named_files.swap(1, 2)
        }),
        ("named file: no such filesystem", |record| {
            record.named_files[0].mounted = 6
        }),
        (
            "named file: an inode where there is none, or none",
            |record| record.named_files[0].inode = None,
        ),
        (
            "named file: an inode where there is none, or none",
            |record| record.named_files[3].inode = Some(1),
        ),
        (
            "named file: an inode where there is none, or none",
            |record| record.named_files[3].made = None,
        ),
        (
            "named file: an inode where there is none, or none",
            |record| record.named_files[0].made = record.named_files[3].made.clone(),
        ),
        ("named file: no such mode", |record| {
            let made = record.named_files[3].made.as_mut();
            made.expect("the kernel makes it").mode = 0o060_000;
        }),
        ("named file: no such mode", |record| {
            let made = record.named_files[3].made.as_mut();
            made.expect("the kernel makes it").device = 0x8803;
        }),
        ("named file: a file that is removed and there", |record| {
            let made = record.named_files[3].made.as_mut();
            made.expect("the kernel makes it").is_removed = true;
        }),
        ("named file: a filesystem without a root", |record| {
            record.named_files[0].is_gone = true
        }),
        ("named file: a name without a directory", |record| {
            record.named_files[1].directory = 0
        }),
        ("named file: a name without a directory", |record| {
            record.named_files[7].name.0.push(b'x')
        }),
        ("named file: a name without a directory", |record| {
            record.named_files[12].is_gone = true
        }),
        ("named file: a name without a directory", |record| {
            record.named_files[12].made = record.named_files[3].made.clone()
        }),
        ("named file: a file of no such namespace", |record| {
            record.named_files[12].inode = Some(0xf000_00cf)
        }),
        ("named file: a file of no such namespace", |record| {
            record.named_files[12].inode = None
        }),
        ("named file: no such name", |record| {
            record.named_files[8].is_gone = false
        }),
        ("named file: no such name", |record| {
            record.named_files[8].name.0.push(0)
        }),
        ("named file: no such name", |record| {
            record.named_files[6].name.0.push(b'/')
        }),
        ("named file: no such name", |record| {
            record.named_files[1].name.0.clear()
        }),
        ("named file: no such name", |record| {
            record.named_files[1].name.0 = b"..".to_vec()
        }),
        ("named file: no such name", |record| {
            record.named_files[1].name.0.push(b'/')
        }),
        ("named file: no such name", |record| {
            record.named_files[1].name.0.push(0)
        }),
        ("named file: a file before its directory", |record| {
            record.named_files[1].directory = 2
        }),
        ("named file: a file before its directory", |record| {
            record.named_files[1].directory = 9
        }),
        ("named file: a directory of another filesystem", |record| {
            record.named_files[5].directory = 1
        }),
        ("named file: a name in a directory that is gone", |record| {
            record.named_files[5].is_gone = true;
            record.named_files[6].is_gone = false
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
}

#[test]
fn mounts_make_a_tree() {
    let cases: [(&str, Damage); 55] = [
        ("mount: numbers out of order", |record| {
            record.mounts.swap(1, 2)
        }),
        ("mount: no such filesystem", |record| {
            record.mounts[1].mounted = 6
        }),
        ("mount: a mount of an internal filesystem", |record| {
            record.mounts[0].mounted = 4
        }),
        ("mount: no such file", |record| record.mounts[1].root = 99),
        ("mount: a file of another filesystem", |record| {
            record.mounts[1].root = 1
        }),
        ("mount: no such user namespace", |record| {
            record.mounts[1].owners = 3
        }),
        (
            "mount: a user namespace without users or groups",
            |record| record.mounts[1].owners = 2,
        ),
        ("mount: a file of a process", |record| {
            let made = record.named_files[3].made.as_mut();
            made.expect("the kernel makes it").is_of_process = true;
        }),
        ("mount: a file of a process", |record| {
            let file = NamedFile {
                number: 19,
                name: Bytes(b"98".to_vec()),
                is_gone: false,
                ..record.named_files[9].clone()
            };
            super::without_served(record);
            record.named_files.push(file);
            record.mounts[2].place = Some(Place { mount: 2, file: 19 });
        }),
        ("mount: no such flags", |record| record.mounts[1].flags = 16),
        ("mount: no such flags", |record| {
            record.mounts[1].kept_flags = 16
        }),
        ("mount: no such propagation", |record| {
            record.mounts[1].peers = 5
        }),
        ("mount: no such propagation", |record| {
            record.mounts[2].peers = 5
        }),
        // Two groups that hear from each other.
        ("mount: no such propagation", |record| {
            record.mounts[0].master = 6
        }),
        ("mount: a place out of the tree", |record| {
            record.mounts[0].tree = None
        }),
        ("mount: a tree without one bottom", |record| {
            record.mounts[2].place = None
        }),
        ("mount: a tree without one bottom", |record| {
            record.mounts[3].is_internal = false;
            record.mounts[3].tree = Some(INITIAL)
        }),
        ("mount: a tree without one bottom", |record| {
            record.mounts[3].is_internal = false;
            record.mounts[3].tree = Some(2)
        }),
        ("mount: a tree without one bottom", |record| {
            record.mounts.truncate(4)
        }),
        ("mount: a tree without one bottom", |record| {
            let trees = record.mounts.iter_mut();
            trees
                .filter_map(|mount| mount.tree.as_mut())
                .filter(|tree| **tree != 9)
                .for_each(|tree| *tree ^= 2)
        }),
        ("mount: a tree without one bottom", |record| {
            record.mounts.truncate(9)
        }),
        ("mount: a tree without one bottom", |record| {
            let second = Mount {
                number: 11,
                id: 13,
                ..record.mounts[9].clone()
            };
            record.mounts.insert(10, second);
        }),
        ("mount: no such namespace", |record| {
            record.apart_trees.clear()
        }),
        (
            "tree of mounts apart: the number of a namespace",
            |record| record.apart_trees[0].number = 8,
        ),
        ("tree of mounts apart: no such user namespace", |record| {
            record.apart_trees[0].owner = 3
        }),
        ("tree of mounts apart: numbers out of order", |record| {
            let again = record.apart_trees[0].clone();
            record.apart_trees.push(again);
        }),
        ("holder of a tree of mounts: no such file", |record| {
            record.tree_holders[0].file = 99
        }),
        (
            "holder of a tree of mounts: a file that has no tree",
            |record| record.tree_holders[0].file = 1,
        ),
        (
            "holder of a tree of mounts: a file that has no tree",
            |record| holder_of(record).flags = 0,
        ),
        (
            "holder of a tree of mounts: numbers out of order",
            |record| {
                let again = record.tree_holders[0].clone();
                record.tree_holders.push(again);
            },
        ),
        (
            "holder of a tree of mounts: a tree without one holder",
            |record| record.tree_holders[0].tree = 8,
        ),
        (
            "holder of a tree of mounts: a tree without one holder",
            |record| record.tree_holders.clear(),
        ),
        (
            "holder of a tree of mounts: a tree without one holder",
            |record| {
                record.files[33].flags = holder_of(record).flags;
                let second = TreeHolder { file: 34, tree: 9 };
                record.tree_holders.insert(0, second);
            },
        ),
        ("mount: no such namespace", |record| {
            record.mounts[4].tree = Some(1)
        }),
        ("mount: no such namespace", |record| {
            record.mounts[4].tree = Some(3)
        }),
        ("mount: a place out of the tree", |record| {
            record.mounts[1].tree = None
        }),
        ("mount: a place out of the tree", |record| {
            record.mounts[5].tree = Some(INITIAL)
        }),
        ("mount: a place out of the tree", |record| {
            record.mounts[5].place = Some(Place { mount: 4, file: 6 })
        }),
        ("mount: an id that is there twice", |record| {
            record.mounts[1].id = record.mounts[3].id
        }),
        ("mount: an id that is there twice", |record| {
            record.mounts[1].id = 0
        }),
        ("mount: an id that is there twice", |record| {
            record.mounted_filesystems[3].internal = Some(22)
        }),
        ("mount: an id that is there twice", |record| {
            next(record).namespace_files = Some(22)
        }),
        ("mount: a mount before the one below", |record| {
            place(record).mount = 2
        }),
        ("mount: a mount before the one below", |record| {
            place(record).mount = 3
        }),
        // Two mounts on each other.
        ("mount: a mount before the one below", |record| {
            record.mounts[1].place = Some(Place { mount: 3, file: 7 });
            record.mounts[2].place = Some(Place { mount: 2, file: 4 });
        }),
        ("mount: no such mount", |record| place(record).mount = 0),
        ("mount: no such mount", |record| {
            *place(record) = Place { mount: 0, file: 8 }
        }),
        ("mount: no such file", |record| place(record).file = 99),
        ("mount: a file of another filesystem", |record| {
            place(record).file = 4
        }),
        ("mount: two mounts in one place", |record| {
            record.mounts[2].place = record.mounts[1].place.clone()
        }),
        ("next numbers: a number that is taken", |record| {
            next(record).mount = 25
        }),
        ("next numbers: a number that is taken", |record| {
            record.mounted_filesystems[3].internal = Some(next(record).mount)
        }),
        ("next numbers: a number that is taken", |record| {
            next(record).namespace_files = Some(next(record).mount)
        }),
        ("next numbers: a number that is taken", |record| {
            next(record).group = 6
        }),
        ("next numbers: a number that is taken", |record| {
            next(record).group = 5
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
    // Two may sit on one directory, one on the other.
    let stacked = |record: &mut Record| {
        record.mounts[2].place = Some(Place { mount: 2, file: 4 });
    };
    assert_eq!(after(stacked), "fits");
}

#[test]
fn mounts_come_with_the_next_numbers() {
    let mut record = sample::x86();
    record.next_numbers = None;
    let (bytes, sum) = bytes_of(&record);
    let why = read(&bytes, sum).unwrap_err();
    assert_eq!(why.to_string(), "next numbers: not there once");
    record.mounts.clear();
    let (bytes, sum) = bytes_of(&record);
    assert_eq!(read(&bytes, sum), Ok(record));
}

/// All that a program has a file for names a mount of that and a name in it.
#[test]
fn programs_have_places() {
    fn wrong(record: &mut Record, at: usize) -> &mut Place {
        let To::Line(line) = &mut record.files[0].to else {
            panic!("the first file is a terminal");
        };
        let of_object = match &mut record.objects[0].contents {
            Contents::File(place) => place,
            _ => panic!("the first object is a file"),
        };
        let places = &mut record.places[0];
        let all = [
            of_object,
            record.spaces[1].executable.as_mut().unwrap(),
            &mut line.node.place,
            &mut places.root,
            &mut places.working,
        ];
        all.into_iter().nth(at).unwrap()
    }
    let sections = ["object", "address space", "file", "places", "places"];
    for (at, section) in sections.into_iter().enumerate() {
        let file = after(|record| wrong(record, at).file = 99);
        assert_eq!(file, alloc::format!("{section}: no such file"));
        let mount = after(|record| wrong(record, at).mount = 11);
        assert_eq!(mount, alloc::format!("{section}: no such mount"));
        let other = after(|record| *wrong(record, at) = Place { mount: 2, file: 1 });
        assert_eq!(
            other,
            alloc::format!("{section}: a file of another filesystem")
        );
    }
    let none = after(|record| record.spaces[0].executable = None);
    assert_eq!(none, "fits");
}

#[test]
fn files_have_their_own_pages() {
    let len = after(|record| record.objects[0].len = 1);
    assert_eq!(len, "object: a length that is the file's");
    let pages = after(|record| record.runs[3].owner = Owner::Object(1));
    assert_eq!(pages, "pages: a page past the end of its object");
}

/// Two directories that are in each other have a name each, and nobody finds
/// either.
#[test]
fn directories_lead_to_the_root() {
    let around = after(|record| {
        // The removed one is in 3, and 3 in that one.
        names(record, 0).remove(0);
        inodes(record)[0].links = 2;
        inodes(record)[2].above = 7;
        inodes(record)[2].links = 3;
        inodes(record)[5].links = 3;
        let name = |directory, cookie, inode| MemoryName {
            directory,
            cookie,
            name: Bytes(b"in".to_vec()),
            inode,
        };
        names(record, 1).push(name(3, 3, 7));
        names(record, 1).push(name(7, 0, 3));
    });
    assert_eq!(around, "memory inodes: a directory below itself");
    let two_names = after(|record| {
        let mut again = names(record, 0)[0].clone();
        (again.cookie, again.name.0) = (1, b"again".to_vec());
        names(record, 0).insert(1, again);
        inodes(record)[0].links = 4;
    });
    assert_eq!(two_names, "memory inodes: a directory with two names");
}

#[test]
fn a_socket_fits_its_port() {
    let first =
        |change: fn(&mut TcpSocket)| after(move |record| change(&mut record.tcp_sockets[0]));
    let family = first(|socket| socket.is_v6 = false);
    assert_eq!(family, "tcp socket: an address of another family");
    let port = "tcp socket: a port that it does not have";
    assert_eq!(first(|socket| socket.hold = None), port);
    assert_eq!(first(|socket| socket.local = None), port);
    let nowhere = first(|socket| (socket.local, socket.hold) = (None, None));
    assert_eq!(nowhere, "tcp socket: one that listens nowhere");
    let second = |place| {
        after(move |record| {
            let [first, second, ..] = &mut record.tcp_sockets[..] else {
                panic!("a sample with others");
            };
            second.local = first.local.clone();
            second.is_v6 = true;
            second.hold = first.hold.clone();
            let Some(PortShare::Own(hold)) = &mut second.hold else {
                panic!("a sample with another port");
            };
            hold.place = place;
        })
    };
    assert_eq!(second(0), "fits");
    assert_eq!(second(1), "tcp socket: two at one place of a port");
}

#[test]
fn a_socket_has_one_file() {
    let wanted = "file: not one file for each socket";
    let to = |file: usize, to: fn() -> To| after(move |record| record.files[file].to = to());
    assert_eq!(to(6, || To::TcpSocket(1)), wanted);
    assert_eq!(to(6, || To::Signals(0)), wanted);
    let none = to(6, || To::TcpSocket(9));
    assert_eq!(none, "file: no such socket");
}

#[test]
fn there_is_one_network() {
    let mut record = sample::x86();
    record.network = None;
    assert_eq!(parse(&bytes_of(&record).0), Ok(record));
}

fn node(record: &mut Record) -> &mut Node {
    match &mut record.files[19].to {
        To::Node(node) => node,
        _ => unreachable!(),
    }
}

fn notice(record: &mut Record) -> &mut Notice {
    record.files[19].notice.as_mut().unwrap()
}

#[test]
fn open_files_name_what_is_there() {
    let cases: [(&str, Damage); 12] = [
        ("file: no such file", |record| node(record).place.file = 99),
        ("file: no such credentials", |record| {
            let To::Line(line) = &mut record.files[0].to else {
                unreachable!()
            };
            line.node.opener = 3;
        }),
        ("file: no such credentials", |record| {
            node(record).opener = 3
        }),
        ("file: no such error", |record| {
            node(record).errors[1] = 4096
        }),
        ("file: no such signal", |record| notice(record).signal = 65),
        ("file: no such process", |record| {
            notice(record).to = Hearer::Process(4)
        }),
        ("file: no such thread", |record| {
            notice(record).to = Hearer::Thread(3)
        }),
        ("file: no such credentials", |record| {
            notice(record).chooser.as_mut().unwrap().credentials = 3
        }),
        ("file: no such process", |record| {
            notice(record).chooser.as_mut().unwrap().process = 9
        }),
        ("lease: a file without a place", |record| {
            record.leases[0].file = 1
        }),
        ("lease: no such file", |record| record.leases[0].file = 99),
        ("lease: leases out of order", |record| {
            record.leases.push(record.leases[0].clone())
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
    let mut without = sample::x86();
    node(&mut without).opener = 0;
    notice(&mut without).chooser.as_mut().unwrap().process = 0;
    assert_eq!(sample::check(&without), Ok(()));
    for gone in [Hearer::Thread(0), Hearer::Process(0), Hearer::Group(0)] {
        notice(&mut without).to = gone;
        assert_eq!(sample::check(&without), Ok(()));
    }
}

#[test]
fn locks_are_in_order() {
    let cases: [(&str, Damage); 13] = [
        ("locks: no such file", |record| record.locks[2].file = 99),
        ("locks: no such table", |record| {
            record.locks[1].descriptors = 2
        }),
        ("locks: a lock of another owner", |record| {
            record.locks[1].locks[1].process = -1
        }),
        ("locks: a lock of another owner", |record| {
            record.locks[0].locks[0].process = 0
        }),
        ("locks: a lock of another owner", |record| {
            record.locks[0].is_whole = false
        }),
        ("locks: a lock on a part of a whole", |record| {
            record.locks[0].locks[0].first = 1
        }),
        ("locks: a lock on a part of a whole", |record| {
            record.locks[2].is_whole = true
        }),
        ("locks: bytes out of order", |record| {
            record.locks[1].locks.swap(0, 1)
        }),
        ("locks: bytes out of order", |record| {
            record.locks[1].locks[0].last = 10
        }),
        ("locks: bytes out of order", |record| {
            record.locks[2].locks[0].last += 1
        }),
        ("locks: bytes out of order", |record| {
            record.locks[1].locks.clear()
        }),
        ("locks: locks out of order", |record| {
            record.locks[2].locks[0].first = 99
        }),
        ("locks: locks out of order", |record| {
            record.locks.swap(0, 1)
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
}

/// The file has shared locks up to byte 9 and others up to 99.
#[test]
fn locks_of_two_owners_exclude_each_other() {
    const WRONG: &str = "locks: two that exclude each other";
    let cases = [
        (5, 6, false, "fits"),
        (5, 6, true, WRONG),
        (9, 9, true, WRONG),
        (9, 10, false, WRONG),
        (99, 200, false, WRONG),
        (100, 4095, true, "fits"),
        (100, 4096, false, WRONG),
    ];
    for (first, last, is_exclusive, wanted) in cases {
        let own = Locks {
            file: 20,
            descriptors: 0,
            is_whole: false,
            locks: vec![Lock {
                first,
                last,
                is_exclusive,
                process: -1,
            }],
        };
        let said = after(|record| {
            super::nfsd::take_away(record);
            record.locks.insert(0, own);
        });
        assert_eq!(said, wanted, "{first} to {last}");
    }
}

/// Whether a disk has a file is known to who mounts that.
#[test]
fn whatever_is_named_in_memory_is_there() {
    let watch = |at: usize| after(|record| record.watches[at].watches[0].inode = 1 << 40);
    assert_eq!(watch(0), "fits");
    assert_eq!(watch(1), "watches: no such inode");
    let named = |filesystem| {
        after(|record| {
            let mounted = record.mounted_filesystems.iter();
            let own = mounted.filter(|own| own.filesystem == filesystem);
            let own: Vec<u32> = own.map(|own| own.number).collect();
            let mut files = record.named_files.iter_mut();
            let file = files.find(|file| own.contains(&file.mounted) && file.directory != 0);
            file.expect("a file").inode = Some(1 << 40);
        })
    };
    assert_eq!(named(1), "fits");
    assert_eq!(named(2), "named file: no such inode");
}

#[test]
fn an_instance_watches_a_file_once() {
    let again = |record: &mut Record| {
        let [first, second, ..] = &mut record.watches[..] else {
            panic!("two parts");
        };
        let (first, second) = (&first.watches[0], &mut second.watches[0]);
        (second.filesystem, second.inode) = (first.filesystem, first.inode);
    };
    assert_eq!(after(again), "watches: two on one file");
}

#[test]
fn a_name_leads_to_one_socket() {
    fn named(number: usize, change: impl FnOnce(&mut UnixSocket)) -> String {
        after(|record| {
            let listening = &record.unix_sockets[3];
            let (address, net) = (listening.address.clone(), listening.net);
            let own = &mut record.unix_sockets[number];
            (own.address, own.is_found, own.net) = (address, true, net);
            change(own);
        })
    }
    assert_eq!(named(4, |_| {}), "UNIX socket: two with one name");
    assert_eq!(named(4, |own| own.net = INITIAL), "fits");
    assert_eq!(
        named(4, |own| own.address = abstract_name(b"other")),
        "fits"
    );
    assert_eq!(named(6, |_| {}), "fits", "each kind has its own");
    let one_file = after(|record| {
        let (address, bound) = {
            let own = &record.unix_sockets[5];
            (own.address.clone(), own.bound.clone())
        };
        let own = &mut record.unix_sockets[6];
        (own.address, own.bound, own.is_found) = (address, bound, true);
    });
    assert_eq!(one_file, "UNIX socket: two at one file");
}

fn abstract_name(name: &[u8]) -> UnixAddress {
    UnixAddress::Abstract(Bytes(name.to_vec()))
}

/// As in a record of version 1, which did not say who took it.
#[test]
fn a_whole_lock_may_be_of_somebody_unknown() {
    let change = |record: &mut Record| record.locks[0].locks[0].process = -1;
    assert_eq!(after(change), "fits");
}

/// So that whoever leaves them knows where to go on in another.
#[test]
fn a_section_has_room_for_so_many_locks() {
    let mut record = sample::x86();
    let locks = &mut record.locks[1].locks;
    let mut lock = locks[0].clone();
    *locks = (0..Locks::MOST as u64)
        .map(|at| {
            (lock.first, lock.last) = (at, at);
            lock.clone()
        })
        .collect();
    assert!(record.write(Whole::default()).is_ok());
    record.locks[1].locks.push(lock);
    let error = record.write(Whole::default()).err().unwrap().to_string();
    assert_eq!(error, "locks: longer than a section may be");
}

#[test]
fn domains_have_layers_and_rules() {
    let cases: [(&str, Damage); 20] = [
        ("Landlock ruleset: numbers out of order", |record| {
            record.rulesets[1].number = 1
        }),
        ("Landlock ruleset: no such rights", |record| {
            record.rulesets[0].files |= 1 << 17
        }),
        ("Landlock ruleset: no such rights", |record| {
            record.rulesets[0].ports |= 1 << 4
        }),
        ("Landlock ruleset: no such rights", |record| {
            record.rulesets[1].scoped |= 1 << 2
        }),
        ("Landlock ruleset: one that takes nothing", |record| {
            record.rulesets[1].scoped = 0
        }),
        ("Landlock rules: no such ruleset", |record| {
            record.landlock_rules[1].ruleset = 3
        }),
        ("Landlock rules: no rules", |record| {
            record.landlock_rules[0].files.clear()
        }),
        ("Landlock rules: no such file", |record| {
            record.landlock_rules[0].files[1].file = 99
        }),
        ("Landlock rules: a file of a process", |record| {
            // As one that is not gone.
            record.named_files[9].is_gone = false;
            record.landlock_rules[0].files[1].file = 10
        }),
        ("Landlock rules: rights that it does not take", |record| {
            record.landlock_rules[0].files[0].rights = 1 << 3
        }),
        ("Landlock rules: rights that it does not take", |record| {
            record.landlock_rules[1].ports[1].rights = 1 << 2
        }),
        ("Landlock rules: rights that it does not take", |record| {
            record.landlock_rules[1].ports[1].rights = 0
        }),
        ("Landlock rules: rules out of order", |record| {
            record.rulesets[1].files = 7;
            record.landlock_rules[0].ruleset = 2;
            record.landlock_rules[0].files[1].rights = 1
        }),
        ("Landlock layer: numbers out of order", |record| {
            record.layers.swap(0, 1)
        }),
        ("Landlock layer: no such ruleset", |record| {
            record.layers[0].ruleset = 3
        }),
        ("Landlock layer: one before that around it", |record| {
            record.layers[1].outer = 3
        }),
        ("Landlock layer: no such domain", |record| {
            record.layers[1].number = 5;
            record.layers[2].number = 6;
            record.layers[2].outer = 4
        }),
        ("Landlock layer: one that is too deep", |record| {
            let more = (4..=19).map(|number| Layer {
                number,
                outer: number - 1,
                ruleset: 2,
            });
            record.layers.extend(more.collect::<Vec<_>>())
        }),
        ("credentials: no such domain", |record| {
            record.credentials[0].domain = 4
        }),
        ("UNIX socket: no such domain", |record| {
            record.unix_sockets[6].domain = 4
        }),
    ];
    for (error, change) in cases {
        assert_eq!(after(change), error);
    }
    // One less is as deep as it gets.
    let deep = after(|record| {
        let more = (4..=19).map(|number| Layer {
            number,
            outer: if number == 4 { 0 } else { number - 1 },
            ruleset: 2,
        });
        record.layers.extend(more.collect::<Vec<_>>())
    });
    assert_eq!(deep, "fits");
}

#[test]
fn a_section_has_room_for_so_many_rules() {
    let mut record = sample::x86();
    record.landlock_rules[0].files = vec![Beneath { file: 6, rights: 4 }; Rules::MOST];
    assert!(record.write(Whole::default()).is_ok());
    record.landlock_rules[0]
        .files
        .push(Beneath { file: 6, rights: 4 });
    record.landlock_rules[0]
        .files
        .push(Beneath { file: 6, rights: 4 });
    let error = record.write(Whole::default()).err().unwrap().to_string();
    assert_eq!(error, "Landlock rules: longer than a section may be");
}

fn watch(record: &mut Record) -> &mut Watch {
    &mut record.watches[0].watches[0]
}

fn event(record: &mut Record, at: usize) -> &mut Event {
    &mut record.heard[0].events[at]
}

#[test]
fn files_with_the_same_numbers_may_be_watched() {
    let with = |kind: &[u8]| {
        after(|record| {
            let own = &mut record.kernel_filesystems[0];
            own.kind = Bytes(kind.to_vec());
            own.shows = Shows::All;
            watch(record).filesystem = record.kernel_filesystems[0].number;
        })
    };
    assert_eq!(with(b"cgroup2"), "fits");
    assert_eq!(with(b"rpc_pipefs"), "fits");
    assert_eq!(with(b"proc"), "watches: no such filesystem");
}

#[test]
fn watches_are_of_an_instance() {
    let cases: [(&str, Damage); 21] = [
        ("file: a descriptor below 0", |record| {
            let To::Watcher(watcher) = &mut record.files[20].to else {
                unreachable!()
            };
            watcher.last = -1;
        }),
        ("watches: no such file", |record| {
            record.watches[1].file = 99
        }),
        ("watches: a file that watches nothing", |record| {
            record.watches[0].file = 3
        }),
        ("watches: descriptors out of order", |record| {
            watch(record).descriptor = 0
        }),
        ("watches: descriptors out of order", |record| {
            watch(record).descriptor = 10
        }),
        ("watches: descriptors out of order", |record| {
            record.watches[0].watches.clear()
        }),
        ("watches: descriptors out of order", |record| {
            let same = watch(record).clone();
            record.watches[0].watches.push(same);
        }),
        ("watches: no such events", |record| {
            watch(record).mask |= 1 << 12
        }),
        ("watches: no such events", |record| {
            watch(record).mask |= 1 << 30
        }),
        ("watches: no such filesystem", |record| {
            watch(record).filesystem = 3
        }),
        ("watches: a filesystem that is mounted nowhere", |record| {
            let mut other = record.disk_filesystems[0].clone();
            (other.number, other.device) = (4, other.device + 1);
            record.disk_filesystems.insert(1, other);
            watch(record).filesystem = 4
        }),
        ("watches: watches out of order", |record| {
            watch(record).descriptor = 5
        }),
        ("events of watches: a file that watches nothing", |record| {
            record.heard[0].file = 1
        }),
        ("events of watches: no events", |record| {
            record.heard[0].events.clear()
        }),
        ("events of watches: an event of no watch", |record| {
            event(record, 0).watch = 10
        }),
        ("events of watches: an event of no watch", |record| {
            event(record, 0).watch = 0
        }),
        ("events of watches: an event of no watch", |record| {
            event(record, 1).watch = -1
        }),
        ("events of watches: an event of no watch", |record| {
            event(record, 2).watch = 5
        }),
        ("events of watches: no such event", |record| {
            event(record, 1).mask |= 1 << 31
        }),
        ("events of watches: no such name", |record| {
            event(record, 1).name.0[1] = 0
        }),
        ("events of watches: no such name", |record| {
            event(record, 1).name.0 = vec![b'x'; Event::NAME + 1]
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
}

/// So that whoever leaves them knows where to go on in another.
#[test]
fn a_section_has_room_for_so_many_watches_and_events() {
    let mut record = sample::x86();
    let one = watch(&mut record).clone();
    record.watches[0].watches = vec![one.clone(); Watches::MOST];
    let longest = Event {
        name: Bytes(vec![b'x'; Event::NAME]),
        ..event(&mut record, 1).clone()
    };
    record.heard[0].events = vec![longest; Heard::MOST];
    assert!(record.write(Whole::default()).is_ok());
    record.watches[0].watches.push(one);
    let error = record.write(Whole::default()).err().unwrap().to_string();
    assert_eq!(error, "watches: longer than a section may be");
}

fn written(record: &mut Record) -> &mut Written {
    match &mut record.files[21].to {
        To::Written(written) => written,
        _ => unreachable!(),
    }
}

#[test]
fn text_is_of_a_file_that_somebody_reads() {
    let cases: [(&str, Damage); 8] = [
        ("file: no such credentials", |record| {
            written(record).node.opener = 0
        }),
        ("file: no such error", |record| {
            written(record).node.errors[0] = 4096
        }),
        ("file: no such file", |record| {
            written(record).node.place.file = 99
        }),
        ("unread text: no such file", |record| {
            record.unread[0].file = 99
        }),
        ("unread text: a text of another file", |record| {
            record.unread[0].file = 3
        }),
        ("unread text: a text that is over", |record| {
            written(record).is_over = true
        }),
        ("unread text: a text that is over", |record| {
            record.unread[0].text.0.clear()
        }),
        ("unread text: texts out of order", |record| {
            let number = record.files.len() as u32 + 1;
            let mut other = record.files[21].clone();
            other.number = number;
            record.files.push(other);
            let mut text = record.unread[0].clone();
            text.file = number;
            record.unread.insert(0, text);
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
    let mut record = sample::x86();
    record.unread[0].text.0 = vec![b'x'; Unread::MOST];
    assert!(record.write(Whole::default()).is_ok());
}

#[test]
fn a_firmware_variable_is_in_its_filesystem() {
    let cases: [(&str, Damage); 6] = [
        (
            "file of a firmware variable: no such filesystem",
            |record| record.variable_files[0].filesystem = 8,
        ),
        (
            "file of a firmware variable: no such filesystem",
            |record| record.variable_files[0].filesystem = 3,
        ),
        (
            "file of a firmware variable: no such permissions",
            |record| record.variable_files[0].mode = 0o10_000,
        ),
        (
            "file of a firmware variable: a directory that nobody may change",
            |record| record.variable_files[0].name.0.clear(),
        ),
        (
            "file of a firmware variable: files out of order",
            |record| {
                let one = record.variable_files[0].clone();
                record.variable_files.push(one);
            },
        ),
        ("fits", |record| {
            let mut directory = record.variable_files[0].clone();
            directory.name.0.clear();
            directory.is_immutable = false;
            record.variable_files.insert(0, directory);
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
}

#[test]
fn readers_of_the_log_are_where_it_was() {
    fn log(record: &mut Record) -> &mut Log {
        record.log.as_mut().expect("the log of the sample")
    }
    const PAST: &str = "log: a reader past the end";
    let cases: [(&str, Damage); 11] = [
        ("log: more messages than there were", |record| {
            log(record).next = 1
        }),
        (PAST, |record| log(record).shown_from = 10),
        (PAST, |record| log(record).read_from = 10),
        ("log: a part of no message", |record| {
            log(record).read_from = 9
        }),
        ("log: a message that is too long", |record| {
            log(record).messages[1].text.0 = vec![b'x'; LogMessage::TEXT + 1]
        }),
        ("reader of the log: no such file", |record| {
            record.log_readers[0].file = 99
        }),
        ("reader of the log: a file without a place", |record| {
            record.log_readers[0].file = 21
        }),
        ("reader of the log: a reader past the end", |record| {
            record.log_readers[0].next = 10
        }),
        ("reader of the log: no log", |record| record.log = None),
        ("reader of the log: readers out of order", |record| {
            let one = record.log_readers[0].clone();
            record.log_readers.push(one);
        }),
        ("reader of the log: readers out of order", |record| {
            let mut one = record.log_readers[0].clone();
            one.file = 22;
            record.log_readers.insert(0, one);
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
    // All of these are at the end, and the first of all messages is there.
    let mut record = sample::x86();
    let log = log(&mut record);
    (log.next, log.shown_from, log.read_from, log.had) = (2, 2, 2, 0);
    log.messages[0].text.0 = vec![b'x'; LogMessage::TEXT];
    record.log_readers[0].next = 2;
    assert_eq!(sample::check(&record), Ok(()));
}

#[test]
fn requests_wait_for_what_is_there() {
    fn own(record: &mut Record) -> &mut Requests {
        &mut record.requests[0]
    }
    let cases: [(&str, Damage); 15] = [
        ("requests of io_setup: no such address space", |record| {
            own(record).space = 3
        }),
        ("requests of io_setup: no such object", |record| {
            own(record).ring = 99
        }),
        (
            "requests of io_setup: an object that is no ring",
            |record| own(record).ring = 3,
        ),
        (
            "requests of io_setup: an event past the end of the ring",
            |record| own(record).tail = 255,
        ),
        (
            "requests of io_setup: more requests than the ring has room for",
            |record| {
                let one = own(record).polls[1].clone();
                own(record).polls = vec![one; 255];
            },
        ),
        ("requests of io_setup: no such file", |record| {
            own(record).polls[1].file = 99
        }),
        ("requests of io_setup: no such events", |record| {
            own(record).polls[1].events = 1 << 16
        }),
        ("requests of io_setup: no such eventfd", |record| {
            own(record).polls[0].eventfd = 2
        }),
        ("requests of io_setup: no such thread", |record| {
            own(record).polls[0].thread = 3
        }),
        ("requests of io_setup: a ring of two", |record| {
            let mut other = own(record).clone();
            other.address = None;
            record.requests.push(other);
        }),
        ("requests of io_setup: two at one address", |record| {
            let mut ring = record.objects[5].clone();
            ring.number = 99;
            record.objects.push(ring);
            let owner = Owner::Object(99);
            let runs = record.runs[6].runs.iter().cloned();
            let runs = runs.map(|run| Run {
                frame: run.frame + 1,
                ..run
            });
            let runs = runs.collect();
            record.runs.push(Runs { owner, runs });
            let mut other = own(record).clone();
            other.ring = 99;
            record.requests.push(other);
        }),
        ("object: a ring that is not whole", |record| {
            record.runs[6].runs.pop();
        }),
        ("object: a ring that is not whole", |record| {
            record.objects[5].len -= 1
        }),
        ("object: a ring that is not whole", |record| {
            record.objects[5].len = 0;
            record.runs.remove(6);
        }),
        (
            "memory inodes: an object that is no file in memory",
            |record| {
                inodes(record)[1].node = MemoryNode::File(MemoryFile {
                    len: 0,
                    seals: 0,
                    object: 6,
                })
            },
        ),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
    // One slot stays empty.
    let mut record = sample::x86();
    let one = own(&mut record).polls[1].clone();
    (own(&mut record).tail, own(&mut record).polls) = (254, vec![one; 254]);
    assert_eq!(sample::check(&record), Ok(()));
}

#[test]
fn control_groups_make_a_tree() {
    fn group(record: &mut Record) -> &mut Group {
        &mut record.control_groups[1]
    }
    const NAME: &str = "control group: no such name";
    let cases: [(&str, Damage); 22] = [
        ("control group: numbers out of order", |record| {
            record.control_groups.swap(1, 2)
        }),
        ("control group: a number that is not given out", |record| {
            record.groups = Some(Groups { last: 9 })
        }),
        ("control group: a number that is not given out", |record| {
            record.groups = None
        }),
        ("control group: no such permissions", |record| {
            group(record).directory.own.mode = 0o40_755
        }),
        ("control group: a period without a length", |record| {
            group(record).time.period = 0
        }),
        ("control group: no such root", |record| {
            record.control_groups[0].above = 7
        }),
        ("control group: no such root", |record| {
            record.control_groups[0].name.0 = b"x".to_vec()
        }),
        ("control group: no such root", |record| {
            record.control_groups[0].is_removed = true
        }),
        ("control group: no such root", |record| {
            record.control_groups[0].is_to_freeze = true
        }),
        ("control group: no such control group", |record| {
            group(record).above = 0
        }),
        ("control group: no such control group", |record| {
            group(record).above = 8
        }),
        ("control group: a group before the one above it", |record| {
            group(record).above = 9
        }),
        ("control group: a group before the one above it", |record| {
            group(record).above = 7;
            record.control_groups[2].above = 10;
        }),
        (
            "control group: a group below one that is removed",
            |record| group(record).is_removed = true,
        ),
        (NAME, |record| group(record).name.0.clear()),
        (NAME, |record| group(record).name.0 = b"..".to_vec()),
        (NAME, |record| group(record).name.0 = b"a/b".to_vec()),
        (NAME, |record| group(record).name.0 = b"a\nb".to_vec()),
        (NAME, |record| group(record).name.0 = vec![b'x'; 256]),
        (
            "control group: a controller that the one above does not give",
            |record| group(record).controllers = GroupControllers::CPU,
        ),
        ("control group: two with one name", |record| {
            record.control_groups[2].is_removed = false
        }),
        ("fits", |record| {
            group(record).name.0 = vec![b'x'; 255];
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "{at}");
    }
}

#[test]
fn only_a_group_that_is_counted_has_disks() {
    fn disks(record: &mut Record) -> &mut GroupDisks {
        &mut record.group_disks[0]
    }
    const NOT_COUNTED: &str = "disks of a control group: a group whose requests nobody counts";
    const WEIGHT: &str = "disks of a control group: no such weight";
    let cases: [(&str, Damage); 11] = [
        ("disks of a control group: numbers out of order", |record| {
            let twice = disks(record).clone();
            record.group_disks.push(twice)
        }),
        (
            "disks of a control group: no such control group",
            |record| disks(record).group = 8,
        ),
        (NOT_COUNTED, |record| disks(record).group = Group::ROOT),
        (NOT_COUNTED, |record| disks(record).group = 10),
        (NOT_COUNTED, |record| {
            let all = GroupControllers::MEMORY.with(GroupControllers::PIDS);
            record.control_groups[0].controllers = all
        }),
        (WEIGHT, |record| disks(record).weight = 0),
        (WEIGHT, |record| disks(record).weight = 10_001),
        (WEIGHT, |record| disks(record).disks[0].weight = Some(0)),
        ("disks of a control group: disks out of order", |record| {
            disks(record).disks.swap(0, 1)
        }),
        ("disks of a control group: disks out of order", |record| {
            disks(record).disks[0].device = 0xfd01
        }),
        ("fits", |record| disks(record).disks.clear()),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "{at}");
    }
}

/// A kernel that reads version 1 has no `io` controller, and goes on with groups
/// that do not use it.
#[test]
fn only_a_group_with_io_needs_version_2() {
    let mut group = sample::x86().control_groups.remove(0);
    assert_eq!(group.version(), 2);
    group.controllers = GroupControllers::MEMORY;
    assert_eq!(group.version(), 1);
}

#[test]
fn who_is_in_a_control_group_names_one() {
    let cases: [(&str, Damage); 20] = [
        ("process: no such control group", |record| {
            record.processes[0].control_group = 8
        }),
        ("process: no such control group", |record| {
            record.processes[0].control_group = 0
        }),
        (
            "process: one that runs in a control group that is removed",
            |record| record.processes[0].control_group = 9,
        ),
        ("tcp socket: no such control group", |record| {
            record.tcp_sockets[0].control_group = 8
        }),
        ("udp socket: no such control group", |record| {
            record.udp_sockets[0].control_group = 8
        }),
        ("file of a control group: no such control group", |record| {
            record.group_files[0].group = 8
        }),
        (
            "file of a control group: a file of a group that is removed",
            |record| record.group_files[0].group = 9,
        ),
        ("file of a control group: no such name", |record| {
            record.group_files[0].name.0.clear()
        }),
        ("file of a control group: no such permissions", |record| {
            record.group_files[0].inode.own.mode = 0o10_000
        }),
        ("file of a control group: files out of order", |record| {
            let one = record.group_files[0].clone();
            record.group_files.push(one);
        }),
        ("who pays for pages: no such control group", |record| {
            record.payers[1].payers[0].group = 8
        }),
        ("who pays for pages: frames out of order", |record| {
            record.payers[1].payers[0].frame = 0x120
        }),
        ("opening of a control group: no such file", |record| {
            record.group_openings[0].file = 99
        }),
        (
            "opening of a control group: a file without a place",
            |record| record.group_openings[0].file = 21,
        ),
        (
            "opening of a control group: numbers out of order",
            |record| {
                let one = record.group_openings[0].clone();
                record.group_openings.push(one);
            },
        ),
        ("opening of a control group: no such trigger", |record| {
            record.group_openings[0].takes_none = true
        }),
        ("opening of a control group: no such trigger", |record| {
            trigger(record).state = 6
        }),
        ("opening of a control group: no such trigger", |record| {
            trigger(record).threshold = 0
        }),
        ("opening of a control group: no such trigger", |record| {
            let trigger = trigger(record);
            trigger.window = trigger.threshold - 1;
        }),
        ("fits", |record| {
            let trigger = trigger(record);
            trigger.window = trigger.threshold;
            trigger.state = 5;
        }),
    ];
    fn trigger(record: &mut Record) -> &mut PressureTrigger {
        let trigger = record.group_openings[0].trigger.as_mut();
        trigger.expect("the trigger of the sample")
    }
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "{at}");
    }
    // Everybody is in the root if there are no others.
    let alone = after(|record| {
        let is_other = |own: &Namespace| !matches!(own.kind, Kind::Groups(_));
        record.namespaces.retain(is_other);
        record.views[1].groups = INITIAL;
        record.group_openings[0].namespace = INITIAL;
        for own in &mut record.kernel_filesystems {
            if matches!(own.shows, Shows::Groups(_)) {
                own.shows = Shows::All;
            }
        }
        record.groups = None;
        record.control_groups.clear();
        record.group_files.clear();
        record.group_disks.clear();
        record.payers.clear();
        for part in &mut record.swapped_pages {
            part.runs.iter_mut().for_each(|run| run.group = 0);
        }
        record.group_programs.clear();
        for process in &mut record.processes {
            process.control_group = Group::ROOT;
        }
        for socket in &mut record.tcp_sockets {
            socket.control_group = Group::ROOT;
        }
        for socket in &mut record.udp_sockets {
            socket.control_group = Group::ROOT;
        }
    });
    assert_eq!(alone, "fits");
}

#[test]
fn bpf_maps_and_programs_are_whole() {
    const SIZE: &str = "BPF map: entries of another size";
    const MAP: &str = "BPF map: no such map";
    const ORDER: &str = "BPF programs of a control group: programs out of order";
    const MANY: &str = "BPF programs of a control group: too many programs";
    let cases: [(&str, Damage); 33] = [
        ("BPF map: numbers out of order", |record| {
            record.bpf_maps.swap(0, 1)
        }),
        ("BPF map: a name without an end", |record| {
            record.bpf_maps[0].name = [b'x'; 16]
        }),
        (MAP, |record| record.bpf_maps[0].key = 8),
        (MAP, |record| record.bpf_maps[0].value = 0),
        (MAP, |record| record.bpf_maps[0].most_entries = 0),
        (SIZE, |record| record.bpf_maps[0].most_entries = 1),
        (SIZE, |record| record.bpf_maps[0].most_entries = 3),
        (SIZE, |record| record.bpf_maps[0].value = 17),
        ("fits", |record| record.bpf_maps[0].value = 16),
        (MAP, |record| record.bpf_maps[1].key = 0),
        (MAP, |record| record.bpf_maps[1].key = 513),
        (MAP, |record| record.bpf_maps[1].value = 65_537),
        (SIZE, |record| {
            record.bpf_maps[1].entries.0.pop();
        }),
        (SIZE, |record| record.bpf_maps[1].most_entries = 1),
        ("fits", |record| record.bpf_maps[1].most_entries = 3),
        ("fits", |record| record.bpf_maps[1].entries.0.clear()),
        (MAP, |record| record.bpf_maps[2].key = 4),
        (MAP, |record| record.bpf_maps[2].key = 21),
        (MAP, |record| record.bpf_maps[2].value = 65_537),
        (SIZE, |record| record.bpf_maps[2].most_entries = 1),
        ("BPF program: numbers out of order", |record| {
            record.bpf_programs[1].number = 9
        }),
        ("BPF program: a name without an end", |record| {
            record.bpf_programs[1].name = [b'x'; 16]
        }),
        ("BPF program: no such instructions", |record| {
            record.bpf_programs[1].instructions.0.clear()
        }),
        ("BPF program: no such instructions", |record| {
            record.bpf_programs[1].instructions.0.pop();
        }),
        ("BPF program: no such instructions", |record| {
            record.bpf_programs[1].instructions.0 = vec![0; 8 * 65_537]
        }),
        ("BPF program: no such map", |record| {
            record.bpf_maps.remove(0);
        }),
        (
            "BPF programs of a control group: no such control group",
            |record| record.group_programs[1].group = 6,
        ),
        (
            "BPF programs of a control group: no such program",
            |record| record.group_programs[1].programs[1] = 15,
        ),
        (MANY, |record| record.group_programs[0].programs.push(9)),
        (MANY, |record| {
            record.group_programs[1].programs = vec![9; 65]
        }),
        (
            "BPF programs of a control group: no such revision",
            |record| record.group_programs[2].revision = 0,
        ),
        (ORDER, |record| record.group_programs.swap(0, 1)),
        (ORDER, |record| {
            record.group_programs[2].hook = GroupHook::Sent
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "{at}");
    }
    let to = |to: fn() -> To| after(move |record| record.files[0].to = to());
    assert_eq!(to(|| To::BpfMap(4)), "file: no such map");
    assert_eq!(to(|| To::BpfProgram(10)), "file: no such program");
}

fn fifo(record: &mut Record) -> &mut Fifo {
    match &mut record.files[24].to {
        To::Fifo(fifo) => fifo,
        _ => unreachable!(),
    }
}

/// Adds another end, and one that has `change`.
fn another_fifo(record: &mut Record, change: fn(&mut Fifo)) {
    let mut other = record.files[24].clone();
    other.number = record.files.len() as u32 + 1;
    record.files.push(other);
    change(fifo(record));
}

#[test]
fn whoever_opens_a_fifo_meets_the_others() {
    let cases: [(&str, Damage); 8] = [
        ("file: no such pipe", |record| fifo(record).end.pipe = 9),
        ("file: no such credentials", |record| {
            fifo(record).node.opener = 9
        }),
        ("file: no such mount", |record| {
            fifo(record).node.place.mount = 11
        }),
        ("file: a file that the kernel makes itself", |record| {
            fifo(record).node.place = Place { mount: 2, file: 4 }
        }),
        ("file: a pipe with a name and without", |record| {
            fifo(record).end.pipe = 3
        }),
        ("file: one pipe for two files", |record| {
            another_fifo(record, |fifo| fifo.node.place.file = 3)
        }),
        ("file: two pipes for one file", |record| {
            record.files[2].to = To::EventFd(1);
            another_fifo(record, |fifo| fifo.end.pipe = 3)
        }),
        ("unread text: a text of another file", |record| {
            record.unread[0].file = 25
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "{at}");
    }
}

#[test]
fn a_fifo_may_be_open_twice_and_have_two_names() {
    let mut record = sample::x86();
    let mut name = record.named_files[10].clone();
    name.number = 12;
    name.name = Bytes(b"other".to_vec());
    record.named_files.push(name);
    another_fifo(&mut record, |fifo| fifo.node.place.file = 12);
    let (bytes, sum) = bytes_of(&record);
    assert_eq!(read(&bytes, sum), Ok(record));
}

#[test]
fn bpf_comes_with_the_last_numbers() {
    let mut record = sample::x86();
    record.bpf_numbers = None;
    let (bytes, sum) = bytes_of(&record);
    let why = read(&bytes, sum).unwrap_err();
    assert_eq!(why.to_string(), "numbers of BPF: not there once");
    record.bpf_maps.clear();
    record.bpf_programs.clear();
    let (bytes, sum) = bytes_of(&record);
    assert_eq!(read(&bytes, sum), Ok(record));
}

#[test]
fn a_section_has_room_for_as_much_of_a_map() {
    let mut record = sample::x86();
    record.bpf_maps[1].entries.0 = vec![1; BpfMap::MOST];
    assert!(record.write(Whole::default()).is_ok());
    record.bpf_maps[1].entries.0.push(1);
    assert!(record.write(Whole::default()).is_err());
}

#[test]
fn a_section_has_room_for_so_many_requests() {
    let mut record = sample::x86();
    let one = record.requests[0].polls[0].clone();
    record.requests[0].polls = vec![one.clone(); Requests::MOST];
    assert!(record.write(Whole::default()).is_ok());
    record.requests[0].polls.push(one);
    assert!(record.write(Whole::default()).is_err());
}

#[test]
fn a_section_has_room_for_so_many_payers() {
    let mut record = sample::x86();
    let payer = |frame| Payer { frame, group: 7 };
    record.payers = vec![Payers {
        payers: (0..Payers::MOST as u64).map(payer).collect(),
    }];
    assert!(record.write(Whole::default()).is_ok());
    record.payers[0].payers.push(payer(u64::MAX));
    assert!(record.write(Whole::default()).is_err());
}

/// A failed check and what makes it fail.
type Wrong = (&'static str, fn(&mut Record));

#[test]
fn swap_areas_are_told_apart() {
    let cases: [Wrong; 10] = [
        ("swap area: areas out of order", |record| {
            record.swap_areas.swap(0, 1)
        }),
        ("swap area: no such number", |record| {
            record.swap_areas[1].number = 4
        }),
        ("swap area: no such number", |record| {
            record.swap_areas[1].number = 30
        }),
        ("swap area: no such priority", |record| {
            record.swap_areas[1].priority = i32::MIN
        }),
        ("swap area: no such file", |record| {
            record.swap_areas[0].place.file = 99
        }),
        ("swap area: a slot outside the area", |record| {
            record.swap_areas[1].lost[0] = 0
        }),
        ("swap area: a slot outside the area", |record| {
            record.swap_areas[1].lost[1] = 64
        }),
        ("swap area: slots out of order", |record| {
            record.swap_areas[1].lost[1] = 7
        }),
        // Pages go to both in turn.
        ("fits", |record| record.swap_areas[1].priority = 10),
        ("pages in swap: no such area", |record| {
            record.swap_areas[1].number = 1
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "{at}");
    }
}

#[test]
fn a_page_is_in_memory_or_in_swap() {
    let cases: [Wrong; 13] = [
        ("pages in swap: address spaces out of order", |record| {
            record.swapped_pages.swap(1, 2)
        }),
        ("pages in swap: no such address space", |record| {
            record.swapped_pages[2].space = 3
        }),
        ("pages in swap: pages out of order", |record| {
            record.swapped_pages.swap(0, 1)
        }),
        ("pages in swap: pages out of order", |record| {
            record.swapped_pages[0].runs[0].count = 0
        }),
        ("pages in swap: a run past the end of all pages", |record| {
            record.swapped_pages[2].runs[0].page = u64::MAX
        }),
        ("pages in swap: a page outside the mappings", |record| {
            record.swapped_pages[0].runs[0].count = 2
        }),
        (
            "pages in swap: a page of its own in a shared mapping",
            |record| record.swapped_pages[2].runs[0].page = 0x6_3000,
        ),
        ("pages in swap: a slot outside the area", |record| {
            record.swapped_pages[0].runs[0].slot = 0
        }),
        ("pages in swap: a slot outside the area", |record| {
            record.swapped_pages[1].runs[0].slot = 62
        }),
        ("pages in swap: a slot outside the area", |record| {
            record.swapped_pages[1].runs[0].slot = u32::MAX
        }),
        ("pages in swap: no such control group", |record| {
            record.swapped_pages[0].runs[0].group = 8
        }),
        ("pages in swap: a page that is in memory, too", |record| {
            record.swapped_pages[0].runs[0].page = 0x502
        }),
        ("pages in swap: a page that is in memory, too", |record| {
            record.swapped_pages[1].runs[0].page = 0x6_0009
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(after(change), wanted, "{at}");
    }
}

#[test]
fn a_section_has_room_for_so_many_pages_in_swap() {
    let mut record = sample::x86();
    let run = |page| SwappedRun {
        page,
        ..record.swapped_pages[0].runs[0].clone()
    };
    let most: Vec<_> = (0..SwappedPages::MOST as u64).map(run).collect();
    let one_more = run(u64::MAX);
    record.swapped_pages.truncate(1);
    record.swapped_pages[0].runs = most;
    assert!(record.write(Whole::default()).is_ok());
    record.swapped_pages[0].runs.push(one_more);
    assert!(record.write(Whole::default()).is_err());
}

#[test]
fn a_mapped_file_is_open_at_its_place() {
    let cases: [(&str, Damage); 10] = [
        ("mapped file: no such object", |record| {
            record.mapped_files[0].object = 99
        }),
        ("mapped file: an object of no file", |record| {
            record.mapped_files[0].object = 4
        }),
        ("mapped file: no such file", |record| {
            record.mapped_files[0].file = 99
        }),
        (
            "mapped file: a file at another place than its object",
            |record| record.mapped_files[0].file = 4,
        ),
        (
            "mapped file: a file at another place than its object",
            |record| record.objects[4].contents = Contents::File(Place { mount: 3, file: 7 }),
        ),
        (
            "mapped file: stores to a file that is not open for them",
            |record| record.files[19].flags = 0o100_000,
        ),
        (
            "mapped file: stores to a file that is not open for them",
            |record| record.files[19].flags = 0o100_001,
        ),
        ("mapped file: objects out of order", |record| {
            record.mapped_files.push(record.mapped_files[0].clone())
        }),
        (
            "address space: a shared mapping of a file that is not open",
            |record| record.mapped_files.clear(),
        ),
        (
            "address space: stores to a file that takes none",
            |record| record.mapped_files[0].takes_stores = false,
        ),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
    let reads = after(|record| {
        record.mapped_files[0].takes_stores = false;
        record.files[19].flags = 0o100_000;
        record.spaces[1].mappings[6].protection = Protection::READ;
    });
    assert_eq!(reads, "fits");
}

/// The names of the sample, those of its second part last.
fn in_autofs(record: &mut Record, at: usize) -> &mut AutofsFile {
    let mut files = record
        .autofs_files
        .iter_mut()
        .flat_map(|all| &mut all.files);
    files.nth(at).expect("there are three")
}

#[test]
fn an_autofs_has_all_its_names() {
    let cases: [(&str, Damage); 32] = [
        ("kernel filesystem: an autofs without its state", |record| {
            record.autofs.clear()
        }),
        ("autofs: numbers out of order", |record| {
            record.autofs.push(record.autofs[0].clone())
        }),
        ("autofs: no such filesystem", |record| {
            let another = Autofs {
                filesystem: 7,
                ..record.autofs[0].clone()
            };
            record.autofs.push(another);
        }),
        ("autofs: no such filesystem", |record| {
            let another = Autofs {
                filesystem: 3,
                ..record.autofs[0].clone()
            };
            record.autofs.insert(0, another);
        }),
        ("autofs: no such permissions", |record| {
            record.autofs[0].root.file.mode = 0o40_755
        }),
        ("autofs: a number that is taken", |record| {
            record.autofs[0].next_inode = AUTOFS_ROOT
        }),
        ("autofs: no such file", |record| {
            record.autofs[0].daemon.as_mut().unwrap().file = 99
        }),
        ("autofs: a daemon without a pipe to write to", |record| {
            record.autofs[0].daemon.as_mut().unwrap().file = 4
        }),
        ("autofs: a daemon without a pipe to write to", |record| {
            record.autofs[0].daemon.as_mut().unwrap().file = 2
        }),
        ("autofs: a request to nobody", |record| {
            record.autofs[0].daemon = None
        }),
        ("autofs: requests out of order", |record| {
            record.autofs[0].requests.swap(0, 1)
        }),
        ("autofs: requests out of order", |record| {
            record.autofs[0].requests[0].token = 0
        }),
        ("autofs: no name for a request", |record| {
            record.autofs[0].requests[1].name.0 = vec![b'x'; 256]
        }),
        ("files of an autofs: a name that is there twice", |record| {
            let name = record.autofs[0].requests[1].name.clone();
            record.autofs[0].requests[0].name = name;
        }),
        ("files of an autofs: names out of order", |record| {
            record.autofs_files.swap(0, 1)
        }),
        ("files of an autofs: names out of order", |record| {
            in_autofs(record, 1).place = 0
        }),
        ("files of an autofs: no such filesystem", |record| {
            record.autofs_files[1].filesystem = 7
        }),
        (
            "files of an autofs: a number that is still free",
            |record| in_autofs(record, 2).inode = 6,
        ),
        (
            "files of an autofs: a number that is still free",
            |record| in_autofs(record, 0).inode = AUTOFS_ROOT,
        ),
        (
            "files of an autofs: a directory after what is in it",
            |record| in_autofs(record, 2).directory = 5,
        ),
        ("files of an autofs: no such name", |record| {
            in_autofs(record, 0).name.0.clear()
        }),
        ("files of an autofs: no such name", |record| {
            in_autofs(record, 0).name.0 = b"..".to_vec()
        }),
        ("files of an autofs: no such name", |record| {
            in_autofs(record, 0).name.0 = b"a/b".to_vec()
        }),
        ("files of an autofs: no such name", |record| {
            in_autofs(record, 0).name.0 = vec![b'x'; 256]
        }),
        ("files of an autofs: no such link", |record| {
            in_autofs(record, 1).node = AutofsNode::Link(Bytes(vec![b'x'; 4096]))
        }),
        ("files of an autofs: a time past its second", |record| {
            in_autofs(record, 2).own.file.modified.nanos = 1_000_000_000
        }),
        ("files of an autofs: a file that is there twice", |record| {
            in_autofs(record, 1).inode = 5
        }),
        ("files of an autofs: no such directory", |record| {
            in_autofs(record, 2).directory = 3
        }),
        ("files of an autofs: no such directory", |record| {
            in_autofs(record, 2).directory = 4
        }),
        ("files of an autofs: a place that is still free", |record| {
            in_autofs(record, 2).place = 1
        }),
        ("files of an autofs: a place that is still free", |record| {
            record.autofs[0].next_place = 2
        }),
        ("files of an autofs: a name that is there twice", |record| {
            in_autofs(record, 1).name.0 = b"srv".to_vec()
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
    // One whose daemon is gone, with the longest names in a section.
    let mut record = sample::x86();
    record.autofs[0].daemon = None;
    record.autofs[0].requests.clear();
    let longest = AutofsFile {
        name: Bytes(vec![b'x'; 255]),
        node: AutofsNode::Link(Bytes(vec![b'y'; 4095])),
        ..in_autofs(&mut record, 1).clone()
    };
    record.autofs_files[0].files[1] = longest.clone();
    assert_eq!(sample::check(&record), Ok(()));
    record.autofs_files[0].files = vec![longest; AutofsFiles::MOST];
    assert!(record.write(Whole::default()).is_ok());
}

#[test]
fn each_interface_is_another_one() {
    let with = |change: fn(&mut Interface)| after(move |record| change(&mut record.interfaces[1]));
    let of_both = |change: fn(&mut Vec<Interface>)| after(|record| change(&mut record.interfaces));
    assert_eq!(
        with(|card| card.number = 1),
        "interface: numbers out of order"
    );
    assert_eq!(with(|card| card.card = None), "interface: not of one kind");
    assert_eq!(
        with(|card| card.name = Bytes(b"lo".to_vec())),
        "interface: two of one name"
    );
    let is_no_name = "interface: a name that is too long or empty";
    assert_eq!(with(|card| card.name.0.clear()), is_no_name);
    assert_eq!(with(|card| card.name = Bytes(vec![b'a'; 16])), is_no_name);
    assert_eq!(with(|card| card.name = Bytes(vec![b'a'; 15])), "fits");
    assert_eq!(
        with(|card| card.name = Bytes(b"lan\0".to_vec())),
        "interface: a name with a zero in it"
    );
    let both = |card: &mut Interface| {
        card.marks = InterfaceMarks::UP.with(InterfaceMarks::AWAITS_QUEUES);
    };
    let is_down = after(|record| {
        record.transmit_queues.clear();
        record.interfaces[1].marks = InterfaceMarks::AWAITS_QUEUES
    });
    assert_eq!(is_down, "fits");
    let is_odd = "interface: no queues, though it is up or no card";
    assert_eq!(with(both), is_odd);
    assert_eq!(
        of_both(|all| all[0].marks = InterfaceMarks::AWAITS_QUEUES),
        is_odd
    );
    let again = |all: &mut Vec<Interface>| {
        let mut other = all[1].clone();
        (other.number, other.name) = (20, Bytes(b"lan1".to_vec()));
        all.insert(of_net(all, INITIAL).len(), other);
    };
    assert_eq!(of_both(again), "interface: two at one place");
    assert_eq!(of_both(|all| drop(all.remove(0))), "interfaces: no lo");
}

#[test]
fn interfaces_have_the_settings_that_there_are() {
    let wanted = "a setting that there is not";
    let last = after(|record| record.interfaces[0].settings.chosen4 = 1 << 18);
    assert_eq!(last, "fits");
    let past = after(|record| record.interfaces[0].settings.chosen4 = 1 << 19);
    assert_eq!(past, alloc::format!("interface: {wanted}"));
    let of_all = |record: &mut Record| {
        record.all_interfaces[0].new.chosen6 = 1 << 28;
    };
    let past = after(of_all);
    assert_eq!(past, alloc::format!("interfaces: {wanted}"));
}

#[test]
fn interfaces_have_what_all_have() {
    let mut record = sample::x86();
    record.routing.clear();
    let read = parse(&bytes_of(&record).0).map_err(|error| error.to_string());
    assert_eq!(read, Err("routing: not there once".to_string()));
    record.all_interfaces.clear();
    let read = parse(&bytes_of(&record).0).map_err(|error| error.to_string());
    assert_eq!(read, Err("interfaces: not there once".to_string()));
    record.interfaces.clear();
    assert_eq!(parse(&bytes_of(&record).0), Ok(record));
}

#[test]
fn addresses_and_neighbors_are_of_interfaces() {
    let with = |at: usize, change: fn(&mut InterfaceAddress)| {
        after(|record| change(&mut record.addresses[at]))
    };
    let no_interface = "interface address: no such interface";
    assert_eq!(with(0, |address| address.interface = 2), no_interface);
    let too_long = "interface address: a prefix that is too long";
    assert_eq!(with(0, |address| address.prefix_len = 32), "fits");
    assert_eq!(with(0, |address| address.prefix_len = 33), too_long);
    assert_eq!(with(1, |address| address.prefix_len = 129), too_long);
    let two = "interface address: addresses of two families";
    let peer = Some(Host::V4([192, 0, 2, 2]));
    assert_eq!(after(|record| record.addresses[1].peer = peer), two);
    assert_eq!(with(1, |address| address.broadcast = Some([1; 4])), two);
    assert_eq!(with(0, |address| address.is_in_question = true), two);
    let no_name = "interface address: a name that is too long or empty";
    assert_eq!(with(0, |address| address.label.0.clear()), no_name);
    let no_neighbor = after(|record| record.neighbors[1].interface = 0);
    assert_eq!(no_neighbor, "neighbor: no such interface");
}

#[test]
fn routes_lead_somewhere() {
    let with = |change: fn(&mut Route)| after(|record| change(&mut record.routes[0]));
    let hop = |change: fn(&mut RouteHop)| {
        after(|record| match &mut record.routes[0].way {
            RouteWay::Hops(hops) => change(&mut hops[1]),
            RouteWay::Nexthop(_) => panic!("a sample with another way"),
        })
    };
    let past = "route: bits past the end of a prefix";
    assert_eq!(with(|route| route.to.host = Host::V4([1, 0, 0, 0])), past);
    assert_eq!(
        with(|route| route.to.len = 33),
        "route: a prefix that is too long"
    );
    let whole = |route: &mut Route| {
        (route.to.host, route.to.len) = (Host::V4([255; 4]), 32);
    };
    assert_eq!(with(whole), "fits");
    let whole_v6 = after(|record| {
        let to = &mut record.routes[3].to;
        (to.host, to.len) = (Host::V6([255; 16]), 128);
    });
    assert_eq!(whole_v6, "fits");
    let no_kind = "route: of no kind that there is";
    assert_eq!(with(|route| route.kind = 0), no_kind);
    assert_eq!(with(|route| route.kind = 10), no_kind);
    assert_eq!(
        with(|route| route.preference = 2),
        "route: a preference that no router has"
    );
    assert_eq!(
        with(|route| route.source = Some(Host::V6([0; 16]))),
        "route: addresses of two families"
    );
    let none = with(|route| route.way = RouteWay::Hops(Vec::new()));
    assert_eq!(none, "route: no way to go");
    assert_eq!(hop(|hop| hop.interface = 2), "route: no such interface");
    assert_eq!(
        hop(|hop| hop.weight = 0),
        "route: a hop that nothing goes by"
    );
    let none = with(|route| route.way = RouteWay::Nexthop(13));
    assert_eq!(none, "route: no such nexthop");
    let timed = after(|record| record.timed_routes[0].route.kind = 0);
    assert_eq!(timed, "timed route: of no kind that there is");
}

#[test]
fn nexthops_lead_somewhere() {
    let with = |members: &[u32]| {
        let member = |&nexthop| NexthopMember { nexthop, weight: 1 };
        let members = members.iter().map(member).collect();
        after(|record| record.nexthops[3].way = NexthopWay::Group(members))
    };
    assert_eq!(with(&[12]), "fits");
    assert_eq!(with(&[]), "nexthop: a group of none");
    assert_eq!(with(&[10, 13]), "nexthop: no such nexthop");
    assert_eq!(with(&[10, 20]), "nexthop: a group in a group");
    let nowhere = "nexthop: one of a group that leads nowhere";
    assert_eq!(with(&[10, 12]), nowhere);
    let again = after(|record| record.nexthops[1].number = 10);
    assert_eq!(again, "nexthop: numbers out of order");
}

#[test]
fn rules_are_of_one_family() {
    let of_v6 = after(|record| record.rules[0].marks = RuleMarks::V6);
    assert_eq!(of_v6, "rule for routes: addresses of two families");
    let past = after(|record| record.rules[0].to.as_mut().unwrap().len = 24);
    assert_eq!(past, "rule for routes: bits past the end of a prefix");
    let no_name = after(|record| record.rules[0].leaves_by = Some(Bytes(vec![b'a'; 16])));
    assert_eq!(no_name, "rule for routes: a name that is too long or empty");
}

#[test]
fn keys_are_as_programs_make_them() {
    let cases: [(&str, Damage); 23] = [
        ("key: numbers out of order", |record| record.keys.swap(0, 1)),
        ("key: no such user namespace", |record| {
            record.keys[2].namespace = Some(9)
        }),
        ("keyrings: no such user namespace", |record| {
            of_user(record).namespace = 9
        }),
        ("key: no such description", |record| {
            record.keys[0].description.0.clear()
        }),
        ("key: no such description", |record| {
            record.keys[0].description.0[2] = 0
        }),
        ("key: no such description", |record| {
            record.keys[0].description.0 = vec![b'x'; 4096]
        }),
        // It says of no service that it is for that.
        ("key: no such description", |record| {
            record.keys[3].description.0 = b":a".to_vec()
        }),
        ("key: no such permissions", |record| {
            record.keys[0].permissions = 1 << 6
        }),
        ("key: a payload that is too long", |record| {
            record.keys[0].payload.0.push(1)
        }),
        ("key: a payload that is too long", |record| {
            record.keys[3].payload.0 = vec![1; 32768]
        }),
        ("key: keys in what is no keyring", |record| {
            record.keys[3].links.push(3)
        }),
        ("key: no such key", |record| record.keys[0].links[0] = 6),
        ("key: keys out of order", |record| {
            record.keys[0].links.push(7)
        }),
        ("key: keys out of order", |record| {
            record.keys[2].links = vec![7, 3]
        }),
        ("key: keys that were made at once", |record| {
            record.keys[1].made = 6
        }),
        ("key: keys that were made at once", |record| {
            record.keys[1].made = u64::MAX
        }),
        ("key: keyrings in a circle", |record| {
            record.keys[0].links.insert(0, 4)
        }),
        ("keyrings: somebody twice, or out of order", |record| {
            record.keyrings.swap(0, 1)
        }),
        ("keyrings: somebody twice, or out of order", |record| {
            record.keyrings.insert(0, record.keyrings[0].clone())
        }),
        ("keyrings: no such keyring", |record| {
            of_user(record).session = 7
        }),
        ("keyrings: a keyring that is no user's", |record| {
            of_user(record).own = 5
        }),
        ("keyrings: no such thread", |record| {
            of_thread(record).thread = 4_000
        }),
        ("keyrings: no such default", |record| {
            of_thread(record).default = 6
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
    // More than one way to a key is no circle.
    let mut record = sample::x86();
    record.keys[1].links.push(7);
    record.keys[2].links = vec![4, 7];
    assert_eq!(sample::check(&record), Ok(()));
}

fn of_user(record: &mut Record) -> &mut UserKeyrings {
    match &mut record.keyrings[0] {
        Keyrings::OfUser(own) => own,
        Keyrings::OfThread(_) => panic!("the first is a user's"),
    }
}

fn of_thread(record: &mut Record) -> &mut ThreadKeyrings {
    match &mut record.keyrings[1] {
        Keyrings::OfThread(own) => own,
        Keyrings::OfUser(_) => panic!("the second is a thread's"),
    }
}

#[test]
fn limits_are_as_programs_set_them() {
    let cases: [(&str, Damage); 9] = [
        ("seccomp filter: numbers out of order", |record| {
            record.call_filters.swap(0, 1)
        }),
        ("seccomp filter: no such length", |record| {
            record.call_filters[0].program.0.clear()
        }),
        ("seccomp filter: no such length", |record| {
            record.call_filters[0].program.0.push(0)
        }),
        ("seccomp filter: no such length", |record| {
            record.call_filters[0].program.0 = vec![0; 4097 * INSTRUCTION_BYTES]
        }),
        ("limits of calls: numbers out of order", |record| {
            record.limits[1].number = 1
        }),
        ("limits of calls: no such filter", |record| {
            record.limits[2].limit = CallLimit::Filters(vec![1, 3])
        }),
        ("limits of calls: filters without any", |record| {
            record.limits[2].limit = CallLimit::Filters(Vec::new())
        }),
        ("limits of calls: too many instructions", |record| {
            record.limits[1].limit = CallLimit::Filters(vec![1; 6555])
        }),
        ("thread: no such limits", |record| {
            record.threads[1].limits = 4
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
    // The last one of them counts for nothing but its instructions.
    let mut record = sample::x86();
    record.limits[1].limit = CallLimit::Filters(vec![1; 6554]);
    assert_eq!(sample::check(&record), Ok(()));
}

/// Whoever prints a record does not print secrets.
#[test]
fn a_payload_is_not_shown() {
    let shown = format!("{:?}", sample::x86().keys[3]);
    assert!(shown.contains("payload: 4 bytes"), "{shown}");
}

#[test]
fn user_namespaces_fit_together() {
    fn map(record: &mut Record) -> &mut Vec<Extent> {
        record.user_namespaces[0].users.as_mut().unwrap()
    }
    let cases: [(&str, Damage); 42] = [
        ("user namespace: numbers out of order", |record| {
            record.user_namespaces[0].number = INITIAL
        }),
        ("namespace: an inode that is there twice", |record| {
            record.user_namespaces[1].inode = record.user_namespaces[0].inode
        }),
        ("user namespace: an inode that is yet to come", |record| {
            record.machine.next_namespace = record.user_namespaces[1].inode
        }),
        ("user namespace: one before its parent", |record| {
            record.user_namespaces[1].parent = 2
        }),
        ("user namespace: no such user namespace", |record| {
            record.user_namespaces[1].number = 3;
            record.user_namespaces[1].parent = 2
        }),
        ("user namespace: no such number of extents", |record| {
            map(record).clear()
        }),
        ("user namespace: no such number of extents", |record| {
            *map(record) = vec![map(record)[0].clone(); 341]
        }),
        ("user namespace: ids that there are not", |record| {
            map(record)[0].count = 0
        }),
        ("user namespace: ids that there are not", |record| {
            map(record)[1].outside = u32::MAX - 65535
        }),
        ("user namespace: ids that there are not", |record| {
            map(record)[1].inside = u32::MAX
        }),
        ("user namespace: an id that is mapped twice", |record| {
            map(record)[1].inside = 0
        }),
        ("user namespace: an id that is mapped twice", |record| {
            map(record)[0].outside = 165_535
        }),
        ("credentials: no such user namespace", |record| {
            record.credentials[0].user_namespace = 3
        }),
        ("address space: no such user namespace", |record| {
            record.spaces[0].user_namespace = 3
        }),
        ("process: no such user namespace", |record| {
            let first = record.processes[0].first.as_mut();
            first.unwrap().guard = Some(3)
        }),
        ("namespace: an inode that is there twice", |record| {
            record.namespaces[0].inode = record.user_namespaces[1].inode
        }),
        ("namespace: an inode that is yet to come", |record| {
            record.namespaces[0].inode = record.machine.next_namespace
        }),
        ("namespace: no such user namespace", |record| {
            record.namespaces[0].owner = 3
        }),
        ("view: no such namespace", |record| {
            record.views[1].names = 2
        }),
        ("view: no such namespace", |record| {
            record.views[0].mounts = 1
        }),
        ("view: no such namespace", |record| record.views[1].ipc = 2),
        ("view: no such namespace", |record| record.views[1].net = 6),
        ("view: no such namespace", |record| record.views[1].net = 9),
        ("fits", |record| record.views[1].net = INITIAL),
        ("view: numbers out of order", |record| {
            record.views[1].number = 1
        }),
        ("thread: no such view", |record| record.threads[0].view = 3),
        ("file: no such namespace", |record| {
            of_namespace(record, 0).namespace = 2
        }),
        ("file: no such user namespace", |record| {
            of_namespace(record, 1).namespace = 3
        }),
        ("file: no such namespace", |record| {
            of_namespace(record, 2).namespace = 1
        }),
        ("file: no such credentials", |record| {
            of_namespace(record, 0).opener = 99
        }),
        ("file: no such kind of namespaces", |record| {
            of_namespace(record, 2).kind = 1
        }),
        ("file: a file of another namespace", |record| {
            of_namespace(record, 3).namespace = INITIAL
        }),
        ("file: a file of another namespace", |record| {
            let place = of_namespace(record, 3).place.clone();
            of_namespace(record, 0).place = place
        }),
        ("file: a file of another namespace", |record| {
            of_namespace(record, 3).place = Some(Place { mount: 1, file: 1 })
        }),
        ("file: no such mount", |record| {
            of_namespace(record, 3).place = Some(Place {
                mount: 11,
                file: 13,
            })
        }),
        ("fits", |record| {
            let own = of_namespace(record, 0);
            (own.kind, own.namespace) = (CLONE_NEWNET, 7)
        }),
        ("file: no such namespace", |record| {
            let own = of_namespace(record, 0);
            (own.kind, own.namespace) = (CLONE_NEWNET, 6)
        }),
        ("file: no such namespace", |record| {
            of_namespace(record, 0).namespace = 7
        }),
        ("mount: a namespace that keeps an older one", |record| {
            record.mounts[6].tree = Some(2);
            record.mounts[6].place = Some(Place { mount: 5, file: 11 })
        }),
        ("mount: a namespace that keeps an older one", |record| {
            record.named_files[12].inode = Some(0xefff_fff8)
        }),
        ("fits", |record| {
            (record.mounts[9].mounted, record.mounts[9].root) = (5, 13);
            holder_of(record).to = record.files[33].to.clone();
        }),
        ("user namespace: one that is too deep", |record| {
            nest(record, 34)
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
    let mut record = sample::x86();
    nest(&mut record, 33);
    assert_eq!(sample::check(&record), Ok(()));
}

const CLONE_NEWNET: u64 = 0x4000_0000;

/// The one that a file leads to, by its `place` among those that lead to one.
fn of_namespace(record: &mut Record, place: usize) -> &mut NamespaceFile {
    let mut all = record
        .files
        .iter_mut()
        .filter_map(|file| match &mut file.to {
            To::Namespace(own) => Some(own),
            _ => None,
        });
    all.nth(place).expect("a file of a namespace")
}

fn on_top(record: &mut Record) -> &mut Overlay {
    &mut record.overlays[0]
}

/// The file `at` among those of the overlay.
fn of_layers(record: &mut Record, at: usize) -> &mut OverlayFile {
    &mut record.overlay_files[at / 2].files[at % 2]
}

#[test]
fn an_overlay_has_its_layers() {
    let cases: [(&str, Damage); 31] = [
        (
            "kernel filesystem: an overlay without its state",
            |record| record.overlays.clear(),
        ),
        ("overlay: numbers out of order", |record| {
            record.overlays.push(record.overlays[0].clone())
        }),
        ("overlay: no such filesystem", |record| {
            record.overlays.push(Overlay {
                filesystem: 13,
                ..record.overlays[0].clone()
            })
        }),
        ("overlay: no such filesystem", |record| {
            let another = Overlay {
                filesystem: 8,
                ..record.overlays[0].clone()
            };
            record.overlays.insert(0, another);
        }),
        ("overlay: no such credentials", |record| {
            on_top(record).mounter = 3
        }),
        (
            "overlay: one that somebody within a domain mounted",
            |record| on_top(record).mounter = 2,
        ),
        ("overlay: no such synchrony", |record| {
            on_top(record).synchrony = 2
        }),
        ("overlay: no such bits of a number", |record| {
            on_top(record).numbers = OverlayNumbers::Tagged(1)
        }),
        ("overlay: no such bits of a number", |record| {
            on_top(record).numbers = OverlayNumbers::Tagged(33)
        }),
        ("overlay: no such bits of a number", |record| {
            let source = on_top(record).sources[1].clone();
            on_top(record).sources.push(source);
        }),
        (
            "overlay: a work directory for no changes, or none",
            |record| on_top(record).work_base = None,
        ),
        (
            "overlay: a work directory for no changes, or none",
            |record| on_top(record).has_upper = false,
        ),
        (
            "overlay: a work directory for no changes, or none",
            |record| {
                let own = on_top(record);
                (own.has_upper, own.work_base, own.index) = (false, None, None);
            },
        ),
        ("overlay: an index without a work directory", |record| {
            on_top(record).work = None
        }),
        ("overlay: a number that is taken", |record| {
            on_top(record).next_file = OVERLAY_ROOT
        }),
        ("overlay: no layer below", |record| {
            on_top(record).layers.clear()
        }),
        ("overlay: no layer below", |record| {
            on_top(record).data_only = 2
        }),
        ("overlay: no layer below", |record| {
            on_top(record).data_only = u32::MAX
        }),
        ("overlay: no such mount", |record| {
            on_top(record).layers[1].mount = 11
        }),
        ("overlay: a layer that others see", |record| {
            on_top(record).layers[1].mount = 1
        }),
        ("mount: an internal mount in a tree", |record| {
            record.mounts[0].is_internal = true
        }),
        ("mount: an internal mount in a tree", |record| {
            record.mounts[7].tree = Some(INITIAL)
        }),
        ("overlay: a layer that others see", |record| {
            on_top(record).layers[1].mount = 6
        }),
        (
            "overlay: a layer whose files are not found again",
            |record| {
                record.mounts[7].mounted = 3;
                record.mounts[7].root = 4;
            },
        ),
        ("overlay: an overlay before its layers", |record| {
            record.mounts[7].mounted = 9;
            record.mounts[7].root = 14;
        }),
        ("overlay: no such source", |record| {
            on_top(record).layers[0].source = 1
        }),
        ("overlay: no such source", |record| {
            on_top(record).layers[1].source = 2
        }),
        ("overlay: no such source", |record| {
            on_top(record).layers[2].source = 1
        }),
        ("overlay: a source of two filesystems", |record| {
            on_top(record).layers[1].source = 0
        }),
        ("overlay: a source of no filesystem of its own", |record| {
            on_top(record).layers[1].mount = 9
        }),
        ("overlay: a source of no filesystem of its own", |record| {
            on_top(record).numbers = OverlayNumbers::Apart;
            let source = on_top(record).sources[1].clone();
            on_top(record).sources.push(source);
            on_top(record).layers[2].source = 3;
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
}

/// Without a layer for changes the first source is nothing.
#[test]
fn an_overlay_may_have_layers_below_alone() {
    let below = |record: &mut Record| {
        let own = on_top(record);
        (own.has_upper, own.work_base) = (false, None);
        (own.work, own.index) = (None, None);
        own.layers.remove(0);
        for at in 0..4 {
            let file = of_layers(record, at);
            (file.upper, file.links) = (None, None);
            file.lower.iter_mut().for_each(|lower| lower.layer -= 1);
        }
    };
    assert_eq!(after(below), "fits");
    let first = after(|record| {
        below(record);
        on_top(record).layers[0].source = 0;
    });
    assert_eq!(first, "overlay: no such source");
    let copy = after(|record| {
        below(record);
        of_layers(record, 0).upper = Some(2);
    });
    assert_eq!(copy, "files of an overlay: a copy where nothing changes");
    let came = after(|record| {
        below(record);
        of_layers(record, 2).came.as_mut().unwrap().source = 0;
    });
    assert_eq!(came, "files of an overlay: no such source");
}

/// Adds an overlay with the number `filesystem` whose only layers are the root
/// of the last one and `/srv`.
fn add_overlay(record: &mut Record, filesystem: u32) {
    super::without_served(record);
    let mut last = record.kernel_filesystems.iter().rev();
    let last = last.find(|own| own.kind.0 == OVERLAY).unwrap().clone();
    let mut below = record.mounted_filesystems.iter();
    let below = below.find(|own| own.filesystem == last.number);
    let below = below.unwrap().clone();
    let mut root = record.named_files.iter();
    let root = root.find(|file| file.mounted == below.number);
    let root = root.unwrap().clone();
    let mounted = record.mounted_filesystems.last().unwrap().number + 1;
    let (mount, file) = (
        record.mounts.len() as u32 + 1,
        record.named_files.len() as u32 + 1,
    );
    let layer = Mount {
        number: mount,
        id: u64::from(mount) + 2,
        mounted: below.number,
        root: root.number,
        ..record.mounts[7].clone()
    };
    record.mounts.push(layer);
    record.next_numbers.as_mut().unwrap().mount = 100;
    record.kernel_filesystems.push(KernelFilesystem {
        number: filesystem,
        ..last
    });
    record.mounted_filesystems.push(MountedFilesystem {
        number: mounted,
        filesystem,
        ..below
    });
    record.named_files.push(NamedFile {
        number: file,
        mounted,
        ..root
    });
    let own = record.overlays[0].clone();
    let layers = [(mount, 1), (9, 2)].map(|(mount, source)| OverlayLayer {
        mount,
        source,
        is_marked: false,
    });
    let source = own.sources[1].clone();
    record.overlays.push(Overlay {
        filesystem,
        numbers: OverlayNumbers::Apart,
        sources: vec![source.clone(), source.clone(), source],
        layers: layers.to_vec(),
        has_upper: false,
        data_only: 0,
        work_base: None,
        work: None,
        index: None,
        ..own
    });
    let files = &record.overlay_files[0];
    let root = OverlayFile {
        upper: None,
        lower: vec![LayerFile { layer: 0, inode: 1 }],
        ..files.files[0].clone()
    };
    record.overlay_files.push(OverlayFiles {
        filesystem,
        files: vec![root],
    });
}

#[test]
fn two_overlays_may_be_on_top_of_each_other() {
    assert_eq!(after(|record| add_overlay(record, 15)), "fits");
    let three = after(|record| {
        add_overlay(record, 15);
        add_overlay(record, 16);
    });
    assert_eq!(three, "overlay: too many overlays on top of each other");
}

#[test]
fn files_of_an_overlay_stand_for_others() {
    let cases: [(&str, Damage); 37] = [
        ("files of an overlay: files out of order", |record| {
            record.overlay_files.swap(0, 1)
        }),
        ("files of an overlay: files out of order", |record| {
            of_layers(record, 1).number = OVERLAY_ROOT
        }),
        ("files of an overlay: no such filesystem", |record| {
            record.overlay_files[1].filesystem = 13
        }),
        (
            "files of an overlay: a number that is still free",
            |record| on_top(record).next_file = 9,
        ),
        (
            "files of an overlay: a number that is still free",
            |record| of_layers(record, 0).number = 0,
        ),
        ("files of an overlay: no such type", |record| {
            of_layers(record, 3).kind = 0o3
        }),
        ("files of an overlay: no root directory", |record| {
            record.overlay_files[0].files.remove(0);
            of_layers(record, 0).directory = 0;
            of_layers(record, 0).name.0.clear();
        }),
        ("files of an overlay: no root directory", |record| {
            of_layers(record, 0).kind = 0o10
        }),
        ("files of an overlay: no root directory", |record| {
            of_layers(record, 0).directory = 4
        }),
        ("files of an overlay: no root directory", |record| {
            of_layers(record, 0).is_removed = true
        }),
        ("files of an overlay: a file of no layer", |record| {
            of_layers(record, 1).lower.clear()
        }),
        ("files of an overlay: layers out of order", |record| {
            of_layers(record, 2).lower.swap(0, 1)
        }),
        ("files of an overlay: layers out of order", |record| {
            of_layers(record, 2).lower[1].layer = 1
        }),
        ("files of an overlay: no such layer", |record| {
            of_layers(record, 2).lower[0].layer = 0
        }),
        ("files of an overlay: no such layer", |record| {
            of_layers(record, 2).lower[1].layer = 3
        }),
        (
            "files of an overlay: a file of a layer that only has data",
            |record| of_layers(record, 1).lower[0].layer = 2,
        ),
        (
            "files of an overlay: a file of a layer that only has data",
            |record| {
                let data = LayerFile { layer: 2, inode: 6 };
                of_layers(record, 1).lower.push(data);
            },
        ),
        ("files of an overlay: a file without its data", |record| {
            of_layers(record, 2).lower.clear()
        }),
        ("files of an overlay: a file without its data", |record| {
            of_layers(record, 1).data_at = Some(Bytes(vec![b'/']))
        }),
        ("files of an overlay: no such source", |record| {
            of_layers(record, 2).came.as_mut().unwrap().source = 2
        }),
        ("files of an overlay: names that nobody counts", |record| {
            on_top(record).index = None
        }),
        ("files of an overlay: names that nobody counts", |record| {
            of_layers(record, 1).links = Some(1)
        }),
        (
            "files of an overlay: a file that is gone in another way",
            |record| of_layers(record, 3).is_removed = true,
        ),
        (
            "files of an overlay: a file that is gone in another way",
            |record| of_layers(record, 1).is_covered = true,
        ),
        (
            "files of an overlay: a name without a directory",
            |record| of_layers(record, 3).name.0.push(b'x'),
        ),
        ("files of an overlay: no such name", |record| {
            of_layers(record, 2).name.0.clear()
        }),
        ("files of an overlay: no such name", |record| {
            of_layers(record, 2).name.0.push(b'/')
        }),
        ("files of an overlay: no such name", |record| {
            of_layers(record, 2).name.0 = vec![b'x'; 256]
        }),
        (
            "files of an overlay: a name of a file that has none",
            |record| of_layers(record, 2).is_covered = true,
        ),
        ("files of an overlay: no such directory", |record| {
            of_layers(record, 2).directory = 5
        }),
        ("files of an overlay: no such directory", |record| {
            of_layers(record, 2).directory = 9
        }),
        (
            "files of an overlay: a name in a removed directory",
            |record| {
                let directory = of_layers(record, 1);
                (directory.directory, directory.is_removed) = (0, true);
                directory.name.0.clear();
            },
        ),
        (
            "files of an overlay: a name that is there twice",
            |record| {
                let name = of_layers(record, 2).name.clone();
                let file = of_layers(record, 3);
                (file.directory, file.is_covered, file.name) = (4, false, name);
            },
        ),
        ("files of an overlay: two files with one copy", |record| {
            of_layers(record, 3).upper = Some(30)
        }),
        ("files of an overlay: a directory below itself", |record| {
            of_layers(record, 1).directory = 4
        }),
        ("named file: no such file of an overlay", |record| {
            record.named_files[14].inode = Some(5)
        }),
        ("watches: no such file of an overlay", |record| {
            let watch = &mut record.watches[0].watches[0];
            (watch.filesystem, watch.inode) = (12, 5);
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
    // One that is gone may still have a file in it, whose name went with it.
    let removed = after(|record| {
        let directory = of_layers(record, 1);
        (directory.directory, directory.is_removed) = (0, true);
        directory.name.0.clear();
        let file = of_layers(record, 2);
        file.directory = 0;
        file.name.0.clear();
    });
    assert_eq!(removed, "fits");
    let watched = after(|record| {
        let watch = &mut record.watches[0].watches[0];
        (watch.filesystem, watch.inode) = (12, 9);
    });
    assert_eq!(watched, "fits");
}

/// Opens the file of the overlay that has a copy, on the one that this is of.
fn open_below(record: &mut Record) {
    super::without_served(record);
    let mount = Mount {
        number: 11,
        id: 40,
        mounted: 9,
        root: 14,
        ..record.mounts[8].clone()
    };
    record.mounts.push(mount);
    record.next_numbers.as_mut().unwrap().mount = 41;
    let file = NamedFile {
        number: 19,
        name: Bytes(b"hosts".to_vec()),
        directory: 15,
        inode: Some(7),
        ..record.named_files[14].clone()
    };
    record.named_files.push(file);
    of_layers(record, 2).is_whole = true;
    node(record).is_from_below = true;
    move_to(record, 19);
}

/// Has it lead to this `file` of the overlay, as what is mapped through it.
fn move_to(record: &mut Record, file: u32) {
    let place = Place { mount: 11, file };
    node(record).place = place.clone();
    let number = record.mapped_files[0].object;
    let object = record.objects.iter_mut().find(|at| at.number == number);
    object.unwrap().contents = Contents::File(place);
}

#[test]
fn a_file_stays_open_on_what_was_copied() {
    assert_eq!(after(open_below), "fits");
    let nobody = "file: open on a file below that nobody copied";
    let cases: [Damage; 5] = [
        |record| move_to(record, 15),
        |record| of_layers(record, 2).upper = None,
        |record| of_layers(record, 2).is_whole = false,
        |record| of_layers(record, 2).lower.clear(),
        |record| of_layers(record, 2).data_at = Some(Bytes(vec![b'/'])),
    ];
    for change in cases {
        let damaged = after(|record| {
            open_below(record);
            change(record);
        });
        assert_eq!(damaged, nobody);
    }
    assert_eq!(after(|record| node(record).is_from_below = true), nobody);
    let line = after(|record| {
        let To::Line(line) = &mut record.files[0].to else {
            unreachable!()
        };
        line.node.is_from_below = true;
    });
    assert_eq!(line, nobody);
}

/// Makes `count` user namespaces of the two, each in the last one.
fn nest(record: &mut Record, count: u32) {
    let model = record.user_namespaces[0].clone();
    let nested = (1..=count).map(|number| UserNamespace {
        number,
        inode: u64::from(number),
        parent: number - 1,
        ..model.clone()
    });
    record.user_namespaces = nested.collect();
}

#[test]
fn a_pseudo_terminal_has_both_its_ends() {
    let cases: [(&str, Damage); 24] = [
        ("kernel filesystem: a devpts without its state", |record| {
            record.devpts.clear()
        }),
        ("devpts: numbers out of order", |record| {
            record.devpts.push(record.devpts[0].clone())
        }),
        ("devpts: no such filesystem", |record| {
            let another = Devpts {
                filesystem: 9,
                ..record.devpts[0].clone()
            };
            record.devpts.push(another);
        }),
        ("devpts: no such filesystem", |record| {
            let another = Devpts {
                filesystem: 3,
                ..record.devpts[0].clone()
            };
            record.devpts.insert(0, another);
        }),
        ("devpts: no such permissions", |record| {
            record.devpts[0].root.mode = 0o40_755
        }),
        ("devpts: a time past its second", |record| {
            record.devpts[0].ptmx.changed.nanos = 1_000_000_000
        }),
        ("terminal: a pseudo-terminal without its state", |record| {
            record.pseudo_terminals.truncate(1)
        }),
        ("pseudo-terminal: numbers out of order", |record| {
            record.pseudo_terminals.swap(0, 1)
        }),
        ("pseudo-terminal: no such terminal", |record| {
            let another = PseudoTerminal {
                terminal: 5,
                ..record.pseudo_terminals[1].clone()
            };
            record.pseudo_terminals.push(another);
        }),
        ("pseudo-terminal: the number of another device", |record| {
            record.pseudo_terminals[0].index = 3
        }),
        ("pseudo-terminal: the number of another device", |record| {
            record.terminals[2].device = 0x501
        }),
        ("pseudo-terminal: a number that no devpts gives", |record| {
            let own = &mut record.pseudo_terminals[0];
            own.index = 1 << 20;
            record.terminals[1].device = PseudoTerminal::device(own.index);
        }),
        ("pseudo-terminal: no such filesystem", |record| {
            record.pseudo_terminals[0].filesystem = 3
        }),
        ("pseudo-terminal: no such news", |record| {
            record.pseudo_terminals[0].news = 0x80
        }),
        ("pseudo-terminal: no such permissions", |record| {
            let node = record.pseudo_terminals[0].node.as_mut();
            node.unwrap().mode = 0o20_620;
        }),
        ("pseudo-terminal: a number that is there twice", |record| {
            record.pseudo_terminals[0].index = 0;
            record.terminals[1].device = record.terminals[2].device;
        }),
        ("file: no such pseudo-terminal", |record| {
            master(record).terminal = 1
        }),
        ("file: no such file", |record| {
            master(record).node.place.file = 99
        }),
        ("pseudo-terminal: one without a master", |record| {
            master(record).terminal = 3
        }),
        ("pseudo-terminal: more masters than it has", |record| {
            let number = record.files.last().unwrap().number + 1;
            let to = To::Master(master(record).clone());
            record.files.push(File {
                number,
                flags: 0,
                notice: None,
                to,
            });
        }),
        ("pseudo-terminal: one without a master", |record| {
            let node = record.pseudo_terminals[0].node.clone();
            record.pseudo_terminals[1].node = node;
        }),
        ("file: a file of a terminal that everybody left", |record| {
            record.pseudo_terminals[0].is_left = true
        }),
        ("file: a file that goes on without a master", |record| {
            line(record, 3).is_hung_up = false
        }),
        ("file: a hangup of a file that outlives them", |record| {
            line(record, 3).outlives_hangup = true
        }),
    ];
    for (why, change) in cases {
        assert_eq!(after(change), why);
    }
    // One of a serial line may have heard of a hangup too.
    let mut record = sample::x86();
    line(&mut record, 1).is_hung_up = true;
    line(&mut record, 1).outlives_hangup = false;
    assert_eq!(sample::check(&record), Ok(()));
}

#[test]
fn a_queue_of_posix_is_in_one_directory() {
    let cases: [(&str, Damage); 32] = [
        (
            "directory of message queues: numbers out of order",
            |record| {
                let another = record.queue_directories[0].clone();
                record.queue_directories.push(another)
            },
        ),
        (
            "directory of message queues: no such IPC namespace",
            |record| record.queue_directories[0].namespace = 2,
        ),
        (
            "directory of message queues: no such filesystem",
            |record| record.queue_directories[0].filesystem = 8,
        ),
        (
            "directory of message queues: no such filesystem",
            |record| record.queue_directories[0].filesystem = 10,
        ),
        (
            "directory of message queues: no such permissions",
            |record| record.queue_directories[0].root.mode = 0o41_777,
        ),
        (
            "directory of message queues: not one for each filesystem of message queues",
            |record| record.queue_directories.clear(),
        ),
        (
            "directory of message queues: not one for each filesystem of message queues",
            |record| {
                let another = QueueDirectory {
                    namespace: 6,
                    ..record.queue_directories[0].clone()
                };
                record.queue_directories.push(another)
            },
        ),
        ("POSIX message queue: numbers out of order", |record| {
            record.posix_queues.swap(0, 1)
        }),
        ("POSIX message queue: a queue in no directory", |record| {
            record.posix_queues[1].namespace = 3
        }),
        (
            "POSIX message queue: an inode that it cannot have",
            |record| record.posix_queues[0].inode = 1,
        ),
        (
            "POSIX message queue: an inode that it cannot have",
            |record| record.posix_queues[1].inode = 16,
        ),
        (
            "POSIX message queue: an inode that is there twice",
            |record| record.posix_queues[1].inode = 14,
        ),
        ("POSIX message queue: a time past its second", |record| {
            record.posix_queues[0].file.modified.nanos = 1_000_000_000
        }),
        ("POSIX message queue: no such name", |record| {
            record.posix_queues[0].name = Some(Bytes(b"a/b".to_vec()))
        }),
        ("POSIX message queue: no such name", |record| {
            record.posix_queues[0].name = Some(Bytes(b"..".to_vec()))
        }),
        ("POSIX message queue: no such name", |record| {
            record.posix_queues[0].name = Some(Bytes(vec![b'x'; 256]))
        }),
        (
            "POSIX message queue: a name that is there twice",
            |record| record.posix_queues[1].name = record.posix_queues[0].name.clone(),
        ),
        ("POSIX message queue: no such room", |record| {
            record.posix_queues[1].most_messages = 0
        }),
        ("POSIX message queue: no such room", |record| {
            record.posix_queues[1].most_messages = 65537
        }),
        ("POSIX message queue: no such room", |record| {
            record.posix_queues[1].most_bytes = 0
        }),
        ("POSIX message queue: no such room", |record| {
            record.posix_queues[1].most_bytes = (16 << 20) + 1
        }),
        (
            "POSIX message queue: more messages than it has room for",
            |record| record.posix_queues[0].most_messages = 2,
        ),
        (
            "POSIX message queue: more messages than it has room for",
            |record| record.posix_queues[0].most_bytes = 4,
        ),
        ("POSIX message queue: messages out of order", |record| {
            record.posix_queues[0].letters.swap(0, 1)
        }),
        ("POSIX message queue: messages out of order", |record| {
            record.posix_queues[0].letters[0].priority = 32768
        }),
        ("POSIX message queue: no such process", |record| {
            told(record).process = 99
        }),
        ("POSIX message queue: no such signal", |record| {
            told(record).signal = Some(Signalled {
                signal: 65,
                value: 0,
            })
        }),
        ("POSIX message queue: one that nobody can find", |record| {
            queue_file(record).queue = 2;
            record.posix_queues[0].name = None
        }),
        ("file: no such message queue", |record| {
            queue_file(record).queue = 3
        }),
        ("file: a message queue in another directory", |record| {
            queue_file(record).node.place = Place { mount: 0, file: 9 }
        }),
        ("file: no such file", |record| {
            queue_file(record).node.place.file = 99
        }),
        ("waiting bytes: a part is missing", |record| {
            record.waiting.pop();
        }),
    ];
    for (why, change) in cases {
        assert_eq!(after(change), why);
    }
    // A file that is open is enough, and so is a name.
    let closed = after(|record| {
        let is_other = |file: &File| !matches!(&file.to, To::Queue(own) if own.queue == 1);
        record.files.retain(is_other);
        let there: Vec<u32> = record.files.iter().map(|file| file.number).collect();
        for table in &mut record.descriptors {
            table.descriptors.retain(|own| there.contains(&own.file));
        }
    });
    assert_eq!(closed, "fits");
}

fn told(record: &mut Record) -> &mut Told {
    record.posix_queues[0].told.as_mut().unwrap()
}

/// That of the first queue.
fn queue_file(record: &mut Record) -> &mut QueueFile {
    let mut files = record.files.iter_mut();
    let found = files.find_map(|file| match &mut file.to {
        To::Queue(own) => Some(own),
        _ => None,
    });
    found.unwrap()
}

fn master(record: &mut Record) -> &mut Master {
    let mut files = record.files.iter_mut();
    let found = files.find_map(|file| match &mut file.to {
        To::Master(master) => Some(master),
        _ => None,
    });
    found.unwrap()
}

/// The first file of the terminal with this number.
fn line(record: &mut Record, terminal: u32) -> &mut Line {
    let mut files = record.files.iter_mut();
    let found = files.find_map(|file| match &mut file.to {
        To::Line(line) if line.terminal == terminal => Some(line),
        _ => None,
    });
    found.unwrap()
}

fn waited(record: &mut Record) -> &mut Waited {
    match &mut record.semaphore_waits[0].now {
        WaitNow::For(waited) => waited,
        _ => panic!("nobody waits"),
    }
}

/// The call of the one who waits.
fn again(record: &mut Record) -> &mut Call {
    match &mut record.threads[1].goes_on {
        GoesOn::InCall(call) => call,
        _ => panic!("a thread in no call"),
    }
}

#[test]
fn an_object_of_ipc_is_in_one_table() {
    let cases: [(&str, Damage); 39] = [
        ("IPC tables: numbers out of order", |record| {
            record.ipc.swap(0, 1)
        }),
        ("IPC tables: no such namespace", |record| {
            record.ipc[1].namespace = 2
        }),
        ("namespace: an IPC namespace without its tables", |record| {
            record.ipc.truncate(1)
        }),
        ("IPC tables: a table that gives no such ids", |record| {
            record.ipc[0].segments.place = 0x8001
        }),
        ("IPC tables: a table that gives no such ids", |record| {
            record.ipc[0].sets.last = Some(0x8000)
        }),
        ("IPC tables: a table that gives no such ids", |record| {
            record.ipc[1].queues.sequence = 0x1_0000
        }),
        ("IPC tables: a table that gives no such ids", |record| {
            record.ipc[1].queues.requested = Some(1 << 31)
        }),
        ("shared memory segment: no such IPC namespace", |record| {
            record.segments[1].granted.namespace = 2
        }),
        ("shared memory segment: no such id", |record| {
            record.segments[1].granted.id = -1
        }),
        ("shared memory segment: no such permissions", |record| {
            record.segments[1].granted.mode = 0o4600
        }),
        ("shared memory segment: a file with a name", |record| {
            record.segments[1].file = Place { mount: 4, file: 7 }
        }),
        ("shared memory segment: no such size", |record| {
            record.segments[1].size = 0
        }),
        (
            "shared memory segment: one that is gone with who had it",
            |record| record.segments[1].granted.mode |= 0o1000,
        ),
        ("address space: no such segment", |record| {
            record.segments.remove(0);
        }),
        ("address space: a segment that it does not show", |record| {
            let log = &mut record.spaces[1].mappings[6];
            log.name = Name::Segment(1);
        }),
        ("semaphore set: no such permissions", |record| {
            record.semaphore_sets[0].granted.mode = 0o1600
        }),
        ("semaphore set: a place that is taken twice", |record| {
            record.semaphore_sets[2].granted.id = 0x8001
        }),
        ("semaphore set: a key that is there twice", |record| {
            record.semaphore_sets[2].granted.key = 5
        }),
        ("semaphore set: no such number of semaphores", |record| {
            record.semaphore_sets[1].semaphores.clear()
        }),
        ("semaphore set: a value that no semaphore has", |record| {
            record.semaphore_sets[1].semaphores[0].value = 32768
        }),
        ("message queue: no such kind of message", |record| {
            record.message_queues[0].letters[1].kind = 0
        }),
        ("waiting bytes: a part out of place", |record| {
            record.message_queues[0].letters[1].len = 1
        }),
        ("semaphore undo: numbers out of order", |record| {
            record.semaphore_undos[1].set = 1
        }),
        ("semaphore undo: no such set", |record| {
            record.semaphore_undos[1].set = 4
        }),
        ("semaphore undo: what no thread takes back", |record| {
            record.semaphore_undos[1].owner = 8
        }),
        ("semaphore undo: threads of another namespace", |record| {
            record.semaphore_undos[0].set = 2
        }),
        ("semaphore undo: changes out of order", |record| {
            record.semaphore_undos[0].changes.swap(0, 1)
        }),
        ("wait for semaphores: a thread that waits twice", |record| {
            let again = record.semaphore_waits[0].clone();
            record.semaphore_waits.push(again)
        }),
        ("wait for semaphores: no such thread", |record| {
            record.semaphore_waits[0].thread = 3
        }),
        (
            "wait for semaphores: a thread that does not make its call again",
            |record| record.semaphore_waits[0].thread = 4,
        ),
        (
            "wait for semaphores: a thread that does not make its call again",
            |record| again(record).is_interrupted = true,
        ),
        (
            "wait for semaphores: a thread that does not make its call again",
            |record| again(record).like = Like::NoHandler,
        ),
        ("wait for semaphores: no such error", |record| {
            record.semaphore_waits[0].now = WaitNow::Failed(0)
        }),
        ("wait for semaphores: no such set", |record| {
            waited(record).set = 4
        }),
        (
            "wait for semaphores: a set of another namespace",
            |record| waited(record).set = 2,
        ),
        (
            "wait for semaphores: operations that no call has",
            |record| waited(record).operations.clear(),
        ),
        (
            "wait for semaphores: operations that no call has",
            |record| waited(record).operations[1].semaphore = 3,
        ),
        (
            "wait for semaphores: operations that no call has",
            |record| waited(record).operations[1].change = 32768,
        ),
        (
            "wait for semaphores: operations that nobody takes back",
            |record| {
                record.semaphore_undos.remove(0);
            },
        ),
    ];
    for (why, change) in cases {
        assert_eq!(after(change), why);
    }
    for change in [(3, 1), (1, 0), (1, 32768), (1, -32769)] {
        let changed = after(|record| {
            let (semaphore, by) = change;
            record.semaphore_undos[0].changes = vec![Change { semaphore, by }];
        });
        assert_eq!(changed, "semaphore undo: a change that no semaphore has");
    }
    for now in [WaitNow::Done, WaitNow::Failed(43)] {
        assert_eq!(after(|record| record.semaphore_waits[0].now = now), "fits");
    }
}

/// The set has the values 32767, 0 and 3, and the end of the thread adds -32768
/// to the first and 32767 to the last.
#[test]
fn whoever_waits_for_semaphores_has_to() {
    const HASTY: bool = true;
    const UNDONE: bool = true;
    let one = |semaphore, change| (semaphore, change, !HASTY, !UNDONE);
    let undone = |semaphore, change| (semaphore, change, !HASTY, UNDONE);
    let hasty = |semaphore, change| (semaphore, change, HASTY, !UNDONE);
    let after = |operations: &[(u32, i32, bool, bool)]| {
        after(|record| {
            let operations = operations
                .iter()
                .map(|&(semaphore, change, hasty, undone)| Operation {
                    semaphore,
                    change,
                    is_hasty: hasty,
                    is_undone: undone,
                });
            waited(record).operations = operations.collect();
        })
    };
    let waits: [&[_]; 7] = [
        &[one(1, -1)],
        &[one(0, 0)],
        &[one(1, 2), one(1, -3)],
        &[one(1, 2), one(0, -1), one(1, 0)],
        // Those after the first that waits do not count yet.
        &[one(1, -1), one(0, 1), hasty(2, 0)],
        &[one(2, -1), one(1, -1)],
        &[undone(0, -1), one(1, -1)],
    ];
    for operations in waits {
        assert_eq!(after(operations), "fits", "{operations:?}");
    }
    let others: [&[_]; 7] = [
        &[one(1, 0)],
        &[one(2, -3), one(2, 0)],
        &[one(1, 2), one(1, -2)],
        &[hasty(1, -1)],
        &[hasty(2, 0), one(1, -1)],
        &[one(0, 1), one(1, -1)],
        // More than can be taken back.
        &[undone(2, -1), one(1, -1)],
    ];
    for operations in others {
        let why = "wait for semaphores: operations that need not wait";
        assert_eq!(after(operations), why, "{operations:?}");
    }
}
