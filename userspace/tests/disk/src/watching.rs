//! Instances of `inotify` that stay under one kernel after another: what they
//! heard before is there to be read, and they hear of what happens after.

use std::fs::{self, File};

use cases::ev::{epoll_add, epoll_events, EPOLLIN};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::sys::{self, Pid};
use cases::watches::{
    shown, Event, Inotify, IN_ATTRIB, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_MOVED_FROM,
    IN_MOVED_TO, IN_ONESHOT,
};

use crate::{make, sleeps, KERNELS};

/// Leaves events unread for the next kernel, and has one of the watches end
/// after some of those.
pub fn events(place: &str) -> impl FnMut() {
    let path = format!("{place}/watched");
    make(&path);
    let inotify = Inotify::open();
    // A number that nobody gets again.
    let gone = inotify.add(place, IN_CREATE);
    must(inotify.remove(gone), "removing a watch");
    let names = IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO;
    let directory = inotify.add(&path, names);
    let name = format!("{place}/held");
    let mut held = Some(must(File::create(&name), &name));
    let file = inotify.add(&name, IN_ATTRIB | IN_DELETE_SELF);
    must(fs::remove_file(&name), &name);
    let common = path_of(place);
    let mut last = file;
    let mut number = 0;
    let known = [(gone, "gone"), (directory, "directory"), (file, "file")];
    let mut unread = String::from("gone: IGNORED\nfile: ATTRIB\n");
    move || {
        number += 1;
        let events = inotify.events();
        expect(shown(&events, &known), unread.trim_end().into(), "events");
        let one = |name: &str| {
            let name = format!("{path}/{name}");
            must(File::create(&name), &name);
            let to = format!("{name}-moved");
            must(fs::rename(&name, &to), &name);
            must(fs::remove_file(&to), &to);
        };
        let of = |name: &str| {
            let of = "directory:";
            format!(
                "{of} CREATE {name}\n{of} MOVED_FROM {name} #1\n\
                 {of} MOVED_TO {name}-moved #1\n{of} DELETE {name}-moved\n"
            )
        };
        let name = format!("now-{number}");
        one(&name);
        let heard = inotify.events();
        let wanted = of(&name).trim_end().into();
        expect(shown(&heard, &known), wanted, "what happens now");
        // Two renames under two kernels are not one.
        let cookie = |events: &[Event]| events.iter().map(|event| event.cookie).max();
        expect(cookie(&heard) > cookie(&events), true, "a cookie");
        // Each watch has a number of its own, whichever kernel gives it.
        let once = inotify.add(&common, IN_ATTRIB | IN_ONESHOT);
        expect(once > last, true, "the number of a watch");
        last = once;
        must(inotify.remove(once), "removing a watch");
        inotify.events();
        let name = format!("later-{number}");
        one(&name);
        unread = of(&name);
        if number == KERNELS {
            drop(held.take());
            unread += "file: DELETE_SELF\nfile: IGNORED\n";
        }
    }
}

/// A file that others have, too.
fn path_of(place: &str) -> String {
    let path = format!("{place}/bytes");
    drop(must(
        File::options().append(true).create(true).open(&path),
        &path,
    ));
    path
}

/// Reads what happens in children that waited for it since before the last
/// kernel, in `read` and at an epoll. Another one has a full queue.
pub fn waits() -> impl FnMut() {
    const LIMIT: &str = "/proc/sys/fs/inotify/max_queued_events";
    let path = "/run/opened/awaited";
    make(path);
    let limit = must(fs::read_to_string(LIMIT), LIMIT);
    must(fs::write(LIMIT, "3"), LIMIT);
    let full = Inotify::open();
    must(fs::write(LIMIT, limit.trim_end()), LIMIT);
    let watch = full.add(path, IN_CREATE | IN_DELETE);
    let mut waiting: Option<[Pid; 2]> = None;
    let mut number = 0;
    move || {
        number += 1;
        let name = format!("{path}/{number}");
        if let Some(readers) = waiting.take() {
            for pid in readers {
                let args = [pid as u64, 0, sys::WNOHANG as u64, 0];
                expect(call(Sys::wait4, args), Ok(0), "one still waits");
            }
            let wanted = "?: Q_OVERFLOW";
            let events = shown(&full.events(), &[(watch, "it")]);
            expect(events.lines().count(), 4, "events up to the limit");
            expect(events.ends_with(wanted), true, "events are lost");
            must(File::create(&name), &name);
            for pid in readers {
                expect(sys::exit_code(sys::wait(pid)), Some(0), "a reader");
            }
            must(fs::remove_file(&name), &name);
        }
        if number <= KERNELS {
            // More than it holds, and all under this kernel.
            for number in 0..4 {
                let name = format!("{path}/lost-{number}");
                must(File::create(&name), &name);
                must(fs::remove_file(&name), &name);
            }
            waiting = Some([false, true].map(|is_at_epoll| {
                let pid = sys::spawn(|| reads_first(path, number + 1, is_at_epoll));
                sleeps(pid);
                pid
            }));
        }
    }
}

/// Waits until file `number` appears at `path`, which is the first that does.
fn reads_first(path: &str, number: u32, is_at_epoll: bool) -> i32 {
    const F_SETFL: u64 = 4;
    let inotify = Inotify::open();
    let watch = inotify.add(path, IN_CREATE | IN_ONESHOT);
    if is_at_epoll {
        let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1") as i32;
        epoll_add(epoll, inotify.fd, EPOLLIN, 7);
        expect(epoll_events(epoll, -1), vec![(EPOLLIN, 7)], "an epoll");
    }
    must(call(Sys::fcntl, [inotify.fd as u64, F_SETFL, 0]), "F_SETFL");
    let events = must(inotify.read(4096), "reading events");
    let wanted = format!("it: CREATE {number}\nit: IGNORED");
    expect(shown(&events, &[(watch, "it")]), wanted, "what it heard");
    0
}

/// So many watches that a wrong estimate of what they take shows.
pub fn many(places: [&str; 2]) -> impl FnMut() {
    const FILES: usize = 3000;
    let path = |number: usize| format!("{}/one-{number}", places[number % 2]);
    let places = places.map(str::to_string);
    let inotify = Inotify::open();
    let first = {
        let mut watches = (0..FILES).map(|number| {
            let path = path(number);
            must(File::create(&path), &path);
            inotify.add(&path, IN_ATTRIB)
        });
        let first = watches.next();
        watches.for_each(drop);
        first.expect("there is one")
    };
    let mut number = 0;
    move || {
        // Some that nobody touched since they were made.
        for at in [number, FILES / 2 + number, FILES - 1 - number] {
            let path = format!("{}/one-{at}", places[at % 2]);
            let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
            must(fs::set_permissions(&path, mode), &path);
            let events = inotify.events();
            let of: Vec<_> = events.iter().map(|event| (event.wd, event.mask)).collect();
            expect(of, vec![(first + at as i32, IN_ATTRIB)], "one of many");
        }
        number += 1;
    }
}
