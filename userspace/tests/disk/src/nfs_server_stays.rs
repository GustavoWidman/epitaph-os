//! Has the kernel's own NFS server go on with its clients under one kernel
//! after another. There are two servers, one of them in a network namespace of
//! its own, and each says to its clients what it would have said without the
//! change. A client that writes its requests itself has a file open and locked,
//! is half through a request, and asks once more for an answer that it had. The
//! first server has a second client: this machine has mounted what it serves
//! itself, and has a file there open that has no name any more.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::locks::{record, F_SETLK, F_UNLCK, F_WRLCK};
use cases::namespaces::{mount as try_mount, unshare, CLONE_NEWNS, MS_PRIVATE, MS_REC};
use cases::networks::Machine;
use cases::nfs_ask::Asker;
use cases::nfs_beside::{try_mount_of, AT};
use cases::nfs_use::{look_at_survey, soon};
use cases::nfsd::{Nfsd, Opened, FILES};
use cases::raw::{EAGAIN, EBUSY, ECANCELED};
use disk::next::{self, say, Next};
use disk::stay::{self, make, mount, Child, NODEV, NOEXEC, NOSUID};
use nfs::{
    answer::Locked,
    handle::StateId,
    locks::Span,
    ops::{share, Claim, Compound, Locker, Open, Operation, Range, Taking},
    status::Status,
};

/// How many kernels they go on under.
const KERNELS: u32 = 5;
/// The kernel that gives up as many starts once it has written all down.
const REFUSING: u32 = 3;
const REFUSED: u32 = 2;
/// The kernel that gets no more memory to go on with than was counted.
const TIGHT: u32 = 5;
/// The bytes of a file that a client has locked from the start on.
const LOCKED: (i64, i64) = (0, 10);
/// A file that is open at a client and locked, and what is in it.
const HELD: &str = "held";
const TEXT: &str = "what is in the file";
/// How much of a request has come when the kernel changes: a part of the length
/// in front of it, or more.
const PARTS: [usize; 2] = [2, 70];

fn main() -> ! {
    let next = Next::on_disk();
    stay::begin();
    let bare = NOSUID | NODEV | NOEXEC;
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("tmpfs", "/tmp", "tmpfs", NOSUID | NODEV, "");
    // SAFETY: the call takes nothing.
    Machine::of(unsafe { cases::sys::getpid() }).raise("lo");
    let children = [
        Child::new("with a server that it mounts", || {
            get_a_place();
            let server = Nfsd::serving("127.0.0.1");
            let mounted = Mounted::new();
            to_the_end(Served::new(server, Some(mounted)))
        }),
        Child::new("with a server in another network", || {
            get_a_place();
            to_the_end(Served::new(Nfsd::new(), None))
        }),
    ];
    for number in 1..=KERNELS {
        match number {
            REFUSING => next.load_with(number, &format!("epitaph.handover=refuses:{REFUSED}")),
            TIGHT => next.load_with(number, "epitaph.handover=tight"),
            _ => next.load(number),
        }
        look_at_survey(|survey| expect(survey, "", "what is in the way"));
        if number == REFUSING + 1 {
            for _ in 0..REFUSED {
                start(Err(ECANCELED));
                children.iter().for_each(Child::look);
            }
        }
        start(Ok(0));
        next::look_at_count(number);
        children.iter().for_each(Child::look);
        say(&format!("servers have their clients under kernel {number}"));
    }
    say(&format!(
        "clients kept what they had at a server under {KERNELS} kernels"
    ));
    loop {
        thread::park();
    }
}

/// Gives the caller a directory `/tmp` that nobody else has.
fn get_a_place() {
    must(unshare(CLONE_NEWNS), "unshare");
    must(
        try_mount("", "/", "", MS_REC | MS_PRIVATE),
        "private mounts",
    );
    mount("tmpfs", "/tmp", "tmpfs", NOSUID | NODEV, "");
}

/// Looks at a server each time that the first process asks, and has all of it
/// end with the last time.
fn to_the_end(server: Served) -> impl FnMut() {
    // The first look comes before any start.
    let mut left = 1 + KERNELS + REFUSED;
    let mut server = Some(server);
    move || {
        left -= 1;
        match server.take() {
            Some(mut last) if left == 0 => {
                last.look();
                last.end();
            }
            Some(mut one) => {
                one.look();
                server = Some(one);
            }
            None => fail("a look after the last"),
        }
    }
}

/// Starts the next kernel, or has it given up.
fn start(wanted: Result<u64, i32>) {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        match next::reboot() {
            Err(EBUSY) if Instant::now() < end => thread::sleep(Duration::from_millis(20)),
            result => return expect(result, wanted, "starting the next kernel"),
        }
    }
}

fn at(name: &str) -> String {
    format!("{FILES}/{name}")
}

fn span((start, len): (i64, i64)) -> Span {
    Span {
        range: Range {
            start: start as u64,
            len: len as u64,
        },
        is_write: true,
    }
}

/// Goes to a file of the directory that is exported.
fn go_to(compound: &mut Compound, name: &str) {
    compound.put_root();
    compound.look_up(name.as_bytes());
}

/// Whether a program of this machine gets a lock on these bytes, which it
/// leaves at once.
fn try_lock(file: &File, range: (i64, i64)) -> i32 {
    let error = record(file, F_SETLK, F_WRLCK, range);
    if error == 0 {
        expect(record(file, F_SETLK, F_UNLCK, range), 0, "an unlock");
    }
    error
}

/// A server, and what a client of it has.
struct Served {
    server: Nfsd,
    asker: Asker,
    open: StateId,
    locks: StateId,
    /// The rest of a request to read.
    rest: Vec<u8>,
    /// A request that is no use twice, and its answer.
    asked: Vec<u8>,
    answer: Vec<u8>,
    /// What the server said was open.
    opened: Vec<Opened>,
    /// The same file, open here.
    here: File,
    mounted: Option<Mounted>,
    turn: usize,
}

impl Served {
    fn new(server: Nfsd, mounted: Option<Mounted>) -> Served {
        for name in [HELD, "other"] {
            must(fs::write(at(name), TEXT), name);
        }
        let mut asker = Asker::new("holds");
        let open = open(&mut asker, HELD, share::BOTH);
        let locker = Locker::New {
            open,
            owner: b"locker",
        };
        let locks = lock(&mut asker, LOCKED, locker);
        let here = OpenOptions::new().read(true).write(true).open(at(HELD));
        let mut served = Served {
            server,
            asker,
            open,
            locks,
            rest: Vec::new(),
            asked: Vec::new(),
            answer: Vec::new(),
            opened: Vec::new(),
            here: must(here, HELD),
            mounted,
            turn: 0,
        };
        served.prepare();
        served
    }

    /// Has a request under way and an answer that may be lost.
    fn prepare(&mut self) {
        self.turn += 1;
        let gone = format!("gone_{}", self.turn);
        must(fs::write(at(&gone), "gone"), &gone);
        self.asked = self.asker.message(0, |compound| {
            compound.put_root();
            compound.remove(gone.as_bytes());
        });
        must(self.asker.stream.write_all(&self.asked), "a request");
        self.answer = self.asker.answer();
        expect(fs::exists(at(&gone)).ok(), Some(false), "a removed file");
        // The same name again, which a second request would remove.
        must(fs::write(at(&gone), "again"), &gone);

        let state = self.locks;
        let mut request = self.asker.message(1, |compound| {
            go_to(compound, HELD);
            compound.read(state, 0, 100);
        });
        self.rest = request.split_off(PARTS[self.turn % PARTS.len()]);
        must(self.asker.stream.write_all(&request), "half a request");
        // The server takes it out of the socket.
        thread::sleep(Duration::from_millis(50));
        self.opened = self.server.opened();
    }

    /// Looks whether all is as it was, and gets ready for the next time.
    fn look(&mut self) {
        expect(
            self.server.opened(),
            std::mem::take(&mut self.opened),
            "what is open",
        );
        self.server.say_exports();

        self.go_on_reading();

        must(self.asker.stream.write_all(&self.asked), "a request again");
        let answer = self.asker.answer();
        expect(answer, self.answer.clone(), "an answer once more");
        let again = at(&format!("gone_{}", self.turn));
        let text = must(fs::read_to_string(&again), "a file that came again");
        expect(&text[..], "again", "what is in it");

        self.look_at_locks();
        // Nobody waits for those of before a restart.
        let mut visitor = Asker::new(&format!("visitor {}", self.turn));
        let state = open(&mut visitor, "other", share::READ);
        let closed = visitor.status(|compound| {
            go_to(compound, "other");
            compound.close(state);
        });
        expect(closed, Status::OK, "a file that is closed again");
        visitor.leave();
        self.mounted.iter_mut().for_each(Mounted::look);
        self.prepare();
    }

    fn go_on_reading(&mut self) {
        must(self.asker.stream.write_all(&self.rest), "the other half");
        let text = self.asker.hear(|mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::LOOKUP).unwrap();
            answers.data(100).unwrap().bytes.to_vec().unwrap()
        });
        expect(&text[..], TEXT.as_bytes(), "what a client reads");
    }

    /// Everybody gives back what they have.
    fn end(mut self) {
        self.go_on_reading();
        let (open, locks) = (self.open, self.locks);
        let all = Range {
            start: 0,
            len: u64::MAX,
        };
        let closed = self.asker.status(|compound| {
            go_to(compound, HELD);
            compound.unlock(all, locks);
            compound.close(open);
        });
        expect(closed, Status::OK, "the end of the locks and the file");
        self.asker.leave();
        expect(try_lock(&self.here, LOCKED), 0, "a range that was locked");
        self.mounted.into_iter().for_each(Mounted::end);
        // One leaves with the last file that is closed, and that may take a
        // moment.
        soon("the server has no clients", || self.server.clients() == 0);
        drop(self.here);
        self.server.end();
    }

    /// The locks are in the way of programs here and of other clients, and more
    /// of them go with those that there are.
    fn look_at_locks(&mut self) {
        expect(try_lock(&self.here, LOCKED), EAGAIN, "a locked range");
        let free = (100, 10);
        expect(try_lock(&self.here, free), 0, "a free range");
        let mut other = Asker::new("other");
        let state = open(&mut other, HELD, share::BOTH);
        let denied = other.status(|compound| {
            go_to(compound, HELD);
            let locker = Locker::New {
                open: state,
                owner: b"other",
            };
            compound.lock(span(LOCKED), Taking::Now, locker);
        });
        expect(denied, Status::DENIED, "a lock of another client");
        let closed = other.status(|compound| {
            go_to(compound, HELD);
            compound.close(state);
        });
        expect(closed, Status::OK, "the file of another client");
        other.leave();

        let more = (1000 * self.turn as i64, 10);
        self.locks = lock(&mut self.asker, more, Locker::Known(self.locks));
        for turn in 1..=self.turn {
            let taken = (1000 * turn as i64, 10);
            expect(try_lock(&self.here, taken), EAGAIN, "a later lock");
        }
        let tested = self.asker.ask(
            |compound| compound.test_states(&[self.open, self.locks]),
            |mut answers| answers.test_states(2).unwrap().collect::<Vec<_>>(),
        );
        expect(tested, vec![Status::OK; 2], "the states of the client");
    }
}

/// Opens a file for a client.
fn open(asker: &mut Asker, name: &str, access: u32) -> StateId {
    let open = Open {
        access,
        owner: b"owner",
        making: None,
        claim: Claim::Name(name.as_bytes()),
    };
    asker.ask(
        |compound| {
            compound.put_root();
            compound.open(&open);
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.open().unwrap().state
        },
    )
}

/// Takes a lock on the file that is held, which nobody else has.
fn lock(asker: &mut Asker, range: (i64, i64), locker: Locker<'_>) -> StateId {
    asker.ask(
        |compound| {
            go_to(compound, HELD);
            compound.lock(span(range), Taking::Now, locker);
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::LOOKUP).unwrap();
            match answers.lock().unwrap() {
                Locked::Granted(state) => state,
                Locked::Denied(_) => fail("a lock that nobody has is denied"),
            }
        },
    )
}

/// Files that this machine has of its own server.
struct Mounted {
    locked: File,
    /// The server has no name for it.
    nameless: File,
    /// The first one as programs have it that do not go over the server.
    there: File,
    turn: u8,
}

impl Mounted {
    fn new() -> Mounted {
        const NAMES: [&str; 2] = ["mounted", "nameless"];
        for name in NAMES {
            must(fs::write(at(name), [0; 100]), name);
        }
        make(AT);
        must(try_mount_of(("127.0.0.1", "/"), AT, "vers=4.2", 0), AT);
        let open = |path: String| {
            let file = OpenOptions::new().read(true).write(true).open(&path);
            must(file, &path)
        };
        let [locked, nameless] = NAMES.map(|name| open(format!("{AT}/{name}")));
        let there = open(at(NAMES[0]));
        expect(record(&locked, F_SETLK, F_WRLCK, LOCKED), 0, "a lock");
        must(fs::remove_file(at(NAMES[1])), NAMES[1]);
        Mounted {
            locked,
            nameless,
            there,
            turn: 0,
        }
    }

    fn look(&mut self) {
        self.turn += 1;
        for file in [&self.locked, &self.nameless] {
            let mut bytes = [0; 100];
            must(file.read_exact_at(&mut bytes, 0), "read");
            expect(bytes, [self.turn - 1; 100], "what was written before");
            must(file.write_all_at(&[self.turn; 100], 0), "write");
            must(file.sync_all(), "fsync");
        }
        let mut bytes = [0; 100];
        must(self.there.read_exact_at(&mut bytes, 0), "read");
        expect(bytes, [self.turn; 100], "what the server has");
        expect(try_lock(&self.there, LOCKED), EAGAIN, "a range of a mount");
        // Goes to the server by itself, or with the next start.
        must(self.locked.write_all_at(&[self.turn; 100], 0), "write");
    }

    fn end(self) {
        drop((self.locked, self.nameless, self.there));
        expect(stay::unmount(AT, 0), Ok(0), "umount");
    }
}
