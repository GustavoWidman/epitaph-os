//! Pseudo-terminals: their names and who may open them, what crosses them,
//! what each end hears when the other closes, the window size, packet mode
//! and the rules of devpts.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::{Duration, Instant};

use cases::identity::*;
use cases::namespaces::{inside, mount};
use cases::pty::{self, *};
use cases::raw::*;
use cases::signals::interrupt_after;
use cases::{cpu, fail, sys};

const IN: i16 = POLLIN;
const OUT: i16 = POLLOUT;

fn makedev(major: u64, minor: u64) -> u64 {
    major << 8 | minor
}

fn names() {
    let master = must(pty::open("/dev/ptmx", O_RDWR | O_NOCTTY), "open ptmx");
    let number = must(pty::get(master, TIOCGPTN), "TIOCGPTN");
    let path = format!("/dev/pts/{number}");

    let meta = fs::metadata(&path).unwrap_or_else(|err| fail(format!("stat {path}: {err}")));
    expect(meta.rdev(), makedev(136, number as u64), "its device");
    expect(meta.mode(), 0o20620, "its mode");
    expect((meta.uid(), meta.gid()), (0, 5), "its owner");
    let listed = fs::read_dir("/dev/pts").map(|dir| {
        dir.flatten()
            .any(|entry| entry.file_name().to_str() == Some(&number.to_string()))
    });
    expect(listed.ok(), Some(true), "listed in /dev/pts");

    let open = || pty::open(&path, O_RDWR | O_NOCTTY);
    expect(open(), Err(EIO), "open while locked");
    must(pty::set(master, TIOCSPTLCK, 0), "unlock");
    let terminal = must(open(), "open once unlocked");
    // `ttyname` reads the link and compares what both name.
    let link = fs::read_link(format!("/proc/self/fd/{terminal}"));
    expect(link.ok(), Some(path.clone().into()), "its link in /proc");
    let by_fd = must(
        fs::metadata(format!("/proc/self/fd/{terminal}")).map_err(|_| EIO),
        "stat the link",
    );
    expect(
        (by_fd.dev(), by_fd.ino(), by_fd.rdev()),
        (meta.dev(), meta.ino(), meta.rdev()),
        "the file behind the link",
    );

    // The next terminal has another number, and the first one's is free
    // again only once both its ends are closed.
    let (second, second_path) = pty::master();
    expect(second_path != path, true, "another name");
    pty::close(second);
    pty::close(master);
    expect(open(), Err(ENOENT), "open once the master is closed");
    let (third, third_path) = pty::master();
    expect(third_path != path, true, "a name still in use");
    pty::close(third);
    pty::close(terminal);

    // The terminal of the master, without its name.
    let (master, _) = pty::master();
    let peer = must(
        control(master, TIOCGPTPEER, O_RDWR | O_NOCTTY),
        "TIOCGPTPEER",
    );
    must(pty::write(peer as i32, b"x"), "write");
    pty::expect_data(master, b"x", "from the peer");
    pty::close(peer as i32);
    pty::close(master);
}

fn data() {
    let (master, terminal) = pty::pair();
    must(pty::write(terminal, b"one\ntwo"), "write");
    pty::expect_data(master, b"one\r\ntwo", "output at the master");
    must(pty::write(master, b"par"), "type");
    pty::expect_data(master, b"par", "the echo");
    pty::expect_nothing(terminal, "half a line");
    must(pty::write(master, b"t\x7fs\r"), "type");
    pty::expect_data(terminal, b"pars\n", "a line");
    pty::expect_data(master, b"t\x08 \x08s\r\n", "the echo");

    // Raw, both ways, more than any buffer holds.
    pty::make_raw(terminal);
    let sent: Vec<u8> = (0..200_000u32).map(|i| ((i * 31) >> 3) as u8).collect();
    for (from, to) in [(terminal, master), (master, terminal)] {
        let child = sys::spawn(|| match sys::write_all(from, &sent) {
            Ok(()) => 0,
            Err(_) => 2,
        });
        expect(
            pty::read_exactly(to, sent.len()) == sent,
            true,
            "a long transfer",
        );
        expect(sys::wait(child), 0, "the writer");
    }
    let settings = pty::termios(terminal);
    expect(pty::termios(master), settings, "settings from the master");
    pty::close(terminal);
    pty::close(master);
}

/// While a line of 4094 characters is printed again for each of 2048 bytes,
/// others get their turns on the same CPU. A host may stop the machine for a
/// while, and a kernel that has just started is busy with its devices for some
/// rounds, so one good round is enough.
fn long_line() {
    let is_in_turn = (0..40).any(|_| {
        let (longest, whole) = reprinting();
        println!("the longest wait was {longest:?} of {whole:?}");
        longest < Duration::from_millis(10) || longest < whole / 4
    });
    expect(is_in_turn, true, "a turn in time");
}

/// How long another process waits at most while the line is printed again,
/// and how long that takes.
fn reprinting() -> (Duration, Duration) {
    const REPRINT: u8 = 0x12;
    // On Linux a write of 8192 to a master that nobody reads may never return.
    const TIMES: usize = 2048;
    let (master, terminal) = pty::pair();
    must(pty::write(master, &[b'x'; 4094]), "write a line");
    cpu::pin(cpu::usable()[0]);
    // The writer may run before this process gets to go on.
    let start = Instant::now();
    let writer = sys::spawn(|| {
        let written = pty::write(master, &[REPRINT; TIMES]);
        expect(written, Ok(TIMES), "write");
        0
    });
    let mut longest = Duration::ZERO;
    let mut status = 0;
    const WNOHANG: i32 = 1;
    let mut before = start;
    // SAFETY: `status` outlives the call.
    while unsafe { sys::waitpid(writer, &mut status, WNOHANG) } == 0 {
        std::thread::sleep(Duration::from_millis(1));
        longest = longest.max(before.elapsed());
        before = Instant::now();
    }
    let whole = start.elapsed();
    expect(status, 0, "how the writer ended");
    pty::close(terminal);
    pty::close(master);
    (longest, whole)
}

/// A signal ends a write that prints the line again and again.
fn interrupted_line() {
    let (master, terminal) = pty::pair();
    must(pty::write(master, &[b'x'; 4094]), "write a line");
    let again = [0x12; 1 << 16];
    interrupt_after(Duration::from_millis(20));
    let is_cut = match pty::write(master, &again) {
        Ok(written) => written < again.len(),
        Err(err) => err == EINTR,
    };
    expect(is_cut, true, "a signal ends the write");
    pty::close(terminal);
    pty::close(master);
}

fn readiness() {
    let (master, terminal) = pty::pair();
    expect(pty::poll(master, 0), OUT, "an idle master");
    expect(pty::poll(terminal, 0), OUT, "an idle terminal");
    must(pty::write(master, b"a\n"), "type");
    expect(pty::poll(terminal, 1000), IN | OUT, "a typed line");
    let waiting = || pty::get(master, FIONREAD);
    pty::expect_soon(waiting, Ok(3), "FIONREAD of the master");
    expect(pty::poll(master, 0), IN | OUT, "its echo");
    expect(
        pty::get(terminal, FIONREAD),
        Ok(2),
        "FIONREAD of the terminal",
    );
    pty::expect_data(master, b"a\r\n", "the echo");
    pty::expect_data(terminal, b"a\n", "the line");

    // A blocked reader at either end goes on when the other writes.
    let reader = |fd: i32, want: &'static [u8]| {
        let child = sys::spawn(|| {
            pty::expect_data(fd, want, "what woke a reader");
            0
        });
        std::thread::sleep(Duration::from_millis(20));
        child
    };
    let child = reader(master, b"z\r\n");
    must(pty::write(terminal, b"z\n"), "write");
    expect(sys::wait(child), 0, "the reader of the master");
    let child = reader(terminal, b"z\n");
    must(pty::write(master, b"z\n"), "type");
    expect(sys::wait(child), 0, "the reader of the terminal");
    pty::expect_data(master, b"z\r\n", "the echo");

    // ^S stops the output and ^Q starts it.
    must(pty::write(master, b"\x13"), "^S");
    pty::expect_soon(|| pty::poll(terminal, 0), 0, "a stopped terminal");
    let child = sys::spawn(|| (pty::write(terminal, b"late") != Ok(4)) as i32);
    std::thread::sleep(Duration::from_millis(20));
    pty::expect_nothing(master, "output while stopped");
    must(pty::write(master, b"\x11"), "^Q");
    pty::expect_data(master, b"late", "once started");
    expect(sys::wait(child), 0, "the stopped writer");
    pty::close(terminal);
    pty::close(master);
}

/// The terminal closes: the master reads what was left, then `EIO`.
fn terminal_closes() {
    let (master, path) = pty::master();
    pty::expect_nothing(master, "before the terminal opens");
    let open = || must(pty::open(&path, O_RDWR | O_NOCTTY), "open");
    let terminal = open();
    must(pty::write(terminal, b"bye"), "write");
    pty::close(terminal);
    let ready = || pty::poll(master, 0);
    pty::expect_soon(ready, IN | OUT | POLLHUP, "with output left");
    pty::expect_data(master, b"bye", "the output left");
    expect(pty::read(master), Err(EIO), "after it");
    expect(pty::poll(master, 0), OUT | POLLHUP, "after it");
    let terminal = open();
    pty::expect_nothing(master, "opened again");
    expect(pty::poll(master, 0), OUT, "opened again");

    // A blocked reader hears it too.
    let child = sys::spawn(|| {
        pty::close(terminal);
        (pty::read(master) != Err(EIO)) as i32
    });
    std::thread::sleep(Duration::from_millis(20));
    pty::close(terminal);
    expect(sys::wait(child), 0, "the blocked reader");
    pty::close(master);
}

/// The master closes: the terminal reads the end and takes no writes.
fn master_closes() {
    let (master, terminal) = pty::pair();
    let reader = sys::spawn(|| {
        pty::close(master);
        match pty::read(terminal) {
            Ok(data) if data.is_empty() => 0,
            Err(EIO) => 0,
            _ => 1,
        }
    });
    std::thread::sleep(Duration::from_millis(20));
    pty::close(master);
    expect(sys::wait(reader), 0, "the blocked reader");
    expect(pty::read(terminal), Ok(Vec::new()), "read");
    expect(pty::write(terminal, b"x"), Err(EIO), "write");
    let all = IN | OUT | POLLERR | POLLHUP;
    expect(pty::poll(terminal, 0), all, "poll");
    expect(pty::get(terminal, TIOCGPGRP), Err(EIO), "TIOCGPGRP");
    expect(pty::get(terminal, FIONREAD), Err(EIO), "FIONREAD");
    pty::close(terminal);
}

fn packets() {
    let (master, terminal) = pty::pair();
    must(pty::set(master, TIOCPKT, 1), "TIOCPKT");
    let next = |what: &str, want: &[u8]| expect(pty::read(master), Ok(want.to_vec()), what);
    must(pty::write(terminal, b"data"), "write");
    next("data", b"\0data");
    must(control(terminal, TCFLSH, 0), "TCIFLUSH");
    expect(pty::poll(master, 0), IN | OUT | POLLPRI, "a status to read");
    next("a flush of the input", &[1]);
    must(control(terminal, TCFLSH, 1), "TCOFLUSH");
    next("a flush of the output", &[2]);
    must(control(terminal, TCXONC, 0), "TCOOFF");
    next("a stop", &[4]);
    must(control(terminal, TCXONC, 1), "TCOON");
    next("a start", &[8]);
    // ^S and ^Q no longer stop the output: the other end may not either.
    const IXON: u32 = 0o2000;
    let mut settings = pty::termios(terminal);
    settings.iflag ^= IXON;
    must(pty::set_termios(terminal, settings), "TCSETS");
    next("without flow control", &[16]);
    settings.iflag ^= IXON;
    must(pty::set_termios(terminal, settings), "TCSETS");
    next("with flow control", &[32]);
    must(pty::set(master, TIOCPKT, 0), "TIOCPKT");
    must(pty::write(terminal, b"data"), "write");
    next("plain again", b"data");
    pty::close(terminal);
    pty::close(master);
}

/// Who may open a terminal, and the devpts of a mount of its own.
fn instances() {
    const DIR: &str = "/tmp/pty-instance";
    fs::create_dir(DIR).unwrap_or_else(|err| fail(format!("mkdir {DIR}: {err}")));
    let (kind, dir) = (text("devpts"), text(DIR));
    let mount = |options: &str| {
        let options = text(options);
        call(
            Sys::mount,
            [at(&kind), at(&dir), at(&kind), 0, at(&options)],
        )
    };
    expect(
        mount("mode=600,colour=red"),
        Err(EINVAL),
        "an unknown option",
    );
    must(
        mount("newinstance,ptmxmode=0666,mode=0640,uid=7,gid=8"),
        "mount devpts",
    );
    let (outer, _) = pty::master();
    let own = must(
        pty::open(&format!("{DIR}/ptmx"), O_RDWR | O_NOCTTY),
        "open its ptmx",
    );
    expect(pty::get(own, TIOCGPTN), Ok(0), "its first number");
    let meta = fs::metadata(format!("{DIR}/0"));
    let seen = meta.map(|meta| (meta.mode(), meta.uid(), meta.gid()));
    expect(seen.ok(), Some((0o20640, 7, 8)), "what the options say");
    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let line = mounts.lines().find(|line| line.contains(DIR));
    expect(
        line.map(|line| line.ends_with("uid=7,gid=8,mode=640,ptmxmode=666 0 0")),
        Some(true),
        "its line in /proc/mounts",
    );
    expect(
        fs::write(format!("{DIR}/file"), "").map_err(|err| err.raw_os_error()),
        Err(Some(EACCES)),
        "a file there",
    );
    let name = text(&format!("{DIR}/node"));
    let node = [CWD, at(&name), 0o20666, makedev(136, 0)];
    expect(call(Sys::mknodat, node), Err(EPERM), "a node there");
    pty::close(own);
    must(call(Sys::umount2, [at(&dir), 0]), "umount");

    // A node of the same number is no way around the owner's.
    must(pty::set(outer, TIOCSPTLCK, 0), "unlock");
    let number = must(pty::get(outer, TIOCGPTN), "TIOCGPTN") as u64;
    let name = text("/tmp/pty-node");
    let node = [CWD, at(&name), 0o20666, makedev(136, number)];
    must(call(Sys::mknodat, node), "mknod");
    expect(
        pty::open("/tmp/pty-node", O_RDWR | O_NOCTTY),
        Err(EIO),
        "a node elsewhere",
    );
    let _ = fs::remove_file("/tmp/pty-node");
    let _ = fs::remove_dir(DIR);

    // Another user's terminal stays shut, and one's own is one's own.
    let theirs = format!("/dev/pts/{number}");
    isolated(|| {
        become_user(1000, 1000, &[]);
        expect(
            pty::open(&theirs, O_RDWR | O_NOCTTY),
            Err(EACCES),
            "root's terminal",
        );
        let (master, path) = pty::master();
        let meta = fs::metadata(&path);
        expect(
            meta.map(|meta| (meta.uid(), meta.gid())).ok(),
            Some((1000, 5)),
            "the user's terminal",
        );
        let chmod = fs::set_permissions(&path, fs::Permissions::from_mode(0o666));
        expect(chmod.is_ok(), true, "chmod of one's own");
        let chmod = fs::set_permissions(&theirs, fs::Permissions::from_mode(0o666));
        expect(chmod.is_ok(), false, "chmod of root's");
        // Only the administrator opens a terminal kept exclusive.
        let terminal = must(pty::open(&path, O_RDWR | O_NOCTTY), "open");
        must(control(terminal, TIOCEXCL, 0), "TIOCEXCL");
        let again = || pty::open(&path, O_RDWR | O_NOCTTY);
        expect(again(), Err(EBUSY), "an exclusive terminal");
        must(control(terminal, TIOCNXCL, 0), "TIOCNXCL");
        must(again(), "open again");
        expect(control(terminal, TIOCVHANGUP, 0), Err(EPERM), "TIOCVHANGUP");
        pty::close(master);
    });
    pty::close(outer);
}

fn termio() {
    const TCGETA: u64 = 0x5405;
    const TCSETA: u64 = 0x5406;
    const TCSETAW: u64 = 0x5407;
    const TCSETAF: u64 = 0x5408;
    let (master, slave) = pair();
    let mut full = termios(slave);
    full.lflag |= 1 << 16;
    full.cc[12] = 42;
    must(set_termios(slave, full), "TCSETS");
    let mut old = [0u8; 20];
    for fd in [master, slave] {
        old.fill(0xff);
        must(control(fd, TCGETA, old.as_mut_ptr() as u64), "TCGETA");
        assert_eq!(&old[6..8], &(full.lflag as u16).to_ne_bytes());
        assert_eq!(&old[9..17], &full.cc[..8]);
        assert_eq!(&old[18..], &[0xff; 2]);
        for request in [TCSETA, TCSETAW, TCSETAF] {
            old[6] ^= ECHO as u8;
            old[9] ^= 1;
            full.lflag ^= ECHO;
            full.cc[0] ^= 1;
            must(control(fd, request, old.as_ptr() as u64), "setting termio");
            expect(
                termios(slave),
                full,
                "only the low flags and first eight keys",
            );
        }
        expect(control(fd, TCGETA, 0), Err(EFAULT), "a bad termio pointer");
    }
    pty::close(master);
    pty::close(slave);
}

/// What `TIOCSLCKTRMIOS` locks stays as it is, whoever changes the settings.
fn locked_settings() {
    const TIOCGLCKTRMIOS: u64 = 0x5456;
    const TIOCSLCKTRMIOS: u64 = 0x5457;
    const CAP_SYS_ADMIN: u32 = 21;
    const CAP_CHECKPOINT_RESTORE: u32 = 40;
    let (master, slave) = pair();
    let locks = |fd| {
        let mut locks = Termios::default();
        let address = &raw mut locks as u64;
        must(control(fd, TIOCGLCKTRMIOS, address), "TIOCGLCKTRMIOS");
        locks
    };
    let lock = |fd, locks: Termios| control(fd, TIOCSLCKTRMIOS, &raw const locks as u64);
    expect(locks(slave), Termios::default(), "the locks at first");

    let mut some = Termios {
        lflag: ECHO | TOSTOP,
        ..Termios::default()
    };
    some.cc[0] = 1;
    must(lock(master, some), "TIOCSLCKTRMIOS");
    expect(locks(master), some, "the locks from the master");
    expect(locks(slave), some, "the locks from the terminal");

    let old = termios(slave);
    let mut new = old;
    new.lflag ^= ECHO | TOSTOP | ISIG;
    new.cc[0] ^= 1;
    new.cc[1] ^= 1;
    must(set_termios(slave, new), "TCSETS");
    let mut want = old;
    want.lflag ^= ISIG;
    want.cc[1] ^= 1;
    expect(termios(slave), want, "what is not locked");

    must(lock(slave, Termios::default()), "unlocking");
    must(set_termios(slave, new), "TCSETS");
    expect(termios(slave), new, "all of it");
    for request in [TIOCGLCKTRMIOS, TIOCSLCKTRMIOS] {
        expect(control(slave, request, 0), Err(EFAULT), "a bad pointer");
    }
    let capabilities = [CAP_SYS_ADMIN, CAP_CHECKPOINT_RESTORE];
    let action = || lock(slave, Termios::default());
    takes_capability(("TIOCSLCKTRMIOS", &capabilities, EPERM, &action), || {});
    pty::close(master);
    pty::close(slave);
}

/// The instances of other mount namespaces leave a quarter of all terminals
/// to those of the first.
fn reserve() {
    const DIR: &str = "/tmp/pty-reserve";
    const RLIMIT_NOFILE: u64 = 7;
    let setting = |name: &str| {
        let text = fs::read_to_string(format!("/proc/sys/kernel/pty/{name}"));
        let text = text.unwrap_or_else(|err| fail(format!("pty/{name}: {err}")));
        text.trim().parse::<u64>().ok()
    };
    expect(setting("max"), Some(4096), "the most terminals");
    expect(setting("reserve"), Some(1024), "the reserve");
    fs::create_dir(DIR).unwrap_or_else(|err| fail(format!("mkdir {DIR}: {err}")));
    inside(0, || {
        let limit = [5000u64; 2];
        let limit = [0, RLIMIT_NOFILE, limit.as_ptr() as u64, 0];
        must(call(Sys::prlimit64, limit), "prlimit64");
        let mounted = mount("devpts", DIR, "devpts", 0);
        must(mounted, "mount devpts");
        let ptmx = format!("{DIR}/ptmx");
        let mut made = (0..4096).map(|_| pty::open(&ptmx, O_RDWR | O_NOCTTY));
        let last = made.find(|opened| opened.is_err());
        expect(
            last.map(|end| end.err()),
            Some(Some(ENOSPC)),
            "one too many",
        );
        let taken = setting("nr").unwrap_or(0);
        expect((3000..=3072).contains(&taken), true, "what they may take");
        let (master, _) = pty::master();
        pty::close(master);
    });
    let _ = fs::remove_dir(DIR);
}

fn main() {
    termio();
    locked_settings();
    names();
    data();
    long_line();
    interrupted_line();
    readiness();
    terminal_closes();
    master_closes();
    packets();
    instances();
    reserve();
}
