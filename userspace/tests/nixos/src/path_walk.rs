//! Warm pathname lookups. Each worker times its own calls, starting each
//! batch with the other workers, with setup and queue drains outside it.
use std::cell::{Cell, RefCell};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::{fs::symlink, net::UnixDatagram};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Barrier;
use std::thread;
use std::time::Instant;

const RUNS: usize = 31;
const CALLS: usize = 64;
const PACKETS: usize = 8;
const TARGET: &str = "a/b/c";

/// The first number of the next to make names of.
static UNSEEN: AtomicU64 = AtomicU64::new(0);

struct Worker<'a> {
    start: &'a Barrier,
    samples: Vec<(String, Vec<u128>)>,
}

impl Worker<'_> {
    fn measure(&mut self, name: String, count: usize, call: impl Fn(), drain: impl Fn()) {
        let mut samples = Vec::with_capacity(RUNS);
        for run in 0..=RUNS {
            self.start.wait();
            let start = Instant::now();
            for _ in 0..count {
                call();
            }
            let elapsed = start.elapsed();
            drain();
            if run > 0 {
                samples.push(elapsed.as_nanos() * 100 / count as u128);
            }
        }
        self.samples.push((name, samples));
    }

    fn paths(&mut self, base: &Path, mode: &str, fd: RawFd) {
        let path = |name: &str| {
            let path = base.join(name);
            CString::new(path.as_os_str().as_encoded_bytes()).unwrap()
        };
        for (case, name) in [
            ("1", "file"),
            ("4", "a/b/c/file"),
            ("8", "a/b/c/d/e/f/g/file"),
            ("link", "link/file"),
            ("missing", "a/b/c/missing"),
        ] {
            let name = path(name);
            let check = |rc: i32| {
                if case == "missing" {
                    assert_eq!(rc, -1);
                    assert_eq!(
                        io::Error::last_os_error().raw_os_error(),
                        Some(libc::ENOENT)
                    );
                } else {
                    assert_eq!(rc, 0);
                }
            };
            // SAFETY: the path and directory descriptor stay live. stat
            // receives a full writable object, and only a fresh fd is closed.
            unsafe {
                self.measure(
                    format!("{mode}.{case}.stat"),
                    CALLS,
                    || {
                        let mut stat = MaybeUninit::uninit();
                        check(libc::fstatat(fd, name.as_ptr(), stat.as_mut_ptr(), 0));
                    },
                    || {},
                );
                self.measure(
                    format!("{mode}.{case}.access"),
                    CALLS,
                    || {
                        check(libc::faccessat(fd, name.as_ptr(), libc::R_OK, 0));
                    },
                    || {},
                );
                self.measure(
                    format!("{mode}.{case}.open"),
                    CALLS,
                    || {
                        let file = libc::openat(fd, name.as_ptr(), libc::O_RDONLY);
                        check(if file < 0 { file } else { libc::close(file) });
                    },
                    || {},
                );
            }
        }
        self.unseen(mode, fd, base);
        self.readlink(mode, fd, &path("link"));
    }

    /// Missing names that nobody has looked for, as the table of names has no
    /// answer for any of them.
    fn unseen(&mut self, mode: &str, fd: RawFd, base: &Path) {
        let mut name = base.join("a/b/c/").into_os_string().into_encoded_bytes();
        let digits = name.len();
        name.extend([0; 17]);
        let name = RefCell::new(name);
        let next = Cell::new(UNSEEN.fetch_add(1 << 32, Ordering::Relaxed));
        self.measure(
            format!("{mode}.unseen.stat"),
            CALLS,
            || {
                let mut name = name.borrow_mut();
                let number = next.replace(next.get() + 1);
                for (place, digit) in name[digits..digits + 16].iter_mut().enumerate() {
                    *digit = b'a' + (number >> (4 * place) & 15) as u8;
                }
                let mut stat = MaybeUninit::<libc::stat>::uninit();
                // SAFETY: the name ends with a zero, and stat is writable.
                let rc = unsafe { libc::fstatat(fd, name.as_ptr().cast(), stat.as_mut_ptr(), 0) };
                assert_eq!(rc, -1);
            },
            || {},
        );
    }

    fn readlink(&mut self, mode: &str, fd: RawFd, name: &CStr) {
        self.measure(
            format!("{mode}.readlink"),
            CALLS,
            || {
                let mut buf = [0u8; 32];
                // SAFETY: name is terminated and buf has the indicated capacity.
                let n = unsafe {
                    libc::readlinkat(fd, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
                };
                assert_eq!(n, TARGET.len() as isize);
                assert_eq!(&buf[..TARGET.len()], TARGET.as_bytes());
            },
            || {},
        );
    }

    fn sockets(&mut self, mode: &str, path: &Path, rx: &UnixDatagram) {
        // Each worker has its own socket, even under the shared parent.
        let tx = UnixDatagram::unbound().unwrap();
        self.measure(
            format!("{mode}.sendto"),
            PACKETS,
            || {
                assert_eq!(tx.send_to(&[42; 100], path).unwrap(), 100);
            },
            || {
                let mut buf = [0; 100];
                for _ in 0..PACKETS {
                    assert_eq!(rx.recv(&mut buf).unwrap(), 100);
                    assert_eq!(buf, [42; 100]);
                }
            },
        );
        self.measure(
            format!("{mode}.connect"),
            CALLS,
            || tx.connect(path).unwrap(),
            || {},
        );
        assert_eq!(tx.send(&[42]).unwrap(), 1);
        assert_eq!(rx.recv(&mut [0]).unwrap(), 1);
    }
}

fn worker(start: &Barrier, dir: &Path, id: usize) -> Vec<(String, Vec<u128>)> {
    let mut worker = Worker {
        start,
        samples: Vec::new(),
    };
    let fd = File::open(dir).unwrap();
    let name = format!("socket{id}");
    let socket = dir.join(&name);
    let rx = UnixDatagram::bind(&socket).unwrap();
    worker.paths(dir, "abs", libc::AT_FDCWD);
    worker.sockets("abs", &socket, &rx);
    worker.paths(Path::new(""), "fd", fd.as_raw_fd());
    // Keep the cwd private, including in the shared-directory case.
    // SAFETY: unshare takes only the requested flag.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_FS) }, 0);
    std::env::set_current_dir(dir).unwrap();
    worker.paths(Path::new(""), "cwd", libc::AT_FDCWD);
    worker.sockets("cwd", Path::new(&name), &rx);
    fs::remove_file(socket).unwrap();
    worker.samples
}

fn main() {
    let mut console = OpenOptions::new().write(true).open("/dev/console").unwrap();
    for (fs, parent, magic) in [("tmpfs", "/run", 0x0102_1994), ("ext4", "/", 0xef53)] {
        let root = Path::new(parent).join(format!("path-walk-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let fd = File::open(&root).unwrap();
        let mut stats = MaybeUninit::uninit();
        // SAFETY: the descriptor stays open and a successful fstatfs fills stats.
        unsafe {
            assert_eq!(libc::fstatfs(fd.as_raw_fd(), stats.as_mut_ptr()), 0);
            assert_eq!(stats.assume_init().f_type, magic);
        }
        let dirs = [0, 1, 2, 3].map(|i| root.join(i.to_string()));
        for dir in &dirs {
            fs::create_dir_all(dir.join("a/b/c/d/e/f/g")).unwrap();
            for name in ["file", "a/b/c/file", "a/b/c/d/e/f/g/file"] {
                File::create(dir.join(name)).unwrap();
            }
            symlink(TARGET, dir.join("link")).unwrap();
        }
        for (case, n) in [("one", 1), ("shared", 4), ("split", 4)] {
            let start = Barrier::new(n);
            let mut samples = thread::scope(|s| {
                let jobs: Vec<_> = (0..n)
                    .map(|i| {
                        let dir = &dirs[if case == "split" { i } else { 0 }];
                        let start = &start;
                        s.spawn(move || worker(start, dir, i))
                    })
                    .collect();
                let mut results = jobs.into_iter().map(|job| job.join().unwrap());
                let mut all = results.next().unwrap();
                for other in results {
                    assert_eq!(all.len(), other.len());
                    for ((key, values), (name, batch)) in all.iter_mut().zip(other) {
                        assert_eq!(*key, name);
                        values.extend(batch);
                    }
                }
                all
            });
            for (name, values) in &mut samples {
                values.sort_unstable();
                let middle = values.len() / 2;
                let ns = (values[middle] + values[(values.len() - 1) / 2]) as f64 / 200.;
                writeln!(console, "\nbench {fs}.{case}.{name} {ns:.2} ns").unwrap();
            }
        }
        fs::remove_dir_all(root).unwrap();
    }
}
