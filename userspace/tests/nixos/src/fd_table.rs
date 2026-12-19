//! The same descriptor operations with one table or a private copy per
//! worker. Setup and teardown stay outside every worker's timer.
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::symlink;
use std::sync::Barrier;
use std::thread;
use std::time::Instant;

const RUNS: usize = 127;
const CALLS: usize = 256;
const RANGES: usize = 8;
const WIDTH: i32 = 8;

type Samples = Vec<(&'static str, Vec<u128>)>;

struct Worker<'a> {
    barrier: &'a Barrier,
    samples: Samples,
}

impl Worker<'_> {
    fn batch<T>(
        &mut self,
        name: &'static str,
        count: usize,
        setup: impl Fn(),
        call: impl Fn(usize) -> T,
        cleanup: impl Fn(&[T]),
    ) {
        let mut samples = Vec::with_capacity(RUNS);
        let mut results = Vec::with_capacity(count);
        for run in 0..=RUNS {
            setup();
            self.barrier.wait();
            let start = Instant::now();
            for i in 0..count {
                results.push(call(i));
            }
            let elapsed = start.elapsed();
            self.barrier.wait();
            cleanup(&results);
            results.clear();
            if run != 0 {
                samples.push(elapsed.as_nanos() * 100 / count as u128);
            }
        }
        self.samples.push((name, samples));
    }

    fn time(&mut self, name: &'static str, call: impl Fn()) {
        self.batch(name, CALLS, || {}, |_| call(), |_| {});
    }

    fn open(&mut self, name: &'static str, path: &CStr) {
        // SAFETY: the path is terminated, and a successful open owns its fd.
        self.time(name, || unsafe {
            let fd = libc::openat(libc::AT_FDCWD, path.as_ptr(), libc::O_RDONLY);
            assert!(fd >= 0);
            assert_eq!(libc::close(fd), 0);
        });
    }

    fn duplicates(&mut self, source: RawFd, id: usize) {
        // SAFETY: source stays open. Each worker closes only its own copies.
        unsafe {
            self.time("dup", || {
                let fd = libc::dup(source);
                assert!(fd >= 0);
                assert_eq!(libc::close(fd), 0);
            });
            self.batch(
                "dupfd_cloexec",
                64,
                || {},
                |_| {
                    let fd = libc::fcntl(source, libc::F_DUPFD_CLOEXEC, 64);
                    assert!(fd >= 64);
                    fd
                },
                |fds| {
                    for &fd in fds {
                        assert_eq!(libc::fcntl(fd, libc::F_GETFD), libc::FD_CLOEXEC);
                        assert_eq!(libc::close(fd), 0);
                    }
                },
            );
            // Disjoint blocks above the descriptors used for lookups.
            let first = 512 + id as i32 * WIDTH * RANGES as i32;
            let range = first..first + WIDTH * RANGES as i32;
            self.batch(
                "close_range",
                RANGES,
                || {
                    for fd in range.clone() {
                        assert_eq!(libc::dup2(source, fd), fd);
                    }
                },
                |i| {
                    let fd = first + i as i32 * WIDTH;
                    assert_eq!(
                        libc::syscall(libc::SYS_close_range, fd, fd + WIDTH - 1, 0),
                        0
                    );
                },
                |_| {
                    for fd in range.clone() {
                        assert_eq!(libc::fcntl(fd, libc::F_GETFD), -1);
                        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
                    }
                },
            );
        }
    }

    fn lookups(&mut self, same: &Files, own: &Files) {
        // SAFETY: all descriptors remain open. The output object is writable,
        // and the pipe read copies zero bytes.
        unsafe {
            for (files, stat, read) in [
                (same, "fstat.same", "read.same"),
                (own, "fstat.own", "read.own"),
            ] {
                self.time(stat, || {
                    let mut out = MaybeUninit::uninit();
                    assert_eq!(libc::fstat(files.file.as_raw_fd(), out.as_mut_ptr()), 0);
                });
                self.time(read, || {
                    assert_eq!(
                        libc::read(files.pipe.as_raw_fd(), std::ptr::null_mut(), 0),
                        0
                    );
                });
            }
            let ep = libc::epoll_create1(libc::EPOLL_CLOEXEC);
            assert!(ep >= 0);
            let ep = OwnedFd::from_raw_fd(ep);
            let ctl = |op| {
                let mut event = libc::epoll_event {
                    events: libc::EPOLLIN as u32,
                    u64: 1,
                };
                assert_eq!(
                    libc::epoll_ctl(ep.as_raw_fd(), op, own.pipe.as_raw_fd(), &mut event),
                    0
                );
            };
            ctl(libc::EPOLL_CTL_ADD);
            self.time("epoll_mod", || ctl(libc::EPOLL_CTL_MOD));
        }
    }
}

struct Files {
    file: File,
    pipe: io::PipeReader,
    _writer: io::PipeWriter,
}

impl Files {
    fn new(dir: &str) -> Files {
        fs::create_dir_all(format!("{dir}/a/b/c")).unwrap();
        let file = File::create(format!("{dir}/file")).unwrap();
        fs::hard_link(format!("{dir}/file"), format!("{dir}/a/b/c/file")).unwrap();
        symlink("a/b/c", format!("{dir}/link")).unwrap();
        let (pipe, writer) = io::pipe().unwrap();
        Files {
            file,
            pipe,
            _writer: writer,
        }
    }
}

fn run(barrier: &Barrier, files: &[Files], id: usize, private: bool) -> Samples {
    if private {
        // SAFETY: unshare takes only the requested flag. All inherited fds
        // remain open in the parent until every worker has exited.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_FILES) }, 0);
    }
    let mut worker = Worker {
        barrier,
        samples: Vec::new(),
    };
    worker.open("open", c"0/file");
    worker.open("open_link", c"0/link/file");
    worker.open(
        "open_split",
        &CString::new(format!("{id}/link/file")).unwrap(),
    );
    worker.duplicates(files[id].file.as_raw_fd(), id);
    worker.lookups(&files[0], &files[id]);
    worker.samples
}

fn main() {
    let mut console = OpenOptions::new().write(true).open("/dev/console").unwrap();
    let dir = format!("/fd-table-{}", std::process::id());
    fs::create_dir(&dir).unwrap();
    std::env::set_current_dir(&dir).unwrap();
    let files = [0, 1, 2, 3].map(|id| Files::new(&id.to_string()));
    for (threads, n) in [("one", 1), ("four", 4)] {
        for (table, private) in [("shared", false), ("private", true)] {
            let barrier = Barrier::new(n);
            let mut samples = thread::scope(|scope| {
                let jobs: Vec<_> = (0..n)
                    .map(|id| {
                        let (barrier, files) = (&barrier, &files);
                        thread::Builder::new()
                            .name(format!("{threads}.{table}"))
                            .spawn_scoped(scope, move || run(barrier, files, id, private))
                            .unwrap()
                    })
                    .collect();
                let mut jobs = jobs.into_iter().map(|job| job.join().unwrap());
                let mut all = jobs.next().unwrap();
                for other in jobs {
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
                let ns = (values[values.len() / 2] + values[(values.len() - 1) / 2]) as f64 / 200.;
                writeln!(console, "\nbench {threads}.{table}.{name} {ns:.2} ns").unwrap();
            }
        }
    }
    drop(files);
    std::env::set_current_dir("/").unwrap();
    fs::remove_dir_all(dir).unwrap();
}
