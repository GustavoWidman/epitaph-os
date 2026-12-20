//! File operations on the ext4 root. Each boot gets a fresh image.
//! The host checks the image after the kernel has shut down.
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const BLOCK: usize = 4 * KIB;

fn report(name: &str, elapsed: Duration, count: usize) {
    let ns = elapsed.as_nanos() as f64 / count as f64;
    let mut console = OpenOptions::new().write(true).open("/dev/console").unwrap();
    writeln!(console, "\nbench {name} {ns:.2} ns").unwrap();
}

fn time(call: impl FnOnce()) -> Duration {
    let start = Instant::now();
    call();
    start.elapsed()
}

fn run(name: &str, call: impl FnOnce() + Send) {
    // Give each phase a name in the kernel profile.
    thread::scope(|scope| {
        thread::Builder::new()
            .name(name.into())
            .spawn_scoped(scope, call)
            .unwrap()
            .join()
            .unwrap();
    });
}

fn sync() {
    // SAFETY: sync has no arguments.
    unsafe { libc::sync() };
}

fn cold() {
    sync();
    fs::write("/proc/sys/vm/drop_caches", b"3\n").unwrap();
}

fn create(path: &CString, blocks: usize) {
    // SAFETY: path is terminated. Only a successful open gives us a new fd.
    let mut file = unsafe {
        let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY;
        let fd = libc::openat(libc::AT_FDCWD, path.as_ptr(), flags, 0o644);
        assert!(
            fd >= 0,
            "openat {path:?}: {}",
            std::io::Error::last_os_error()
        );
        File::from_raw_fd(fd)
    };
    for _ in 0..blocks {
        file.write_all(&[0x4d; BLOCK]).unwrap();
    }
}

const FILES: usize = 128;

fn worker(start: &Barrier, layout: &str, id: usize, root: &str) -> Vec<(String, Duration)> {
    let paths: Vec<_> = (0..FILES)
        .map(|i| {
            let name = format!("{root}/{id}-{i:04}");
            let new = format!("{root}/new-{id}-{i:04}");
            let other = format!("{root}/other/{id}-{i:04}");
            (CString::new(name.as_str()).unwrap(), name, new, other)
        })
        .collect();
    let mut results = Vec::new();
    let mut batch = |name: &str, call: &dyn Fn(usize)| {
        start.wait();
        let elapsed = time(|| (0..FILES).for_each(call));
        start.wait();
        results.push((format!("{layout}.{name}"), elapsed));
    };
    for blocks in [0, 1, 16] {
        let size = blocks * 4;
        batch(&format!("create.{size}k"), &|i| create(&paths[i].0, blocks));
        batch(&format!("unlink.{size}k"), &|i| {
            fs::remove_file(&paths[i].1).unwrap()
        });
    }
    batch("mkdir", &|i| fs::create_dir(&paths[i].1).unwrap());
    batch("rmdir", &|i| fs::remove_dir(&paths[i].1).unwrap());
    for (path, ..) in &paths {
        create(path, 0);
    }
    batch("rename", &|i| fs::rename(&paths[i].1, &paths[i].2).unwrap());
    batch("rename_cross", &|i| {
        fs::rename(&paths[i].2, &paths[i].3).unwrap()
    });
    let old: Vec<_> = paths.iter().map(|p| format!("{}.old", p.3)).collect();
    for name in &old {
        File::create_new(name).unwrap();
    }
    batch("rename_over", &|i| {
        fs::rename(&paths[i].3, &old[i]).unwrap()
    });
    results
}

fn metadata(layout: &str, threads: usize) {
    let start = Barrier::new(threads);
    let results = thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|id| {
                let start = &start;
                let dir = if layout == "shared" { 0 } else { id };
                let root = format!("{layout}/{dir}");
                fs::create_dir_all(format!("{root}/other")).unwrap();
                thread::Builder::new()
                    .name(layout.into())
                    .spawn_scoped(scope, move || worker(start, layout, id, &root))
                    .unwrap()
            })
            .collect();
        workers
            .into_iter()
            .map(|job| job.join().unwrap())
            .collect::<Vec<_>>()
    });
    for (i, (name, _)) in results[0].iter().enumerate() {
        let total = results.iter().map(|worker| worker[i].1).sum();
        report(name, total, threads * FILES);
    }
    fs::remove_dir_all(layout).unwrap();
}

fn fences() {
    const N: usize = 31;
    let dir = File::open(".").unwrap();
    let mut data = [0; BLOCK];
    fs::write("state", data).unwrap();
    dir.sync_all().unwrap();
    let mut measure = |name: &str, op: &mut dyn FnMut(&[u8]) -> Duration| {
        let mut samples = Vec::new();
        for i in 1..=N {
            data.fill(i as u8);
            samples.push(op(&data));
        }
        samples.sort_unstable();
        report(name, samples[N / 2], 1);
    };
    measure("atomic_replace", &mut |data| {
        time(|| {
            let mut file = File::create_new("tmp").unwrap();
            file.write_all(data).unwrap();
            file.sync_all().unwrap();
            drop(file);
            fs::rename("tmp", "state").unwrap();
            dir.sync_all().unwrap();
        })
    });
    assert_eq!(fs::read("state").unwrap(), [N as u8; BLOCK]);
    for (name, sync) in [
        ("fsync", File::sync_all as fn(&File) -> _),
        ("fdatasync", File::sync_data),
    ] {
        for op in ["overwrite", "append"] {
            let file = File::create("log").unwrap();
            file.write_all_at(&[0; BLOCK], 0).unwrap();
            file.sync_all().unwrap();
            let mut at = 0;
            measure(&format!("{name}.{op}"), &mut |data| {
                if op == "append" {
                    at += BLOCK as u64;
                }
                file.write_all_at(data, at).unwrap();
                time(|| sync(&file).unwrap())
            });
            assert_eq!(file.metadata().unwrap().len(), at + BLOCK as u64);
        }
    }
}

fn scan(count: usize) {
    fs::create_dir("scan").unwrap();
    for i in 0..count {
        File::create_new(format!("scan/file-{i:05}")).unwrap();
    }
    let mut dir = File::open("scan").unwrap();
    let mut buf = vec![0u8; 32 * KIB];
    let names: Vec<_> = fs::read_dir("scan")
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(names.len(), count);
    let mut scans = Vec::new();
    let mut stats = Vec::new();
    for _ in 0..7 {
        dir.rewind().unwrap();
        let mut bytes = 0;
        scans.push(time(|| loop {
            // SAFETY: the kernel can fill the whole writable buffer.
            let n = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    dir.as_raw_fd(),
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            assert!(n >= 0);
            if n == 0 {
                break;
            }
            bytes += n as usize;
        }));
        assert!(bytes >= 24 * count);
        stats.push(time(|| {
            for path in &names {
                assert!(fs::metadata(path).unwrap().is_file());
            }
        }));
    }
    for (case, mut samples) in [("getdents", scans), ("stat", stats)] {
        samples.sort_unstable();
        report(&format!("{case}.{count}"), samples[3], 1);
    }
    fs::remove_dir_all("scan").unwrap();
}

fn tree() {
    let dirs: Vec<_> = (0..256).map(|i| format!("store/pkg-{i:03}")).collect();
    let sizes = [
        0, 83, 128, 512, 723, 1024, 1597, 2048, 4096, 4096, 8192, 65536,
    ];
    let files: Vec<_> = dirs
        .iter()
        .flat_map(|dir| {
            sizes
                .into_iter()
                .enumerate()
                .map(move |(i, size)| (format!("{dir}/part-{i:02}"), size))
        })
        .collect();
    let data: Vec<u8> = (0..65536).map(|i| (i * 17) as u8).collect();
    let mut buf = vec![0u8; data.len()];
    let elapsed = time(|| {
        fs::create_dir("store").unwrap();
        for dir in &dirs {
            fs::create_dir(dir).unwrap();
        }
        for (name, size) in &files {
            File::create_new(name)
                .unwrap()
                .write_all(&data[..*size])
                .unwrap();
        }
    });
    report("tree.unpack", elapsed, 1);
    for state in ["warm", "cold"] {
        if state == "cold" {
            cold();
        }
        let elapsed = time(|| {
            for (name, size) in &files {
                File::open(name)
                    .unwrap()
                    .read_exact(&mut buf[..*size])
                    .unwrap();
                assert_eq!(&buf[..*size], &data[..*size]);
            }
        });
        report(&format!("tree.read.{state}"), elapsed, 1);
    }
    report(
        "tree.delete",
        time(|| fs::remove_dir_all("store").unwrap()),
        1,
    );
}

fn sequential() {
    let mut buf = vec![0u8; MIB];
    let mut file = File::create_new("large").unwrap();
    let elapsed = time(|| {
        for i in 0..256 {
            buf[0] = i as u8;
            buf[MIB - 1] = i as u8;
            file.write_all(&buf).unwrap();
        }
        file.sync_all().unwrap();
    });
    report("sequential.write_sync", elapsed, 1);
    drop(file);
    for state in ["warm", "cold"] {
        if state == "cold" {
            cold();
        }
        let mut file = File::open("large").unwrap();
        let elapsed = time(|| {
            for i in 0..256 {
                file.read_exact(&mut buf).unwrap();
                assert_eq!((buf[0], buf[MIB - 1]), (i as u8, i as u8));
            }
        });
        report(&format!("sequential.read.{state}"), elapsed, 1);
    }
    // Use the first 64 MiB as a warm regular file for both copies.
    let source = OpenOptions::new().write(true).open("large").unwrap();
    source.set_len(64 * MIB as u64).unwrap();
    source.sync_all().unwrap();
    drop(source);
    for method in ["copy_file_range", "sendfile"] {
        let src = File::open("large").unwrap();
        let mut dest = File::create_new(method).unwrap();
        let (input, output) = (src.as_raw_fd(), dest.as_raw_fd());
        let elapsed = time(|| {
            let mut left = 64 * MIB;
            while left > 0 {
                // SAFETY: both descriptors remain open. Null offsets select
                // their current positions, advanced by each transfer.
                let n = unsafe {
                    if method == "sendfile" {
                        libc::sendfile(output, input, std::ptr::null_mut(), left)
                    } else {
                        libc::copy_file_range(
                            input,
                            std::ptr::null_mut(),
                            output,
                            std::ptr::null_mut(),
                            left,
                            0,
                        )
                    }
                };
                assert!(n > 0, "{method}: {}", std::io::Error::last_os_error());
                left -= n as usize;
            }
        });
        report(method, elapsed, 1);
        dest.rewind().unwrap();
        for i in 0..64 {
            dest.read_exact(&mut buf).unwrap();
            assert_eq!((buf[0], buf[MIB - 1]), (i, i));
            assert!(buf[1..MIB - 1].iter().all(|&byte| byte == 0));
        }
        dest.sync_all().unwrap();
    }
}

fn main() {
    let mut stat = MaybeUninit::uninit();
    // SAFETY: the path is terminated, and statfs initializes the output on success.
    unsafe {
        assert_eq!(libc::statfs(c"/".as_ptr(), stat.as_mut_ptr()), 0);
        assert_eq!(stat.assume_init().f_type, 0xef53);
    }
    let dir = format!("/fs-ops-{}", std::process::id());
    fs::create_dir(&dir).unwrap();
    std::env::set_current_dir(&dir).unwrap();
    for layout in ["one", "shared", "split"] {
        sync();
        metadata(layout, if layout == "one" { 1 } else { 4 });
    }
    sync();
    run("fences", fences);
    for n in [100, 1000, 10000] {
        run(&format!("scan-{n}"), || scan(n));
    }
    sync();
    run("tree", tree);
    sync();
    run("sequential", sequential);
    std::env::set_current_dir("/").unwrap();
    fs::remove_dir_all(dir).unwrap();
}
