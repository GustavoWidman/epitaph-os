//! Contend for one name in a real ext4 directory. The host runs e2fsck
//! on the image after shutdown.
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Barrier;
use std::thread;

const ROUNDS: usize = 256;

fn main() {
    // A second boot can verify the file left by the first.
    let dir = "/fs-race";
    if fs::exists(dir).unwrap() {
        assert_eq!(fs::read("/fs-race/result").unwrap(), b"complete");
        return;
    }
    fs::create_dir(dir).unwrap();
    std::env::set_current_dir(dir).unwrap();
    let step = Barrier::new(4);
    let wins = AtomicUsize::new(0);
    thread::scope(|scope| {
        for id in 0..4 {
            let step = &step;
            let wins = &wins;
            scope.spawn(move || {
                for round in 0..ROUNDS {
                    if id == 0 {
                        fs::write("from", b"renamed").unwrap();
                    }
                    step.wait();
                    match id {
                        0 => fs::rename("from", "to").unwrap(),
                        1 => match fs::remove_file("to") {
                            Ok(()) => {}
                            Err(e) => assert_eq!(e.kind(), ErrorKind::NotFound),
                        },
                        _ => match File::create_new("to") {
                            Ok(mut file) => file.write_all(b"created").unwrap(),
                            Err(e) => assert_eq!(e.kind(), ErrorKind::AlreadyExists),
                        },
                    }
                    // Nobody removes or replaces this second name. Exactly
                    // one O_EXCL open may win in each round.
                    match File::create_new(format!("winner-{round}")) {
                        Ok(mut file) => {
                            wins.fetch_add(1, Ordering::Relaxed);
                            file.write_all(&[id]).unwrap();
                        }
                        Err(e) => assert_eq!(e.kind(), ErrorKind::AlreadyExists),
                    }
                    step.wait();
                    if id == 0 {
                        assert_eq!(wins.load(Ordering::Relaxed), round + 1);
                        assert!(!fs::exists("from").unwrap());
                        match fs::read("to") {
                            Ok(data) => assert!(data == b"renamed" || data == b"created"),
                            Err(e) => assert_eq!(e.kind(), ErrorKind::NotFound),
                        }
                    }
                }
            });
        }
    });
    for round in 0..ROUNDS {
        let name = format!("winner-{round}");
        let bytes = fs::read(&name).unwrap();
        assert!(matches!(bytes.as_slice(), [0..=3]));
        fs::remove_file(name).unwrap();
    }
    if fs::exists("to").unwrap() {
        fs::remove_file("to").unwrap();
    }
    let mut file = File::create_new("tmp").unwrap();
    file.write_all(b"complete").unwrap();
    file.sync_all().unwrap();
    fs::rename("tmp", "result").unwrap();
    File::open(".").unwrap().sync_all().unwrap();
}
