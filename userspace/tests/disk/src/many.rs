//! Many small files, which several threads make, look at and remove: for one
//! thread they take too long on a machine that is emulated.

use std::fs::{self, File};
use std::thread;

use cases::identity::must;

const THREADS: usize = 4;

/// `count` files in directories below `top`, one directory for each thread.
pub struct Many {
    top: &'static str,
    count: usize,
}

impl Many {
    pub fn make(top: &'static str, count: usize) -> Many {
        let files = Many { top, count };
        for thread in 0..THREADS {
            must(fs::create_dir_all(format!("{top}/{thread}")), "mkdir");
        }
        files.each(|path| drop(must(File::create_new(path), "create")));
        files
    }

    pub fn path(&self, number: usize) -> String {
        format!("{}/{}/{number}", self.top, number % THREADS)
    }

    pub fn look_at_all(&self) {
        self.each(|path| {
            must(fs::metadata(path), "stat");
        });
    }

    pub fn remove(self) {
        self.each(|path| must(fs::remove_file(path), "remove"));
        must(fs::remove_dir_all(self.top), "remove");
    }

    fn each(&self, work: impl Fn(String) + Sync) {
        let work = &work;
        thread::scope(|scope| {
            for thread in 0..THREADS {
                scope.spawn(move || {
                    let mine = (thread..self.count).step_by(THREADS);
                    mine.for_each(|number| work(self.path(number)));
                });
            }
        });
    }
}
