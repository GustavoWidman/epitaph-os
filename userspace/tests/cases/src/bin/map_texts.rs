//! `/proc/self/maps` and `smaps` say what is mapped when a reader gets
//! there, in whole lines, and an opening that was read in part keeps little.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::{available, Region, MAP_PRIVATE, PAGE, PROT_NONE, PROT_READ, PROT_RW};

/// Pages that are a mapping each, as every second one is read-only.
const PAGES: usize = 3000;

fn pages() -> Region {
    // The page after the last keeps that from being one mapping with memory
    // that happens to be behind the region.
    let region = Region::anonymous(PAGES + 1, MAP_PRIVATE);
    for page in (0..=PAGES).step_by(2) {
        region.protect(page..page + 1, PROT_READ);
    }
    region
}

/// How the line of a mapping of the one page at `at` begins.
fn line_of(at: *const u8) -> String {
    let start = at as usize;
    format!("{start:08x}-{:08x} ", start + PAGE)
}

/// An opening of `path` of which one byte was read.
fn started(path: &str) -> File {
    let mut file = must(File::open(path), path);
    must(file.read_exact(&mut [0]), path);
    file
}

fn rest(mut file: &File) -> String {
    let mut text = String::with_capacity(4 << 20);
    must(file.read_to_string(&mut text), "the rest");
    text
}

/// What changes further on in the memory shows to who goes on reading.
fn as_it_comes(path: &str, region: &Region) {
    let last = line_of(region.page(PAGES - 1));
    let file = started(path);
    let whole = rest(&file);
    expect(whole.contains(&last), true, "the last page");
    let middle = line_of(region.page(PAGES / 2));
    expect(whole.matches(&middle).count(), 1, "a page in the middle");

    let file = started(path);
    region.protect(PAGES - 1..PAGES, PROT_NONE);
    let changed = rest(&file);
    region.protect(PAGES - 1..PAGES, PROT_RW);
    let line = changed.lines().find(|line| line.starts_with(&last));
    let line = line.unwrap_or_else(|| fail(format!("{path} has no line {last}")));
    expect(line.contains(" ---p "), true, &format!("{path} has {line}"));
}

/// Every line of `path` is whole, whichever size the reads have.
fn whole_lines(path: &str) {
    for size in [1000, 4097, 100_000] {
        let file = must(File::open(path), path);
        let mut text = Vec::with_capacity(4 << 20);
        let mut piece = vec![0; size];
        loop {
            let len = must((&file).read(&mut piece), path);
            if len == 0 {
                break;
            }
            text.extend_from_slice(&piece[..len]);
        }
        let text = String::from_utf8_lossy(&text);
        let is_whole = |line: &str| match line.split_once(' ') {
            Some((name, rest)) if name.ends_with(':') => {
                let is_number = rest.trim().parse::<u64>().is_ok();
                name == "VmFlags:" || rest.ends_with(" kB") || is_number
            }
            Some((range, rest)) => range.contains('-') && rest.contains(':'),
            None => false,
        };
        if let Some(line) = text.lines().find(|line| !is_whole(line)) {
            fail(format!("{path} in pieces of {size} has the line {line:?}"));
        }
        let own = text
            .lines()
            .filter(|line| line.contains("-p 00000000 00:00 0"));
        if own.count() < PAGES {
            fail(format!("{path} in pieces of {size} lacks mappings"));
        }
    }
}

/// A read anywhere gives what is there in the whole text.
fn places() {
    let path = "/proc/self/maps";
    let mut piece = vec![0; 3000];
    // Big enough, as another buffer would be a change to the text.
    let mut whole = Vec::with_capacity(4 << 20);
    let mut file = must(File::open(path), path);
    must(file.read_to_end(&mut whole), path);
    let len = whole.len();
    for offset in [5000, 0, 77, len / 2, len / 2 - 1, len - 10, len, len + 5000] {
        let got = must(file.read_at(&mut piece, offset as u64), path);
        let wanted = &whole[offset.min(len)..(offset + 3000).min(len)];
        expect(got == 0, wanted.is_empty(), "whether there is something");
        // A kernel may give a part of what was asked for.
        let same = piece[..got] == wanted[..got];
        expect(same, true, &format!("the text at {offset}"));
    }
}

fn many_openings() {
    const LITTLE: u64 = 20 << 10;
    let before = available();
    let files: Vec<File> = (0..100).map(|_| started("/proc/self/smaps")).collect();
    let taken = before.saturating_sub(available());
    if taken > LITTLE {
        fail(format!("{} openings keep {taken} kB", files.len()));
    }
}

fn main() {
    let region = pages();
    for path in ["/proc/self/maps", "/proc/self/smaps"] {
        as_it_comes(path, &region);
        whole_lines(path);
    }
    places();
    many_openings();
}
