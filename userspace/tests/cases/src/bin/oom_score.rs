//! `/proc/<pid>/oom_score_adj` and `/proc/<pid>/oom_score`: who ends first
//! when memory runs out.

use std::fs;
use std::io::Write;

use cases::identity::{become_user, expect};
use cases::raw::{EACCES, EINVAL};
use cases::{fail, sys};

const ADJUST: &str = "/proc/self/oom_score_adj";

fn read(path: &str) -> i64 {
    let text = fs::read_to_string(path).unwrap_or_else(|err| fail(format!("{path}: {err}")));
    let number = text.strip_suffix('\n').and_then(|text| text.parse().ok());
    number.unwrap_or_else(|| fail(format!("{path} says {text:?}")))
}

fn open() -> fs::File {
    let opened = fs::OpenOptions::new().write(true).open(ADJUST);
    opened.unwrap_or_else(|err| fail(format!("{ADJUST}: {err}")))
}

fn adjust(mut file: &fs::File, value: &str) -> Result<(), i32> {
    file.write_all(value.as_bytes())
        .map_err(|err| err.raw_os_error().unwrap_or(0))
}

fn score() -> i64 {
    read("/proc/self/oom_score")
}

fn main() {
    let own = open();
    expect(read(ADJUST), 0, "at the start");
    let middle = score();
    expect(
        (600..1400).contains(&middle),
        true,
        &format!("a score of {middle}"),
    );
    for (text, value) in [("1000", 1000), (" -17\n", -17), ("0x10", 16), ("300", 300)] {
        expect(adjust(&own, text), Ok(()), text);
        expect(read(ADJUST), value, text);
    }
    expect(score() > middle + 100, true, "the score follows");
    for bad in ["1001", "-1001", "much", " "] {
        expect(adjust(&own, bad), Err(EINVAL), &format!("{bad:?}"));
    }
    expect(read(ADJUST), 300, "after what is refused");

    // A child has its parent's, and goes its own way from there. Without
    // privilege it comes no lower than a privileged process last said, and
    // it has the file open from before, as it is not its own after.
    let child = sys::spawn(|| {
        expect(read(ADJUST), 300, "in a child");
        let own = open();
        become_user(1000, 1000, &[]);
        expect(adjust(&own, "500"), Ok(()), "higher without privilege");
        expect(adjust(&own, "300"), Ok(()), "back without privilege");
        expect(adjust(&own, "299"), Err(EACCES), "lower without privilege");
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    expect(read(ADJUST), 300, "in its parent");

    expect(adjust(&own, "-1000"), Ok(()), "never");
    expect(score(), 0, "the score of one that is spared");
}
