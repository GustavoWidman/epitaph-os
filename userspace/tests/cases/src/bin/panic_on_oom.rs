//! `vm.panic_on_oom` keeps what it is told. With 1 a control group at its
//! limit still loses a process only, and the machine goes on.

use std::fs;

use cases::groups::{spawn_in, touch, Group};
use cases::identity::expect;
use cases::raw::EINVAL;
use cases::supervise::end_with_parent;
use cases::{fail, sys};

const SETTING: &str = "/proc/sys/vm/panic_on_oom";
const M: u64 = 1 << 20;

fn set(value: &str) -> Result<(), i32> {
    fs::write(SETTING, value).map_err(|err| err.raw_os_error().unwrap_or(0))
}

fn read() -> String {
    fs::read_to_string(SETTING).unwrap_or_else(|err| fail(format!("{SETTING}: {err}")))
}

fn main() {
    let before = read();
    for value in ["0\n", "2\n", "1\n"] {
        expect(set(value), Ok(()), value);
        expect(read().as_str(), value, "what was written");
    }
    for bad in ["3", "-1", "always"] {
        expect(set(bad), Err(EINVAL), bad);
    }
    expect(read().as_str(), "1\n", "after what is refused");

    let group = Group::new("panics", "+memory");
    group.set("memory.max", 8 * M);
    let child = spawn_in(&group, || {
        end_with_parent();
        touch(32 * M);
        0
    });
    let status = sys::wait(child);
    expect(sys::term_signal(status), Some(9), "one past the limit");
    expect(set(&before), Ok(()), "the value from before");
}
