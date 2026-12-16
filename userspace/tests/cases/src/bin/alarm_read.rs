//! A readable alarm clock has the time of its base clock, and only who may
//! wake the machine gets a timer on it.

use cases::identity::{become_user, expect, must};
use cases::raw::{call, Sys, EINVAL, EOPNOTSUPP, EPERM};

fn read(id: u64) -> [i64; 2] {
    let mut value = [0i64; 2];
    must(
        call(Sys::clock_gettime, [id, value.as_mut_ptr() as u64]),
        "clock_gettime",
    );
    value
}

fn main() {
    for (alarm, base) in [(8, 0), (9, 7)] {
        let mut timer = 0i32;
        match call(Sys::timer_create, [alarm, 0, &raw mut timer as u64]) {
            Err(EINVAL | EOPNOTSUPP) => continue,
            result => {
                must(result, "create alarm timer");
            }
        }
        let before = read(base);
        let time = read(alarm);
        expect(before <= time && time <= read(base), true, "alarm time");
        must(call(Sys::timer_delete, [timer as u64]), "delete timer");
    }
    become_user(1000, 1000, &[]);
    for alarm in [8, 9] {
        let created = call(Sys::timerfd_create, [alarm, 0]);
        expect(created, Err(EPERM), "an alarm timer of a user");
    }
}
