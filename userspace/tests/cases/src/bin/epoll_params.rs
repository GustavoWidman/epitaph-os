//! Busy polling settings belong to the epoll file.

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL};

const EPIOCSPARAMS: u64 = 0x4008_8a01;
const EPIOCGPARAMS: u64 = 0x8008_8a02;

fn main() {
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll");
    let set = |params: u64| call(Sys::ioctl, [epoll, EPIOCSPARAMS, &raw const params as u64]);
    let get = || {
        let mut params = u64::MAX;
        must(
            call(Sys::ioctl, [epoll, EPIOCGPARAMS, &raw mut params as u64]),
            "read parameters",
        );
        params
    };
    expect(get(), 0, "defaults");
    let usecs = 20;
    let budget = 8 << 32;
    let prefer = 1 << 48;
    let params = usecs | budget | prefer;
    expect(set(params), Ok(0), "set parameters");
    for invalid in [1 << 31, 2 << 48, 1 << 56] {
        expect(
            set(invalid),
            Err(EINVAL),
            "bad interval, preference or padding",
        );
    }
    expect(get(), params, "settings after failed changes");
}
