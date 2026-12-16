//! An empty path can name a link by descriptor, but the working directory is no link.

use cases::identity::expect;
use cases::raw::{call, Sys, EINVAL, ENOENT};

fn main() {
    let mut byte = 0u8;
    for (path, error) in [(c"", ENOENT), (c".", EINVAL)] {
        let args = [
            (-100i64) as u64,
            path.as_ptr() as u64,
            &raw mut byte as u64,
            1,
        ];
        expect(
            call(Sys::readlinkat, args),
            Err(error),
            "readlinkat on the working directory",
        );
    }
}
