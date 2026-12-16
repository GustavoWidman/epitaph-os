//! Timings of the way to a file on an ext4 that the caches know, printed as
//! lines `bench <name> <value> <unit>` on /dev/console. The numbers are not
//! judged.

use cases::bench;

fn main() {
    bench::walks("", "ext4_", &mut bench::report());
}
