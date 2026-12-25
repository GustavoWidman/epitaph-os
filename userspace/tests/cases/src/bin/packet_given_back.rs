//! A frame that a packet socket has read takes nothing of its sender's buffer
//! any more, however soon the sender asks.

use std::os::fd::AsRawFd;
use std::thread::scope;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::net::*;
use cases::networks::Machine;
use cases::packet::{bound, frame, ETH_P_TEST};

const SIOCOUTQ: i32 = 0x5411;
const LASTS: Duration = Duration::from_secs(2);
const LENGTH: usize = 1000;
/// Both buffers have room for as many.
const COUNT: usize = 40;

fn main() {
    let (here, there) = (Machine::new(), Machine::new());
    here.join("out", &there, "in");
    here.address("out", "10.9.0.1/24");
    there.address("in", "10.9.0.2/24");
    let open = |machine: &Machine, name: &str| {
        let index = machine.index(name);
        machine.on(|| bound(SOCK_RAW, ETH_P_TEST, index))
    };
    let (sender, receiver) = (open(&here, "out"), open(&there, "in"));
    let packet = frame(ETH_P_TEST, &[0; LENGTH]);
    let (mut rounds, mut late) = (0, 0);
    let start = Instant::now();
    while start.elapsed() < LASTS {
        // Who reads has a CPU of its own.
        scope(|scope| {
            scope.spawn(|| {
                for _ in 0..COUNT {
                    must(send(&sender, &packet, 0), "a send");
                }
            });
            for _ in 0..COUNT {
                must(recv(&receiver, &mut [0; 2 * LENGTH], 0), "a frame");
            }
            let mut taken = 0i32;
            // SAFETY: SIOCOUTQ writes one integer.
            let result = unsafe { raw::ioctl(sender.as_raw_fd(), SIOCOUTQ, &mut taken) };
            expect(result, 0, "SIOCOUTQ");
            late += u32::from(taken != 0);
        });
        rounds += 1;
    }
    if late > 0 {
        fail(format!(
            "{late} of {rounds} times a frame was read and still waited"
        ));
    }
}
