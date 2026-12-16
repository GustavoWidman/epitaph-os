//! Compare reads and peeks in both directions with byte and packet queues.

use std::collections::VecDeque;

use cases::net::*;
use cases::raw::{call, Sys};
use cases::unix::*;

struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as usize % end
    }
}

fn exercise(random: &mut Random, kind: i32) {
    let ends = pair(kind);
    let mut queues: [VecDeque<Vec<u8>>; 2] = Default::default();
    for step in 0..300 {
        let side = random.below(2);
        let end = &ends[side];
        let length = random.below(33);
        if queues[1 - side].len() < 16 && random.below(5) < 2 {
            let data: Vec<_> = (0..length).map(|_| random.below(256) as u8).collect();
            assert_eq!(send(end, &data, MSG_DONTWAIT).unwrap(), length);
            let queue = &mut queues[1 - side];
            if kind != SOCK_STREAM {
                queue.push_back(data);
            } else if !data.is_empty() {
                if let Some(tail) = queue.back_mut() {
                    tail.extend(data);
                } else {
                    queue.push_back(data);
                }
            }
            continue;
        }

        let queue = &mut queues[side];
        let events = poll_one(end, POLLIN, 0).unwrap();
        assert_eq!(
            events == POLLIN,
            !queue.is_empty(),
            "type {kind}, step {step}"
        );
        let peek = random.below(3) == 0;
        let truncate = random.below(2) == 0;
        let mut flags = MSG_DONTWAIT;
        if peek {
            flags |= MSG_PEEK;
        }
        if truncate {
            flags |= MSG_TRUNC;
        }
        if random.below(2) == 0 {
            flags |= MSG_WAITALL;
        }
        let mut data = vec![0; length];
        let result = recv(end, &mut data, flags);
        let Some(first) = queue.front_mut() else {
            must_fail(result, EAGAIN, "receive on an empty queue");
            continue;
        };
        let copied = length.min(first.len());
        let reported = if truncate && kind != SOCK_STREAM {
            first.len()
        } else {
            copied
        };
        assert_eq!(result.unwrap(), reported, "type {kind}, step {step}");
        assert_eq!(data[..copied], first[..copied], "type {kind}, step {step}");
        if !peek {
            if kind == SOCK_STREAM && copied < first.len() {
                first.drain(..copied);
            } else {
                queue.pop_front();
            }
        }
    }
}

fn main() {
    let mut seed = [0; 8];
    assert_eq!(
        call(Sys::getrandom, [seed.as_mut_ptr() as u64, 8, 0]),
        Ok(8)
    );
    let seed = option_env!("UNIX_SEED").map_or(u64::from_ne_bytes(seed), |s| s.parse().unwrap());
    std::fs::write("/dev/console", format!("unix_model: UNIX_SEED={seed}\n")).unwrap();
    let mut random = Random(seed.max(1));
    for _ in 0..10 {
        for kind in KINDS {
            exercise(&mut random, kind);
        }
    }
}
