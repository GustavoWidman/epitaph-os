//! Pipe contents and epoll's ready list under a repeatable mix of operations.

use std::collections::VecDeque;
use std::fs;
use std::io::{pipe, Read, Write};
use std::os::fd::AsRawFd;

use cases::ev::{epoll_add, EpollEvent, EPOLLET, EPOLLIN, EPOLLONESHOT, EPOLL_CTL_MOD};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::supervise::close;

const PIPES: usize = 8;
const STEPS: usize = 512;

/// Runs one sequence with its own pipes and a ready list in delivery order.
fn exercise(mut seed: u64) {
    let mut choose = |limit: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize % limit
    };
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll");
    let mut pipes = Vec::new();
    let mut contents = [const { VecDeque::<u8>::new() }; PIPES];
    let mut flags = [EPOLLIN; PIPES];
    let mut ready = VecDeque::<usize>::new();
    for index in 0..PIPES {
        let pair = must(pipe(), "pipe");
        epoll_add(epoll as i32, pair.0.as_raw_fd(), EPOLLIN, index as u64);
        pipes.push(pair);
    }
    for step in 0..STEPS {
        let index = choose(PIPES);
        let (reader, writer) = &mut pipes[index];
        let bytes = &mut contents[index];
        match choose(6) {
            0 | 1 => {
                let part = [step as u8; 7];
                let count = 1 + choose(part.len());
                must(writer.write_all(&part[..count]), "write");
                bytes.extend(&part[..count]);
            }
            2 if !bytes.is_empty() => {
                let mut part = [0; 8];
                let limit = 1 + choose(part.len());
                let count = must(reader.read(&mut part[..limit]), "read");
                expect(count, limit.min(bytes.len()), "read length");
                for byte in &part[..count] {
                    expect(bytes.pop_front(), Some(*byte), "pipe data");
                }
                continue;
            }
            3 => {
                let mode = [0, EPOLLET, EPOLLONESHOT, EPOLLONESHOT | EPOLLET][choose(4)];
                flags[index] = EPOLLIN | mode;
                let event = EpollEvent {
                    events: flags[index],
                    data: index as u64,
                };
                let args = [
                    epoll,
                    EPOLL_CTL_MOD as u64,
                    reader.as_raw_fd() as u64,
                    &raw const event as u64,
                ];
                must(call(Sys::epoll_ctl, args), "change or rearm");
            }
            _ => {
                let mut events = [EpollEvent::default(); PIPES];
                let limit = 1 + choose(PIPES);
                let mut timeout = [0u64; 2];
                let args = [
                    epoll,
                    events.as_mut_ptr() as u64,
                    limit as u64,
                    timeout.as_mut_ptr() as u64,
                    0,
                    8,
                ];
                let count = must(call(Sys::epoll_pwait2, args), "wait") as usize;
                let got: Vec<_> = events[..count]
                    .iter()
                    .map(|event| (event.events, event.data))
                    .collect();
                let mut wanted = Vec::new();
                for _ in 0..ready.len() {
                    let next = ready.pop_front().expect("one for each ready pipe");
                    if contents[next].is_empty() {
                        continue;
                    }
                    wanted.push((EPOLLIN, next as u64));
                    if flags[next] & EPOLLONESHOT != 0 {
                        flags[next] = 0;
                    } else if flags[next] & EPOLLET == 0 {
                        ready.push_back(next);
                    }
                    if wanted.len() == limit {
                        break;
                    }
                }
                expect(got, wanted, &format!("step {step}, up to {limit} events"));
                continue;
            }
        }
        if flags[index] != 0 && !bytes.is_empty() && !ready.contains(&index) {
            ready.push_back(index);
        }
    }
    close(epoll as i32);
}

fn main() {
    let seed = match option_env!("EPOLL_SEED") {
        Some(value) => must(value.parse(), "EPOLL_SEED"),
        None => {
            let mut bytes = [0; 8];
            expect(
                call(Sys::getrandom, [bytes.as_mut_ptr() as u64, 8, 0]),
                Ok(8),
                "seed",
            );
            u64::from_ne_bytes(bytes)
        }
    };
    must(
        fs::write("/dev/console", format!("epoll_model: seed {seed}\n")),
        "print seed",
    );
    for round in 0..10 {
        exercise(seed.wrapping_add(round).max(1));
    }
}
