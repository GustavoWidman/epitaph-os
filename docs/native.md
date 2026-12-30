# Calls of Epitaph's own

A program that is made for Epitaph may make calls that Linux does not have. They do what the Linux calls for the same job cannot do without more work, and there is one only where a real program gets measurably faster with it than with the best that Linux offers, `io_uring` included.

The calls for a [translator](translators.md) of the other architecture's programs are the exception: they do what no Linux call does.

Such a program makes Linux calls as well. Its C library and its other dependencies need not know about any of this.

The calls are not settled. `abi::native::REVISION` goes up with every change that a program could notice, and a kernel has one revision only.

## A native program

A program says that it is one with an ELF note in a `PT_NOTE` segment: the name `Epitaph\0`, the type 1 and the revision as four little-endian bytes. The crate `userspace/epitaph` has the calls, the structures and a macro for the note:

```rust
epitaph::native!();
```

`execve` reads the note, and `fork` passes on what it said. In a process without it, or with the note of another revision, the numbers of these calls fail with `ENOSYS` as any unknown number does. A program goes on to make them under the [next kernel](boot.md), which has to have the same revision for that, but an open queue stands in the way. Linux ignores the note. So one binary can ask for a queue and fall back to `epoll` where there is none.

Numbers are those of the architecture's Linux calls with bit 28 set (`abi::native::CALL`). Registers, results and errors are as for Linux calls. `seccomp` filters and tracers see these calls like all others.

`SystemCallFilter=` of a unit has no names for them. Epitaph's service manager lets a program use queues if the filter allows the Linux calls that a queue stands for: `accept4`, `close`, `epoll_create1`, `epoll_ctl`, `epoll_pwait`, `mmap`, `recvfrom`, `sendto` and `shutdown`. `@system-service` has all of them. If the filter refuses one, the calls fail with `ENOSYS`, and the program goes on with those of Linux. Other filters know nothing of this. One that ends the process for a number that it does not list also ends a program that asks for a queue.

## Queues

A queue serves the connections of a program. It replaces `epoll_wait`, `accept4`, `recv` and `send` with one call, `turn`, which sends what the program has for any of its connections, returns what arrived for any of them and waits if nothing did.

What arrives lies in memory of the queue that the program can read. The kernel lends it: the program looks at it there, and gives it back or sends it on to another connection from where it is. A proxy that passes a body on never touches its bytes, and neither does the kernel.

| Call | |
| --- | --- |
| `queue(bytes, place)` | Makes a queue that holds up to `bytes` of what arrived, between 1 MiB and 1 GiB, maps its memory, writes a `Place` with the address and the length, and returns a descriptor. It is closed on `execve`. |
| `attach(queue, fd, how)` | Serves what `fd` names and returns its handle. With `how` 0 that is a TCP socket that is connected or listens. The queue keeps it open, so the descriptor can be closed. One queue at a time serves a connection, and `EBUSY` says that one does. With `WATCH` it is anything that `poll` takes, which the queue does not keep open: the program closes the handle, as nothing says when the file is gone. |
| `turn(queue, ops, op_count, events, event_count, patience)` | Carries out the ops in order, writes events and returns how many. If there are none, it waits for up to `patience` nanoseconds, or without an end if that is negative. A signal ends the wait with 0, and so does the start of a [next kernel](boot.md#programs-that-go-on-under-the-next-kernel), once each. There has to be room for at least 32 events (`FEWEST_EVENTS`), or for none to carry out ops without waiting. |
| `descriptor(queue, handle)` | A new Linux descriptor of a connection or a listener, for `getsockopt` and the like. The queue goes on to serve it. |

A handle names one thing for as long as the queue serves it. Its low 20 bits, `INDEX`, are a small number that no other handle has at the same time, so a program can keep its connections in a table. The bits above change when the number is used again.

The descriptor of a queue is readable when there is something for a turn to look at, which at times comes to no event. So `poll`, `epoll` and `io_uring` can wait for it.

Several threads may take turns at one queue. Each event goes to one of them, and nothing orders what two threads hear or do at the same time: one may still look at bytes of a connection that another closes.

### Memory

What an event lends is the program's until it gives it back with `RELEASE` or `GIVES`, also after it closed the handle. The bytes are gone then: something else may arrive there, and a read of memory that went back to the kernel ends with `SIGBUS`. The memory is in blocks of 64 KiB, and one is filled again only once all of it was given back, so a program copies a few bytes that it wants to keep for long.

A queue without memory leaves what arrives in the sockets, and goes on once the program gives something back. A program that waits for one client before it releases what another sent needs a queue that has room for all such clients.

The mapping stays when the descriptor is closed, until it is unmapped, but what was lent need not be there any more. It does not go along when the descriptor is sent to another process.

### Ops

| Op | |
| --- | --- |
| `SEND` | Sends `data_len` bytes of the program's at `data` and then `lent_len` bytes that the queue lent at `lent`. The first are copied before the call returns, the second are sent from where they are. With `GIVES` the program is done with the lent bytes too. |
| `RELEASE` | Gives back what an event lent. `lent` is the address of any of its bytes. |
| `FINISH` | Ends the stream in this direction, as `shutdown(SHUT_WR)` does. |
| `CLOSE` | The queue lets go of the handle. A connection that no descriptor names ends once everything is sent. |
| `WAKE` | Ends the wait of one thread with `WOKEN`, or the next wait if no thread waits. That is never the call that sends it, so a thread can wake another and go on to wait itself. Several that no thread took yet are one, as with an `eventfd`: to wake all of a queue's threads, each of them sends another. |

`from` and `credit` of any op say that the program is done with `credit` bytes of the connection `from`. A connection has up to 512 KiB lent at a time, and then nothing more until the program gives some credit back. The other end notices in its window.

A connection takes a `SEND` whole, even if that is more than its send buffer has room for. Nothing waits in the queue or the program, and a program that ends after a turn loses nothing. `BEHIND` then asks the program to send no more until `ROOM`. One that goes on regardless gets `REFUSED` with `ENOBUFS` after another 512 KiB.

As with `close`, a connection that is closed while bytes are there that the program was not told of is reset, and the other end may not see the last of what it was sent. A server that answers before it heard everything sends `FINISH`, reads to `END` and closes then.

An op that cannot be carried out gives `REFUSED`, and the others go on. A `SEND` that is refused or fails has given back what it `GIVES`, unless `lent` is nothing that was lent. One turn takes up to 4096 ops, and an op up to 1 MiB of the program's own bytes. If the program cannot read all of the ops, the turn carries out the first of them and refuses the next with `EFAULT`, or fails with that if there is none to carry out.

### Events

| Event | |
| --- | --- |
| `DATA` | `len` bytes arrived. They are at `at` in the queue's memory. |
| `END` | The other end sends no more. |
| `ERROR` | The connection failed with `value`, and no more arrives. It comes after all that arrived before, also if a `SEND` met the failure first. `EPIPE` is only about what the program sends: a `SEND` may get it before everything that arrived is told. Without one it comes after `END`, if the other end is gone altogether. |
| `BEHIND`, `ROOM` | The other end does not read what it is sent; it has read some. |
| `ACCEPTED` | Somebody connected to a listener. The connection has the handle `value` and is served already. `Names` with both addresses are lent. |
| `READY` | What is watched is ready for the bits of `poll` in `value`. It comes once each time that something happens, as with `EPOLLET`. |
| `REFUSED` | The op at index `at` of the turn failed with `value`. |
| `WOKEN` | Somebody sent `WAKE`. |

After the turn that closes a handle nothing is said of it any more, other than which ops were refused and who connected before that. Events that could not be written, for which a turn fails with `EFAULT`, come with the next turn.

A queue serves up to as many handles as the process may have descriptors (`RLIMIT_NOFILE`). Connections past that wait in the listener until a handle is closed.

## An echo server

```rust,no_run
use epitaph::{
    Event, Op, Queue, ACCEPTED, BEHIND, CLOSE, DATA, END, ERROR, GIVES, RELEASE, ROOM, SEND,
};
use std::{collections::HashMap, net::TcpListener, os::fd::AsRawFd};

epitaph::native!();

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("0.0.0.0:7")?;
    let queue = Queue::new(16 << 20)?;
    queue.attach(listener.as_raw_fd())?;
    let mut ops = Vec::new();
    let mut events = [Event::default(); 256];
    // What waits until connections that are behind have room.
    let mut later: HashMap<u32, Vec<Op>> = HashMap::new();
    loop {
        // SAFETY: the ops name only what was lent, each once.
        let count = unsafe { queue.turn(&ops, &mut events, None) }?;
        ops.clear();
        for event in &events[..count] {
            let handle = event.handle;
            let lent = Op {
                handle,
                lent: queue.address(event),
                from: handle,
                credit: event.len,
                ..Op::default()
            };
            if matches!(event.kind, ROOM | ERROR) {
                // Sending to one that failed only gives the memory back.
                ops.extend(later.remove(&handle).unwrap_or_default());
            }
            let op = match event.kind {
                DATA => Op {
                    code: SEND | GIVES,
                    lent_len: event.len,
                    ..lent
                },
                ACCEPTED => Op {
                    code: RELEASE,
                    ..lent
                },
                END | ERROR => Op {
                    code: CLOSE,
                    handle,
                    ..Op::default()
                },
                BEHIND => {
                    later.insert(handle, Vec::new());
                    continue;
                }
                _ => continue,
            };
            later.get_mut(&handle).unwrap_or(&mut ops).push(op);
        }
    }
}
```

At `BEHIND` the server keeps what it would do for the connection. It gives no credit back by that, so the kernel stops to read from a client that does not read either.

## What it is worth

A reverse proxy with one current-thread tokio runtime on one CPU, between a load generator and an origin on three other CPUs of the same machine. The proxy's tasks read and write the queue instead of their sockets, and it passes bodies on from where they arrived. `aarch64`, four CPUs under Apple's hypervisor, Linux 7.3.9, median of five runs, thousand requests a second, with how busy the proxy's CPU was:

| | 1 KiB | 64 KiB | 1 MiB |
| --- | --- | --- | --- |
| Linux, `epoll` | 265 | 105 | 7.6 |
| Linux, `io_uring` | 278 | 120 | 11.4 |
| Epitaph, `epoll` | 414 (98%) | 171 (99%) | 17.4 (99%) |
| Epitaph, a queue | 648 (98%) | 239 (80%) | 35.8 (36%) |

At 64 KiB and above the origin's CPU is the limit. All of this is between sockets of one machine, as with services behind a proxy on the same host.

## How it works

`crates/kernel/src/native` has the calls.

- `pool.rs` is the memory of a queue: blocks of 64 KiB that a buffer of the `buffer` crate can be made in (`buffer::Block`). Only the thread that takes a turn adds memory, which its control group is charged for. Blocks that nobody needs for a few seconds go back. The last two are for the queue alone, which copies to them what arrived elsewhere: that may be at the head of a connection whose later bytes fill the others. A program that sends lent bytes on while the queue is down to those two has them copied, so that a slow reader does not keep them. Pieces that find no memory go back to the socket. The mapping can be read and never written to, by `mprotect`, a debugger or a call that writes to user memory.
- `served.rs` is how a queue hears of things. Each handle has a bell, a watcher on the readiness head of its file, which puts itself in the queue's gate once, until the queue looks. A turn looks only at what rang.
- `queue.rs` has the handles, the ops and the events. `State::lent` counts for each block how much of it the program has, so a program can give back only what it was lent.
- `queue/record.rs` writes down a queue for the next kernel and makes it again there: its handles, what the program has of each block, and the events that no turn has written. Only blocks of which the program has something are copied.
- `inet/tcp/turns.rs` is the side of the socket: it hands out what arrived as shared slices and takes slices to send.

Two connected sockets of one machine exchange buffers without segments ([architecture.md](architecture.md#tcpip-with-interfaces)). Whoever writes to a connection that a queue serves at the other end copies its bytes straight into that queue's memory, whatever call it makes, so they are copied once on their way in. What comes from a network card, or passes a packet filter first, is copied into the queue's memory when the queue looks at it.
