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
| `attach(queue, fd, how)` | Serves what `fd` names and returns its handle. With `how` 0 that is a TCP socket that is connected or listens. The queue keeps it open, so the descriptor can be closed. One queue at a time serves a connection, and `EBUSY` says that one does. With `DATAGRAMS` it is a UDP socket, which the queue keeps open too ([below](#datagrams)). With `WATCH` it is anything that `poll` takes, which the queue does not keep open: the program closes the handle, as nothing says when the file is gone. |
| `turn(queue, ops, op_count, events, event_count, patience)` | Carries out the ops in order, writes events and returns how many. If there are none, it waits for up to `patience` nanoseconds, or without an end if that is negative. A signal ends the wait with 0, and so does the start of a [next kernel](boot.md#programs-that-go-on-under-the-next-kernel), once each. There has to be room for at least 32 events (`FEWEST_EVENTS`), or for none to carry out ops without waiting. |
| `descriptor(queue, handle)` | A new Linux descriptor of a connection, a listener or a UDP socket, for `getsockopt` and the like. The queue goes on to serve it. |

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
| `REFUSED` | The op at index `at` of the turn failed with `value`. For a `SEND` of [datagrams](#datagrams) that is in the lower 32 bits of `at`. |
| `RUN`, `LOST`, `TROUBLE` | Of [datagrams](#datagrams) only. |
| `WOKEN` | Somebody sent `WAKE`. |

After the turn that closes a handle nothing is said of it any more, other than which ops were refused and who connected before that. Events that could not be written, for which a turn fails with `EFAULT`, come with the next turn.

A queue serves up to as many handles as the process may have descriptors (`RLIMIT_NOFILE`). Connections past that wait in the listener until a handle is closed.

### Datagrams

`attach` with `DATAGRAMS` serves a UDP socket of IPv4 or IPv6, connected or not, alone at its port or with others. A kernel that cannot do this fails with `EINVAL`. What the program set on the socket before stays in force (`IP_TOS`, `IP_MTU_DISCOVER`, `SO_RCVBUF` and so on). It need not ask for `UDP_GRO`, `UDP_SEGMENT`, `IP_PKTINFO` or `IP_RECVTOS`, as the queue always says what these are about.

Datagrams come and go in runs. A run is some that follow each other between the same two ends, all of one length but for the last, which may be shorter. It has a `Label` of 64 bytes:

| Field | |
| --- | --- |
| `names` | `Names`, as with `ACCEPTED`: `peer` is who sent the run or who gets it, `local` the address here. A socket of IPv6 has IPv4 peers under their IPv4 addresses, with `version` 4. |
| `each` | How long each datagram is, or 0 for a single one. |
| `ecn` | The two bits of ECN in the IP headers. |

| Event | |
| --- | --- |
| `RUN` | `value` datagrams arrived. Their label is at `at` in the queue's memory and their `len` bytes are right behind it, at `at + 64`. An empty datagram is a run of its own. |
| `LOST` | `value` datagrams were dropped since the last run, as the socket was full. It comes right before the next run, and not without one. |
| `TROUBLE` | An ICMP message said that something did not get there that a connected socket sent, with the error `value`: `ECONNREFUSED`, `EHOSTUNREACH` and so on. It comes after everything that had arrived before, and the handle goes on. With `EMSGSIZE`, `at` is the longest IP packet that the path takes. |
| `BEHIND`, `ROOM` | The send buffer of the socket is full; half of it is free. |

There is no `ERROR` and no `END`. A run has up to 512 datagrams (`MOST_RUN`), and with its label it fits in a block of 64 KiB. A single datagram of more than 65,472 bytes (`LONGEST_RUN`), which only fragments or `lo` can carry, does not, and counts as lost.

| Op | |
| --- | --- |
| `SEND` | Sends `data` and then `lent` as one datagram to the peer of a connected socket. |
| `SEND` with `LABELED` | `data` begins with a label, whose length `data_len` includes. What is behind it, and then `lent`, is a run, which is cut every `each` bytes. It goes to `peer`, or to the peer of a connected socket whatever the label says. It comes from `local`, or from an address that the kernel picks if that is all zeros. The port is always the socket's own. A connected socket takes a label without names (`version` 0). |

So the label that came with a run is right for an answer as it is, but for `each` and `ecn`. That holds for what was sent to a multicast or broadcast address as well, also to that of a subnet. Nothing can be sent from such an address, so `local` is all zeros then, with the port. A program does not learn from the label which group it was. One that has to know takes a socket for each group, bound to its address. A program passes a run on by a label of its own in `data` and the bytes at `at + 64` in `lent`, and nobody copies them.

A run is sent whole or refused whole, before any of it goes out. `REFUSED` has the error that `sendmsg` would fail with, and in the upper 32 bits of `at` how many datagrams the run has, or 0 if the kernel could not read its label. For `EMSGSIZE`, `len` is the longest IP packet that the path takes. A run whose datagrams are too long for the path goes out as if each of them had been sent alone: in fragments, or refused, as `IP_MTU_DISCOVER` says. What cannot leave yet waits in the send buffer. Past the size of that `BEHIND` asks the program to stop, and past twice the size a run is refused with `ENOBUFS` and gone. An error that an ICMP message brought never keeps anything from being sent, as it does with `sendmsg`.

`RELEASE`, `GIVES`, `from` and `credit` are as with a connection. A run counts for its bytes and the 64 of the label (`Event::credit`). Once 512 KiB of a handle are lent, what arrives waits in the socket, and is dropped there when that is full.

A turn that looks at several sockets takes up to a block from each before it goes round again, so one that gets a lot does not keep others waiting.

A socket can go from one process to another while others send to it. The old one asks for a `descriptor`, closes the handle and passes the descriptor on, and the new one attaches it. Until the old one closed the handle that fails with `EBUSY`. `sendmsg` on the descriptor of the old process goes on to work for late answers. What the queue has not told of by then stays in the socket for whoever reads it next.

Under a [next kernel](boot.md#programs-that-go-on-under-the-next-kernel) all of this goes on: what is lent stays where it is, what has not been told of waits in the socket or comes first, and what was dropped is counted.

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

A forward of datagrams, as `user::datagrams_bench` has one: all clients talk to one socket, and each has a socket of its own to the origin. The forward has one CPU and the clients and the origin three others. With `epoll` it takes and sends many messages in a call (`recvmmsg`, `sendmmsg`), and with `io_uring` it has multishot receives and provided buffers. Both use `UDP_GRO` and `UDP_SEGMENT`. `x86_64`, four CPUs under KVM, Linux 7.4, one run of a second each. The instructions are all that the forward's CPU executed in the guest for an answer that it passed on, with its question, interrupts and the work of `lo` included, as the host counted them. The CPU time is that of the forward for the same:

| | One client, 64 bytes | | 64 clients, 64 bytes | | 8 clients, 45 × 1,400 bytes | | 4,000 new clients a second | |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| | CPU time, µs | Thousand a second | Instructions | Thousand a second | Instructions | Thousand a second | Instructions | CPU time, µs |
| Linux, `epoll` | 12.7 | 27 | 22,349 | 91 | 687 | 1,839 | 62,799 | 29.5 |
| Linux, `io_uring` | 14.3 | 21 | 23,652 | 113 | 682 | 1,735 | 65,080 | 30.8 |
| Epitaph, `epoll` | 8.0 | 79 | 24,009 | 201 | 1,709 | 3,581 | 53,596 | 18.4 |
| Epitaph, `io_uring` | 7.9 | 77 | 30,113 | 154 | 1,836 | 3,066 | 70,221 | 19.0 |
| Epitaph, a queue | 4.9 | 93 | 14,545 | 394 | 381 | 5,335 | 44,959 | 12.9 |

With new clients the CPU is idle for a part of the time, and what it executes while it waits is in the count. For a single client that would be most of it, as an idle CPU of Epitaph watches for work before it halts. There, three fifths of the forward's time with a queue are what each way of passing a datagram on has to do: to build it, to deliver it to the next socket and wake who reads that, and to sleep until the next one.

## How it works

`crates/kernel/src/native` has the calls.

- `pool.rs` is the memory of a queue: blocks of 64 KiB that a buffer of the `buffer` crate can be made in (`buffer::Block`). Only the thread that takes a turn adds memory, which its control group is charged for. Blocks that nobody needs for a few seconds go back. The last two are for the queue alone, which copies to them what arrived elsewhere: that may be at the head of a connection whose later bytes fill the others. A program that sends lent bytes on while the queue is down to those two has them copied, so that a slow reader does not keep them. Pieces that find no memory go back to the socket. The mapping can be read and never written to, by `mprotect`, a debugger or a call that writes to user memory.
- `served.rs` is how a queue hears of things. Each handle has a bell, a watcher on the readiness head of its file, which puts itself in the queue's gate once, until the queue looks. A turn looks only at what rang.
- `queue.rs` has the handles, the ops and the events. `State::lent` counts for each block how much of it the program has, so a program can give back only what it was lent.
- `queue/record.rs` writes down a queue for the next kernel and makes it again there: its handles, what the program has of each block, and the events that no turn has written. Only blocks of which the program has something are copied.
- `inet/tcp/turns.rs` is the side of the socket: it hands out what arrived as shared slices and takes slices to send.
- `inet/udp/turns.rs` is the same for datagrams. A look exchanges the full inbox of a socket for an empty one, so the lock of the socket is held for a moment however much is there. The datagrams are then copied into the queue's memory behind each other, 64 bytes apart at the most and with one label for each run, and what finds no room goes back in front of what arrived since.

Two connected sockets of one machine exchange buffers without segments ([architecture.md](architecture.md#tcpip-with-interfaces)). Whoever writes to a connection that a queue serves at the other end copies its bytes straight into that queue's memory, whatever call it makes, so they are copied once on their way in. What comes from a network card, or passes a packet filter first, is copied into the queue's memory when the queue looks at it.
