//! Queues in the record of the programs that the next kernel goes on with.
//! There each looks at everything that it serves, so whatever happened to that
//! before is said then, and a watched file that is ready is told of once more.
//! What waits for the program is as it was: no bytes and no connection come
//! twice or get lost.
//!
//! The patterns here name every field and have no `..`: whoever adds one has to
//! say whether it goes on.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::num::NonZeroU32;

use abi::{
    native::{Event, BLOCK},
    Errno,
};
use handover::{
    parts::{
        self, Contents, Handle, Handles, LentBlock, NativeQueue, Object, QueueEvent, QueueEvents,
        ServedConnection, ServedDatagrams, Serves, WatchedFile,
    },
    Record, Why,
};
use vfs::{OpenFile, PollHead};

use super::{Lent, Queue, Slot, State, BLOCKS, CREDIT, SOMEBODY};
use crate::{
    inet::{errors::record::error_again, tcp::TcpSocket, udp::UdpSocket},
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    native::{
        pool::Pool,
        served::{Connection, Datagrams, Served, What},
        REVISION,
    },
    process::{leave::shared::Shared, Process},
    sched::reschedule_if_needed,
    signalfd::SignalFd,
};

/// How many shares a block counts at the most.
const MOST_SHARES: u32 = 1 << 30;

/// Who has a number in a record.
pub struct Known<'a> {
    pub files: &'a Shared<OpenFile>,
    pub sockets: &'a Shared<TcpSocket>,
    pub processes: &'a [Arc<Process>],
}

impl Queue {
    pub fn pool(&self) -> &Arc<Pool> {
        &self.pool
    }

    /// Adds the files that it keeps open to `all`.
    pub fn add_files(&self, all: &mut Vec<Arc<OpenFile>>) -> Result<(), Errno> {
        for served in self.state.lock().all() {
            let file = match &served.what {
                What::Connection(connection) => connection.file.as_ref(),
                What::Listener { _file: file, .. } => Some(file),
                What::Datagrams(datagrams) => Some(&datagrams.file),
                What::Watched { .. } => None,
            };
            file.map_or(Ok(()), |file| push(all, file.clone()))?;
        }
        Ok(())
    }

    /// Adds the sockets of the connections that it serves to `all`.
    pub fn add_connections(&self, all: &mut Vec<Arc<TcpSocket>>) -> Result<(), Errno> {
        for served in self.state.lock().all() {
            if let What::Connection(connection) = &served.what {
                push(all, connection.socket.clone())?;
            }
        }
        Ok(())
    }

    /// Adds the queue to `record`, with what it serves, which is `known`. Its
    /// memory has no number yet.
    pub fn record(&self, number: u32, known: &Known<'_>, record: &mut Record) -> Result<(), Errno> {
        let Self {
            pool: _,
            base,
            // Everything that it serves calls once more.
            gate: _,
            state,
        } = self;
        let state = state.lock();
        let State {
            slots,
            // They follow from the places.
            free: _,
            // The next kernel looks at all.
            ready: _,
            starved: _,
            crowded: _,
            lent,
            // The next kernel fills a block of its own.
            tail: _,
            events,
            unsaid,
            wakers,
            // No call goes on that has a number.
            last_waker: _,
            pieces: _,
            // They only look for memory.
            pause: _,
            trim: _,
        } = &*state;
        for (from, slots) in (0..)
            .step_by(Handles::MOST)
            .zip(slots.chunks(Handles::MOST))
        {
            let mut handles = list_of(slots.len())?;
            for Slot { uses, served } in slots {
                let serves = served.as_ref().map(|served| known.recorded(served));
                handles.push(Handle {
                    uses: *uses,
                    serves: serves.transpose()?,
                });
                reschedule_if_needed();
            }
            let handles = Handles {
                queue: number,
                first: from,
                handles,
            };
            push(&mut record.handles, handles)?;
        }
        add_events(
            number,
            unsaid.iter().chain(events),
            &mut record.queue_events,
        )?;
        let is_lent = |(block, lent): (usize, &Lent)| {
            let Lent { share: _, count } = lent;
            let block = block as u32;
            (*count != 0).then_some(LentBlock {
                block,
                count: *count,
            })
        };
        let all = || lent.iter().enumerate().filter_map(is_lent);
        let mut lent = list_of(all().count())?;
        lent.extend(all());
        let own = NativeQueue {
            number,
            pool: 0,
            base: *base,
            is_woken: !wakers.is_empty(),
            lent,
        };
        push(&mut record.native_queues, own)
    }

    /// The queue `left`, which has `pool` and serves nothing yet.
    pub fn arrived(left: &NativeQueue, pool: Arc<Pool>) -> Result<Arc<Self>, Why> {
        let NativeQueue {
            number: _,
            pool: _,
            base,
            is_woken,
            lent,
        } = left;
        let counts = lent.iter().map(|lent| lent.count);
        let counts = counts.map(|count| NonZeroU32::new(count).unwrap_or(NonZeroU32::MIN));
        let shares = pool.lend_again(counts).map_err(why)?;
        let queue = Self::new(pool, *base);
        {
            let mut state = queue.state.lock();
            let blocks = lent.last().map_or(0, |last| last.block as usize + 1);
            state.lent = list_of(blocks).map_err(why)?;
            state.lent.resize_with(blocks, Lent::default);
            for (LentBlock { block, count }, share) in lent.iter().zip(shares) {
                state.lent[*block as usize] = Lent {
                    share: Some(share),
                    count: *count,
                };
            }
            if *is_woken {
                state.add_waker(SOMEBODY);
            }
            queue.gate.set_waker(state.waker());
        }
        Ok(Arc::new(queue))
    }

    /// Has its next place, which something had `uses` times, serve `what`, or
    /// nothing.
    pub fn go_on_with(&self, uses: u32, what: Option<What>) -> Result<(), Why> {
        let mut state = self.state.lock();
        let index = state.slots.len() as u32;
        let served = what.map(|what| Served::new(index, &self.gate, &self.pool, what));
        let served = served.transpose().map_err(why)?;
        if served.is_none() {
            state.free.push_back(index);
        }
        push(&mut state.slots, Slot { uses, served }).map_err(why)
    }

    /// Has its program hear of `events` before all others.
    pub fn go_on_to_say(&self, events: &[QueueEvent]) {
        let unsaid = &mut self.state.lock().unsaid;
        unsaid.extend(events.iter().map(event_again));
    }

    /// Whoever waits for it, by whatever call, looks at it anew.
    pub fn go_on(&self) {
        self.gate.remind();
    }
}

impl State {
    fn all(&self) -> impl Iterator<Item = &Served> {
        self.slots.iter().filter_map(|slot| slot.served.as_ref())
    }
}

impl Known<'_> {
    fn recorded(&self, served: &Served) -> Result<Serves, Errno> {
        let Served {
            bell: _,
            // The next kernel looks at all.
            is_ready: _,
            is_starved: _,
            what,
        } = served;
        Ok(match what {
            What::Connection(Connection {
                socket,
                file,
                held,
                is_behind,
                has_ended,
                unsaid,
                has_failed,
            }) => Serves::Connection(ServedConnection {
                socket: self.sockets.number_of(socket)?,
                file: match file {
                    Some(file) => self.files.number_of(file)?,
                    None => 0,
                },
                held: *held as u32,
                is_behind: *is_behind,
                has_ended: *has_ended,
                has_failed: *has_failed,
                error: unsaid.map_or(0, |error| error as u32),
            }),
            What::Listener {
                socket: _,
                _file: file,
            } => Serves::Listener(self.files.number_of(file)?),
            What::Datagrams(Datagrams {
                socket: _,
                file,
                held,
                is_behind,
                drops,
                lost,
                // Found again.
                own: _,
                // Nothing is there between two looks.
                taken: _,
            }) => Serves::Datagrams(ServedDatagrams {
                file: self.files.number_of(file)?,
                held: *held as u32,
                is_behind: *is_behind,
                drops: *drops,
                lost: *lost,
            }),
            What::Watched { file, head } => Serves::Watched(self.watched(file, head)?),
        })
    }

    fn watched(
        &self,
        file: &Weak<OpenFile>,
        head: &Arc<dyn PollHead>,
    ) -> Result<WatchedFile, Errno> {
        let Some(file) = file.upgrade() else {
            return Ok(WatchedFile {
                file: 0,
                signals_of: 0,
            });
        };
        let number = self.files.number_of(&file);
        let number =
            number.map_err(|_| refused(&"a queue watches a file that no descriptor leads to"))?;
        // A signalfd calls for the signals of whoever added it.
        let calls = |process: &&Arc<Process>| {
            core::ptr::addr_eq(Arc::as_ptr(head), Arc::as_ptr(process.signal_head()))
        };
        let whose = match file.is_ops::<SignalFd>() {
            true => self.processes.iter().find(calls),
            false => None,
        };
        Ok(WatchedFile {
            file: number,
            signals_of: whose.map_or(0, |process| process.pid()),
        })
    }
}

/// The connection of `socket` as the last kernel had it, which is open as
/// `file` if it has that.
pub fn connection_again(
    left: &ServedConnection,
    socket: Arc<TcpSocket>,
    file: Option<Arc<OpenFile>>,
) -> Result<Connection, Why> {
    let ServedConnection {
        socket: _,
        file: _,
        held,
        is_behind,
        has_ended,
        has_failed,
        error,
    } = *left;
    Ok(Connection {
        socket,
        file,
        held: held as usize,
        is_behind,
        has_ended,
        unsaid: error_again(error)?,
        has_failed,
    })
}

/// The socket of datagrams that is open as `file`, as the last kernel had it.
pub fn datagrams_again(left: &ServedDatagrams, file: Arc<OpenFile>) -> Result<Datagrams, Why> {
    let ServedDatagrams {
        file: _,
        held,
        is_behind,
        drops,
        lost,
    } = *left;
    let socket = file.ops_as::<UdpSocket>();
    let socket = socket.ok_or(Why::Value("datagrams of something else than a UDP socket"))?;
    Ok(Datagrams {
        held: held as usize,
        is_behind,
        drops,
        lost,
        ..Datagrams::new(socket, file)
    })
}

fn add_events<'a>(
    queue: u32,
    mut events: impl Iterator<Item = &'a Event> + Clone,
    sections: &mut Vec<QueueEvents>,
) -> Result<(), Errno> {
    let mut left = events.clone().count();
    while left > 0 {
        let count = left.min(QueueEvents::MOST);
        let mut some = list_of(count)?;
        some.extend(events.by_ref().take(count).map(recorded));
        push(
            sections,
            QueueEvents {
                queue,
                events: some,
            },
        )?;
        left -= count;
    }
    Ok(())
}

fn recorded(event: &Event) -> QueueEvent {
    let Event {
        kind,
        handle,
        at,
        len,
        value,
    } = *event;
    QueueEvent {
        kind,
        handle,
        at,
        len,
        value,
    }
}

fn event_again(left: &QueueEvent) -> Event {
    let QueueEvent {
        kind,
        handle,
        at,
        len,
        value,
    } = *left;
    Event {
        kind,
        handle,
        at,
        len,
        value,
    }
}

/// Whether this kernel has memory like that of `object` for its queues.
pub fn check_memory(object: &Object) -> Result<(), Why> {
    let Contents::Pool(parts::Pool { revision, block }) = object.contents else {
        return Ok(());
    };
    let blocks = object.len / BLOCK as u64;
    let is_ours = (revision, block as usize) == (REVISION, BLOCK);
    match is_ours && BLOCKS.contains(&blocks) {
        true => Ok(()),
        false => Err(Why::Value("memory for queues of another kind")),
    }
}

/// Whether this kernel can count what `left` lent.
pub fn check(left: &NativeQueue) -> Result<(), Why> {
    match left.lent.iter().all(|lent| lent.count <= MOST_SHARES) {
        true => Ok(()),
        false => Err(Why::Value("a block that is lent too often")),
    }
}

/// Whether this kernel can go on with the connections and the sockets in `left`.
pub fn check_handles(left: &Handles) -> Result<(), Why> {
    let check = |held: u32, most: usize| match held as usize > most {
        true => Err(Why::Value("more bytes than a program may have at a time")),
        false => Ok(()),
    };
    left.handles.iter().try_for_each(|handle| {
        match &handle.serves {
            Some(Serves::Connection(served)) => {
                check(served.held, CREDIT)?;
                error_again(served.error).map(drop)
            }
            // The last run may go past that.
            Some(Serves::Datagrams(served)) => check(served.held, CREDIT + BLOCK),
            _ => Ok(()),
        }
    })
}

fn why(error: Errno) -> Why {
    match error {
        Errno::ENOMEM => Why::NoMemory,
        Errno::EBUSY => Why::Value("a connection or a socket that two queues serve"),
        _ => Why::Value("other blocks than those that are lent"),
    }
}
