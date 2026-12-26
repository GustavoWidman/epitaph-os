//! Message queues, and who waits for a message. One that comes goes to the
//! first of them that wants it, so that nobody else has to look.

use alloc::{collections::VecDeque, vec::Vec};

use abi::Errno;

use super::Result;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Above zero.
    pub kind: i64,
    pub data: Vec<u8>,
}

/// Which message a receiver takes: the first that fits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    Any,
    Kind(i64),
    /// `MSG_EXCEPT`: any but this.
    Except(i64),
    /// The lowest kind there is, if it is no higher than this.
    Lowest(i64),
}

impl Want {
    /// What the `msgtyp` of `msgrcv` asks for.
    pub fn new(kind: i64, except: bool) -> Want {
        match kind {
            0 => Want::Any,
            kind if kind < 0 => Want::Lowest(kind.checked_neg().unwrap_or(i64::MAX)),
            kind if except => Want::Except(kind),
            kind => Want::Kind(kind),
        }
    }

    /// Whether a message of `kind` that comes to a queue without any it asks
    /// for is what it asks for.
    fn takes(self, kind: i64) -> bool {
        match self {
            Want::Any => true,
            Want::Kind(it) => it == kind,
            Want::Except(it) => it != kind,
            Want::Lowest(most) => kind <= most,
        }
    }
}

/// What becomes of the message a receiver finds.
#[derive(Clone, Copy, Debug)]
pub struct Receive {
    pub want: Want,
    /// The bytes there is room for.
    pub max: usize,
    /// A longer message is cut to that.
    pub cut: bool,
}

impl Receive {
    /// What it makes of `message`, which it takes.
    fn cut(self, mut message: Message) -> Message {
        message.data.truncate(self.max);
        message
    }

    /// Whether `message` is longer than it may be.
    fn refuses(self, message: &Message) -> bool {
        message.data.len() > self.max && !self.cut
    }
}

/// The messages of a queue, the oldest first, and the receivers, each known
/// by a `W`, that wait for one that is not there.
pub struct Queue<W> {
    messages: VecDeque<Message>,
    bytes: usize,
    /// In the order they came.
    receivers: VecDeque<(W, Receive)>,
}

/// Where a message went.
#[derive(Debug, PartialEq, Eq)]
pub enum Sent<W> {
    /// To this receiver.
    To(W, Message),
    /// It waits in the queue.
    Queued,
}

impl<W> Default for Queue<W> {
    fn default() -> Queue<W> {
        Queue {
            messages: VecDeque::new(),
            bytes: 0,
            receivers: VecDeque::new(),
        }
    }
}

impl<W> Queue<W> {
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// How many bytes the messages hold together.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// The message in the place `at`, the oldest in the first.
    pub fn get(&self, at: usize) -> Option<&Message> {
        self.messages.get(at)
    }

    /// Whether a message of `len` bytes fits in a queue for `limit` bytes,
    /// which also takes no more messages than that, so that empty ones do
    /// not go on forever.
    pub fn fits(&self, len: usize, limit: usize) -> bool {
        self.bytes + len <= limit && self.messages.len() < limit
    }

    /// Gives `message` to the first receiver that waits for one like it, or
    /// queues it. Those before that one which it is too long for stop
    /// waiting: they are added to `refused`, and fail with `E2BIG`.
    pub fn send(&mut self, message: Message, refused: &mut Vec<W>) -> Sent<W> {
        let mut at = 0;
        while let Some((_, how)) = self.receivers.get(at) {
            if !how.want.takes(message.kind) {
                at += 1;
                continue;
            }
            let (who, how) = self.receivers.remove(at).expect("it is there");
            if !how.refuses(&message) {
                return Sent::To(who, how.cut(message));
            }
            refused.push(who);
        }
        self.bytes += message.data.len();
        self.messages.push_back(message);
        Sent::Queued
    }

    /// Takes the message `how` asks for, if there is one. `E2BIG` if it is
    /// too long.
    pub fn take(&mut self, how: Receive) -> Result<Option<Message>> {
        let Some(at) = self.find(how.want) else {
            return Ok(None);
        };
        if how.refuses(&self.messages[at]) {
            return Err(Errno::E2BIG);
        }
        let message = self.messages.remove(at).expect("it was found");
        self.bytes -= message.data.len();
        Ok(Some(how.cut(message)))
    }

    /// Has `who` wait for the message `how` asks for, which is not there.
    pub fn wait(&mut self, who: W, how: Receive) {
        self.receivers.push_back((who, how));
    }

    /// Those who wait, who stop doing so.
    pub fn release(&mut self) -> Vec<W> {
        let receivers = self.receivers.drain(..);
        receivers.map(|(who, _)| who).collect()
    }

    fn find(&self, want: Want) -> Option<usize> {
        let mut kinds = self.messages.iter().map(|message| message.kind);
        match want {
            Want::Any => kinds.next().map(|_| 0),
            Want::Kind(kind) => kinds.position(|it| it == kind),
            Want::Except(kind) => kinds.position(|it| it != kind),
            Want::Lowest(most) => {
                let fits = kinds.enumerate().filter(|(_, kind)| *kind <= most);
                fits.min_by_key(|(_, kind)| *kind).map(|(at, _)| at)
            }
        }
    }

    /// The message `MSG_COPY` asks for: number `at`, of at most `max` bytes,
    /// with its data in `room`, which is empty. `EINVAL` for one that is
    /// longer than the room.
    pub fn copy(&self, at: usize, max: usize, mut room: Vec<u8>) -> Result<Message> {
        let message = self.messages.get(at).ok_or(Errno::ENOMSG)?;
        match message.data.len() {
            len if len > max => Err(Errno::E2BIG),
            len if len > room.capacity() => Err(Errno::EINVAL),
            _ => {
                room.extend_from_slice(&message.data);
                Ok(Message {
                    kind: message.kind,
                    data: room,
                })
            }
        }
    }
}

impl<W: PartialEq> Queue<W> {
    /// Ends the wait of `who`. Returns false if it was over.
    pub fn cancel(&mut self, who: &W) -> bool {
        let at = self.receivers.iter().position(|(it, _)| it == who);
        at.and_then(|at| self.receivers.remove(at)).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(queue: &mut Queue<u32>, message: Message) {
        let sent = queue.send(message, &mut Vec::new());
        assert_eq!(sent, Sent::Queued);
    }

    fn queue(kinds: &[i64]) -> Queue<u32> {
        let mut queue = Queue::default();
        for (at, &kind) in kinds.iter().enumerate() {
            let data = alloc::vec![at as u8; at + 1];
            push(&mut queue, Message { kind, data });
        }
        queue
    }

    fn up_to(max: usize, want: Want) -> Receive {
        let cut = false;
        Receive { want, max, cut }
    }

    fn take(queue: &mut Queue<u32>, want: Want) -> Option<u8> {
        queue.take(up_to(100, want)).unwrap().map(|it| it.data[0])
    }

    #[test]
    fn messages_come_out_by_kind() {
        let mut queue = queue(&[5, 3, 9, 3, 1]);
        assert_eq!(take(&mut queue, Want::Kind(9)), Some(2));
        assert_eq!(take(&mut queue, Want::Kind(9)), None);
        assert_eq!(take(&mut queue, Want::Except(5)), Some(1));
        assert_eq!(take(&mut queue, Want::Lowest(4)), Some(4));
        assert_eq!(take(&mut queue, Want::Lowest(4)), Some(3));
        assert_eq!(take(&mut queue, Want::Lowest(4)), None);
        assert_eq!(take(&mut queue, Want::Any), Some(0));
        assert_eq!(take(&mut queue, Want::Any), None);
        assert_eq!((queue.len(), queue.bytes()), (0, 0));
    }

    #[test]
    fn the_first_of_the_lowest_goes_first() {
        let mut queue = queue(&[2, 1, 1]);
        assert_eq!(take(&mut queue, Want::Lowest(i64::MAX)), Some(1));
        assert_eq!(take(&mut queue, Want::Lowest(i64::MAX)), Some(2));
        assert_eq!(take(&mut queue, Want::Lowest(i64::MAX)), Some(0));
    }

    #[test]
    fn msgtyp_says_what_is_wanted() {
        assert_eq!(Want::new(0, true), Want::Any);
        assert_eq!(Want::new(4, false), Want::Kind(4));
        assert_eq!(Want::new(4, true), Want::Except(4));
        assert_eq!(Want::new(-4, true), Want::Lowest(4));
        assert_eq!(Want::new(i64::MIN, false), Want::Lowest(i64::MAX));
    }

    #[test]
    fn long_messages_stay_unless_they_may_be_cut() {
        let mut queue = queue(&[1, 1, 1]);
        take(&mut queue, Want::Any);
        assert_eq!(queue.take(up_to(1, Want::Any)), Err(Errno::E2BIG));
        assert_eq!((queue.len(), queue.bytes()), (2, 5));
        let cut = Receive {
            cut: true,
            ..up_to(1, Want::Any)
        };
        let cut = queue.take(cut).unwrap().unwrap();
        assert_eq!(cut.data, [1]);
        assert_eq!((queue.len(), queue.bytes()), (1, 3));
        assert_eq!(queue.copy(0, 2, Vec::with_capacity(3)), Err(Errno::E2BIG));
        assert_eq!(queue.copy(0, 3, Vec::new()), Err(Errno::EINVAL));
        let copy = queue.copy(0, 3, Vec::with_capacity(3)).unwrap();
        assert_eq!(copy.data, [2, 2, 2]);
        assert_eq!(queue.copy(1, 3, Vec::with_capacity(3)), Err(Errno::ENOMSG));
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn a_queue_has_room_for_its_bytes_and_as_many_messages() {
        let mut queue = queue(&[]);
        assert!(queue.fits(3, 3) && !queue.fits(4, 3));
        for _ in 0..3 {
            assert!(queue.fits(0, 3));
            let data = Vec::new();
            push(&mut queue, Message { kind: 1, data });
        }
        assert!(!queue.fits(0, 3));
    }

    /// What a queue does whose receivers all look at it, in the order they
    /// came, whenever a message comes.
    #[derive(Default)]
    struct Model {
        queue: Queue<u32>,
        waiting: Vec<(u32, Receive)>,
    }

    impl Model {
        fn send(&mut self, message: Message) -> Vec<(u32, Result<Message>)> {
            push(&mut self.queue, message);
            let look = |(who, how): (u32, Receive)| match self.queue.take(how) {
                Ok(None) => Err((who, how)),
                Ok(Some(message)) => Ok((who, Ok(message))),
                Err(err) => Ok((who, Err(err))),
            };
            let looked: Vec<_> = self.waiting.drain(..).map(look).collect();
            let mut over = Vec::new();
            for outcome in looked {
                match outcome {
                    Ok(outcome) => over.push(outcome),
                    Err(waits) => self.waiting.push(waits),
                }
            }
            over
        }
    }

    #[test]
    fn a_message_goes_where_it_would_if_all_looked() {
        for seed in 0..2000u64 {
            let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut below = |limit: u64| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 20) % limit
            };
            let mut queue = Queue::default();
            let mut model = Model::default();
            for step in 0..60u32 {
                let kind = below(4) as i64 + 1;
                match below(5) {
                    0 | 1 => {
                        let data = alloc::vec![step as u8; below(4) as usize];
                        let message = Message { kind, data };
                        let mut refused = Vec::new();
                        let sent = queue.send(message.clone(), &mut refused);
                        let mut over: Vec<_> = refused
                            .into_iter()
                            .map(|who| (who, Err(Errno::E2BIG)))
                            .collect();
                        if let Sent::To(who, message) = sent {
                            over.push((who, Ok(message)));
                        }
                        assert_eq!(over, model.send(message), "seed {seed}");
                    }
                    2 | 3 => {
                        let want = match below(4) {
                            0 => Want::Any,
                            1 => Want::Kind(kind),
                            2 => Want::Except(kind),
                            _ => Want::Lowest(kind),
                        };
                        let how = Receive {
                            want,
                            max: below(4) as usize,
                            cut: below(2) == 0,
                        };
                        let found = queue.take(how);
                        assert_eq!(found, model.queue.take(how), "seed {seed}");
                        if found == Ok(None) {
                            queue.wait(step, how);
                            model.waiting.push((step, how));
                        }
                    }
                    _ => {
                        let who = below(u64::from(step) + 1) as u32;
                        let waited = model.waiting.extract_if(.., |(it, _)| *it == who);
                        let waited = waited.count() == 1;
                        assert_eq!(queue.cancel(&who), waited, "seed {seed}");
                    }
                }
                let held = (queue.len(), queue.bytes());
                assert_eq!(held, (model.queue.len(), model.queue.bytes()));
            }
        }
    }

    #[test]
    fn a_queue_lets_go_of_who_waits() {
        let mut queue = queue(&[1, 1]);
        queue.wait(7, up_to(1, Want::Kind(2)));
        queue.wait(8, up_to(1, Want::Kind(3)));
        assert_eq!(queue.release(), [7, 8]);
        assert_eq!(queue.release(), []);
        let data = Vec::new();
        push(&mut queue, Message { kind: 2, data });
    }
}
