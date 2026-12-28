//! Whether the sockets of a record fit together, and with the messages in them.

use alloc::vec::Vec;

use super::{each, exists, find, list_of, namespaces, rising, Checked, NO_FILE};
use crate::{
    order::sort_by_key,
    parts::{
        File, Kind, Listening, Message, Messages, Role, SocketKind, To, UnixAddress, UnixSocket,
        Waiting,
    },
    section::Section,
    Error, Record, Why,
};

const NO_SOCKET: &str = "no such socket";

impl Record {
    pub(super) fn check_sockets(&self) -> Result<(), Error> {
        rising(&self.unix_sockets, |socket| socket.number)?;
        each(&self.unix_sockets, |socket| self.check_socket(socket))?;
        self.check_who_has_sockets()?;
        self.check_pending()?;
        self.check_messages()
    }

    /// Whether everybody whom a socket or a message names is among `known`,
    /// which is in order.
    pub(super) fn check_senders(&self, known: &[u64]) -> Result<(), Error> {
        const NOBODY: &str = "a sender whom nobody knows";
        let is_known = |serial: u64| match known.binary_search(&serial) {
            Ok(_) => Ok(()),
            Err(_) => Err(NOBODY),
        };
        each(&self.unix_sockets, |socket| {
            let peer = socket.peer.as_ref();
            peer.map_or(Ok(()), |peer| is_known(peer.sender.process))
        })?;
        each(&self.messages, |some| {
            let mut senders = some.messages.iter().flat_map(|message| &message.sender);
            senders.try_for_each(|sender| is_known(sender.process))
        })?;
        each(&self.notices, |some| {
            let mut senders = some.notices.iter().flat_map(|one| &one.sender);
            senders.try_for_each(|sender| is_known(sender.process))
        })
    }

    fn socket(&self, number: u32) -> Option<&UnixSocket> {
        find(&self.unix_sockets, |at| at.number, number)
    }

    fn check_socket(&self, socket: &UnixSocket) -> Checked {
        match (socket.is_found, &socket.address, &socket.bound) {
            (false, _, None)
            | (true, UnixAddress::Abstract(_), None)
            | (true, UnixAddress::Path(_), Some(_)) => {}
            (true, ..) => return Err("one that is found by no name"),
            (false, _, Some(_)) => return Err("the file of one that nobody finds"),
        }
        namespaces::is_of_kind(self, socket.net, |own| *own == Kind::Net)?;
        let is_for_datagrams = socket.kind == SocketKind::Datagram;
        match &socket.role {
            Role::Unconnected => Ok(()),
            Role::Listening(_) | Role::Disconnected(_) if is_for_datagrams => {
                Err("a connection of one that makes none")
            }
            Role::Listening(_) | Role::Disconnected(_) => Ok(()),
            Role::Connected(peer) => {
                let peer = self.socket(*peer).ok_or(NO_SOCKET)?;
                if peer.kind != socket.kind {
                    return Err("two of another kind");
                }
                match is_for_datagrams || peer.role == Role::Connected(socket.number) {
                    true => Ok(()),
                    false => Err("a connection with one end"),
                }
            }
        }
    }

    /// Each socket that is open has one file, as it closes with that. One that
    /// nobody has accepted gets it then.
    fn check_who_has_sockets(&self) -> Result<(), Error> {
        let mut has_file = list_of(self.unix_sockets.len()).map_err(|why| why.of(File::NAME))?;
        has_file.resize(self.unix_sockets.len(), false);
        each(&self.files, |file| {
            let To::Unix(number) = file.to else {
                return Ok(());
            };
            let place = (self.unix_sockets).binary_search_by_key(&number, |at| at.number);
            let place = place.map_err(|_| NO_SOCKET)?;
            match core::mem::replace(&mut has_file[place], true) {
                true => Err("another one of the same socket"),
                false => Ok(()),
            }
        })?;
        let mut has_file = has_file.into_iter();
        each(&self.unix_sockets, |socket| {
            let is_open = !socket.is_closed && !socket.is_unaccepted;
            match has_file.next() == Some(is_open) {
                true => Ok(()),
                false => Err("an open one without a file, or the other way round"),
            }
        })
    }

    /// Each connection that nobody has accepted waits at one listener.
    fn check_pending(&self) -> Result<(), Error> {
        let mut all = Vec::new();
        for socket in &self.unix_sockets {
            if let Role::Listening(Listening { pending, .. }) = &socket.role {
                let room = all.try_reserve(pending.len());
                room.map_err(|_| Why::NoMemory.of(UnixSocket::NAME))?;
                all.extend(pending.iter().map(|&number| (number, &socket.kind)));
            }
        }
        sort_by_key(&mut all, |(number, _)| *number);
        let is_pending = |socket: &&UnixSocket| socket.is_unaccepted && !socket.is_closed;
        let wanted = self.unix_sockets.iter().filter(is_pending);
        let wanted = wanted.map(|socket| (socket.number, &socket.kind));
        match all.into_iter().eq(wanted) {
            true => Ok(()),
            false => {
                Err(Why::Value("connections that do not wait at one listener").of(UnixSocket::NAME))
            }
        }
    }

    fn check_messages(&self) -> Result<(), Error> {
        let is_whole = |some: &Messages| !some.messages.is_empty();
        let rise = |one: &Messages, next: &Messages| one.socket <= next.socket;
        if !self.messages.iter().all(is_whole) || !self.messages.is_sorted_by(rise) {
            return Err(Why::Value("messages out of order").of(Messages::NAME));
        }
        each(&self.messages, |some| {
            let socket = self.socket(some.socket).ok_or(NO_SOCKET)?;
            if socket.is_closed || matches!(socket.role, Role::Listening(_)) {
                return Err("messages for one that takes none");
            }
            let mut messages = some.messages.iter();
            messages.try_for_each(|message| self.check_message(socket, message))
        })?;
        let mut parts = self.messages.iter().peekable();
        for socket in &self.unix_sockets {
            let mut len = 0;
            while let Some(some) = parts.next_if(|some| some.socket == socket.number) {
                let own = some.messages.iter().map(|message| u64::from(message.len));
                len += own.sum::<u64>();
            }
            if len != socket.waiting {
                let why = Why::Value("not the bytes of the messages");
                return Err(why.of(Waiting::NAME));
            }
        }
        Ok(())
    }

    fn check_message(&self, socket: &UnixSocket, message: &Message) -> Checked {
        let mut files = message.files.iter();
        files.try_for_each(|&file| exists(&self.files, |at| at.number, file, NO_FILE))?;
        let is_part = message.taken != 0;
        if is_part && (socket.kind != SocketKind::Stream || message.taken >= message.len) {
            return Err("a message that is taken");
        }
        if message.sent_by == 0 {
            return Ok(());
        }
        let sender = self.socket(message.sent_by).ok_or(NO_SOCKET)?;
        match sender.kind == SocketKind::Datagram && socket.kind == SocketKind::Datagram {
            true => Ok(()),
            false => Err("a sender that sends no datagrams"),
        }
    }
}
