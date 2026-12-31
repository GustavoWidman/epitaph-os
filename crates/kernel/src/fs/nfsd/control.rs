//! The filesystem `nfsd`, over which programs run the server. They find it at
//! `/proc/fs/nfsd`. The server ends when it is gone.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{
    fmt::{self, Write},
    str,
};

use ::nfsd::{
    export::flag,
    limits::{bit, MINORS},
    line::Words,
    serve::{let_go, Home},
    state::{AboutLocker, AboutOpen, ClientKey, State},
};
use abi::{AtFlags, Errno, AT_FDCWD};
use nfs::{handle::StateId, ops::share};
use vfs::{Dev, FileSystem, FsStats, Inode, NameLock, OpenFile, Result, NAME_MAX, PAGE_SIZE};

use super::{
    connection::prepare,
    listen,
    nodes::{Content, Directory, Entry, Id, Leaf},
    of,
    server::{now, Listener, Server, BACKLOG},
    Nfsd, Settings,
};
use crate::{
    fs::vfs,
    inet::tcp::TcpSocket,
    mm::asked,
    namespace::{Net, NetNs},
    process,
    procfs::Lines,
    syscall::with_caller,
};

/// `NFSD_SUPER_MAGIC`
const MAGIC: i64 = 0x6e66_7364;
/// Seconds that a lease may last.
pub const LEASES: core::ops::RangeInclusive<u32> = 10..=3600;

pub struct Control {
    dev: Dev,
    net: NetNs,
    nfsd: Arc<Nfsd>,
}

/// That of the caller's network namespace. It gets the number of `dev` if
/// nobody has mounted it.
pub fn filesystem(dev: impl FnOnce() -> Dev) -> Arc<dyn FileSystem> {
    of_net(Net::current(), dev)
}

/// That of `net`.
pub fn of_net(net: NetNs, dev: impl FnOnce() -> Dev) -> Arc<dyn FileSystem> {
    let nfsd = of(&net);
    let mut last = nfsd.control.lock();
    if let Some(control) = last.upgrade() {
        return control;
    }
    let control = Arc::new(Control {
        dev: dev(),
        net,
        nfsd: nfsd.clone(),
    });
    *last = Arc::downgrade(&control);
    control
}

impl Control {
    pub fn net(&self) -> &Net {
        &self.net
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        // Somebody may have mounted another one by then.
        if self.nfsd.control.lock().strong_count() == 0 {
            self.nfsd.abandon();
        }
    }
}

impl FileSystem for Control {
    fn root(&self) -> Arc<dyn Inode> {
        let nfsd = &self.nfsd;
        Arc::new(root(nfsd.clone(), self.net.clone()))
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn dev(&self) -> Dev {
        self.dev
    }

    fn name(&self) -> &'static str {
        "nfsd"
    }

    fn stats(&self) -> Option<FsStats> {
        Some(FsStats {
            magic: MAGIC,
            block_size: PAGE_SIZE as u64,
            name_max: NAME_MAX as u64,
            ..FsStats::default()
        })
    }
}

fn root(nfsd: Arc<Nfsd>, net: NetNs) -> Directory {
    let id = Id::new(Arc::as_ptr(&nfsd), 1);
    Directory::new(id, move || {
        let threads = Threads(nfsd.clone(), net.clone());
        let ports = Ports(nfsd.clone(), net.clone());
        let time = |of| Seconds {
            nfsd: nfsd.clone(),
            of,
        };
        let own = nfsd.clone();
        Ok(alloc::vec![
            Entry::new("threads", Leaf::new(id.with(2), 0o600, threads)),
            Entry::new("portlist", Leaf::new(id.with(3), 0o600, ports)),
            Entry::new(
                "versions",
                Leaf::new(id.with(4), 0o600, Versions(nfsd.clone()))
            ),
            Entry::new(
                "nfsv4leasetime",
                Leaf::new(id.with(5), 0o600, time(|all| &mut all.lease))
            ),
            Entry::new(
                "nfsv4gracetime",
                Leaf::new(id.with(6), 0o600, time(|all| &mut all.grace))
            ),
            Entry::new(
                "v4_end_grace",
                Leaf::new(id.with(7), 0o600, EndGrace(nfsd.clone()))
            ),
            Entry::new(
                "max_block_size",
                Leaf::new(id.with(8), 0o400, Block(nfsd.clone()))
            ),
            Entry::new("export_features", Leaf::new(id.with(9), 0o444, Features)),
            Entry::new(
                "exports",
                Leaf::new(id.with(10), 0o400, Exports(nfsd.clone()))
            ),
            Entry::new(
                "unlock_filesystem",
                Leaf::new(id.with(12), 0o200, Unlock(nfsd.clone()))
            ),
            Entry::new(
                "clients",
                Directory::new(id.with(11), move || clients(&own, id))
            ),
        ])
    })
}

fn number(text: &[u8]) -> Result<u32> {
    let text = str::from_utf8(text).ok().map(str::trim);
    let number = text.and_then(|text| text.parse().ok());
    number.ok_or(Errno::EINVAL)
}

fn line(value: impl fmt::Display) -> Result<Vec<u8>> {
    Ok(format!("{value}\n").into_bytes())
}

/// How many workers there are. A number starts the server, and 0 ends it.
struct Threads(Arc<Nfsd>, NetNs);

impl Content for Threads {
    fn text(&self) -> Result<Vec<u8>> {
        line(self.0.server().map_or(0, |server| server.workers()))
    }

    fn take(&self, text: &[u8]) -> Result<()> {
        let count = usize::try_from(i32::try_from(number(text)?).map_err(|_| Errno::EINVAL)?);
        self.0.run(&self.1, count.map_err(|_| Errno::EINVAL)?)
    }
}

/// The sockets. The number of a descriptor adds its socket, and the name of a
/// protocol with a port adds new ones.
struct Ports(Arc<Nfsd>, NetNs);

impl Content for Ports {
    fn text(&self) -> Result<Vec<u8>> {
        let settings = self.0.settings.lock();
        let mut lines = Lines::default();
        for listener in &settings.listeners {
            let port = listener.socket.local_address().port();
            let _ = writeln!(lines, "tcp {port}");
        }
        lines.into_bytes()
    }

    fn take(&self, text: &[u8]) -> Result<()> {
        if text.first().is_some_and(u8::is_ascii_digit) {
            let descriptor = i32::try_from(number(text)?).map_err(|_| Errno::EBADF)?;
            let file = process::file(descriptor)?;
            return self.0.listen_on(|limits| {
                let listener = taken(file)?;
                prepare(&listener.socket, limits);
                Ok(alloc::vec![Arc::new(listener)])
            });
        }
        let mut words = text.split(|&byte| byte == b' ');
        let (protocol, port) = (words.next(), words.next().ok_or(Errno::EINVAL)?);
        if protocol != Some(b"tcp") {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let port = u16::try_from(number(port)?).map_err(|_| Errno::EINVAL)?;
        self.0.listen_on(|limits| listen(&self.1, port, limits))
    }
}

/// The socket that a program opened and bound.
fn taken(file: Arc<OpenFile>) -> Result<Listener> {
    let socket = file.ops_as::<TcpSocket>().ok_or(Errno::EPROTONOSUPPORT)?;
    if !socket.listening() {
        socket.listen(BACKLOG)?;
    }
    Ok(Listener {
        socket,
        file: Some(file),
    })
}

/// The versions of NFS, each behind a sign that says whether it is on.
struct Versions(Arc<Nfsd>);

impl Content for Versions {
    fn text(&self) -> Result<Vec<u8>> {
        let settings = self.0.settings.lock();
        let sign = |is_on| if is_on { '+' } else { '-' };
        let mut text = format!("{}4 -4.0", sign(settings.has_version));
        for minor in MINORS {
            let is_on = settings.has_version && settings.minors & bit(minor) != 0;
            let _ = write!(text, " {}4.{minor}", sign(is_on));
        }
        line(text)
    }

    fn take(&self, text: &[u8]) -> Result<()> {
        let text = str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
        let settings = &mut *self.0.settings.lock();
        settings.check_change()?;
        text.split_whitespace()
            .try_for_each(|word| set_version(settings, word))
    }
}

fn set_version(settings: &mut Settings, word: &str) -> Result<()> {
    let (is_on, version) = match word.strip_prefix('-') {
        Some(version) => (false, version),
        None => (true, word.strip_prefix('+').unwrap_or(word)),
    };
    let (major, minor) = match version.split_once('.') {
        Some((major, minor)) => (major, Some(minor.parse().map_err(|_| Errno::EINVAL)?)),
        None => (version, None),
    };
    match (major, minor) {
        // Nobody misses versions that there are not.
        ("2" | "3", None) | ("4", Some(0)) => {}
        ("4", None) => {
            settings.has_version = is_on;
            if is_on && settings.minors == 0 {
                settings.minors = Settings::new().minors;
            }
        }
        ("4", Some(minor)) if bit(minor) != 0 => {
            settings.minors = match is_on {
                true => settings.minors | bit(minor),
                false => settings.minors & !bit(minor),
            };
            settings.has_version = match is_on {
                true => true,
                false => settings.has_version && settings.minors != 0,
            };
        }
        _ => return Err(Errno::EINVAL),
    }
    Ok(())
}

/// One of the times that the next server has.
struct Seconds {
    nfsd: Arc<Nfsd>,
    of: fn(&mut Settings) -> &mut u32,
}

impl Content for Seconds {
    fn text(&self) -> Result<Vec<u8>> {
        line(*(self.of)(&mut self.nfsd.settings.lock()))
    }

    fn take(&self, text: &[u8]) -> Result<()> {
        let seconds = number(text)?;
        let settings = &mut *self.nfsd.settings.lock();
        settings.check_change()?;
        if !LEASES.contains(&seconds) {
            return Err(Errno::EINVAL);
        }
        *(self.of)(settings) = seconds;
        Ok(())
    }
}

/// Whether the time is over in which clients say what they had before the
/// server started. It is once somebody writes so.
struct EndGrace(Arc<Nfsd>);

impl Content for EndGrace {
    fn text(&self) -> Result<Vec<u8>> {
        let has_ended = |server: Arc<Server>| {
            let checked = server.with_state(|state| state.check_grace());
            checked.is_ok()
        };
        let has_ended = self.0.server().is_some_and(has_ended);
        line(if has_ended { 'Y' } else { 'N' })
    }

    fn take(&self, text: &[u8]) -> Result<()> {
        match (text, self.0.server()) {
            (b"Y" | b"y" | b"1", Some(server)) => {
                server.with_state(State::end_grace);
                server.update_list();
                Ok(())
            }
            (b"Y" | b"y" | b"1", None) => Err(Errno::EBUSY),
            _ => Err(Errno::EINVAL),
        }
    }
}

/// Takes away what clients have open of the filesystem that the path written
/// leads to, so that this can be unmounted.
struct Unlock(Arc<Nfsd>);

impl Content for Unlock {
    fn take(&self, text: &[u8]) -> Result<()> {
        let line = [text, b"\n"].concat();
        let name = Words::new(&line).ok_or(Errno::EINVAL)?.needed();
        let name = name.map_err(|_| Errno::EINVAL)?;
        let path = with_caller(|caller| vfs().lookup(caller, AT_FDCWD, &name, AtFlags::empty()))?;
        let server = self.0.server().ok_or(Errno::EINVAL)?;
        server.revoke(path.dev());
        Ok(())
    }
}

/// The most that a client reads at a time.
struct Block(Arc<Nfsd>);

impl Content for Block {
    fn text(&self) -> Result<Vec<u8>> {
        line(self.0.settings.lock().limits().data)
    }
}

/// Which flags an export may have, and which of them for each kind of
/// credential.
struct Features;

impl Content for Features {
    fn text(&self) -> Result<Vec<u8>> {
        line(format_args!("{:#x} {:#x}", flag::FEATURES, flag::BY_FLAVOR))
    }
}

/// What `rpc.mountd` said is exported, as far as somebody asked.
struct Exports(Arc<Nfsd>);

impl Content for Exports {
    fn text(&self) -> Result<Vec<u8>> {
        let mut lines = Lines::default();
        lines.push("# Version 1.1\n# Path Client(Flags) # IPs\n");
        self.0.caches.for_each_export(|path, domain, export| {
            let names = [
                (flag::READ_ONLY, "ro", "rw"),
                (flag::ANY_PORT, "insecure", "secure"),
                (flag::SQUASHES_ROOT, "root_squash", "no_root_squash"),
                (flag::SQUASHES_ALL, "all_squash", "no_all_squash"),
                (flag::NO_SUBTREE_CHECK, "no_subtree_check", "subtree_check"),
                (flag::CROSSES_MOUNTS, "crossmnt", "nocrossmnt"),
                (flag::ROOT, "v4root", ""),
            ];
            let (path, domain) = (path.escape_ascii(), domain.escape_ascii());
            let _ = write!(lines, "{path}\t{domain}(");
            for (at, (flag, on, off)) in names.into_iter().enumerate() {
                let name = if export.has(flag) { on } else { off };
                let comma = if at == 0 || name.is_empty() { "" } else { "," };
                let _ = write!(lines, "{comma}{name}");
            }
            lines.push(")\n");
        });
        lines.into_bytes()
    }
}

/// A directory for each client, with its number for a name.
fn clients(nfsd: &Nfsd, id: Id) -> Result<Vec<Entry>> {
    let Some(server) = nfsd.server() else {
        return Ok(Vec::new());
    };
    let keys = server.with_state(|state| -> Result<_> {
        let count = state.clients(now()).count();
        asked::list(count, state.clients(now()).map(|about| about.key))
    })?;
    let directory = |key: ClientKey| {
        let server = server.clone();
        // Eight for each, above those of the other files.
        let id = id.with((key.id() & 0xffff_ffff) * 8 + 16);
        let files = move || Ok(client_files(&server, key, id));
        Entry::new(format!("{}", key.id()), Directory::new(id, files))
    };
    asked::list(keys.len(), keys.into_iter().map(directory))
}

fn client_files(server: &Arc<Server>, key: ClientKey, id: Id) -> Vec<Entry> {
    let of = |what| OfClient {
        server: server.clone(),
        key,
        what,
    };
    alloc::vec![
        Entry::new(
            "info",
            Leaf::new(id.with(id.ino + 1), 0o400, of(What::Info))
        ),
        Entry::new(
            "states",
            Leaf::new(id.with(id.ino + 2), 0o400, of(What::States))
        ),
        Entry::new(
            "ctl",
            Leaf::new(id.with(id.ino + 3), 0o200, of(What::Control))
        ),
    ]
}

enum What {
    Info,
    States,
    Control,
}

struct OfClient {
    server: Arc<Server>,
    key: ClientKey,
    what: What,
}

/// Bytes as Linux has them between quotation marks: what cannot be printed is
/// a number.
struct Quoted<'a>(&'a [u8]);

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        for &byte in self.0 {
            match byte {
                b' '..=b'~' if !matches!(byte, b'"' | b'\\') => f.write_char(byte.into())?,
                _ => write!(f, "\\x{byte:02x}")?,
            }
        }
        f.write_char('"')
    }
}

/// The last two names of a path, which is how Linux says what is open.
fn end_of(path: &[u8]) -> &[u8] {
    let slashes = path.iter().enumerate().rev();
    let mut places = slashes.filter(|&(_, &byte)| byte == b'/').map(|(at, _)| at);
    let start = places.nth(1).map_or(0, |at| at + 1);
    path.get(start..).unwrap_or_default()
}

/// An open of a client, or the locks of one of its owners, as copied from the
/// state.
struct Opened {
    state: [u8; 16],
    /// What an open does and denies. Locks have none.
    modes: Option<(u32, u32)>,
    owner: Vec<u8>,
    file: Arc<OpenFile>,
}

impl Opened {
    fn new(id: &StateId, owner: &[u8], file: &Arc<OpenFile>) -> Opened {
        let mut state = [0; 16];
        state[..4].copy_from_slice(&id.sequence.to_be_bytes());
        state[4..].copy_from_slice(&id.other);
        Opened {
            state,
            modes: None,
            owner: owner.to_vec(),
            file: file.clone(),
        }
    }

    fn of_open(about: AboutOpen<'_, Arc<OpenFile>>) -> Opened {
        Opened {
            modes: Some((about.access, about.deny)),
            ..Opened::new(&about.state, about.owner, about.file)
        }
    }

    fn of_locks(about: AboutLocker<'_, Arc<OpenFile>>) -> Opened {
        Opened::new(&about.state, about.owner, about.file)
    }

    fn show(&self, lines: &mut Lines) {
        let mut hex = String::new();
        for byte in self.state {
            let _ = write!(hex, "{byte:02x}");
        }
        let modes = |of: u32| {
            let sign = |bit, name| if of & bit != 0 { name } else { '-' };
            let [reads, writes] = [sign(share::READ, 'r'), sign(share::WRITE, 'w')];
            format!("{reads}{writes}")
        };
        let what = match self.modes {
            Some((access, deny)) => {
                format!("open, access: {}, deny: {}", modes(access), modes(deny))
            }
            None => "lock".into(),
        };
        let _ = write!(lines, "- 0x{hex}: {{ type: {what}, ");
        if let Some(path) = self.file.path() {
            let (dev, ino) = (path.dev(), path.inode().metadata().ino);
            let name = path.name_from(&path.filesystem_root());
            let _ = write!(
                lines,
                "superblock: \"{:02x}:{:02x}:{ino}\", filename: {}, ",
                dev.major,
                dev.minor,
                Quoted(end_of(&name))
            );
        }
        let _ = writeln!(lines, "owner: {} }}", Quoted(&self.owner));
    }
}

impl OfClient {
    fn info(&self) -> Result<Vec<u8>> {
        let find = |state: &mut State<Arc<OpenFile>>| {
            let mut all = state.clients(now());
            let about = all.find(|about| about.key == self.key)?;
            let status = match (about.is_confirmed, about.has_lapsed) {
                (false, _) => "unconfirmed",
                (true, true) => "courtesy",
                (true, false) => "confirmed",
            };
            Some(format!(
                "clientid: {:#x}\naddress: \"{}\"\nstatus: {status}\n\
                 seconds from last renew: {}\nname: {}\n",
                about.key.id(),
                about.address,
                about.silent / 1_000_000_000,
                Quoted(about.name)
            ))
        };
        let text = self.server.with_state(find).ok_or(Errno::ENXIO)?;
        Ok(text.into_bytes())
    }

    fn states(&self) -> Result<Vec<u8>> {
        // The names of the files are looked for when nobody waits for the
        // state.
        let all = self.server.with_state(|state| -> Result<_> {
            let opens = state.opens(self.key).map(Opened::of_open);
            let locks = state.lockers(self.key).map(Opened::of_locks);
            let count = state.opens(self.key).count() + state.lockers(self.key).count();
            asked::list(count, opens.chain(locks))
        })?;
        let mut lines = Lines::default();
        all.iter().for_each(|open| open.show(&mut lines));
        lines.into_bytes()
    }
}

impl Content for OfClient {
    fn why_not_left(&self) -> Option<&'static str> {
        Some("about a client of the NFS server")
    }

    fn text(&self) -> Result<Vec<u8>> {
        match self.what {
            What::Info => self.info(),
            What::States => self.states(),
            What::Control => Err(Errno::EINVAL),
        }
    }

    /// `expire` has the server forget the client.
    fn take(&self, text: &[u8]) -> Result<()> {
        match (&self.what, text) {
            (What::Control, b"expire") => {
                self.server.with_state(|state| state.drop_client(self.key));
                let_go(&*self.server);
                Ok(())
            }
            _ => Err(Errno::EINVAL),
        }
    }
}
