//! The files of sysfs: most are rows of a table, with a function that writes
//! down what the file says and one that takes what is written to it.

use alloc::{string::String, vec::Vec};

use ::cgroup::number;
use abi::Errno;
use vfs::Result;

/// How much `stat` says there is in a file, however little it holds.
pub const PAGE: u64 = 4096;

/// The files that one directory has about something.
pub trait Files {
    /// Where the directory is from that of what the files are about, which
    /// the empty path stands for.
    fn directory(&self) -> &str;

    /// Calls `emit` with the name of each file, its permissions and size.
    fn list(&self, emit: &mut dyn FnMut(&str, u32, u64));

    /// The permissions and size of file `name`: `None` if it is not among
    /// these.
    fn stat(&self, name: &str) -> Option<(u32, u64)> {
        let mut found = None;
        self.list(&mut |of, perm, size| {
            if of == name {
                found = Some((perm, size));
            }
        });
        found
    }

    /// What file `name` has in it: `None` if it is not among these.
    fn read(&self, name: &str) -> Option<Result<Vec<u8>>>;

    fn write(&self, name: &str, text: &[u8]) -> Option<Result<()>>;
}

/// What a file says of a `T`.
pub enum Read<T: 'static> {
    /// The same of each.
    Fixed(&'static str),
    Text(fn(&T) -> Result<String>),
    /// A line with a name in it, which need not be UTF-8.
    Name(fn(&T) -> Result<Vec<u8>>),
    /// Text for root alone.
    Private(fn(&T) -> Result<String>),
    /// Bytes that are no text, and how many there are.
    Bytes(fn(&T) -> Result<Vec<u8>>, fn(&T) -> u64),
    /// The same for root alone.
    PrivateBytes(fn(&T) -> Result<Vec<u8>>, fn(&T) -> u64),
    /// Nothing: it only takes writes.
    Never,
}

/// What happens to a `T` when `text` is written to a file of it.
pub type Write<T> = fn(&T, &[u8]) -> Result<()>;

/// A file about a `T`.
pub struct File<T: 'static> {
    pub name: &'static str,
    pub read: Read<T>,
    pub write: Option<Write<T>>,
}

impl<T> File<T> {
    pub const fn fixed(name: &'static str, text: &'static str) -> File<T> {
        File {
            name,
            read: Read::Fixed(text),
            write: None,
        }
    }

    pub const fn text(name: &'static str, read: fn(&T) -> Result<String>) -> File<T> {
        File {
            name,
            read: Read::Text(read),
            write: None,
        }
    }

    pub const fn name(name: &'static str, read: fn(&T) -> Result<Vec<u8>>) -> File<T> {
        File {
            name,
            read: Read::Name(read),
            write: None,
        }
    }

    pub const fn setting(
        name: &'static str,
        read: fn(&T) -> Result<String>,
        write: Write<T>,
    ) -> File<T> {
        File {
            name,
            read: Read::Text(read),
            write: Some(write),
        }
    }

    fn perm(&self) -> u32 {
        match (&self.read, self.write) {
            (Read::Never, _) => 0o200,
            (Read::Private(_) | Read::PrivateBytes(..), Some(_)) => 0o600,
            (Read::Private(_) | Read::PrivateBytes(..), None) => 0o400,
            (_, Some(_)) => 0o644,
            (_, None) => 0o444,
        }
    }
}

/// The `files` about `of` in its directory `directory`.
pub struct Table<'a, T: 'static> {
    pub directory: &'static str,
    pub files: &'static [File<T>],
    pub of: &'a T,
}

impl<T> Table<'_, T> {
    fn find(&self, name: &str) -> Option<&'static File<T>> {
        self.files.iter().find(|file| file.name == name)
    }

    fn size(&self, file: &File<T>) -> u64 {
        match file.read {
            Read::Bytes(_, size) | Read::PrivateBytes(_, size) => size(self.of),
            _ => PAGE,
        }
    }
}

impl<T> Files for Table<'_, T> {
    fn directory(&self) -> &str {
        self.directory
    }

    fn list(&self, emit: &mut dyn FnMut(&str, u32, u64)) {
        for file in self.files {
            emit(file.name, file.perm(), self.size(file));
        }
    }

    fn stat(&self, name: &str) -> Option<(u32, u64)> {
        let file = self.find(name)?;
        Some((file.perm(), self.size(file)))
    }

    fn read(&self, name: &str) -> Option<Result<Vec<u8>>> {
        Some(match self.find(name)?.read {
            Read::Fixed(text) => Ok(text.into()),
            Read::Text(read) | Read::Private(read) => read(self.of).map(String::into_bytes),
            Read::Name(read) => read(self.of),
            Read::Bytes(read, _) | Read::PrivateBytes(read, _) => read(self.of),
            Read::Never => Err(Errno::EIO),
        })
    }

    fn write(&self, name: &str, text: &[u8]) -> Option<Result<()>> {
        let write = self.find(name)?.write;
        Some(write.map_or(Err(Errno::EIO), |write| write(self.of, text)))
    }
}

/// The number written to a file that takes one of 32 bits.
pub fn count(text: &[u8]) -> Result<u32> {
    let value = number::integer(number::trimmed(text)?)?;
    u32::try_from(value).map_err(|_| Errno::ERANGE)
}

/// Whether `text` is the `word`, with or without a newline after it.
pub fn says(text: &[u8], word: &str) -> bool {
    text.strip_suffix(b"\n").unwrap_or(text) == word.as_bytes()
}
