//! `agenix-decrypt`, which decrypts every secret of a boot in one process
//! with the age library, for the identities it reads natively: X25519 and
//! post-quantum ones. PID 1 starts it once and does the rest itself.
//!
//! ```text
//! agenix-decrypt WORKERS [--create KEY PUBLIC]... IDENTITY... -- [FILE OUTPUT]...
//! ```
//!
//! First it reads each KEY, making a post-quantum identity there when it is
//! missing or empty, and writes its recipient to PUBLIC unless that holds
//! it already. See `create`. Those identities decrypt along with the
//! others. Then it creates each OUTPUT with mode 0400, as no file yet, and
//! writes the plaintext of FILE to it on up to WORKERS threads. It prints
//! `complete` when every IDENTITY file held only such identities, or
//! `partial`, then a line for each KEY and one for each FILE, in order: `ok`
//! or `error` and the reason. An OUTPUT that failed is removed. Nothing it
//! prints holds key material or plaintext.

use super::create;
use age::armor::ArmoredReader;
use age::{Decryptor, Identity, IdentityFile};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use zeroize::Zeroizing;

/// The plaintext goes to its file in pieces of this size.
const CHUNK: usize = 64 * 1024;

pub fn main(args: impl IntoIterator<Item = OsString>) -> io::Result<()> {
    let usage = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: agenix-decrypt WORKERS [--create KEY PUBLIC]... IDENTITY... -- FILE OUTPUT...",
        )
    };
    let mut args = args.into_iter();
    let workers: usize = args
        .next()
        .and_then(|workers| workers.to_str()?.parse().ok())
        .ok_or_else(usage)?;
    let mut keys = Vec::new();
    let mut identities = Vec::new();
    loop {
        match args.next() {
            Some(arg) if arg == "--" => break,
            Some(arg) if arg == "--create" => match (args.next(), args.next()) {
                (Some(key), Some(public)) => keys.push((PathBuf::from(key), PathBuf::from(public))),
                _ => return Err(usage()),
            },
            Some(arg) => identities.push(PathBuf::from(arg)),
            None => return Err(usage()),
        }
    }
    let paths: Vec<PathBuf> = args.map(PathBuf::from).collect();
    if !paths.len().is_multiple_of(2) {
        return Err(usage());
    }
    let mut created = Vec::new();
    let mut own = Vec::new();
    for (key, public) in &keys {
        let (identities, result) = create::identity(key, public);
        own.extend(identities.into_iter().flatten());
        created.push(result);
    }
    let (mut identities, complete) = Identities::read(&identities);
    identities.0.extend(own);
    let results = parallel(workers, paths.chunks(2), |pair| {
        let output = &pair[1];
        let decrypted = identities.decrypt_to(&pair[0], output);
        if decrypted.is_err() {
            let _ = fs::remove_file(output);
        }
        decrypted
    });
    let mut report = String::from(if complete { "complete\n" } else { "partial\n" });
    for result in created.into_iter().chain(results) {
        match result {
            Ok(()) => report.push_str("ok\n"),
            Err(error) => {
                let error = error.to_string();
                report.push_str("error ");
                report.push_str(&error.trim().replace('\n', "; "));
                report.push('\n');
            }
        }
    }
    io::stdout().lock().write_all(report.as_bytes())
}

/// `work` on each item, by `workers` threads counting this one, with the
/// results in the order of the items.
fn parallel<T: Sync, R: Send>(
    workers: usize,
    items: impl Iterator<Item = T>,
    work: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let items: Vec<T> = items.collect();
    let next = AtomicUsize::new(0);
    let worker = || {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                return done;
            };
            done.push((index, work(item)));
        }
    };
    let mut results = thread::scope(|scope| {
        // A thread that cannot start leaves its share to the others.
        let helpers: Vec<_> = (1..workers.min(items.len()))
            .filter_map(|_| thread::Builder::new().spawn_scoped(scope, worker).ok())
            .collect();
        let mut results = worker();
        for helper in helpers {
            match helper.join() {
                Ok(done) => results.extend(done),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        results
    });
    results.sort_unstable_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

struct Identities(Vec<Box<dyn Identity + Send + Sync>>);

impl Identities {
    /// The identities of the files that hold nothing else, in order, and
    /// whether that was every file. A file with an SSH key, a plugin
    /// identity, an identity encrypted with a passphrase or nothing but
    /// comments is left to the `age` command.
    fn read(paths: &[PathBuf]) -> (Self, bool) {
        let mut identities = Vec::new();
        let mut complete = true;
        for path in paths {
            match read(path) {
                Some(found) => identities.extend(found),
                None => complete = false,
            }
        }
        (Self(identities), complete)
    }

    /// Decrypt `input`, armored or not, into a new file at `output`, trying
    /// every identity as `age -i a -i b` does.
    fn decrypt_to(&self, input: &Path, output: &Path) -> io::Result<()> {
        let input = BufReader::new(File::open(input)?);
        let identities = self.0.iter().map(|i| i.as_ref() as &dyn Identity);
        let mut plaintext = Decryptor::new_buffered(ArmoredReader::new(input))
            .and_then(|decryptor| decryptor.decrypt(identities))
            .map_err(|error| io::Error::other(error.to_string()))?;
        // agenix decrypts under umask u=r,g=,o=.
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(output)?;
        let mut buffer = Zeroizing::new(vec![0; CHUNK]);
        loop {
            match plaintext.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(length) => output.write_all(&buffer[..length])?,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
}

fn read(path: &Path) -> Option<Vec<Box<dyn Identity + Send + Sync>>> {
    let mut file = File::open(path).ok()?;
    let size = usize::try_from(file.metadata().ok()?.len()).ok()?;
    // Sized up front, so that no reallocation leaves a copy behind.
    let mut contents = Zeroizing::new(vec![0; size]);
    file.read_exact(&mut contents).ok()?;
    let identities = IdentityFile::from_buffer(&contents[..])
        .ok()?
        .into_identities()
        .ok()?;
    (!identities.is_empty()).then_some(identities)
}
