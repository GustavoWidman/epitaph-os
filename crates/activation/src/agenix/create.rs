//! A machine's own age identity, made the first time it is needed. The
//! build cannot make it: whatever it makes is readable by anyone in the
//! store. This does on the machine what the usual activation snippet does:
//!
//! ```sh
//! [ -s "$key" ] || age-keygen -pq > "$key"         # through a 0400 temporary file
//! [ "$(cat "$key.pub")" = "$(age-keygen -y "$key")" ] ||
//!     age-keygen -y "$key" > "$key.pub"            # through a 0444 temporary file
//! ```

use age::secrecy::ExposeSecret;
use age::{Identity, IdentityFile};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub type Identities = Vec<Box<dyn Identity + Send + Sync>>;

/// The identities of the file at `key`, made first when it is missing or
/// empty, with `public` holding their recipients, as `age-keygen -y` prints
/// them. A key that is there already is read once and kept as it is.
///
/// The identities come back even when `public` cannot be written, since
/// the key itself is fine. No message holds key material.
pub fn identity(key: &Path, public: &Path) -> (Option<Identities>, io::Result<()>) {
    let contents = match read(key) {
        Ok(Some(contents)) => contents,
        Ok(None) => match create(key) {
            Ok(contents) => contents,
            Err(error) => return (None, Err(context("cannot create", key, error))),
        },
        Err(error) => return (None, Err(context("cannot read", key, error))),
    };
    let file = match IdentityFile::from_buffer(&contents[..]) {
        Ok(file) => file,
        Err(error) => return (None, Err(context("cannot read", key, error))),
    };
    let mut recipients = Vec::new();
    let published = file
        .write_recipients_file(&mut recipients)
        .map_err(|error| io::Error::other(format!("{}: {error}", key.display())))
        .and_then(|()| publish(public, &recipients));
    match file.into_identities() {
        Ok(identities) => (Some(identities), published),
        Err(error) => (
            None,
            Err(io::Error::other(format!("{}: {error}", key.display()))),
        ),
    }
}

fn context(action: &str, path: &Path, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("{action} {}: {error}", path.display()),
    )
}

/// The contents of `key`, or nothing when it is missing or empty.
fn read(key: &Path) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut file = match File::open(key) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => file?,
    };
    let size = usize::try_from(file.metadata()?.len()).map_err(io::Error::other)?;
    // Sized up front, so that no reallocation leaves a copy behind.
    let mut contents = Zeroizing::new(vec![0; size]);
    file.read_exact(&mut contents)?;
    Ok((size > 0).then_some(contents))
}

/// Make a post-quantum identity in the format of `age-keygen -pq` and
/// move it to `key` in one step, so that no other reader ever sees a
/// partial key.
fn create(key: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let directory = key.parent().unwrap_or(Path::new("/"));
    DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(directory)?;
    let identity = age::pq::Identity::generate();
    let secret = identity.to_string();
    let header = format!(
        "# created: {}\n# public key: {}\n",
        rfc3339(SystemTime::now()),
        identity.to_public()
    );
    let secret = secret.expose_secret();
    let mut contents = Zeroizing::new(Vec::with_capacity(header.len() + secret.len() + 1));
    contents.extend_from_slice(header.as_bytes());
    contents.extend_from_slice(secret.as_bytes());
    contents.push(b'\n');
    let mut name = key.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{}", std::process::id()));
    let mut temporary = PathBuf::from(".");
    temporary.as_mut_os_string().push(name);
    let temporary = directory.join(temporary);
    replace(&temporary, key, 0o400, &contents, true)?;
    Ok(contents)
}

/// Write `recipients` to `public` unless it already holds exactly them.
fn publish(public: &Path, recipients: &[u8]) -> io::Result<()> {
    // As in the shell, a file that cannot be read is one to write.
    if fs::read(public).is_ok_and(|old| old == recipients) {
        return Ok(());
    }
    let mut temporary = public.as_os_str().to_owned();
    temporary.push(".tmp");
    replace(Path::new(&temporary), public, 0o444, recipients, false)
        .map_err(|error| context("cannot write", public, error))
}

/// Write `data` to the new file `temporary` with `mode` and rename it to
/// `path`. A key is synced first: it may decrypt secrets sealed to it as
/// soon as its recipient is out, so a crash must not take it back.
fn replace(temporary: &Path, path: &Path, mode: u32, data: &[u8], sync: bool) -> io::Result<()> {
    crate::clear(temporary)?;
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(temporary)?;
        // The mode exactly, whatever the umask.
        file.set_permissions(Permissions::from_mode(mode))?;
        file.write_all(data)?;
        if sync {
            file.sync_all()?;
        }
        fs::rename(temporary, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(temporary);
    } else if let Some(directory) = path.parent().filter(|_| sync) {
        // The key is in place and usable either way.
        let _ = File::open(directory).and_then(|directory| directory.sync_all());
    }
    written
}

/// `time` as RFC 3339 in UTC, as `age-keygen` writes it when that is the
/// local time zone.
fn rfc3339(time: SystemTime) -> String {
    let seconds = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rest) = (seconds / 86400, seconds % 86400);
    // Days to a civil date, after Howard Hinnant's `civil_from_days`.
    let days = days + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn leftovers_at_the_temporary_name() {
        let root = std::env::temp_dir().join(format!("agenix-left-{}", std::process::id()));
        let (path, temporary) = (root.join("key"), root.join("key.tmp"));
        for kind in ["file", "link", "directory"] {
            fs::create_dir(&root).unwrap();
            match kind {
                "file" => fs::write(&temporary, "half").unwrap(),
                "link" => std::os::unix::fs::symlink("elsewhere", &temporary).unwrap(),
                _ => {
                    fs::create_dir(&temporary).unwrap();
                    fs::write(temporary.join("local"), "mine").unwrap();
                }
            }
            replace(&temporary, &path, 0o400, b"new", false).unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"new", "{kind}");
            assert!(temporary.symlink_metadata().is_err(), "{kind}");
            let kept = root.join("key.tmp.old/local").exists();
            assert_eq!(kept, kind == "directory");
            fs::remove_dir_all(&root).unwrap();
        }
    }

    #[test]
    fn dates() {
        for (seconds, expected) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            let time = UNIX_EPOCH + Duration::from_secs(seconds);
            assert_eq!(rfc3339(time), expected);
        }
    }
}
