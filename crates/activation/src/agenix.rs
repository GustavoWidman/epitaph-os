//! The secrets of agenix's NixOS module, installed as its activation
//! snippets install them: a new numbered generation on a memory filesystem,
//! each secret decrypted as `age --decrypt` would, and the secrets directory
//! pointed at the generation. Resolve ownership at agenixChown, after users.

mod create;
pub mod decrypt;

use crate::identity::{Id, Lookup};
use crate::{clear, remove, replace, Mount};
use serde::Deserialize;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{chown, symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Agenix {
    pub mount: Mount,
    age: String,
    identities: Vec<String>,
    secrets_dir: String,
    locale: String,
    /// The group of the mount point and of each generation.
    keys: Id,
    secrets: Vec<Secret>,
    /// Identities among `identities` that `agenix-decrypt` makes when they
    /// are missing. Absent from manifests that have none.
    #[serde(default)]
    create_identities: Vec<Created>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Created {
    path: String,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Secret {
    name: String,
    file: String,
    path: String,
    symlink: bool,
    mode: u32,
    uid: Id,
    gid: Id,
}

/// Where a secret goes, and the temporary file it is decrypted to first.
struct Place<'a> {
    secret: &'a Secret,
    target: PathBuf,
    temporary: PathBuf,
}

/// A decryption under way.
struct Job<'a> {
    place: Place<'a>,
    child: io::Result<Child>,
}

/// What `agenix-decrypt` printed: whether it read every identity, how
/// each identity to create went, and how each secret went.
struct Report {
    complete: bool,
    created: Vec<Result<(), String>>,
    results: Vec<Result<(), String>>,
}

/// `path` of the installed system, under `root`.
fn at(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

fn parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(parent) => fs::create_dir_all(parent),
        None => Ok(()),
    }
}

impl Place<'_> {
    /// Give the decrypted secret its mode and owner and move it into place.
    fn install(&self) -> io::Result<()> {
        let secret = self.secret;
        fs::set_permissions(&self.temporary, Permissions::from_mode(secret.mode))?;
        fs::rename(&self.temporary, &self.target)
    }
}

impl Report {
    fn parse(output: &[u8], created: usize, secrets: usize) -> Option<Report> {
        let mut lines = std::str::from_utf8(output).ok()?.lines();
        let complete = match lines.next()? {
            "complete" => true,
            "partial" => false,
            _ => return None,
        };
        let mut created_results = lines
            .map(|line| match line {
                "ok" => Some(Ok(())),
                _ => Some(Err(line.strip_prefix("error ")?.to_owned())),
            })
            .collect::<Option<Vec<_>>>()?;
        if created_results.len() != created + secrets {
            return None;
        }
        let results = created_results.split_off(created);
        Some(Report {
            complete,
            created: created_results,
            results,
        })
    }
}

impl Agenix {
    /// The number of secrets to install.
    pub fn secrets(&self) -> usize {
        self.secrets.len()
    }

    /// Decrypt each secret and wait for all of them. As with agenix, a
    /// secret that fails stays absent while the others go on, and
    /// `problems` says why. `mount` puts the filesystem of `self.mount` in
    /// place unless it already is.
    ///
    /// `helper`, `agenix-decrypt`, first makes the identities to create
    /// that are missing, then decrypts every secret on `workers` threads
    /// with the identities that the age library reads. A secret it cannot
    /// open while other identities might, or every secret when the helper
    /// is missing, gets an `age` process with all the identities, with at
    /// most `workers` at once.
    pub fn install(
        &self,
        root: &Path,
        workers: usize,
        helper: &Path,
        mount: impl FnOnce(&Mount) -> io::Result<()>,
        problems: &mut Vec<String>,
    ) {
        let generation = match self.generation(root, mount, problems) {
            Ok(generation) => generation,
            Err(error) => {
                problems.push(format!("agenix: cannot make a new generation: {error}"));
                return;
            }
        };
        self.install_generation(root, generation, workers, helper, problems);
        self.chown(root, generation, problems);
    }

    pub fn install_generation(
        &self,
        root: &Path,
        generation: u64,
        workers: usize,
        helper: &Path,
        problems: &mut Vec<String>,
    ) {
        let found = self.identities(root, problems);
        let mut places = Vec::new();
        for secret in &self.secrets {
            match self.place(root, generation, secret) {
                Ok(place) => places.push(place),
                Err(error) => self.failed(root, secret, error, problems),
            }
        }
        let (left, created) = self.decrypt(root, helper, workers, &found, places, problems);
        let identities = self.readable(root, &found, created, problems);
        self.run_age(root, generation, workers, &identities, left, problems);
        let point = Path::new(&self.mount.mount_point);
        let current = point.join(generation.to_string());
        if let Err(error) = replace(&at(root, &self.secrets_dir), |tmp| symlink(&current, tmp)) {
            problems.push(format!("agenix: cannot link {}: {error}", self.secrets_dir));
        }
        if generation > 1 {
            let old = at(root, &self.mount.mount_point).join((generation - 1).to_string());
            match fs::remove_dir_all(old) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    problems.push(format!("agenix: cannot remove the old generation: {error}"));
                }
                _ => {}
            }
        }
    }

    /// One past the generation the secrets directory names, or 1.
    pub fn generation(
        &self,
        root: &Path,
        mount: impl FnOnce(&Mount) -> io::Result<()>,
        problems: &mut Vec<String>,
    ) -> io::Result<u64> {
        let previous = fs::read_link(at(root, &self.secrets_dir))
            .ok()
            .and_then(|link| link.file_name()?.to_str()?.parse::<u64>().ok())
            .unwrap_or(0);
        let generation = previous + 1;
        let point = at(root, &self.mount.mount_point);
        fs::create_dir_all(&point)?;
        if let Err(error) = mount(&self.mount) {
            let place = &self.mount.mount_point;
            problems.push(format!("agenix: cannot mount {place}: {error}"));
        }
        // Set the mode on what is mounted too, as not every ramfs takes
        // the mode option.
        fs::set_permissions(&point, Permissions::from_mode(0o751))?;
        let current = point.join(generation.to_string());
        fs::create_dir_all(&current)?;
        fs::set_permissions(&current, Permissions::from_mode(0o751))?;
        Ok(generation)
    }

    /// agenixChown runs after users. Snippets between decryption and
    /// account creation still see the files as root's.
    pub fn chown(&self, root: &Path, generation: u64, problems: &mut Vec<String>) {
        let point = at(root, &self.mount.mount_point);
        let current = point.join(generation.to_string());
        let ids = Lookup::new(root);
        for directory in [&point, &current] {
            if let Err(e) = ids
                .gid(&self.keys)
                .and_then(|gid| chown(directory, None, Some(gid)))
            {
                problems.push(format!("agenix: cannot chown {}: {e}", directory.display()));
            }
        }
        for secret in &self.secrets {
            let path = if secret.symlink {
                current.join(&secret.name)
            } else {
                at(root, &secret.path)
            };
            let assign = || {
                chown(
                    &path,
                    Some(ids.uid(&secret.uid)?),
                    Some(ids.gid(&secret.gid)?),
                )
            };
            if let Err(e) = assign() {
                if e.kind() != io::ErrorKind::NotFound {
                    problems.push(format!("agenix: cannot chown {}: {e}", path.display()));
                }
            }
        }
    }

    /// The identity files that can be read and are not empty, but for
    /// those to create, which only the helper opens.
    fn identities(&self, root: &Path, problems: &mut Vec<String>) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for identity in &self.identities {
            if self.created(identity).is_some() {
                continue;
            }
            let path = at(root, identity);
            let size = fs::metadata(&path).map(|m| (m.is_file(), m.len()));
            if !size.as_ref().is_ok_and(|(file, _)| *file) {
                problems.push(format!("agenix: identity {identity} is not present"));
            }
            if size.is_ok_and(|(_, len)| len > 0) && File::open(&path).is_ok() {
                found.push(path);
            }
        }
        found
    }

    /// The position of `identity` among the identities to create.
    fn created(&self, identity: &str) -> Option<usize> {
        self.create_identities
            .iter()
            .position(|c| c.path == identity)
    }

    /// The identities for age, in their order: those `found`, and those to
    /// create that are in place. `created` says which those are, as the
    /// helper reported, or is `None` when it reported nothing.
    fn readable(
        &self,
        root: &Path,
        found: &[PathBuf],
        created: Option<Vec<bool>>,
        problems: &mut Vec<String>,
    ) -> Vec<PathBuf> {
        let created = created.unwrap_or_else(|| {
            let readable = |path| {
                fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() > 0)
                    && File::open(&path).is_ok()
            };
            let paths = self.create_identities.iter();
            paths.map(|c| readable(at(root, &c.path))).collect()
        });
        let identities: Vec<PathBuf> = self
            .identities
            .iter()
            .map(|identity| (identity, at(root, identity)))
            .filter(|(identity, path)| match self.created(identity) {
                Some(index) => created[index],
                None => found.contains(path),
            })
            .map(|(_, path)| path)
            .collect();
        if identities.is_empty() {
            problems.push("agenix: no readable identities found".into());
        }
        identities
    }

    fn default_path(&self, secret: &Secret) -> bool {
        secret.path == format!("{}/{}", self.secrets_dir, secret.name)
    }

    /// Where `secret` goes, with the directories it needs and no stale
    /// temporary file.
    fn place<'a>(&self, root: &Path, generation: u64, secret: &'a Secret) -> io::Result<Place<'a>> {
        let target = if secret.symlink {
            let point = at(root, &self.mount.mount_point);
            point.join(generation.to_string()).join(&secret.name)
        } else {
            at(root, &secret.path)
        };
        let mut temporary = target.clone().into_os_string();
        temporary.push(".tmp");
        let temporary = PathBuf::from(temporary);
        parent(&target)?;
        if !self.default_path(secret) {
            parent(&at(root, &secret.path))?;
        }
        if !Path::new(&secret.file).is_file() {
            let file = &secret.file;
            return Err(io::Error::other(format!("{file} does not exist")));
        }
        clear(&temporary)?;
        Ok(Place {
            secret,
            target,
            temporary,
        })
    }

    /// Run `helper` once for all of `places` and the identities to create.
    /// Returns the secrets left to `age`: those that the helper could not
    /// open while it did not read every identity, or all of them when it
    /// did not run. Also returns which identities to create are in place,
    /// unless the helper did not say.
    fn decrypt<'a>(
        &self,
        root: &Path,
        helper: &Path,
        workers: usize,
        identities: &[PathBuf],
        places: Vec<Place<'a>>,
        problems: &mut Vec<String>,
    ) -> (Vec<&'a Secret>, Option<Vec<bool>>) {
        let create = &self.create_identities;
        if places.is_empty() && create.is_empty() {
            return (Vec::new(), Some(Vec::new()));
        }
        let mut command = Command::new(helper);
        command.arg(workers.max(1).to_string());
        for identity in create {
            command.arg("--create").arg(at(root, &identity.path));
            command.arg(at(root, &identity.public_key));
        }
        command.args(identities).arg("--");
        for place in &places {
            command.arg(&place.secret.file).arg(&place.temporary);
        }
        let output = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        let helper = helper.display();
        let report = match output {
            Ok(output) if output.status.success() => {
                let report = Report::parse(&output.stdout, create.len(), places.len());
                if report.is_none() {
                    problems.push(format!("agenix: unexpected output from {helper}"));
                }
                report
            }
            Ok(output) => {
                let message = String::from_utf8_lossy(&output.stderr);
                let message = message.trim().replace('\n', "; ");
                let status = output.status;
                problems.push(format!("agenix: {helper} {status}: {message}"));
                None
            }
            // An installation without the helper keeps to age, which
            // makes no identities.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if !create.is_empty() {
                    problems.push(format!("agenix: cannot create identities without {helper}"));
                }
                None
            }
            Err(error) => {
                problems.push(format!("agenix: cannot start {helper}: {error}"));
                None
            }
        };
        let Some(Report {
            complete,
            created,
            results,
        }) = report
        else {
            for place in &places {
                let _ = remove(&place.temporary);
            }
            return (places.into_iter().map(|place| place.secret).collect(), None);
        };
        for message in created.iter().filter_map(|result| result.as_ref().err()) {
            problems.push(format!("agenix: {message}"));
        }
        let created = created.iter().map(Result::is_ok).collect();
        let mut left = Vec::new();
        for (place, result) in places.into_iter().zip(results) {
            match result {
                Ok(()) => self.finish(root, &place, place.install(), problems),
                Err(message) if complete => {
                    self.finish(root, &place, Err(io::Error::other(message)), problems);
                }
                // age reads the identities that the helper did not, and
                // says why when none of them opens the secret either.
                Err(_) => {
                    let _ = remove(&place.temporary);
                    left.push(place.secret);
                }
            }
        }
        (left, Some(created))
    }

    /// Start one `age` process per secret, with at most `workers` at once.
    fn run_age(
        &self,
        root: &Path,
        generation: u64,
        workers: usize,
        identities: &[PathBuf],
        secrets: Vec<&Secret>,
        problems: &mut Vec<String>,
    ) {
        let mut running = VecDeque::new();
        for secret in secrets {
            if running.len() >= workers.max(1) {
                self.wait(root, running.pop_front().unwrap(), problems);
            }
            match self.start(root, generation, secret, identities) {
                Ok(job) => running.push_back(job),
                Err(error) => self.failed(root, secret, error, problems),
            }
        }
        while let Some(job) = running.pop_front() {
            self.wait(root, job, problems);
        }
    }

    fn start<'a>(
        &self,
        root: &Path,
        generation: u64,
        secret: &'a Secret,
        identities: &[PathBuf],
    ) -> io::Result<Job<'a>> {
        let place = self.place(root, generation, secret)?;
        // agenix decrypts under umask u=r,g=,o=. Making the file first
        // keeps it private just the same while age writes to it.
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&place.temporary)?;
        let mut age = Command::new(&self.age);
        age.arg("--decrypt");
        for identity in identities {
            age.arg("-i").arg(identity);
        }
        let child = age
            .arg("-o")
            .arg(&place.temporary)
            .arg(&secret.file)
            .env("LANG", &self.locale)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn();
        Ok(Job { place, child })
    }

    fn wait(&self, root: &Path, job: Job<'_>, problems: &mut Vec<String>) {
        let Job { place, child } = job;
        let installed = child.and_then(Child::wait_with_output).and_then(|output| {
            if !output.status.success() {
                let message = String::from_utf8_lossy(&output.stderr);
                let message = message.trim().replace('\n', "; ");
                return Err(io::Error::other(format!(
                    "age {}: {message}",
                    output.status
                )));
            }
            place.install()
        });
        self.finish(root, &place, installed, problems);
    }

    fn finish(
        &self,
        root: &Path,
        place: &Place<'_>,
        installed: io::Result<()>,
        problems: &mut Vec<String>,
    ) {
        match installed {
            Ok(()) => self.link(root, place.secret, problems),
            Err(error) => {
                let _ = remove(&place.temporary);
                self.failed(root, place.secret, error, problems);
            }
        }
    }

    fn failed(&self, root: &Path, secret: &Secret, error: io::Error, problems: &mut Vec<String>) {
        problems.push(format!("agenix: cannot decrypt {}: {error}", secret.name));
        self.link(root, secret, problems);
    }

    /// agenix makes the link whether or not the secret could be decrypted.
    fn link(&self, root: &Path, secret: &Secret, problems: &mut Vec<String>) {
        if !secret.symlink || self.default_path(secret) {
            return;
        }
        let source = Path::new(&self.secrets_dir).join(&secret.name);
        if let Err(error) = replace(&at(root, &secret.path), |tmp| symlink(&source, tmp)) {
            problems.push(format!("agenix: cannot link {}: {error}", secret.path));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::MetadataExt;

    // Records each call and copies its input, unless that says "bad". The
    // output must already be there, private, and root could write to it.
    const AGE: &str = r#"#!/bin/sh
echo "$LANG $*" >> "${0%/*}/calls"
while [ $# -gt 1 ]; do
    [ "$1" = -o ] && { out=$2; shift; }
    shift
done
[ "$(cat "$1")" = bad ] && { echo "age: error: no identity matched" >&2; exit 1; }
[ -f "$out" ] && [ ! -w "$out" ] || exit 2
chmod u+w "$out" && cat "$1" > "$out"
"#;

    #[test]
    fn generations() {
        let root = std::env::temp_dir().join(format!("agenix-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("keys")).unwrap();
        fs::create_dir_all(root.join("run")).unwrap();
        let meta = root.metadata().unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());
        let age = root.join("age");
        // Another process writes it: a file that is open here for writing is
        // open in whatever another test starts just then, and nobody can run it
        // for as long.
        let write = r#"printf %s "$2" > "$1" && chmod 755 "$1""#;
        let mut writer = Command::new("sh");
        writer.args(["-c", write, "sh"]).arg(&age).arg(AGE);
        assert!(writer.status().unwrap().success());
        fs::write(root.join("keys/one"), "key").unwrap();
        fs::write(root.join("keys/empty"), "").unwrap();
        for (name, data) in [("default", "first"), ("copied", "second"), ("bad", "bad")] {
            fs::write(root.join(format!("{name}.age")), data).unwrap();
        }
        let file = |name: &str| root.join(format!("{name}.age"));
        let secret = |name: &str, path: &str, symlink: bool, mode: u32| {
            json!({"name": name, "file": file(name), "path": path, "symlink": symlink,
                   "mode": mode, "uid": uid, "gid": gid})
        };
        let agenix: Agenix = serde_json::from_value(json!({
            "mount": {"device": "none", "mountPoint": "/run/agenix.d", "fsType": "tmpfs",
                      "options": ["nodev", "nosuid", "mode=0751", "noswap"]},
            "age": age, "identities": ["/keys/missing", "/keys/empty", "/keys/one"],
            "secretsDir": "/run/agenix", "locale": "C.UTF-8", "keys": gid,
            "secrets": [
                secret("default", "/run/agenix/default", true, 0o400),
                secret("copied", "/var/lib/copied", false, 0o440),
                secret("linked", "/etc/linked", true, 0o400),
                secret("bad", "/etc/bad", true, 0o400),
            ],
        }))
        .unwrap();
        fs::write(file("linked"), "third").unwrap();
        // Neither directory is in the way of a temporary file.
        for directory in ["var/lib/copied.tmp", "run/.epitaph-activation.tmp"] {
            fs::create_dir_all(root.join(directory)).unwrap();
            fs::write(root.join(directory).join("local"), "mine").unwrap();
        }
        let install = || {
            let mut problems = Vec::new();
            let mut mounted = None;
            let mount = |m: &Mount| {
                mounted = Some(m.mount_point.clone());
                Ok(())
            };
            // Without the helper every secret goes to age.
            agenix.install(&root, 2, &root.join("agenix-decrypt"), mount, &mut problems);
            assert_eq!(mounted.as_deref(), Some("/run/agenix.d"));
            problems
        };
        let mode = |path: &str| fs::symlink_metadata(root.join(path)).unwrap().mode() & 0o7777;
        let read = |path: &str| fs::read_to_string(root.join(path)).unwrap();
        let link = |path: &str| fs::read_link(root.join(path)).unwrap();

        let problems = install();
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("/keys/missing is not present"));
        assert!(problems[1].contains("cannot decrypt bad: age exit status: 1: age: error"));
        assert_eq!(link("run/agenix"), Path::new("/run/agenix.d/1"));
        assert_eq!(
            (mode("run/agenix.d"), mode("run/agenix.d/1")),
            (0o751, 0o751)
        );
        assert_eq!(read("run/agenix.d/1/default"), "first");
        assert_eq!(mode("run/agenix.d/1/default"), 0o400);
        assert_eq!(
            (read("var/lib/copied"), mode("var/lib/copied")),
            ("second".into(), 0o440)
        );
        assert_eq!(read("var/lib/copied.tmp.old/local"), "mine");
        assert_eq!(read("run/.epitaph-activation.tmp.old/local"), "mine");
        assert_eq!(link("etc/linked"), Path::new("/run/agenix/linked"));
        assert_eq!(read("run/agenix.d/1/linked"), "third");
        // Like agenix, a failed secret leaves only a dangling link.
        assert_eq!(link("etc/bad"), Path::new("/run/agenix/bad"));
        assert!(!root.join("run/agenix.d/1/bad").exists());
        assert!(!root.join("run/agenix.d/1/bad.tmp").exists());
        let calls = read("calls");
        assert_eq!(calls.lines().count(), 4);
        let one = root.join("keys/one");
        let expected = format!(
            "C.UTF-8 --decrypt -i {} -o {}",
            one.display(),
            root.display()
        );
        assert!(
            calls.lines().all(|line| line.starts_with(&expected)),
            "{calls}"
        );

        // A switch or another boot with the link in place moves on.
        fs::remove_file(file("copied")).unwrap();
        fs::write(file("default"), "changed").unwrap();
        let problems = install();
        assert!(
            problems
                .iter()
                .any(|p| p.ends_with("copied.age does not exist")),
            "{problems:?}"
        );
        assert_eq!(link("run/agenix"), Path::new("/run/agenix.d/2"));
        assert!(!root.join("run/agenix.d/1").exists());
        assert_eq!(read("run/agenix.d/2/default"), "changed");
        assert_eq!(read("var/lib/copied"), "second");

        fs::remove_file(root.join("keys/one")).unwrap();
        let problems = install();
        assert!(problems
            .iter()
            .any(|p| p.ends_with("no readable identities found")));
        fs::remove_dir_all(root).unwrap();
    }
}
