//! The file operations of a compiled NixOS generation. Mounts and extended
//! attributes are supplied by PID 1 so the same installer runs in host tests.

mod accounts;
pub mod agenix;
mod binsh;
pub mod home;
mod identity;
pub mod prefetch;
pub mod sysctl;

use identity::{Id, Lookup};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{fchown, symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Older direct generations always provided a complete nftables batch.
#[derive(Clone, Copy, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Firewall {
    #[default]
    Nftables,
    Iptables,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Plan {
    version: u32,
    pub mounts: Vec<Mount>,
    pub tmpfiles: Option<Tmpfiles>,
    pub sysctl: Option<sysctl::Sysctl>,
    pub store: Vec<String>,
    pub parameters: BTreeMap<String, String>,
    system_links: Vec<String>,
    persistent: Vec<Entry>,
    volatile: Vec<Entry>,
    // The disk's PID 1 can boot an older profile after a rollback. Those
    // manifests carry a shadow template and password file paths.
    shadow: Option<Shadow>,
    #[serde(default)]
    secrets: BTreeMap<String, String>,
    pub accounts: Option<String>,
    users_fallback: Option<String>,
    legacy_binsh: Option<binsh::LegacyBinSh>,
    #[serde(default)]
    pub steps: Vec<Step>,
    post_boot: Option<Step>,
    #[serde(default)]
    pub stage2: bool,
    #[serde(default)]
    pub firewall: Firewall,
    #[serde(default)]
    pub residual: Vec<String>,
    pub agenix: Option<agenix::Agenix>,
    #[serde(default)]
    pub homes: Vec<home::Home>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Step {
    pub name: String,
    pub script: Option<String>,
    /// The same commands as the script, for the manager's interpreter.
    pub program: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tmpfiles {
    pub items: Vec<unit::tmpfiles::Item>,
    pub residual: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Mount {
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: Vec<String>,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(default)]
    step: String,
    path: String,
    #[serde(flatten)]
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Action {
    Dir(Owner),
    Link {
        source: String,
    },
    Copy {
        source: String,
        #[serde(default)]
        caps: Vec<u8>,
        #[serde(flatten)]
        owner: Owner,
    },
    Text {
        data: String,
        #[serde(flatten)]
        owner: Owner,
    },
}

#[derive(Deserialize)]
struct Shadow {
    path: String,
    data: String,
    #[serde(flatten)]
    owner: Owner,
}

#[derive(Deserialize)]
struct Owner {
    uid: Id,
    gid: Id,
    mode: u32,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// The first line is the build's SHA-256 of the JSON in the immutable store.
pub fn parse(input: &str) -> io::Result<(&str, Plan)> {
    let (digest, json) = input
        .split_once('\n')
        .ok_or_else(|| invalid("missing activation digest"))?;
    let plan: Plan = serde_json::from_str(json)?;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) || plan.version != 1 {
        return Err(invalid("invalid activation digest or version"));
    }
    Ok((digest, plan))
}

// A directory from an old generation, in particular a user's home, must
// never redirect a chown or a write elsewhere. PID 1 is still alone here.
fn destination(root: &Path, name: &str) -> io::Result<PathBuf> {
    let mut path = root.to_owned();
    let relative = name.strip_prefix('/').ok_or_else(|| invalid(name))?;
    if relative.is_empty() || relative.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Err(invalid(name));
    }
    let mut parts = Path::new(relative).components().peekable();
    while let Some(Component::Normal(part)) = parts.next() {
        path.push(part);
        if parts.peek().is_some() {
            ensure_dir(&path)?;
        }
    }
    Ok(path)
}

fn ensure_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(invalid("expected a directory, found a file or symlink")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(path),
        Err(e) => Err(e),
    }
}

impl Owner {
    fn apply(&self, file: &File, ids: &Lookup<'_>) -> io::Result<()> {
        fchown(file, Some(ids.uid(&self.uid)?), Some(ids.gid(&self.gid)?))?;
        file.set_permissions(Permissions::from_mode(self.mode))
    }
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// The first of `NAME.old`, `NAME.old.1` and so on that nothing has.
fn unused(path: &Path) -> io::Result<PathBuf> {
    let mut number = 0;
    loop {
        let mut name = path.as_os_str().to_owned();
        name.push(".old");
        if number > 0 {
            name.push(format!(".{number}"));
        }
        let name = PathBuf::from(name);
        match fs::symlink_metadata(&name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(name),
            Err(e) => return Err(e),
            Ok(_) => number += 1,
        }
    }
}

/// Whether there is a directory itself, not a link to one.
fn directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// Frees a temporary name. A file or a link there is what an interrupted
/// activation was making. A directory with contents may be anyone's, so it
/// stays under another name.
pub(crate) fn clear(temporary: &Path) -> io::Result<()> {
    if !directory(temporary) {
        return remove(temporary);
    }
    fs::remove_dir(temporary).or_else(|_| fs::rename(temporary, unused(temporary)?))
}

fn create(path: &Path, make: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<PathBuf> {
    let temp = path.with_file_name(".epitaph-activation.tmp");
    clear(&temp)?;
    make(&temp)?;
    Ok(temp)
}

fn replace(path: &Path, make: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
    fs::rename(create(path, make)?, path)
}

/// Like `replace`, but also takes the place of a real directory, such as a
/// `/bin` from before `/usr` was merged. The two trade places in one step, as
/// in NixOS's activation. The directory's links into the store go, and if
/// anything else is left in it, it stays beside the new entry with `.old`
/// added to its name. It has that name from the exchange on, so that an
/// interruption cannot leave it anywhere else.
fn install(path: &Path, make: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
    if !directory(path) {
        return replace(path, make);
    }
    let old = unused(path)?;
    fs::rename(create(path, make)?, &old)?;
    exchange(&old, path)?;
    for entry in fs::read_dir(&old)? {
        let entry = entry?.path();
        if fs::read_link(&entry).is_ok_and(|target| target.starts_with("/nix/store")) {
            fs::remove_file(entry)?;
        }
    }
    let _ = fs::remove_dir(&old);
    Ok(())
}

fn write(path: &Path, bytes: &[u8], owner: Option<(&Owner, &Lookup<'_>)>) -> io::Result<()> {
    install(path, |tmp| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(tmp)?;
        file.write_all(bytes)?;
        if let Some((owner, ids)) = owner {
            owner.apply(&file, ids)?;
        }
        Ok(())
    })
}

/// Swaps two names at once.
fn exchange(one: &Path, other: &Path) -> io::Result<()> {
    let one = CString::new(one.as_os_str().as_bytes())?;
    let other = CString::new(other.as_os_str().as_bytes())?;
    // The system call itself: older musl has no wrapper for it.
    // SAFETY: both strings live through the call.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            one.as_ptr(),
            libc::AT_FDCWD,
            other.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    // SAFETY: both strings live through the call.
    #[cfg(target_os = "macos")]
    let result = unsafe { libc::renamex_np(one.as_ptr(), other.as_ptr(), libc::RENAME_SWAP) };
    match result {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

type Capabilities<'a> = dyn Fn(&Path, &[u8]) -> io::Result<()> + 'a;

impl Entry {
    fn apply(
        &self,
        root: &Path,
        capabilities: &Capabilities<'_>,
        ids: &Lookup<'_>,
    ) -> io::Result<()> {
        let path = destination(root, &self.path)?;
        match &self.action {
            Action::Dir(owner) => {
                ensure_dir(&path)?;
                owner.apply(&File::open(path)?, ids)
            }
            Action::Link { source } => install(&path, |tmp| symlink(source, tmp)),
            Action::Text { data, owner } => write(&path, data.as_bytes(), Some((owner, ids))),
            Action::Copy {
                source,
                owner,
                caps,
            } => install(&path, |tmp| {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(tmp)?;
                io::copy(&mut File::open(source)?, &mut file)?;
                owner.apply(&file, ids)?;
                if !caps.is_empty() {
                    capabilities(tmp, caps)?;
                }
                Ok(())
            }),
        }
    }
}

impl Plan {
    /// The shadow file, with each password hash that lives in a file filled
    /// in. A user whose file is missing or holds no single hash stays locked,
    /// and `problems` says why.
    fn shadow(&self, shadow: &Shadow, problems: &mut Vec<String>) -> io::Result<String> {
        let mut output = String::new();
        for line in shadow.data.lines() {
            let (user, rest) = line
                .split_once(':')
                .ok_or_else(|| invalid("invalid shadow entry"))?;
            let hash = match self
                .secrets
                .get(user)
                .map(|path| (path, fs::read_to_string(path)))
            {
                None => None,
                Some((path, Err(error))) => {
                    problems.push(format!("{user} stays locked: {path}: {error}"));
                    None
                }
                Some((path, Ok(hash))) => {
                    let hash = hash.strip_suffix('\n').unwrap_or(&hash).to_owned();
                    let valid = !hash.is_empty() && !hash.contains([':', '\n', '\r', '\0']);
                    if !valid {
                        problems.push(format!(
                            "{user} stays locked: {path} holds no password hash"
                        ));
                    }
                    valid.then_some(hash)
                }
            };
            match hash {
                Some(hash) => {
                    let fields = rest
                        .strip_prefix('!')
                        .ok_or_else(|| invalid("missing shadow placeholder"))?;
                    output.push_str(&format!("{user}:{hash}{fields}"));
                }
                None => output.push_str(line),
            }
            output.push('\n');
        }
        Ok(output)
    }

    /// Install persistent files once per generation. Invalidate the old
    /// stamp first so even a rollback after a partial update reinstalls it.
    /// What did not stop the installation but needs telling goes into
    /// `problems`.
    pub fn apply(
        &self,
        root: &Path,
        system: &Path,
        digest: &str,
        capabilities: &Capabilities<'_>,
        problems: &mut Vec<String>,
    ) -> io::Result<bool> {
        self.apply_steps(root, system, digest, capabilities, problems, |step, _| {
            if step.script.is_some() {
                return Err(invalid("activation script needs a runner"));
            }
            Ok(())
        })
    }

    /// Run each snippet at its position in the generation. The caller
    /// supplies the operations that require the boot environment.
    pub fn apply_steps(
        &self,
        root: &Path,
        system: &Path,
        digest: &str,
        capabilities: &Capabilities<'_>,
        problems: &mut Vec<String>,
        mut run: impl FnMut(&Step, &mut Vec<String>) -> io::Result<()>,
    ) -> io::Result<bool> {
        let stamp = root.join(".epitaph-activation");
        let changed = match fs::read_to_string(&stamp) {
            Ok(old) => old != digest,
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(e) => return Err(e),
        };
        // A script can change even the persistent files of this generation.
        // So can its program.
        let changed = changed
            || self.post_boot.is_some()
            || self.steps.iter().any(|s| s.script.is_some())
            || self.etc_is_foreign(root)?;
        if changed {
            remove(&stamp)?;
        }
        let phase = |name: &str, problems: &mut Vec<String>| -> io::Result<()> {
            // Each phase can change the account files, including in Bash.
            let ids = Lookup::new(root);
            let install = |entry: &Entry| {
                entry
                    .apply(root, capabilities, &ids)
                    .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", entry.path)))
            };
            // Recheck ownership on every boot, even when the generation
            // is unchanged. A local account may have moved to another ID.
            if !changed && self.accounts.is_some() && name == "etc" {
                for entry in self.persistent.iter().filter(|e| e.step == name) {
                    if let Action::Copy { owner, .. } = &entry.action {
                        let path = destination(root, &entry.path)?;
                        let uid = ids.uid(&owner.uid)?;
                        let gid = ids.gid(&owner.gid)?;
                        if !fs::symlink_metadata(&path)
                            .is_ok_and(|m| m.is_file() && m.uid() == uid && m.gid() == gid)
                        {
                            install(entry)?;
                        }
                    }
                }
            }
            if changed {
                if name == "etc" || self.steps.is_empty() {
                    self.clean_etc(root)?;
                }
                for entry in self.persistent.iter().filter(|e| e.step == name) {
                    install(entry)?;
                }
            }
            for entry in self.volatile.iter().filter(|e| e.step == name) {
                install(entry)?;
            }
            if let Some(shadow) = &self.shadow {
                if (name == "users" || self.steps.is_empty())
                    && (changed || !self.secrets.is_empty())
                {
                    let path = destination(root, &shadow.path)?;
                    let data = self.shadow(shadow, problems)?;
                    if changed || fs::read_to_string(&path).ok().as_deref() != Some(data.as_str()) {
                        write(&path, data.as_bytes(), Some((&shadow.owner, &ids)))?;
                    }
                }
            }
            Ok(())
        };
        phase("", problems)?;
        for step in &self.steps {
            run(step, problems)?;
            if step.script.is_none() {
                phase(&step.name, problems)?;
                let name = step.name.as_str();
                let (result, fallback) = match (name, &self.accounts, &self.legacy_binsh) {
                    ("users", Some(spec), _) => (
                        accounts::update(root, spec, problems),
                        self.users_fallback.as_ref(),
                    ),
                    ("binsh", _, Some(sh)) => (sh.install(root), Some(&sh.fallback)),
                    _ => continue,
                };
                if let Err(error) = result {
                    let Some(script) = fallback else {
                        return Err(error);
                    };
                    problems.push(format!(
                        "native {name} failed: {error}, running stock {name} snippet in Bash"
                    ));
                    let fallback = Step {
                        name: step.name.clone(),
                        script: Some(script.clone()),
                        program: None,
                    };
                    run(&fallback, problems)?;
                }
            }
        }
        for name in &self.system_links {
            replace(&destination(root, name)?, |tmp| symlink(system, tmp))?;
        }
        if let Some(step) = &self.post_boot {
            run(step, problems)?;
        }
        if changed {
            write(&stamp, digest.as_bytes(), None)?;
        }
        Ok(changed)
    }

    /// Whether another system activated its own /etc after this one, as
    /// NixOS does when a machine runs both. It leaves the stamp alone.
    fn etc_is_foreign(&self, root: &Path) -> io::Result<bool> {
        for entry in self.persistent.iter().filter(|e| e.path == "/etc/static") {
            if let Action::Link { source } = &entry.action {
                let link = fs::read_link(destination(root, &entry.path)?);
                return Ok(link.ok().as_deref() != Some(Path::new(source)));
            }
        }
        Ok(false)
    }

    // Keep a list of managed leaves. Never sweep unrelated files such as
    // host keys, machine-id or the machine's configuration.
    fn clean_etc(&self, root: &Path) -> io::Result<()> {
        let index = root.join(".epitaph-etc");
        let names: BTreeSet<_> = self
            .persistent
            .iter()
            .filter(|e| e.path.starts_with("/etc/") && !matches!(e.action, Action::Dir(_)))
            .map(|e| e.path.as_str())
            .collect();
        if index.try_exists()? {
            let previous: Vec<String> = serde_json::from_slice(&fs::read(&index)?)?;
            for old in previous {
                // Older manifests included the account files in this index.
                if matches!(
                    old.as_str(),
                    "/etc/passwd" | "/etc/group" | "/etc/shadow" | "/etc/subuid" | "/etc/subgid"
                ) {
                    continue;
                }
                if old.starts_with("/etc/") && !names.contains(old.as_str()) {
                    remove(&destination(root, &old)?)?;
                }
            }
        }
        if names.contains("/etc/static") {
            // What NixOS's own activation put there: it lists its copies, and
            // its links are those into /etc/static.
            let copies = fs::read_to_string(root.join("etc/.clean")).unwrap_or_default();
            for name in copies.lines() {
                let path = format!("/etc/{name}");
                if !names.contains(path.as_str()) {
                    remove(&destination(root, &path)?)?;
                }
            }
            remove_static(&root.join("etc"), "/etc", &names)?;
        }
        write(&index, &serde_json::to_vec(&names)?, None)
    }
}

/// Removes the links into /etc/static below `dir`, which is `name`, that
/// `names` does not have.
fn remove_static(dir: &Path, name: &str, names: &BTreeSet<&str>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let Some(file) = entry
            .file_name()
            .to_str()
            .map(|file| format!("{name}/{file}"))
        else {
            continue;
        };
        let kind = entry.file_type()?;
        if kind.is_dir() {
            remove_static(&path, &file, names)?;
        } else if kind.is_symlink()
            && fs::read_link(&path)?.starts_with("/etc/static")
            && !names.contains(file.as_str())
        {
            remove(&path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn rejects_bad_manifests() {
        for input in ["", "abc\n{}", "bad\n{", "bad\n[]"] {
            assert!(parse(input).is_err());
        }
        assert!(serde_json::from_str::<Entry>(r#"{"op":"unknown","path":"/etc"}"#).is_err());
        assert!(destination(Path::new("/"), "/../tmp").is_err());
    }

    #[test]
    fn owners_follow_users_and_shell_steps() {
        let root = std::env::temp_dir().join(format!("activation-owners-{}", std::process::id()));
        fs::create_dir_all(root.join("etc")).unwrap();
        let meta = root.metadata().unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());
        let account = |name: &str| {
            fs::write(
                root.join("etc/passwd"),
                format!("{name}:x:{uid}:{gid}::/:/bin/sh\n"),
            )
            .unwrap();
            fs::write(root.join("etc/group"), format!("{name}:x:{gid}:\n")).unwrap();
        };
        account("early");
        let spec = root.join("users.json");
        fs::write(&spec, r#"{"users":false}"#).unwrap();
        let entry = |name: &str| {
            json!({"op":"text", "path":format!("/{name}"),
            "uid":name, "gid":name, "mode":420, "data":"ok", "step":name})
        };
        let plan: Plan = serde_json::from_value(json!({
            "version":1, "mounts":[], "store":[], "parameters":{}, "systemLinks":[],
            "persistent":[], "volatile":[entry("early"), entry("later"), entry("last")],
            "accounts":spec, "usersFallback":"stock-users",
            "steps":[{"name":"early"},{"name":"users"},{"name":"later"},
                     {"name":"rewrite","script":"rewrite"},{"name":"last"}]
        }))
        .unwrap();
        let mut problems = Vec::new();
        plan.apply_steps(
            &root,
            Path::new("/system"),
            "digest",
            &|_, _| panic!(),
            &mut problems,
            |step, _| {
                match step.script.as_deref() {
                    Some("stock-users") => account("later"),
                    Some("rewrite") => account("last"),
                    Some(_) => panic!(),
                    None => {}
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("running stock users snippet in Bash"));
        for name in ["early", "later", "last"] {
            assert_eq!(fs::read_to_string(root.join(name)).unwrap(), "ok");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn successive_boots() {
        let root = std::env::temp_dir().join(format!("activation-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let meta = root.metadata().unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());
        let source = root.join("source");
        let secret = root.join("secret");
        let copy = root.join("etc/example");
        let shadow = root.join("etc/shadow");
        let stamp = root.join(".epitaph-activation");
        let boot = |generation: char| {
            let digest = generation.to_string().repeat(64);
            let input = json!({
                "version": 1, "mounts": [], "store": [], "parameters": {},
                "persistent": [
                    {"op":"dir","path":"/etc","uid":uid,"gid":gid,"mode":493},
                    {"op":"copy","path":"/etc/example","uid":uid,"gid":gid,"mode":416,"source":source},
                    {"op":"link","path":format!("/etc/{generation}"),"source":"example"}
                ],
                "volatile": [{"op":"text","path":"/run/state","uid":uid,"gid":gid,"mode":420,"data":"ready"}],
                "shadow":{"path":"/etc/shadow","uid":uid,"gid":gid,"mode":416,"data":"alice:!:1::::::\n"},
                "secrets":{"alice":secret}, "systemLinks":["/run/current-system"]
            });
            let data = format!("{digest}\n{input}");
            let (hash, plan) = parse(&data)?;
            let mut problems = Vec::new();
            let changed = plan.apply(
                &root,
                Path::new("/system"),
                hash,
                &|_, _| panic!(),
                &mut problems,
            )?;
            io::Result::Ok((changed, problems))
        };
        fs::write(&source, "one").unwrap();
        fs::write(&secret, "first\n").unwrap();
        assert_eq!(boot('a').unwrap(), (true, vec![]));
        let inode = |path: &Path| fs::metadata(path).unwrap().ino();
        let before = [inode(&copy), inode(&stamp), inode(&shadow)];
        assert_eq!(fs::metadata(&copy).unwrap().mode() & 0o777, 0o640);
        fs::remove_dir_all(root.join("run")).unwrap();
        assert_eq!(boot('a').unwrap(), (false, vec![]));
        assert_eq!(before, [inode(&copy), inode(&stamp), inode(&shadow)]);
        assert_eq!(fs::read_to_string(root.join("run/state")).unwrap(), "ready");
        assert_eq!(
            fs::read_link(root.join("run/current-system")).unwrap(),
            Path::new("/system")
        );
        fs::write(&secret, "second\n").unwrap();
        assert_eq!(boot('a').unwrap(), (false, vec![]));
        assert_eq!(
            fs::read_to_string(&shadow).unwrap(),
            "alice:second:1::::::\n"
        );
        fs::write(&source, "two").unwrap();
        assert_eq!(boot('b').unwrap(), (true, vec![]));
        assert_eq!(fs::read_to_string(root.join("etc/b")).unwrap(), "two");
        assert!(!root.join("etc/a").is_symlink());
        // A file without one hash leaves the user locked and the boot going.
        fs::write(&secret, "bad\nrow").unwrap();
        let (changed, problems) = boot('c').unwrap();
        assert!(changed && problems.len() == 1, "{problems:?}");
        assert_eq!(fs::read_to_string(&shadow).unwrap(), "alice:!:1::::::\n");
        fs::remove_file(&secret).unwrap();
        let (_, problems) = boot('c').unwrap();
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(stamp.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nixos_activates_between_boots() {
        let root = std::env::temp_dir().join(format!("activation-nixos-{}", std::process::id()));
        fs::create_dir_all(root.join("etc")).unwrap();
        let etc = |name: &str| root.join("etc").join(name);
        let boot = || {
            let digest = "a".repeat(64);
            let input = json!({
                "version": 1, "mounts": [], "store": [], "parameters": {},
                "persistent": [
                    {"op":"link","path":"/etc/static","source":"/nix/store/epitaph-etc"},
                    {"op":"link","path":"/etc/fstab","source":"/etc/static/fstab"}
                ],
                "volatile": [], "systemLinks": []
            });
            let data = format!("{digest}\n{input}");
            let (hash, plan) = parse(&data).unwrap();
            plan.apply(
                &root,
                Path::new("/system"),
                hash,
                &|_, _| panic!(),
                &mut Vec::new(),
            )
            .unwrap()
        };
        assert!(boot());
        assert!(!boot());

        replace(&etc("static"), |tmp| symlink("/nix/store/nixos-etc", tmp)).unwrap();
        fs::create_dir(etc("ssh")).unwrap();
        symlink("/etc/static/ssh/config", etc("ssh/config")).unwrap();
        symlink("/run/systemd/resolve/stub", etc("resolv.conf")).unwrap();
        fs::write(etc("copied"), "").unwrap();
        fs::write(etc("host-key"), "").unwrap();
        fs::write(etc(".clean"), "copied\nfstab\n").unwrap();
        assert!(boot());
        assert_eq!(
            fs::read_link(etc("static")).unwrap(),
            Path::new("/nix/store/epitaph-etc")
        );
        for (name, kept) in [
            ("ssh/config", false),
            ("copied", false),
            ("fstab", true),
            ("resolv.conf", true),
            ("host-key", true),
        ] {
            assert_eq!(fs::symlink_metadata(etc(name)).is_ok(), kept, "{name}");
        }
        assert!(!boot());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn an_entry_takes_the_place_of_a_directory() {
        let root = std::env::temp_dir().join(format!("activation-link-{}", std::process::id()));
        let bin = root.join("bin");
        let link = || install(&bin, |tmp| symlink("usr/bin", tmp));
        for kept in [false, true] {
            fs::create_dir_all(&bin).unwrap();
            symlink("/nix/store/x-bash/bin/sh", bin.join("sh")).unwrap();
            if kept {
                fs::write(bin.join("local"), "mine").unwrap();
            }
            link().unwrap();
            assert_eq!(fs::read_link(&bin).unwrap(), Path::new("usr/bin"));
            assert_eq!(root.join("bin.old/local").exists(), kept);
            assert!(!root.join("bin.old/sh").is_symlink());
            assert_eq!(fs::read_dir(&root).unwrap().count(), 1 + usize::from(kept));
            fs::remove_file(&bin).unwrap();
        }
        // Each directory keeps what it has, also for a file in its place.
        for number in 1..3 {
            fs::create_dir(&bin).unwrap();
            fs::write(bin.join("local"), number.to_string()).unwrap();
            match number {
                1 => link().and_then(|()| fs::remove_file(&bin)).unwrap(),
                _ => write(&bin, b"file", None).unwrap(),
            }
        }
        let read = |name: &str| fs::read_to_string(root.join(name)).unwrap();
        assert_eq!(
            [
                read("bin"),
                read("bin.old/local"),
                read("bin.old.1/local"),
                read("bin.old.2/local")
            ],
            ["file", "mine", "1", "2"]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn leftovers_at_temporary_names() {
        let root = std::env::temp_dir().join(format!("activation-left-{}", std::process::id()));
        let temporary = root.join(".epitaph-activation.tmp");
        for (kind, path) in ["file", "link", "empty", "full"]
            .into_iter()
            .flat_map(|kind| ["new", "directory"].map(|path| (kind, root.join(path))))
        {
            fs::create_dir_all(root.join("directory")).unwrap();
            fs::write(root.join("target"), "mine").unwrap();
            match kind {
                "file" => fs::write(&temporary, "half").unwrap(),
                "link" => symlink("target", &temporary).unwrap(),
                _ => fs::create_dir(&temporary).unwrap(),
            }
            if kind == "full" {
                fs::write(temporary.join("local"), "mine").unwrap();
            }
            write(&path, b"new", None).unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"new", "{kind}");
            assert_eq!(fs::read(root.join("target")).unwrap(), b"mine", "{kind}");
            assert!(temporary.symlink_metadata().is_err(), "{kind}");
            let aside = root.join(".epitaph-activation.tmp.old/local");
            assert_eq!(aside.exists(), kind == "full");
            fs::remove_dir_all(&root).unwrap();
        }
    }

    /// Generation A has a file in a directory for which B has a link.
    #[test]
    fn generations_that_disagree_about_a_directory() {
        let root = std::env::temp_dir().join(format!("activation-turns-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let foo = root.join("etc/foo");
        let boot = |generation: char| {
            let path = if generation == 'a' {
                "/etc/foo/bar"
            } else {
                "/etc/foo"
            };
            let input = json!({
                "version": 1, "mounts": [], "store": [], "parameters": {}, "systemLinks": [],
                "persistent": [
                    {"op":"link","path":path,"source":"/etc/static/foo"},
                    {"op":"link","path":"/etc/hosts","source":generation.to_string()}
                ],
                "volatile": []
            });
            let data = format!("{}\n{input}", generation.to_string().repeat(64));
            let (hash, plan) = parse(&data).unwrap();
            plan.apply(
                &root,
                Path::new("/"),
                hash,
                &|_, _| panic!(),
                &mut Vec::new(),
            )
        };
        for turn in 0..4 {
            boot('a').unwrap();
            assert!(foo.join("bar").is_symlink());
            fs::write(foo.join("state"), turn.to_string()).unwrap();
            boot('b').unwrap();
            assert!(foo.is_symlink());
            assert_eq!(
                fs::read_link(root.join("etc/hosts")).unwrap(),
                Path::new("b")
            );
        }
        for (turn, name) in ["foo.old", "foo.old.1", "foo.old.2", "foo.old.3"]
            .iter()
            .enumerate()
        {
            let state = root.join("etc").join(name).join("state");
            assert_eq!(fs::read_to_string(state).unwrap(), turn.to_string());
        }
        fs::remove_dir_all(root).unwrap();
    }
}
