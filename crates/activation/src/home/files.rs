use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    home: PathBuf,
    generation: PathBuf,
    files: PathBuf,
    links: Vec<Link>,
    current: PathBuf,
    profile: Option<PathBuf>,
    after_boot: Vec<PathBuf>,
    hooks: Vec<Hook>,
    cache: Option<Cache>,
    manifests: Vec<PathBuf>,
    nix: PathBuf,
}

#[derive(Deserialize)]
struct Link {
    target: PathBuf,
    force: bool,
    backup: Option<PathBuf>,
    overwrite: bool,
}

#[derive(Deserialize)]
struct Hook {
    target: PathBuf,
    source: PathBuf,
    script: PathBuf,
}

#[derive(Deserialize)]
struct Cache {
    source: PathBuf,
    target: PathBuf,
    files: Vec<(String, u64)>,
}

#[derive(Default, Deserialize, Serialize)]
struct Pending {
    hooks: Vec<usize>,
    legacy: bool,
    packages: Vec<String>,
    old: Option<PathBuf>,
    /// Whether the generation may not be there, as its unit has failed.
    #[serde(default)]
    check: bool,
}

fn points(path: &Path, target: &Path) -> bool {
    fs::read_link(path).is_ok_and(|p| p.as_os_str() == target.as_os_str())
}

fn managed(path: &Path) -> bool {
    path.strip_prefix("/nix/store")
        .ok()
        .and_then(|p| p.iter().next()?.to_str())
        .is_some_and(|s| s.ends_with("-home-manager-files"))
}

fn parent(path: &Path) -> io::Result<&Path> {
    path.parent()
        .ok_or_else(|| io::Error::other("missing parent"))
}

// Only replace our own temporary name. A pre-existing sibling, including
// a symlink, is never opened for writing or removed to make room. It may be
// from an interrupted boot, where this process had the same number.
fn replace(path: &Path, create: impl Fn(&Path) -> io::Result<()>) -> io::Result<()> {
    let dir = parent(path)?;
    fs::create_dir_all(dir)?;
    let mut temp = dir.join(format!(".hm-{}", std::process::id()));
    while temp.symlink_metadata().is_ok() {
        temp.as_mut_os_string().push("x");
    }
    create(&temp)?;
    let result = fs::rename(&temp, path);
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn link(path: &Path, source: &Path) -> io::Result<()> {
    replace(path, |temp| symlink(source, temp))
}

// cmp for leaves, diff -rq for directory hooks. Avoid reading devices,
// FIFOs or an arbitrarily large file into memory.
fn equal(a: &Path, b: &Path, depth: usize) -> io::Result<bool> {
    let (left, right) = (a.metadata()?, b.metadata()?);
    if left.is_dir() && right.is_dir() && depth < 128 {
        let mut count = 0;
        for entry in fs::read_dir(a)? {
            let entry = entry?;
            if !equal(&entry.path(), &b.join(entry.file_name()), depth + 1)? {
                return Ok(false);
            }
            count += 1;
        }
        return Ok(count == fs::read_dir(b)?.count());
    }
    if !left.is_file() || !right.is_file() || left.len() != right.len() {
        return Ok(false);
    }
    let (mut a, mut b) = (File::open(a)?, File::open(b)?);
    let (mut x, mut y) = ([0; 8192], [0; 8192]);
    loop {
        let n = a.read(&mut x)?;
        if n == 0 {
            return Ok(true);
        }
        b.read_exact(&mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
    }
}

struct Change<'a> {
    target: PathBuf,
    source: PathBuf,
    backup: Option<&'a Path>,
}

impl Link {
    fn check(&self, plan: &Plan) -> io::Result<Option<Change<'_>>> {
        let target = plan.home.join(&self.target);
        let source = plan.files.join(&self.target);
        let mut backup = None;
        match fs::symlink_metadata(&target) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(m) if m.is_symlink() => {
                let dest = fs::read_link(&target)?;
                if dest.as_os_str() == source.as_os_str() {
                    return Ok(None);
                }
                if !self.force
                    && !managed(&dest)
                    && target.try_exists()?
                    && !equal(&source, &target, 0).unwrap_or(false)
                {
                    return Err(collision(&target));
                }
            }
            Ok(m) => {
                if let Some(path) = &self.backup {
                    if !self.force
                        && !self.overwrite
                        && path.try_exists()?
                        && !equal(&source, &target, 0).unwrap_or(false)
                    {
                        return Err(collision(path));
                    }
                    backup = Some(path.as_path());
                } else if m.is_file() && equal(&source, &target, 0).unwrap_or(false) {
                    return Ok(None);
                } else if !self.force || m.is_dir() {
                    return Err(collision(&target));
                }
            }
        }
        Ok(Some(Change {
            target,
            source,
            backup,
        }))
    }
}

fn collision(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("would overwrite {}", path.display()),
    )
}

// Walk the old generation, never the home directory. Leave replacements
// alone, and stop pruning at the first non-empty directory or symlink.
fn cleanup(home: &Path, old: &Path, new: &Path, relative: &Path) -> io::Result<()> {
    for entry in fs::read_dir(old.join(relative))? {
        let entry = entry?;
        let rel = relative.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            cleanup(home, old, new, &rel)?;
        } else if !new.join(&rel).exists() {
            let path = home.join(&rel);
            if fs::read_link(&path).is_ok_and(|p| managed(&p)) {
                fs::remove_file(&path)?;
                for dir in rel.ancestors().skip(1) {
                    if dir.as_os_str().is_empty() || fs::remove_dir(home.join(dir)).is_err() {
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

fn profile(path: &Path, generation: &Path) -> io::Result<()> {
    let dir = parent(path)?;
    if let Ok(name) = fs::read_link(path) {
        if points(&dir.join(name), generation) {
            return Ok(());
        }
    }
    fs::create_dir_all(dir)?;
    let mut number = 0;
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if let Some(n) = name.to_str().and_then(|s| {
            s.strip_prefix("home-manager-")?
                .strip_suffix("-link")?
                .parse::<u64>()
                .ok()
        }) {
            number = number.max(n);
        }
    }
    let next = number
        .checked_add(1)
        .ok_or_else(|| io::Error::other("profile number overflow"))?;
    let name = format!("home-manager-{next}-link");
    symlink(generation, dir.join(&name))?;
    link(path, Path::new(&name))
}

impl Cache {
    fn install(&self) -> io::Result<()> {
        // Keep real, writable files so stock bat can rebuild on switch.
        let stamp = self.target.join(".epitaph-cache");
        let time = points(&stamp, &self.source)
            .then(|| stamp.symlink_metadata()?.modified())
            .transpose()?;
        let mut refresh = time.is_none();
        for (name, size) in &self.files {
            let target = self.target.join(name);
            let source = self.source.join(name);
            if let Ok(meta) = target.symlink_metadata() {
                if meta.is_file() && meta.len() == *size {
                    if time.is_some_and(|t| meta.modified().is_ok_and(|m| m <= t)) {
                        continue;
                    }
                    refresh = true;
                    if equal(&source, &target, 0)? {
                        continue;
                    }
                }
            }
            replace(&target, |tmp| {
                let mut file = File::create_new(tmp)?;
                io::copy(&mut File::open(&source)?, &mut file)?;
                Ok(())
            })?;
            refresh = true;
        }
        if refresh {
            link(&stamp, &self.source)?;
        }
        Ok(())
    }
}

impl Plan {
    /// The generation of the last activation.
    fn old(&self) -> io::Result<Option<PathBuf>> {
        match fs::read_link(&self.current) {
            Ok(path) => Ok(Some(parent(&self.current)?.join(path))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn check(&self) -> io::Result<Vec<Change<'_>>> {
        let mut changes = Vec::new();
        for file in &self.links {
            if let Some(change) = file.check(self)? {
                changes.push(change);
            }
        }
        Ok(changes)
    }

    fn link(&self, old: Option<&PathBuf>, changes: Vec<Change<'_>>) -> io::Result<()> {
        let old = old.filter(|old| **old != self.generation);
        if let Some(files) = old.map(|p| p.join("home-files")).filter(|p| p.is_dir()) {
            cleanup(&self.home, &files, &self.files, Path::new(""))?;
        }
        for change in changes {
            if let Some(backup) = change.backup {
                fs::rename(&change.target, backup)?;
            }
            link(&change.target, &change.source)?;
        }
        Ok(())
    }

    /// One part of the activation, for a home where the rest runs in Bash.
    fn step(&self, name: &str, path: Option<&Path>) -> io::Result<()> {
        let path = || path.ok_or_else(|| io::Error::other("missing path"));
        match name {
            "look" => {
                let pending = Pending {
                    old: self.old()?,
                    check: true,
                    ..Pending::default()
                };
                serde_json::to_writer(io::stdout(), &pending)?;
            }
            "check" => drop(self.check()?),
            "link" => self.link(self.old()?.as_ref(), self.check()?)?,
            "profile" => profile(path()?, &self.generation)?,
            "packages" => {
                if self.old()?.as_ref() != Some(&self.generation) {
                    let mut pending = Pending::default();
                    pending.find_packages(&self.manifests)?;
                    pending.remove_packages(self)?;
                }
            }
            "cache" => {
                if let Some(cache) = &self.cache {
                    cache.install()?;
                }
            }
            "root" => link(path()?, &self.generation)?,
            _ => return Err(io::Error::other(format!("unknown step {name}"))),
        }
        Ok(())
    }

    fn apply(&self) -> io::Result<Pending> {
        let old = self.old()?;
        let changed = old.as_ref() != Some(&self.generation);
        let mut pending = Pending {
            old,
            ..Pending::default()
        };
        // Complete the collision check before crossing writeBoundary.
        let changes = self.check()?;
        if changed || !changes.is_empty() {
            for (i, hook) in self.hooks.iter().enumerate() {
                if !equal(&hook.source, &hook.target, 0).unwrap_or(false) {
                    pending.hooks.push(i);
                }
            }
        }
        if changed {
            pending.find_packages(&self.manifests)?;
        }
        self.link(pending.old.as_ref(), changes)?;
        if let Some(cache) = &self.cache {
            cache.install()?;
        }
        if let Some(path) = &self.profile {
            profile(path, &self.generation)?;
        }
        if changed {
            link(&self.current, &self.generation)?;
        }
        Ok(pending)
    }
}

impl Pending {
    fn find_packages(&mut self, manifests: &[PathBuf]) -> io::Result<()> {
        for path in manifests {
            // The profile is user-controlled. In particular, opening a
            // FIFO here could block the boot waiting for a writer.
            match path.metadata() {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Ok(meta) if meta.is_file() => {}
                Ok(_) => return Err(io::Error::other("expected a regular profile manifest")),
                Err(error) => return Err(error),
            }
            let data = fs::read_to_string(path)?;
            if path.ends_with("manifest.nix") {
                // nix-env writes a list of attribute sets with a name field.
                self.legacy = data.split(';').any(|field| {
                    field.rsplit(['{', '}']).next().is_some_and(|entry| {
                        entry.split_once('=').is_some_and(|(key, value)| {
                            key.trim() == "name" && value.trim() == "\"home-manager-path\""
                        })
                    })
                });
            } else {
                let json: serde_json::Value = serde_json::from_str(&data)?;
                let elements = &json["elements"];
                let entries: Vec<_> = match elements {
                    serde_json::Value::Array(items) => items.iter().collect(),
                    serde_json::Value::Object(items) => items.values().collect(),
                    _ => return Err(io::Error::other("invalid Nix profile manifest")),
                };
                for entry in entries {
                    for path in entry["storePaths"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str())
                    {
                        let hash = path
                            .strip_prefix("/nix/store/")
                            .and_then(|s| s.strip_suffix("-home-manager-path"));
                        if hash.is_some_and(|h| {
                            h.len() == 32 && h.bytes().all(|b| b.is_ascii_alphanumeric())
                        }) {
                            self.packages.push(path.to_owned());
                        }
                    }
                }
            }
            break;
        }
        Ok(())
    }

    fn needed(&self, plan: &Plan) -> bool {
        self.legacy
            || !self.packages.is_empty()
            || !self.hooks.is_empty()
            || !plan.after_boot.is_empty()
    }

    /// The daemon's socket has to be there. Manifest data never becomes
    /// shell text or an option to the command.
    fn remove_packages(&self, plan: &Plan) -> io::Result<()> {
        if self.legacy {
            run(Command::new(plan.nix.join("nix-env")).args(["-e", "home-manager-path"]))?;
        }
        if !self.packages.is_empty() {
            run(Command::new(plan.nix.join("nix"))
                .args(["profile", "remove"])
                .args(&self.packages))?;
        }
        Ok(())
    }

    fn run(self, plan: &Plan) -> io::Result<()> {
        if self.check && !points(&plan.current, &plan.generation) {
            return Err(io::Error::other("the generation is not activated"));
        }
        self.remove_packages(plan)?;
        let script = |path: &Path| {
            let mut command = Command::new(path);
            command.env_remove("oldGenPath");
            if let Some(old) = &self.old {
                command.env("oldGenPath", old);
            }
            run(command
                .current_dir(&plan.home)
                .env("newGenPath", &plan.generation))
        };
        for index in self.hooks {
            let hook = plan
                .hooks
                .get(index)
                .ok_or_else(|| io::Error::other("invalid hook"))?;
            script(&hook.script)?;
        }
        for path in &plan.after_boot {
            script(path)?;
        }
        Ok(())
    }
}

fn run(command: &mut Command) -> io::Result<()> {
    let status = command.status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "{:?}: {status}",
            command.get_program()
        )));
    }
    Ok(())
}

pub fn activate(plan: &Path, pending: Option<&Path>) -> io::Result<()> {
    let plan: Plan = serde_json::from_slice(&fs::read(plan)?)?;
    if let Some(path) = pending {
        let pending: Pending = serde_json::from_slice(&fs::read(path)?)?;
        return pending.run(&plan);
    }
    let pending = plan.apply()?;
    if pending.needed(&plan) {
        serde_json::to_writer(io::stdout(), &pending)?;
    }
    Ok(())
}

pub fn step(plan: &Path, name: &str, path: Option<&Path>) -> io::Result<()> {
    let plan: Plan = serde_json::from_slice(&fs::read(plan)?)?;
    plan.step(name, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn profile_manifests() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("profiles-{}", std::process::id()));
        fs::create_dir(&root)?;
        let json = root.join("manifest.json");
        let legacy = root.join("manifest.nix");
        let paths = [json.clone(), legacy.clone()];
        let read = || {
            let mut pending = Pending::default();
            pending.find_packages(&paths)?;
            io::Result::Ok(pending)
        };
        assert!(read()?.packages.is_empty());
        fs::write(&legacy, r#"[ { name = "home-manager-path"; } ]"#)?;
        assert!(read()?.legacy);
        let package = "/nix/store/00000000000000000000000000000000-home-manager-path";
        fs::write(&json, serde_json::json!({
            "elements": {"one": {"storePaths": ["--option-home-manager-path", "/other", package]}}
        }).to_string())?;
        let found = read()?;
        assert_eq!(found.packages, [package]);
        assert!(!found.legacy);
        fs::write(&json, r#"{"elements":[{"storePaths":["/other"]}]}"#)?;
        assert!(read()?.packages.is_empty());
        fs::remove_dir_all(root)
    }

    #[test]
    fn cache_repair() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("bat-{}", std::process::id()));
        let cache = Cache {
            source: root.join("built"),
            target: root.join("installed"),
            files: vec![("themes.bin".into(), 6), ("metadata.yaml".into(), 7)],
        };
        fs::create_dir_all(&cache.source)?;
        fs::write(cache.source.join("themes.bin"), "themes")?;
        fs::write(cache.source.join("metadata.yaml"), "version")?;
        cache.install()?;
        let themes = cache.target.join("themes.bin");
        let meta = cache.target.join("metadata.yaml");
        let inode = themes.metadata()?.ino();
        cache.install()?;
        assert_eq!(themes.metadata()?.ino(), inode);
        fs::remove_file(&meta)?;
        cache.install()?;
        assert_eq!(fs::read(&meta)?, b"version");
        assert_eq!(themes.metadata()?.ino(), inode);
        fs::write(&themes, "stale")?;
        cache.install()?;
        assert_eq!(fs::read(&themes)?, b"themes");
        fs::remove_dir_all(root)
    }

    #[test]
    fn deferred_entries_follow_changed_hooks_on_every_boot() -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let home = std::env::temp_dir().join(format!("home-scripts-{}", std::process::id()));
        fs::create_dir(&home)?;
        let script = |name: &str| -> io::Result<PathBuf> {
            let path = home.join(name);
            fs::write(
                &path,
                format!(
                    "#!/bin/sh\necho {name} \"$newGenPath\" \"${{oldGenPath-none}}\" >> record\n"
                ),
            )?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
            Ok(path)
        };
        let mut plan = Plan {
            home: home.clone(),
            generation: "/new".into(),
            current: home.join("current"),
            files: home.join("files"),
            links: Vec::new(),
            profile: None,
            cache: None,
            manifests: Vec::new(),
            nix: home.join("nix"),
            hooks: vec![Hook {
                source: home.join("source"),
                target: home.join("missing"),
                script: script("hook")?,
            }],
            after_boot: vec![script("second")?, script("first")?],
        };
        let record = home.join("record");
        let first = plan.apply()?;
        assert!(!record.exists());
        assert!(first.needed(&plan));
        first.run(&plan)?;
        let repeat = plan.apply()?;
        assert!(repeat.hooks.is_empty());
        assert!(repeat.needed(&plan));
        repeat.run(&plan)?;
        assert_eq!(fs::read_to_string(record)?,
            "hook /new none\nsecond /new none\nfirst /new none\nsecond /new /new\nfirst /new /new\n");
        plan.after_boot.clear();
        assert!(!plan.apply()?.needed(&plan));
        fs::remove_dir_all(home)
    }

    #[test]
    fn leftovers_at_the_temporary_name() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("home-left-{}", std::process::id()));
        let temporary = root.join(format!(".hm-{}", std::process::id()));
        for kind in ["file", "link", "directory"] {
            fs::create_dir(&root)?;
            match kind {
                "file" => fs::write(&temporary, "mine")?,
                "link" => symlink("elsewhere", &temporary)?,
                _ => fs::create_dir(&temporary)?,
            }
            link(&root.join("new"), Path::new("source"))?;
            assert!(points(&root.join("new"), Path::new("source")), "{kind}");
            assert!(temporary.symlink_metadata().is_ok(), "{kind}");
            assert_eq!(fs::read_dir(&root)?.count(), 2, "{kind}");
            fs::remove_dir_all(&root)?;
        }
        Ok(())
    }

    #[test]
    fn generations() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("home-{}", std::process::id()));
        let home = root.join("user");
        let files = root.join("new/home-files");
        fs::create_dir_all(home.join("real"))?;
        symlink("real", home.join("tree"))?;
        fs::create_dir_all(files.join("tree"))?;
        fs::write(files.join("tree/new"), "one")?;
        fs::write(files.join("note"), "two")?;
        fs::write(home.join("note"), "mine")?;
        let mut plan = Plan {
            current: home.join("current"),
            profile: Some(home.join("profiles/home-manager")),
            after_boot: Vec::new(),
            home: home.clone(),
            generation: root.join("new"),
            files: files.clone(),
            cache: None,
            nix: root.join("nix"),
            manifests: vec![home.join("manifest.json")],
            links: ["tree/new", "note"]
                .map(|target| Link {
                    target: target.into(),
                    force: false,
                    backup: None,
                    overwrite: false,
                })
                .into(),
            hooks: vec![Hook {
                target: home.join("note"),
                source: files.join("note"),
                script: "hook".into(),
            }],
        };
        assert!(plan.apply().is_err());
        assert!(!home.join("tree/new").exists());
        plan.links[1].backup = Some(home.join("note.bak"));
        assert_eq!(plan.apply()?.hooks, [0]);
        assert_eq!(fs::read(home.join("note.bak"))?, b"mine");
        assert!(points(&home.join("real/new"), &files.join("tree/new")));
        let inode = || home.join("note").symlink_metadata().unwrap().ino();
        let before = inode();
        // An unchanged generation must never consult the manifest.
        fs::write(home.join("manifest.json"), "invalid")?;
        assert!(plan.apply()?.hooks.is_empty());
        assert_eq!(before, inode());
        fs::remove_file(home.join("tree/new"))?;
        assert!(plan.apply()?.hooks.is_empty());
        assert!(home.join("tree/new").exists());
        fs::remove_file(home.join("manifest.json"))?;
        let old = root.join("old");
        fs::create_dir_all(old.join("home-files/gone/sub"))?;
        fs::write(old.join("home-files/gone/sub/file"), "")?;
        fs::create_dir_all(home.join("gone/sub"))?;
        symlink(
            "/nix/store/old-home-manager-files/gone/sub/file",
            home.join("gone/sub/file"),
        )?;
        link(&plan.current, &old)?;
        assert!(plan.apply()?.hooks.is_empty());
        assert!(!home.join("gone").exists());
        fs::remove_file(home.join("note"))?;
        fs::write(home.join("note"), "collision")?;
        assert!(plan.apply().is_err());
        // Home Manager's check passes a file like the new one, and its link
        // step then moves it over the backup.
        fs::copy(files.join("note"), home.join("note"))?;
        assert!(plan.apply()?.hooks.is_empty());
        assert!(points(&home.join("note"), &files.join("note")));
        assert_eq!(
            fs::read(home.join("note.bak"))?,
            fs::read(files.join("note"))?
        );
        fs::remove_file(home.join("note"))?;
        fs::write(home.join("note"), "collision")?;
        plan.links[1].backup = None;
        plan.links[1].force = true;
        assert_eq!(plan.apply()?.hooks, [0]);
        assert!(points(&home.join("note"), &files.join("note")));
        fs::remove_dir_all(root)
    }

    #[test]
    fn steps_do_what_the_whole_does() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("home-steps-{}", std::process::id()));
        let generation = root.join("new");
        let files = generation.join("home-files");
        fs::create_dir_all(&files)?;
        fs::write(files.join("note"), "two")?;
        let old = root.join("old");
        fs::create_dir_all(old.join("home-files"))?;
        fs::write(old.join("home-files/gone"), "")?;
        let plan = |home: PathBuf| Plan {
            current: home.join("current"),
            profile: Some(home.join("profiles/home-manager")),
            after_boot: Vec::new(),
            generation: generation.clone(),
            files: files.clone(),
            cache: None,
            nix: root.join("nix"),
            manifests: vec![home.join("manifest.json")],
            links: vec![Link {
                target: "note".into(),
                force: false,
                backup: None,
                overwrite: false,
            }],
            hooks: Vec::new(),
            home,
        };
        let homes = ["whole", "steps"].map(|name| plan(root.join(name)));
        for plan in &homes {
            fs::create_dir(&plan.home)?;
            symlink(
                "/nix/store/old-home-manager-files/gone",
                plan.home.join("gone"),
            )?;
            symlink(&old, &plan.current)?;
        }
        let [whole, steps] = &homes;
        whole.apply()?;
        let profile = steps.profile.as_deref();
        for (name, path) in [
            ("check", None),
            ("profile", profile),
            ("link", None),
            ("packages", None),
            ("cache", None),
            ("root", Some(steps.current.as_path())),
        ] {
            assert!(!points(&steps.current, &generation), "{name}");
            steps.step(name, path)?;
        }
        let look = |home: &Path| -> io::Result<Vec<_>> {
            let links = ["note", "gone", "current", "profiles/home-manager"];
            Ok(links.map(|name| fs::read_link(home.join(name)).ok()).into())
        };
        assert_eq!(look(&whole.home)?, look(&steps.home)?);
        assert_eq!(look(&steps.home)?[1], None);
        assert!(steps.step("other", None).is_err());

        // A collision ends the check before anything changes.
        fs::remove_file(steps.home.join("note"))?;
        fs::write(steps.home.join("note"), "mine")?;
        assert!(steps.step("check", None).is_err());
        assert!(steps.step("link", None).is_err());
        assert_eq!(fs::read(steps.home.join("note"))?, b"mine");

        // What is left for after the boot needs the generation.
        let pending = |check| Pending {
            check,
            ..Pending::default()
        };
        assert!(pending(true).run(steps).is_ok());
        link(&steps.current, &old)?;
        assert!(pending(true).run(steps).is_err());
        assert!(pending(false).run(steps).is_ok());
        fs::remove_dir_all(root)
    }
}
