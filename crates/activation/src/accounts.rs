//! Apply the JSON used by NixOS's update-users-groups.pl. The order of
//! declarations matters for allocation, even though the files sort by ID.

use crate::{destination, invalid, replace};
use serde::Deserialize;
use sha_crypt::{PasswordHasher, ShaCrypt};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Spec {
    mutable_users: bool,
    groups: Vec<Group>,
    users: Vec<User>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Group {
    name: String,
    gid: Option<u32>,
    members: Set<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct User {
    name: String,
    uid: Option<u32>,
    group: String,
    description: String,
    home: String,
    home_mode: String,
    create_home: bool,
    is_system_user: bool,
    shell: Option<String>,
    password: Option<String>,
    hashed_password: Option<String>,
    hashed_password_file: Option<String>,
    initial_password: Option<String>,
    initial_hashed_password: Option<String>,
    expires: Option<String>,
    sub_uid_ranges: Vec<UidRange>,
    sub_gid_ranges: Vec<GidRange>,
    auto_sub_uid_gid_range: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct UidRange {
    start_uid: Option<u32>,
    count: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct GidRange {
    start_gid: Option<u32>,
    count: Option<u32>,
}

fn read(root: &Path, path: &str) -> io::Result<String> {
    match fs::read_to_string(destination(root, path)?) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        result => result,
    }
}

// Host tests can check modes and requested IDs without running as root.
type Chown = fn(&File, u32, u32) -> io::Result<()>;

struct Output<'a> {
    root: &'a Path,
    chown: Chown,
}

impl Output<'_> {
    fn save(&self, path: &str, data: &str, shadow: Option<(u32, u32)>) -> io::Result<()> {
        let target = destination(self.root, path)?;
        // Replace links rather than comparing the file they point to.
        if fs::symlink_metadata(&target).is_ok_and(|meta| {
            meta.is_file()
                && shadow.is_none_or(|(uid, gid)| {
                    meta.uid() == uid && meta.gid() == gid && meta.mode() & 0o7777 == 0o640
                })
        }) && fs::read(&target).is_ok_and(|bytes| bytes == data.as_bytes())
        {
            return Ok(());
        }
        replace(&target, |tmp| {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(tmp)?;
            file.write_all(data.as_bytes())?;
            let (uid, gid) = shadow.unwrap_or_default();
            (self.chown)(&file, uid, gid)?;
            file.set_permissions(Permissions::from_mode(if shadow.is_some() {
                0o640
            } else {
                0o644
            }))
        })
    }

    // Homes may be links to another filesystem. Follow them for the
    // directory itself, keeping the stricter path checks on file writes.
    fn home(&self, name: &str, uid: u32, gid: u32, mode: &str, problems: &mut Vec<String>) {
        let prepare = || -> io::Result<()> {
            let mode = u32::from_str_radix(if mode.is_empty() { "0" } else { mode }, 8)
                .map_err(|_| invalid("invalid home mode"))?;
            let relative = name.strip_prefix('/').ok_or_else(|| invalid(name))?;
            if relative.is_empty() || relative.split('/').any(|s| s == "..") {
                return Err(invalid(name));
            }
            let path = self.root.join(relative);
            fs::create_dir_all(&path)?;
            let home = File::options()
                .read(true)
                .custom_flags(libc::O_DIRECTORY)
                .open(path)?;
            (self.chown)(&home, uid, gid)?;
            home.set_permissions(Permissions::from_mode(mode))
        };
        if let Err(e) = prepare() {
            problems.push(format!("cannot prepare home {name}: {e}"));
        }
    }
}

struct Pool {
    previous: Map<String, u32>,
    reserved: Set<u32>,
    used: Set<u32>,
}

impl Pool {
    fn load(root: &Path, path: &str) -> io::Result<Self> {
        let previous: Map<String, u32> = match fs::read(destination(root, path)?) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Map::new(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            reserved: previous.values().copied().collect(),
            previous,
            used: Set::new(),
        })
    }

    fn allocate(&mut self, ids: impl Iterator<Item = u32>) -> io::Result<u32> {
        for id in ids {
            if !self.reserved.contains(&id) && self.used.insert(id) {
                return Ok(id);
            }
        }
        Err(invalid("out of free UIDs or GIDs"))
    }
}

// Keep the unmodified fields of locally created accounts, including the
// password marker in passwd and the order of members of a local group.
struct Table {
    kind: &'static str,
    path: &'static str,
    id: &'static str,
    pool: Pool,
    current: Map<String, Vec<String>>,
    declared: Set<String>,
    rows: Map<String, Vec<String>>,
}

impl Table {
    fn load(
        root: &Path,
        kind: &'static str,
        path: &'static str,
        id: &'static str,
        problems: &mut Vec<String>,
    ) -> io::Result<Self> {
        let mut pool = Pool::load(root, &format!("/var/lib/nixos/{}-map", id.to_lowercase()))?;
        let mut current = Map::new();
        let width = if kind == "group" { 4 } else { 7 };
        for (i, line) in read(root, path)?.lines().enumerate() {
            let mut fields: Vec<_> = line.split(':').take(width).map(String::from).collect();
            fields.resize(width, String::new());
            // Perl's int accepts a leading decimal number. Never turn
            // an unusable ID into an accidental root account.
            let digits = fields[2]
                .trim_start()
                .trim_start_matches('+')
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap_or_default();
            let Some(number) = digits.parse::<u32>().ok().filter(|n| *n != u32::MAX) else {
                problems.push(format!(
                    "{path}:{}: skipping row without a usable {id}",
                    i + 1
                ));
                continue;
            };
            fields[2] = number.to_string();
            pool.used.insert(number);
            current.insert(fields[0].clone(), fields);
        }
        let declared = read(root, &format!("/var/lib/nixos/declarative-{kind}s"))?
            .split_whitespace()
            .map(String::from)
            .collect();
        Ok(Self {
            kind,
            path,
            id,
            pool,
            current,
            declared,
            rows: Map::new(),
        })
    }

    fn assign(
        &mut self,
        name: &str,
        fixed: Option<u32>,
        system: bool,
        problems: &mut Vec<String>,
    ) -> io::Result<u32> {
        let (kind, id, path) = (self.kind, self.id, self.path);
        let range = if system { 400..=999 } else { 1000..=29999 };
        let value = if let Some(fields) = self.current.get(name) {
            let old = fields[2].parse().map_err(|_| invalid(path))?;
            if let Some(new) = fixed.filter(|n| *n != old) {
                problems.push(format!("warning: not applying {id} change of {kind} ‘{name}’ ({old} -> {new}) in {path}"));
            }
            old
        } else if let Some(value) = fixed {
            value
        } else if let Some(old) = self
            .pool
            .previous
            .get(name)
            .copied()
            .filter(|n| (kind == "group" || range.contains(n)) && self.pool.used.insert(*n))
        {
            problems.push(format!("reviving {kind} '{name}' with {id} {old}"));
            old
        } else if system {
            self.pool.allocate(range.rev())?
        } else {
            self.pool.allocate(range)?
        };
        self.pool.previous.insert(name.to_owned(), value);
        Ok(value)
    }

    fn finish(
        &mut self,
        out: &Output<'_>,
        mutable: bool,
        problems: &mut Vec<String>,
    ) -> io::Result<()> {
        let names = self.rows.keys().cloned().collect::<Vec<_>>().join(" ");
        out.save(
            &format!("/var/lib/nixos/declarative-{}s", self.kind),
            &names,
            None,
        )?;
        for (name, row) in std::mem::take(&mut self.current) {
            if self.rows.contains_key(&name) {
                continue;
            }
            if mutable && !self.declared.contains(&name) {
                self.rows.insert(name, row);
            } else {
                problems.push(format!("removing {} ‘{name}’", self.kind));
            }
        }
        let mut rows = self.rows.values().collect::<Vec<_>>();
        rows.sort_by_key(|row| row[2].parse::<u32>().unwrap());
        let mut data = String::new();
        for row in rows {
            data.push_str(&row.join(":"));
            data.push('\n');
        }
        out.save(
            &format!("/var/lib/nixos/{}-map", self.id.to_lowercase()),
            &serde_json::to_string(&self.pool.previous)?,
            None,
        )?;
        out.save(self.path, &data, None)
    }
}

fn hash(password: &str) -> io::Result<String> {
    // Six random bytes encode to the eight crypt-base64 characters used
    // by NixOS. crypt omits the field for its default round count.
    let salt = getrandom::u64().map_err(|_| io::Error::other("cannot generate password salt"))?;
    let hash = ShaCrypt::SHA512
        .hash_password_with_salt(password.as_bytes(), &salt.to_ne_bytes()[..6])
        .map_err(|_| invalid("cannot hash password"))?;
    Ok(hash.as_str().replace("$rounds=5000$", "$"))
}

impl User {
    fn password(&self, root: &Path, new: bool, problems: &mut Vec<String>) -> io::Result<String> {
        if let Some(path) = &self.hashed_password_file {
            match fs::read_to_string(root.join(path.trim_start_matches('/'))) {
                Ok(data) => {
                    let value = data.strip_suffix('\n').unwrap_or(&data);
                    if value.contains([':', '\n', '\r', '\0']) {
                        problems.push(format!(
                            "{} stays locked: {path} holds no password hash",
                            self.name
                        ));
                        return Ok("!".into());
                    }
                    return Ok(value.into());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    problems.push(format!("warning: password file ‘{path}’ does not exist"))
                }
                Err(e) => return Err(e),
            }
        } else if let Some(password) = &self.password {
            return hash(password);
        }
        if let Some(value) = &self.hashed_password {
            return Ok(value.clone());
        }
        if new {
            if let Some(password) = &self.initial_password {
                return hash(password);
            }
            if let Some(value) = &self.initial_hashed_password {
                return Ok(value.clone());
            }
        }
        Ok("!".into())
    }
}

fn days(date: &str) -> io::Result<String> {
    // Gregorian days since 1970-01-01, counting leap days at the end
    // of a March-based year (Howard Hinnant's days_from_civil).
    let mut fields = date.split('-').map(|f| f.parse::<i32>().ok());
    let [Some(y), Some(m @ 1..=12), Some(d @ 1..=31)] =
        std::array::from_fn(|_| fields.next().flatten())
    else {
        return Err(invalid("invalid account expiry"));
    };
    let year = y - i32::from(m <= 2);
    let month = (m + 9) % 12;
    Ok((365 * year + year.div_euclid(4) - year.div_euclid(100)
        + year.div_euclid(400)
        + (153 * month + 2) / 5
        + d
        - 719469)
        .to_string())
}

impl Spec {
    fn update(self, out: &Output<'_>, problems: &mut Vec<String>) -> io::Result<()> {
        if !self.users.iter().any(|u| u.name == "root")
            || !self.groups.iter().any(|g| g.name == "shadow")
        {
            return Err(invalid("missing root account or shadow group"));
        }
        let mut groups = Table::load(out.root, "group", "/etc/group", "GID", problems)?;
        let mut users = Table::load(out.root, "user", "/etc/passwd", "UID", problems)?;
        groups
            .pool
            .used
            .extend(self.groups.iter().filter_map(|g| g.gid));
        users
            .pool
            .used
            .extend(self.users.iter().filter_map(|u| u.uid));
        for group in self.groups {
            let name = group.name;
            let gid = groups.assign(&name, group.gid, true, problems)?;
            // users-groups.nix has folded extraGroups into members.
            let mut members = group.members;
            let mut password = "x".to_owned();
            if let Some(old) = groups.current.get(&name) {
                password.clone_from(&old[1]);
                if self.mutable_users {
                    members.extend(
                        old[3]
                            .split(',')
                            .filter(|m| !m.is_empty() && !users.declared.contains(*m))
                            .map(String::from),
                    );
                }
            }
            let members = members.into_iter().collect::<Vec<_>>().join(",");
            groups
                .rows
                .insert(name.clone(), vec![name, password, gid.to_string(), members]);
        }
        groups.finish(out, self.mutable_users, problems)?;

        let mut shadow = Map::new();
        for user in &self.users {
            let name = &user.name;
            let gid = if user.group.len() == 1 && user.group.as_bytes()[0].is_ascii_digit() {
                user.group.parse().unwrap()
            } else if let Some(group) = groups.rows.get(&user.group) {
                group[2].parse().unwrap()
            } else {
                problems.push(format!(
                    "warning: user ‘{name}’ has unknown group ‘{}’",
                    user.group
                ));
                65534
            };
            let uid = users.assign(name, user.uid, user.is_system_user, problems)?;
            let old = users.current.get(name);
            if user.create_home {
                out.home(&user.home, uid, gid, &user.home_mode, problems);
            }
            let password = user.password(out.root, old.is_none(), problems)?;
            let expires = user.expires.as_deref().map(days).transpose()?;
            shadow.insert(name.as_str(), (password, expires));
            let shell = user.shell.as_ref().or_else(|| old.map(|row| &row[6])).cloned().unwrap_or_else(|| {
                problems.push(format!("warning: no declarative or previous shell for ‘{name}’, setting shell to nologin"));
                "/run/current-system/sw/bin/nologin".into()
            });
            let marker = old.map_or_else(|| "x".into(), |row| row[1].clone());
            users.rows.insert(
                name.clone(),
                vec![
                    name.clone(),
                    marker,
                    uid.to_string(),
                    gid.to_string(),
                    user.description.clone(),
                    user.home.clone(),
                    shell,
                ],
            );
        }
        users.finish(out, self.mutable_users, problems)?;

        let mut data = String::new();
        let mut seen = Set::new();
        let old = read(out.root, "/etc/shadow")?;
        for line in old.lines() {
            if line.is_empty() {
                continue;
            }
            let mut fields: Vec<_> = line.split(':').take(9).collect();
            let name = fields[0];
            if !users.rows.contains_key(name) {
                continue;
            }
            fields.resize(9, "");
            if let Some((password, expires)) = shadow.get(name) {
                if !self.mutable_users {
                    fields[1] = password;
                }
                if let Some(date) = expires {
                    fields[7] = date;
                }
            }
            data.push_str(&fields.join(":"));
            data.push('\n');
            seen.insert(name);
        }
        // Perl iterates a hash for new entries. Pick a stable order and
        // retain the order already on disk on subsequent activations.
        for name in users.rows.keys().filter(|n| !seen.contains(n.as_str())) {
            let (password, expires) = shadow.get(name.as_str()).map_or(("!", ""), |(pwd, date)| {
                (pwd.as_str(), date.as_deref().unwrap_or(""))
            });
            data.push_str(&format!("{name}:{password}:1:::::{expires}:\n"));
        }
        let owner = |table: &Table, name: &str| {
            table
                .rows
                .get(name)
                .and_then(|r| r[2].parse().ok())
                .ok_or_else(|| invalid(name))
        };
        out.save(
            "/etc/shadow",
            &data,
            Some((owner(&users, "root")?, owner(&groups, "shadow")?)),
        )?;
        subordinate(out, &self.users, problems)
    }
}

fn subordinate(out: &Output<'_>, users: &[User], problems: &mut Vec<String>) -> io::Result<()> {
    const PATH: &str = "/var/lib/nixos/auto-subuid-map";
    let mut pool = Pool::load(out.root, PATH)?;
    let mut uids = Vec::new();
    let mut gids = Vec::new();
    for user in users {
        let name = &user.name;
        let number = |value: Option<u32>| value.map(|n| n.to_string()).unwrap_or_default();
        for r in &user.sub_uid_ranges {
            uids.push(format!(
                "{name}:{}:{}",
                number(r.start_uid),
                number(r.count)
            ));
        }
        for r in &user.sub_gid_ranges {
            gids.push(format!(
                "{name}:{}:{}",
                number(r.start_gid),
                number(r.count)
            ));
        }
        if user.auto_sub_uid_gid_range {
            let previous = pool.previous.get(name).copied();
            let start = match previous {
                Some(old) if pool.used.insert(old) => old,
                _ => pool.allocate((100000..100000 + 29000 * 65536).step_by(65536))?,
            };
            if let Some(old) = previous.filter(|n| *n != start) {
                problems.push(format!("warning: The subuids for '{name}' changed, as they coincided with the subuids of a different user (see /etc/subuid). \
                    The range now starts with {start} instead of {old}. \
                    If the subuids were used (e.g. with rootless container managers like podman), please change the ownership of affected files accordingly. \
                    Alternatively, to keep the old overlapping ranges, add this to the system configuration: \
                    users.users.{name}.subUidRanges = [{{startUid = {old}; count = 65536;}}]; \
                    users.users.{name}.subGidRanges = [{{startGid = {old}; count = 65536;}}];"));
            }
            pool.previous.insert(name.clone(), start);
            let line = format!("{name}:{start}:65536");
            uids.push(line.clone());
            gids.push(line);
        }
    }
    out.save("/etc/subuid", &(uids.join("\n") + "\n"), None)?;
    out.save("/etc/subgid", &(gids.join("\n") + "\n"), None)?;
    out.save(PATH, &(serde_json::to_string(&pool.previous)? + "\n"), None)
}

pub(super) fn update(root: &Path, path: &str, problems: &mut Vec<String>) -> io::Result<()> {
    let spec: Spec = serde_json::from_slice(&fs::read(path)?)?;
    let out = Output {
        root,
        chown: |file, uid, gid| fchown(file, Some(uid), Some(gid)),
    };
    // The two install commands that precede the Perl invocation.
    out.home("/root", 0, 0, "0700", problems);
    out.home("/home", 0, 0, "0755", problems);
    spec.update(&out, problems)
}

#[cfg(test)]
mod tests;
