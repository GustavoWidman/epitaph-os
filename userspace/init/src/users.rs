//! Users and groups, from `/etc/passwd` and `/etc/group`.

use std::fs;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

/// The fields of each line of a colon-separated file.
fn lines(path: &str) -> Vec<Vec<String>> {
    let text = fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .map(|line| line.split(':').map(str::to_string).collect())
        .collect()
}

/// A user by name or number.
pub fn user(who: &str) -> Option<User> {
    if who == "root" || who == "0" {
        return Some(User {
            name: "root".to_string(),
            uid: 0,
            gid: 0,
            home: "/root".to_string(),
            shell: "/bin/sh".to_string(),
        });
    }
    let number: Option<u32> = who.parse().ok();
    lines("/etc/passwd").into_iter().find_map(|fields| {
        let [name, _, uid, gid, _, home, shell] = <[String; 7]>::try_from(fields).ok()?;
        let uid = uid.parse().ok()?;
        (name == who || number == Some(uid)).then_some(User {
            name,
            uid,
            gid: gid.parse().ok()?,
            home,
            shell,
        })
    })
}

/// The number of a group by name or number.
pub fn group(who: &str) -> Option<u32> {
    if who == "root" {
        return Some(0);
    }
    let named = lines("/etc/group").into_iter().find_map(|fields| {
        let matches = fields.first().is_some_and(|name| name == who);
        matches.then(|| fields.get(2)?.parse().ok())?
    });
    named.or_else(|| who.parse().ok())
}

/// The name of a group by number.
pub fn group_name(gid: u32) -> Option<String> {
    if gid == 0 {
        return Some("root".to_string());
    }
    lines("/etc/group").into_iter().find_map(|fields| {
        let number: u32 = fields.get(2)?.parse().ok()?;
        (number == gid).then(|| fields.first().cloned())?
    })
}

/// The groups that list `user` as a member.
pub fn memberships(user: &str) -> Vec<u32> {
    lines("/etc/group")
        .into_iter()
        .filter_map(|fields| {
            let member = fields.get(3)?.split(',').any(|member| member == user);
            member.then(|| fields.get(2)?.parse().ok())?
        })
        .collect()
}

/// The range systemd takes the numbers of dynamic users from.
const DYNAMIC: std::ops::RangeInclusive<u32> = 61184..=65519;

/// The user of a service with `DynamicUser=`: the same number whenever the
/// service has the same name, unless a user has it.
pub fn dynamic(name: &str) -> User {
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    let count = DYNAMIC.end() - DYNAMIC.start() + 1;
    let first = (hash % u64::from(count)) as u32;
    let taken: Vec<u32> = lines("/etc/passwd")
        .iter()
        .filter_map(|fields| fields.get(2)?.parse().ok())
        .collect();
    let uid = (0..count)
        .map(|step| DYNAMIC.start() + (first + step) % count)
        .find(|uid| !taken.contains(uid))
        .unwrap_or(DYNAMIC.start() + first);
    User {
        name: name.to_string(),
        uid,
        gid: uid,
        home: "/".to_string(),
        shell: "/sbin/nologin".to_string(),
    }
}
