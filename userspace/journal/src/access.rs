//! Route only by authenticated sender credentials. Never use a field in
//! the message, including a coredump's reported owner, to grant access.
use std::fs;
use std::path::Path;
use unit::journal::Origin;

#[derive(Clone, Copy, Debug)]
pub struct Access {
    pub group: Option<u32>,
    pub system_uid_max: u32,
}

impl Access {
    pub fn read(root: &Path) -> Self {
        let group = fs::read_to_string(root.join("etc/group"))
            .ok()
            .and_then(|text| {
                text.lines().find_map(|line| {
                    let mut words = line.strip_prefix("systemd-journal:")?.split(':');
                    words.nth(1)?.parse::<u32>().ok().filter(|&n| n != u32::MAX)
                })
            });
        let mut system_uid_max = 999;
        if let Ok(text) = fs::read_to_string(root.join("etc/login.defs")) {
            for line in text.lines() {
                let mut words = line.split_whitespace();
                if words.next() == Some("SYS_UID_MAX") {
                    if let Some(n) = words
                        .next()
                        .and_then(|s| s.parse::<u32>().ok())
                        .filter(|&n| n != u32::MAX)
                    {
                        system_uid_max = n.max(1);
                    }
                }
            }
        }
        Self {
            group,
            system_uid_max,
        }
    }

    pub fn user(&self, origin: Origin) -> Option<u32> {
        let Origin::Process(sender) = origin else {
            return None;
        };
        let uid = sender.uid;
        // systemd 262 reserves greeters, dynamic users, nobody, container
        // allocations and foreign mappings for the system journal.
        if uid <= self.system_uid_max
            || matches!(uid,
                0xeca2..=0xed21 | 0xef00..=0xffef | 65534 | 65535 |
                0x0008_0000..=0x6fff_ffff | 0x7ffe_0000..=0x7ffe_ffff | u32::MAX
            )
        {
            None
        } else {
            Some(uid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unit::journal::Sender;

    #[test]
    fn reserved_ranges_and_unknown_credentials_are_system_records() {
        let acl = Access {
            group: Some(42),
            system_uid_max: 1099,
        };
        let classify = |uid| {
            acl.user(Origin::Process(Sender {
                uid,
                gid: 10,
                pid: 3,
            }))
        };
        for uid in [
            0,
            1000,
            1099,
            0xeca2,
            0xed21,
            0xef00,
            0xffef,
            65534,
            65535,
            0x80000,
            0x6fff_ffff,
            0x7ffe_0000,
            0x7ffe_ffff,
            u32::MAX,
        ] {
            assert_eq!(classify(uid), None)
        }
        for uid in [
            1100,
            0xeca1,
            0xed22,
            0xeeff,
            0xfff0,
            65536,
            0x7ffff,
            0x7000_0000,
            0x7ffd_ffff,
            0x7fff_0000,
        ] {
            assert_eq!(classify(uid), Some(uid))
        }
        assert_eq!(acl.user(Origin::Unknown), None);
        assert_eq!(acl.user(Origin::Manager), None);
    }
}
