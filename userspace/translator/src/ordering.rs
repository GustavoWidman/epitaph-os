//! The ELF loader copies every segment into fresh anonymous pages. Only
//! the initial dispatcher owns this proof, never arbitrary cache users.

use crate::dispatch::Cache;
use abi::{MapFlags, Sysno};
use translate::{Arch, Features};

pub(crate) struct Translations {
    pub cache: Cache,
    features: Features,
}

impl Translations {
    pub fn fresh(guest: Arch, host: Arch, ordered: bool) -> Self {
        let mut features = crate::host::features();
        features.private_memory = guest == Arch::X86 && host == Arch::Arm && !ordered;
        Self {
            cache: Cache::reserved(),
            features,
        }
    }

    pub fn features(&self) -> Features {
        self.features
    }

    /// Drop all links and exit tokens while the only guest is stopped,
    /// before a call could expose data to another thread. A file can
    /// change even under a read-only or private mapping. Treat failed
    /// attempts conservatively and never infer privacy from munmap.
    pub fn before_call(&mut self, call: Option<Sysno>, args: [u64; 6]) {
        if !self.features.private_memory {
            return;
        }
        // Placement flags such as MAP_FIXED cannot turn private
        // anonymous pages into a shared or file-backed mapping.
        let kind = MapFlags::MAP_TYPE | MapFlags::MAP_ANONYMOUS;
        let private = MapFlags::MAP_PRIVATE | MapFlags::MAP_ANONYMOUS;
        match call {
            Some(Sysno::mmap) if (args[3] as u32 & kind.0) != private.0 => {}
            Some(Sysno::clone | Sysno::clone3 | Sysno::vfork | Sysno::shmat) => {}
            _ => return,
        }
        #[cfg(feature = "profile")]
        eprintln!(
            "profile ordered call={call:?} flags={:#x} units={}",
            args[3],
            self.cache.len()
        );
        self.cache.flush();
        self.features.private_memory = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use translate::unit;

    fn populate(t: &mut Translations) {
        let u = unit(Arch::X86, Arch::Arm, t.features(), 1, 0, |_| {
            Some(&[0x0f, 0x05])
        })
        .unwrap();
        t.cache.insert(1, u).unwrap();
        assert_eq!(t.cache.base(), 1);
    }

    #[test]
    fn sharing_is_a_one_way_cache_boundary() {
        for (op, flags) in [
            (Sysno::mmap, 1),
            (Sysno::mmap, 2),
            (Sysno::mmap, 0x21),
            (Sysno::mmap, 0x23),
            (Sysno::clone, 0),
            (Sysno::clone3, 0),
            (Sysno::shmat, 0),
            (Sysno::vfork, 0),
        ] {
            let mut t = Translations::fresh(Arch::X86, Arch::Arm, false);
            populate(&mut t);
            for private in [0x22, 0x32] {
                t.before_call(Some(Sysno::mmap), [0, 4096, 3, private, 0, 0]);
            }
            assert!(t.features().private_memory);
            assert_eq!(t.cache.get(1), Some(0));
            let args = [0, 4096, 1, flags, 0, 0];
            t.before_call(Some(op), args);
            assert_eq!(t.cache.get(1), None);
            assert_eq!(t.cache.base(), 0);
            assert_eq!(t.cache.len(), 0);
            populate(&mut t);
            t.before_call(Some(Sysno::munmap), args);
            t.before_call(Some(op), args);
            assert!(!t.features().private_memory);
            assert_eq!(t.cache.get(1), Some(0));
        }
    }

    #[test]
    fn only_a_fresh_x86_guest_on_arm_can_skip_ordering() {
        for (guest, host, ordered) in [
            (Arch::X86, Arch::Arm, true),
            (Arch::Arm, Arch::X86, false),
            (Arch::X86, Arch::X86, false),
        ] {
            assert!(
                !Translations::fresh(guest, host, ordered)
                    .features()
                    .private_memory
            );
        }
        assert!(!Features::default().private_memory);
    }
}
