//! What a process gives up before it runs its program: the user and groups
//! it has, its capabilities, and the system calls it may make.

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;

use abi::Personality;
use unit::config::exec::{Exec, ALL_CAPABILITIES};
use unit::config::sandbox::{Keyring, PrivateUsers};
use unit::dynamic::DynamicUsers;
use unit::mounts::id_map;
use unit::name::Name;
use unit::seccomp;

use super::directories;
use super::failure::{
    Failure, Step, CAPABILITIES, GROUP, KEYRING, NO_NEW_PRIVILEGES, SECCOMP, SECURE_BITS, USER,
};
use crate::namespaces as ns;
use crate::sys::{self, check};
use crate::users::{self, User};

/// Who the process becomes.
pub struct Identity {
    pub user: Option<User>,
    pub gid: Option<u32>,
    pub groups: Vec<u32>,
}

const CAP_SETPCAP: u64 = 1 << 8;
const CAP_SYS_ADMIN: u64 = 1 << 21;

impl Identity {
    /// Who the processes of `unit` become. `given` are the users that exist
    /// only while services run.
    pub fn find(unit: &Name, exec: &Exec, given: &mut DynamicUsers) -> Result<Identity, Failure> {
        let mut dynamic = |name: &str| {
            let owners = directories::owners(exec);
            let id = given.take(name, unit, owners, users::is_taken());
            id.map(|id| users::dynamic(name, id))
                .ok_or_else(|| Failure {
                    status: USER,
                    problem: "find a number for its user".to_string(),
                })
        };
        let known = exec.user.as_deref().map(|name| (name, users::user(name)));
        let user = match known {
            Some((_, Some(user))) => Some(user),
            Some((name, None)) if exec.dynamic_user => Some(dynamic(name)?),
            Some((name, None)) => {
                return Err(Failure {
                    status: USER,
                    problem: format!("find the user {name}"),
                })
            }
            None if exec.pam_name.is_some() => users::user("root"),
            None => None,
        };
        let find = |name: &String| {
            users::group(name).ok_or_else(|| Failure {
                status: GROUP,
                problem: format!("find the group {name}"),
            })
        };
        let gid = match &exec.group {
            // The group of a dynamic user has its name.
            Some(name) if exec.dynamic_user && users::group(name).is_none() => {
                user.as_ref().map(|user| user.gid)
            }
            Some(name) => Some(find(name)?),
            None => user.as_ref().map(|user| user.gid),
        };
        let mut groups: Vec<u32> = exec
            .supplementary_groups
            .iter()
            .map(find)
            .collect::<Result<_, _>>()?;
        if let Some(user) = &user {
            groups.extend(users::memberships(&user.name));
            groups.extend(gid);
        }
        groups.sort_unstable();
        groups.dedup();
        Ok(Identity { user, gid, groups })
    }

    pub fn uid(&self) -> Option<u32> {
        self.user.as_ref().map(|user| user.uid)
    }

    /// Merges supplementary groups acquired from PAM with the unit's groups.
    pub fn merge_groups(&mut self, extra: &[u32]) {
        self.groups.extend_from_slice(extra);
        self.groups.sort_unstable();
        self.groups.dedup();
    }

    /// Takes on the groups.
    pub fn enter_groups(&self) -> Result<(), Failure> {
        let groups = &self.groups;
        if self.user.is_none() && self.gid.is_none() && groups.is_empty() {
            return Ok(());
        }
        // SAFETY: the pointer and length are those of `groups`.
        check(unsafe { libc::setgroups(groups.len() as _, groups.as_ptr()) })
            .step(GROUP, || "set the supplementary groups".to_string())?;
        if let Some(gid) = self.gid {
            // SAFETY: no pointers.
            check(unsafe { libc::setresgid(gid, gid, gid) })
                .step(GROUP, || "set Group".to_string())?;
        }
        Ok(())
    }

    /// Gives the process a session keyring that nobody else has, owned by
    /// who it becomes. A kernel without keyrings has none to keep apart.
    pub fn join_keyring(&self, mode: Keyring) -> Result<(), Failure> {
        const JOIN_SESSION_KEYRING: i32 = 1;
        const LINK: i32 = 8;
        const SESSION_KEYRING: i32 = -3;
        const USER_KEYRING: i32 = -4;
        if mode == Keyring::Inherit {
            return Ok(());
        }
        let keyctl = |operation: i32, first: i32, second: i32| {
            // SAFETY: no pointers but a null one.
            let result = unsafe { libc::syscall(libc::SYS_keyctl, operation, first, second, 0, 0) };
            check(result as i32).map(drop)
        };
        // The real ids own what the kernel makes.
        let own = |uid: u32, gid: u32| -> io::Result<()> {
            // SAFETY: no pointers.
            unsafe {
                check(libc::setregid(gid, u32::MAX))?;
                check(libc::setreuid(uid, u32::MAX)).map(drop)
            }
        };
        let (uid, gid) = (self.uid().unwrap_or(0), self.gid.unwrap_or(0));
        let join = || -> io::Result<()> {
            own(uid, gid)?;
            let joined = keyctl(JOIN_SESSION_KEYRING, 0, 0);
            let unavailable = [libc::ENOSYS, libc::EPERM, libc::EACCES, libc::EDQUOT];
            let joined = match joined {
                Err(error)
                    if error
                        .raw_os_error()
                        .is_some_and(|it| unavailable.contains(&it)) =>
                {
                    Ok(())
                }
                Ok(()) if mode == Keyring::Shared => keyctl(LINK, USER_KEYRING, SESSION_KEYRING),
                joined => joined,
            };
            own(0, 0)?;
            joined
        };
        join().step(KEYRING, || "set up the keyring".to_string())
    }
}

/// Puts the process into a user namespace of its own, where the ids `users`
/// says are the same as outside and nobody else is anybody.
pub fn enter_user_namespace(users: PrivateUsers, identity: &Identity) -> Result<(), Failure> {
    let uids = id_map(users, identity.uid().unwrap_or(0));
    let gids = id_map(users, identity.gid.unwrap_or(0));
    let (Some(uids), Some(gids)) = (uids, gids) else {
        return Ok(());
    };
    let own = std::process::id();
    let enter = || -> io::Result<()> {
        // Who writes the maps needs its capabilities outside, which this
        // process loses by going in.
        let (entered, enter) = sys::pipe()?;
        let (mapped, map) = sys::pipe()?;
        // SAFETY: this process has one thread, so the child may do anything.
        let writer = check(unsafe { libc::fork() })?;
        if writer == 0 {
            drop((enter, mapped));
            let done = sys::receive_byte(&entered) && write_maps(own, users, &uids, &gids).is_ok();
            if done {
                let _ = sys::write_all(map.as_raw_fd(), b"!");
            }
            // SAFETY: ends this process without running what its parent
            // registered.
            unsafe { libc::_exit(0) };
        }
        drop((entered, map));
        let result = ns::unshare(libc::CLONE_NEWUSER);
        if result.is_ok() {
            sys::write_all(enter.as_raw_fd(), b"!")?;
        }
        drop(enter);
        let mut said = [0u8; 1];
        let done = fs::File::from(mapped).read(&mut said);
        // SAFETY: no pointers but a null one.
        sys::retry(|| check(unsafe { libc::waitpid(writer, std::ptr::null_mut(), 0) }))?;
        result?;
        match done {
            Ok(1) => Ok(()),
            _ => Err(io::Error::other("its ids cannot be mapped")),
        }
    };
    enter().step(USER, || "make a user namespace".to_string())
}

fn write_maps(pid: u32, users: PrivateUsers, uids: &str, gids: &str) -> io::Result<()> {
    let write = |file: &str, text: &str| {
        let path = format!("/proc/{pid}/{file}");
        let mut file = fs::OpenOptions::new().write(true).open(path)?;
        // In one call: the kernel takes a map only once.
        file.write_all(text.as_bytes())
    };
    if users != PrivateUsers::Full {
        write("setgroups", "deny")?;
    }
    write("gid_map", gids)?;
    write("uid_map", uids)
}

/// The privilege and seccomp settings applied after PAM and mount setup.
pub struct Confinement {
    pub bounding: Option<u64>,
    pub ambient: u64,
    pub secure_bits: u32,
    pub no_new_privileges: bool,
    pub memory_deny_write_execute: bool,
    pub allows_dropping: bool,
    pub filter_plain: Option<Vec<bpf::Instruction>>,
    pub filter_mdwe: Option<Vec<bpf::Instruction>>,
}

impl Confinement {
    pub fn from_exec(exec: &Exec) -> Confinement {
        let mdwe = exec.sandbox.memory_deny_write_execute;
        Confinement {
            bounding: exec.bounding,
            ambient: exec.ambient,
            secure_bits: exec.sandbox.secure_bits,
            no_new_privileges: exec.no_new_privileges,
            memory_deny_write_execute: mdwe,
            allows_dropping: exec.has_filter() && seccomp::allows_dropping(exec, PERSONALITY),
            filter_plain: seccomp::compile(exec, PERSONALITY, false),
            filter_mdwe: mdwe
                .then(|| seccomp::compile(exec, PERSONALITY, true))
                .flatten(),
        }
    }

    pub fn has_filter(&self) -> bool {
        self.filter_plain.is_some() || self.filter_mdwe.is_some()
    }
}

/// What is left to do with the rights that [`give_up`] kept.
pub struct Rights {
    /// Capabilities that are only there to load the filter with.
    borrowed: u64,
    bounding: u64,
    ambient: u64,
    has_admin: bool,
}

/// Gives up all capabilities but those the unit leaves, and with `user` root.
pub fn give_up(confinement: &Confinement, user: Option<u32>) -> Result<Rights, Failure> {
    let known = known_capabilities();
    let bounding = known & confinement.bounding.unwrap_or(ALL_CAPABILITIES);
    let user = user.filter(|uid| *uid != 0);
    // A filter needs CAP_SYS_ADMIN or no_new_privs, which would change what
    // set-user-ID programs do for the service. So the capability stays until
    // the filter is loaded, if that lets it be dropped after.
    let keeps = user.is_some() && confinement.allows_dropping;
    let borrowed = if keeps {
        CAP_SYS_ADMIN | CAP_SETPCAP
    } else {
        0
    };
    drop_bounding(known & !(bounding | borrowed))?;
    let ambient = confinement.ambient & bounding;
    let capabilities = |held: u64| {
        set_capabilities(held, ambient).step(CAPABILITIES, || "set the capabilities".to_string())
    };
    let mut held = known;
    if let Some(uid) = user {
        let bits = if confinement.secure_bits == 0 {
            0
        } else {
            CAP_SETPCAP
        };
        held = ambient | borrowed | bits;
        let keep = |on: u64| {
            prctl(libc::PR_SET_KEEPCAPS, on, 0)
                .step(CAPABILITIES, || "keep capabilities".to_string())
        };
        if held != 0 {
            keep(1)?;
        }
        // SAFETY: no pointers.
        check(unsafe { libc::setresuid(uid, uid, uid) }).step(USER, || "set User".to_string())?;
        if held != 0 {
            keep(0)?;
            // All others went with root's user ID, or go now.
            capabilities(held)?;
        }
    } else if ambient != 0 {
        capabilities(held)?;
    }
    for capability in (0..64).filter(|bit| ambient & 1 << bit != 0) {
        prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_RAISE as _,
            capability,
        )
        .step(CAPABILITIES, || "set AmbientCapabilities".to_string())?;
    }
    Ok(Rights {
        borrowed,
        bounding,
        ambient,
        has_admin: held & CAP_SYS_ADMIN != 0,
    })
}

/// Closes the ways to more privileges and loads the system call filter.
/// Afterwards the process does what the filter allows.
pub fn lock(confinement: &Confinement, rights: &Rights) -> Result<(), Failure> {
    let wanted = confinement.secure_bits;
    // SAFETY: no pointers.
    let bits = unsafe { libc::prctl(libc::PR_GET_SECUREBITS) };
    if bits != wanted as i32 {
        prctl(libc::PR_SET_SECUREBITS, wanted.into(), 0)
            .step(SECURE_BITS, || "set SecureBits".to_string())?;
    }
    let drop_borrowed = || {
        set_capabilities(rights.ambient, rights.ambient)
            .step(CAPABILITIES, || "set the capabilities".to_string())
    };
    if wanted != 0 && rights.borrowed == 0 && !rights.has_admin {
        drop_borrowed()?;
    }
    if confinement.no_new_privileges || confinement.has_filter() && !rights.has_admin {
        prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0)
            .step(NO_NEW_PRIVILEGES, || "set NoNewPrivileges".to_string())?;
    }
    filter(confinement)?;
    if rights.borrowed != 0 {
        drop_bounding(rights.borrowed & !rights.bounding)?;
        drop_borrowed()?;
    }
    Ok(())
}

fn drop_bounding(capabilities: u64) -> Result<(), Failure> {
    // The one that allows this goes last.
    let order = (0..64).filter(|bit| 1 << bit != CAP_SETPCAP);
    for capability in order.chain([CAP_SETPCAP.trailing_zeros().into()]) {
        if capabilities & 1 << capability != 0 {
            prctl(libc::PR_CAPBSET_DROP, capability, 0)
                .step(CAPABILITIES, || "set CapabilityBoundingSet".to_string())?;
        }
    }
    Ok(())
}

pub fn prctl(option: i32, first: u64, second: u64) -> io::Result<()> {
    // SAFETY: none of the options used takes a pointer.
    check(unsafe { libc::prctl(option, first, second, 0u64, 0u64) }).map(drop)
}

/// The capabilities this kernel has. `/proc` would say too, but the service
/// may not have one.
fn known_capabilities() -> u64 {
    let last = (0..ALL_CAPABILITIES.count_ones()).rfind(|capability| {
        // SAFETY: no pointers.
        unsafe { libc::prctl(libc::PR_CAPBSET_READ, *capability as libc::c_ulong) >= 0 }
    });
    last.map_or(0, |last| u64::MAX >> (63 - last))
}

fn set_capabilities(held: u64, inheritable: u64) -> io::Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION_3: u32 = 0x2008_0522;
    let header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let part = |shift: u32| Data {
        effective: (held >> shift) as u32,
        permitted: (held >> shift) as u32,
        inheritable: (inheritable >> shift) as u32,
    };
    let data = [part(0), part(32)];
    // SAFETY: the structures are the kernel's and outlive the call.
    let result = unsafe { libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) };
    check(result as i32).map(drop)
}

pub(super) const PERSONALITY: Personality = match cfg!(target_arch = "x86_64") {
    true => Personality::LinuxX86_64,
    false => Personality::LinuxAarch64,
};

fn filter(confinement: &Confinement) -> Result<(), Failure> {
    const PR_SET_MDWE: i32 = 65;
    const REFUSE_EXEC_GAIN: u64 = 1;
    let keeps_memory =
        confinement.memory_deny_write_execute && prctl(PR_SET_MDWE, REFUSE_EXEC_GAIN, 0).is_ok();
    let program = match keeps_memory {
        true => confinement.filter_mdwe.as_deref(),
        false => confinement.filter_plain.as_deref(),
    };
    let Some(program) = program else {
        return Ok(());
    };
    let program = libc::sock_fprog {
        len: program.len() as u16,
        // An `Instruction` is laid out as the kernel's `sock_filter`.
        filter: program.as_ptr().cast_mut().cast(),
    };
    const SET_MODE_FILTER: u32 = 1;
    // SAFETY: the program and its instructions outlive the call.
    let result =
        unsafe { libc::syscall(libc::SYS_seccomp, SET_MODE_FILTER, 0, &raw const program) };
    check(result as i32)
        .map(drop)
        .step(SECCOMP, || "load the system call filter".to_string())
}
