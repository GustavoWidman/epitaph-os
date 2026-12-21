//! Handoff across the external dynamically linked PAM helper.
//!
//! Because PID 1 is a static musl binary, it cannot load glibc PAM modules in
//! process. To keep `pam_open_session` in the service's own PID (so modules
//! such as `pam_loginuid` and `pam_systemd` act on the tracked main process),
//! the forked child serializes the remaining post-PAM setup into a memfd,
//! execs `/etc/epitaph/pam` with a clean environment, and resumes the running
//! binary via `/proc/self/exe` once the helper has opened the session, forked
//! `(sd-pam)`, and written the updated PAM environment back.

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use bpf::Instruction;
use unit::codec::{Decoder, Encoder};
use unit::config::exec::WorkingDirectory;
use unit::config::sandbox::{PrivateUsers, ProtectHostname};
use unit::mounts::Plan;
use unit::words::Environment;

use super::child::{Continuation, Namespaces};
use super::failure::{Failure, Step, PAM};
use super::privileges::{Confinement, Identity};
use super::programs::{is_executable, Programs};
use crate::sys;
use crate::users::User;

/// The dynamically linked helper installed by the OS configuration.
pub const HELPER: &str = "/etc/epitaph/pam";

/// Internal `argv[0]` used when the helper execs back into this binary.
pub const RESUME_NAME: &str = "epitaph-pam-resume";

/// Execs the PAM helper in this process. Returns only if the handoff fails.
pub fn start(
    pam_service: &str,
    tty: Option<&str>,
    continuation: &Continuation,
    environment: &Environment,
    complain_fd: RawFd,
    report_fd: Option<RawFd>,
) -> Failure {
    if !is_executable(HELPER) {
        return Failure {
            status: PAM,
            problem: format!("run PAM helper {HELPER}: not installed"),
        };
    }
    match start_inner(
        pam_service,
        tty,
        continuation,
        environment,
        complain_fd,
        report_fd,
    ) {
        Ok(never) => match never {},
        Err(failure) => failure,
    }
}

enum Never {}

fn start_inner(
    pam_service: &str,
    tty: Option<&str>,
    continuation: &Continuation,
    environment: &Environment,
    complain_fd: RawFd,
    report_fd: Option<RawFd>,
) -> Result<Never, Failure> {
    let init_fd = File::open("/proc/self/exe").step(PAM, || "open /proc/self/exe".to_string())?;
    let state_bytes = encode_continuation(continuation, complain_fd, report_fd);
    let state_fd =
        write_memfd("pam-state", &state_bytes).step(PAM, || "prepare PAM state".to_string())?;
    let env_bytes = encode_environment(environment);
    let env_fd =
        write_memfd("pam-env", &env_bytes).step(PAM, || "prepare PAM environment".to_string())?;

    let mut extra_fds: Vec<RawFd> = Vec::new();
    for fd in continuation.namespaces.raw_fds() {
        extra_fds.push(fd);
    }
    extra_fds.extend_from_slice(&continuation.descriptors);
    if let Some(connection) = &continuation.connection {
        extra_fds.push(connection.as_raw_fd());
    }
    extra_fds.sort_unstable();
    extra_fds.dedup();

    let inner_cgroup_fd = continuation.inner_cgroup.as_ref().map(AsRawFd::as_raw_fd);
    for fd in [
        Some(init_fd.as_raw_fd()),
        Some(state_fd.as_raw_fd()),
        Some(env_fd.as_raw_fd()),
        Some(complain_fd),
        report_fd,
        inner_cgroup_fd,
    ]
    .into_iter()
    .flatten()
    .chain(extra_fds.iter().copied())
    {
        sys::set_cloexec(fd, false).step(PAM, || "keep descriptors for PAM helper".to_string())?;
    }

    let username = continuation
        .identity
        .user
        .as_ref()
        .map_or("root", |user| user.name.as_str());
    let uid = continuation.identity.uid().unwrap_or(0);
    let gid = continuation.identity.gid.unwrap_or(0);
    let close_csv = extra_fds
        .iter()
        .map(RawFd::to_string)
        .collect::<Vec<_>>()
        .join(",");

    let arguments = vec![
        HELPER.to_string(),
        pam_service.to_string(),
        username.to_string(),
        uid.to_string(),
        gid.to_string(),
        tty.unwrap_or_default().to_string(),
        continuation.unit.clone(),
        init_fd.as_raw_fd().to_string(),
        state_fd.as_raw_fd().to_string(),
        env_fd.as_raw_fd().to_string(),
        complain_fd.to_string(),
        report_fd.unwrap_or(-1).to_string(),
        inner_cgroup_fd.unwrap_or(-1).to_string(),
        close_csv,
    ];
    let error = sys::execve(HELPER, &arguments, &[""; 0]);
    Err(Failure {
        status: PAM,
        problem: format!("run PAM helper {HELPER}: {error}"),
    })
}

/// Restores the post-PAM continuation and environment from inherited memfds.
pub fn load(
    arguments: &[String],
) -> Result<(Continuation, Environment, OwnedFd, Option<OwnedFd>), Failure> {
    let [state_arg, env_arg] = arguments else {
        return Err(Failure {
            status: PAM,
            problem: "invalid PAM resume arguments".to_string(),
        });
    };
    let parse = |text: &str| {
        text.parse::<RawFd>().map_err(|_| Failure {
            status: PAM,
            problem: format!("invalid PAM descriptor {text}"),
        })
    };
    let state_bytes =
        read_and_close(parse(state_arg)?).step(PAM, || "read PAM state".to_string())?;
    let env_bytes =
        read_and_close(parse(env_arg)?).step(PAM, || "read PAM environment".to_string())?;

    let (continuation, complain_raw, report_raw) =
        decode_continuation(&state_bytes).ok_or_else(|| Failure {
            status: PAM,
            problem: "corrupt PAM state".to_string(),
        })?;
    let environment = decode_environment(&env_bytes);

    // Move complain and report above the socket descriptor range so
    // `place_descriptors` cannot overwrite them with `dup2`.
    let passed = continuation.descriptors.len() + usize::from(continuation.connection.is_some());
    let above = 3 + passed.max(1) as RawFd;
    let complain_old =
        sys::inherited_fd(complain_raw).step(PAM, || "restore complaint descriptor".to_string())?;
    let complain = sys::dup_above(complain_old.as_raw_fd(), above)
        .step(PAM, || "move complaint descriptor".to_string())?;
    drop(complain_old);

    let report = match report_raw {
        Some(raw) => {
            let old = sys::inherited_fd(raw)
                .step(PAM, || "restore exec report descriptor".to_string())?;
            let moved = sys::dup_above(old.as_raw_fd(), above)
                .step(PAM, || "move exec report descriptor".to_string())?;
            drop(old);
            Some(moved)
        }
        None => None,
    };

    for &fd in &continuation.descriptors {
        sys::set_cloexec(fd, true).step(PAM, || "restore descriptor flags".to_string())?;
    }

    Ok((continuation, environment, complain, report))
}

fn write_memfd(name: &str, bytes: &[u8]) -> io::Result<OwnedFd> {
    let mut file = File::from(sys::memfd(name)?);
    file.write_all(bytes)?;
    file.rewind()?;
    Ok(file.into())
}

fn read_and_close(fd: RawFd) -> io::Result<Vec<u8>> {
    let mut file = File::from(sys::inherited_fd(fd)?);
    file.rewind()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn encode_environment(environment: &Environment) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in environment {
        out.extend_from_slice(name.as_bytes());
        out.push(b'=');
        out.extend_from_slice(value.as_bytes());
        out.push(0);
    }
    out
}

fn decode_environment(bytes: &[u8]) -> Environment {
    let mut environment = Environment::new();
    for entry in bytes.split(|&byte| byte == 0) {
        if entry.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(entry);
        if let Some((name, value)) = text.split_once('=') {
            environment.insert(name.to_string(), value.to_string());
        }
    }
    environment
}

fn encode_continuation(c: &Continuation, complain_fd: RawFd, report_fd: Option<RawFd>) -> Vec<u8> {
    let mut out = Encoder::new();
    out.str(&c.unit);
    out.opt_i32(c.namespaces.network.as_ref().map(AsRawFd::as_raw_fd));
    out.opt_i32(c.namespaces.ipc.as_ref().map(AsRawFd::as_raw_fd));
    out.opt_i32(c.namespaces.users.as_ref().map(AsRawFd::as_raw_fd));
    out.bool(c.cgroup_ns);
    out.opt_i32(c.inner_cgroup.as_ref().map(AsRawFd::as_raw_fd));
    match &c.plan {
        None => out.u8(0),
        Some(plan) => {
            out.u8(1);
            out.bytes(&plan.encode());
        }
    }
    out.opt_str(c.root_directory.as_deref());
    out.u8(match c.protect_hostname {
        ProtectHostname::No => 0,
        ProtectHostname::Yes => 1,
        ProtectHostname::Private => 2,
    });
    out.opt_str(c.hostname.as_deref());
    out.u8(u8::from(c.confined)
        | (u8::from(c.takes_user) << 1)
        | (u8::from(c.command_literal) << 2)
        | (u8::from(c.non_blocking) << 3)
        | (u8::from(c.ignore_sigpipe) << 4));
    match &c.identity.user {
        None => out.u8(0),
        Some(user) => {
            out.u8(1);
            out.str(&user.name);
            out.u32(user.uid);
            out.u32(user.gid);
            out.str(&user.home);
            out.str(&user.shell);
        }
    }
    out.opt_u32(c.identity.gid);
    out.u32(c.identity.groups.len() as u32);
    for &gid in &c.identity.groups {
        out.u32(gid);
    }
    out.u8(match c.private_users {
        PrivateUsers::No => 0,
        PrivateUsers::Own => 1,
        PrivateUsers::Identity => 2,
        PrivateUsers::Full => 3,
    });
    out.opt_str(c.standalone.as_ref().map(|s| s.encoded()));
    out.str(&c.command_program);
    out.str_vec(&c.command_arguments);
    out.str_vec(&c.search_path);
    out.str(c.programs.own());
    out.opt_str(c.programs.package());
    out.opt_str(c.programs.path_env());
    match &c.working_directory {
        None => out.u8(0),
        Some(dir) => {
            out.u8(1);
            out.str(&dir.path);
            out.bool(dir.optional);
        }
    }
    out.u32(c.descriptors.len() as u32);
    for &fd in &c.descriptors {
        out.i32(fd);
    }
    out.u32(c.sockets as u32);
    out.opt_i32(c.connection.as_ref().map(AsRawFd::as_raw_fd));
    encode_confinement(&mut out, &c.confinement);
    out.i32(complain_fd);
    out.opt_i32(report_fd);
    out.into_bytes()
}

fn decode_continuation(bytes: &[u8]) -> Option<(Continuation, RawFd, Option<RawFd>)> {
    let mut input = Decoder::new(bytes);
    let unit = input.str()?;
    let namespaces = Namespaces {
        network: take_opt_owned_fd(&mut input)?,
        ipc: take_opt_owned_fd(&mut input)?,
        users: take_opt_owned_fd(&mut input)?,
    };
    let cgroup_ns = input.bool()?;
    let inner_cgroup = take_opt_owned_fd(&mut input)?.map(File::from);
    let plan = match input.u8()? {
        0 => None,
        1 => Some(Plan::decode(input.bytes()?)?),
        _ => return None,
    };
    let root_directory = input.opt_str()?;
    let protect_hostname = match input.u8()? {
        0 => ProtectHostname::No,
        1 => ProtectHostname::Yes,
        2 => ProtectHostname::Private,
        _ => return None,
    };
    let hostname = input.opt_str()?;
    let flags = input.u8()?;
    let confined = flags & 1 != 0;
    let takes_user = flags & (1 << 1) != 0;
    let command_literal = flags & (1 << 2) != 0;
    let non_blocking = flags & (1 << 3) != 0;
    let ignore_sigpipe = flags & (1 << 4) != 0;
    let user = match input.u8()? {
        0 => None,
        1 => Some(User {
            name: input.str()?,
            uid: input.u32()?,
            gid: input.u32()?,
            home: input.str()?,
            shell: input.str()?,
        }),
        _ => return None,
    };
    let gid = input.opt_u32()?;
    let group_count = input.u32()? as usize;
    let mut groups = Vec::with_capacity(group_count.min(1024));
    for _ in 0..group_count {
        groups.push(input.u32()?);
    }
    let identity = Identity { user, gid, groups };
    let private_users = match input.u8()? {
        0 => PrivateUsers::No,
        1 => PrivateUsers::Own,
        2 => PrivateUsers::Identity,
        3 => PrivateUsers::Full,
        _ => return None,
    };
    let standalone = match input.opt_str()? {
        Some(data) => Some(std::rc::Rc::new(
            unit::config::program::Program::from_handoff(&data)?,
        )),
        None => None,
    };
    let command_program = input.str()?;
    let command_arguments = input.str_vec()?;
    let search_path = input.str_vec()?;
    let own = input.str()?;
    let package = input.opt_str()?;
    let path_env = input.opt_str()?;
    let programs = Programs::from_parts(own, package, path_env);
    let working_directory = match input.u8()? {
        0 => None,
        1 => Some(WorkingDirectory {
            path: input.str()?,
            optional: input.bool()?,
        }),
        _ => return None,
    };
    let fd_count = input.u32()? as usize;
    let mut descriptors = Vec::with_capacity(fd_count.min(1024));
    for _ in 0..fd_count {
        descriptors.push(input.i32()?);
    }
    let sockets = input.u32()? as usize;
    if sockets > descriptors.len() {
        return None;
    }
    let connection = take_opt_owned_fd(&mut input)?;
    let confinement = decode_confinement(&mut input)?;
    let complain_fd = input.i32()?;
    let report_fd = input.opt_i32()?;
    input.finish()?;
    let continuation = Continuation {
        unit,
        namespaces,
        cgroup_ns,
        inner_cgroup,
        plan,
        root_directory,
        protect_hostname,
        hostname,
        confined,
        takes_user,
        identity,
        private_users,
        standalone,
        command_program,
        command_arguments,
        command_literal,
        search_path,
        programs,
        working_directory,
        descriptors,
        sockets,
        non_blocking,
        connection,
        ignore_sigpipe,
        confinement,
    };
    Some((continuation, complain_fd, report_fd))
}

fn encode_confinement(out: &mut Encoder, c: &Confinement) {
    out.opt_u64(c.bounding);
    out.u64(c.ambient);
    out.u32(c.secure_bits);
    out.u8(u8::from(c.no_new_privileges)
        | (u8::from(c.memory_deny_write_execute) << 1)
        | (u8::from(c.allows_dropping) << 2));
    encode_filter(out, c.filter_plain.as_deref());
    encode_filter(out, c.filter_mdwe.as_deref());
}

fn decode_confinement(input: &mut Decoder<'_>) -> Option<Confinement> {
    let bounding = input.opt_u64()?;
    let ambient = input.u64()?;
    let secure_bits = input.u32()?;
    let flags = input.u8()?;
    let filter_plain = decode_filter(input)?;
    let filter_mdwe = decode_filter(input)?;
    Some(Confinement {
        bounding,
        ambient,
        secure_bits,
        no_new_privileges: flags & 1 != 0,
        memory_deny_write_execute: flags & (1 << 1) != 0,
        allows_dropping: flags & (1 << 2) != 0,
        filter_plain,
        filter_mdwe,
    })
}

fn encode_filter(out: &mut Encoder, filter: Option<&[Instruction]>) {
    match filter {
        None => out.u8(0),
        Some(instructions) => {
            out.u8(1);
            out.u32(instructions.len() as u32);
            for insn in instructions {
                out.u16(insn.code);
                out.u8(insn.jump_true);
                out.u8(insn.jump_false);
                out.u32(insn.k);
            }
        }
    }
}

fn decode_filter(input: &mut Decoder<'_>) -> Option<Option<Vec<Instruction>>> {
    match input.u8()? {
        0 => Some(None),
        1 => {
            let count = input.u32()? as usize;
            let mut instructions = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                let code = input.u16()?;
                let jump_true = input.u8()?;
                let jump_false = input.u8()?;
                let k = input.u32()?;
                instructions.push(Instruction {
                    code,
                    jump_true,
                    jump_false,
                    k,
                });
            }
            Some(Some(instructions))
        }
        _ => None,
    }
}

fn take_opt_owned_fd(input: &mut Decoder<'_>) -> Option<Option<OwnedFd>> {
    match input.opt_i32()? {
        None => Some(None),
        Some(fd) => sys::inherited_fd(fd).ok().map(Some),
    }
}
