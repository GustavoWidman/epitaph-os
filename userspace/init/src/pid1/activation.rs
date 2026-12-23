//! On a compiled disk /init names this executable directly. The profile
//! selects both the manifest and the generation the /run links point at.

use super::{Event, Init, Spawn, Task};
use crate::sys;
use activation::home::Outcome;
use activation::sysctl::Sysctl;
use activation::Firewall;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::symlink;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
use unit::config::{program as script, service::Type, Body};
use unit::manager::Role;
use unit::mount;
use unit::name::Name;
use unit::value::Exit;
use unit::words::Environment;

const STORE: &str = "/nix/store";

const DELETIONS: &str = "/run/nftables/deletions.nft";

/// Decrypts agenix's secrets in one process, beside the manager.
const DECRYPT: &str = "/usr/lib/epitaph/agenix-decrypt";

pub(super) const SYSCTL: &str = "systemd-sysctl.service";

pub(super) struct Pending {
    pub homes: activation::home::Results,
    pub sysctl: Option<Sysctl>,
    pub tmpfiles: Option<activation::Tmpfiles>,
    /// How long the manifest took to apply, for the log.
    pub timing: Option<String>,
    pub residual: Option<String>,
    prefetch: Option<fs::File>,
    pub firewall: Firewall,
    directory: PathBuf,
    child: io::Result<Child>,
}

/// Apply the manifest and load the firewall from the same generation.
/// A failed installation is retried on the next boot. Still attempt the
/// firewall, since it decides whether it is safe to start units.
pub(super) fn activate(problems: &mut Vec<String>) -> io::Result<Option<Pending>> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some("--epitaph-activation".as_ref()) {
        return Ok(None);
    }
    let path = args
        .next()
        .ok_or_else(|| io::Error::other("missing activation manifest"))?;
    let profile = Path::new(&path)
        .parent()
        .ok_or_else(|| io::Error::other("missing system profile"))?;
    let system = fs::canonicalize(profile)?;
    // Use the same resolved profile for both reads, even across a switch.
    let manifest = system.join(
        Path::new(&path)
            .file_name()
            .ok_or_else(|| io::Error::other("missing manifest name"))?,
    );
    let started = Instant::now();
    let data = fs::read_to_string(manifest)?;
    let (digest, mut plan) = activation::parse(&data)?;
    // Only the disposable fallback disk damages the native input. The
    // generation's stock users script keeps its original specification.
    #[cfg(feature = "activation-test")]
    if Path::new("/etc/test-users-invalid.json").exists() {
        plan.accounts = Some("/etc/test-users-invalid.json".into());
    }
    #[cfg(feature = "activation-test")]
    if Path::new("/etc/test-program-invalid.json").exists() {
        for step in &mut plan.steps {
            if step.name == "damagedProgram" {
                step.program = Some("/etc/test-program-invalid.json".into());
            }
        }
    }
    if plan.stage2 {
        // Stage 2 execs the manager without --epitaph-activation.
        return Err(Command::new(system.join("epitaph-stage-2"))
            .env(
                "EPITAPH_STAGE_2_REPORT",
                system.join("epitaph-activation-report"),
            )
            .exec());
    }
    let residual = (!plan.residual.is_empty()).then(|| {
        format!(
            "activation in Bash: {}. See {}/epitaph-activation-report",
            plan.residual.join(", "),
            system.display()
        )
    });
    let prefetch = super::prefetch::start(&system).ok();
    let mut secrets = None;
    let mut homes = activation::home::Results::new();
    let (tmpfiles, sysctl, timing) = match apply(&system, digest, &mut plan, &mut secrets, problems)
    {
        Ok(()) => {
            #[cfg(feature = "activation-test")]
            if Path::new("/etc/test-homes-stuck").exists() {
                // Opening it waits for a writer, and none comes.
                let fifo = c"/run/test-homes-stuck";
                // SAFETY: the path is a constant that ends in a zero byte.
                sys::check(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) })?;
                for home in &mut plan.homes {
                    home.plan = "/run/test-homes-stuck".into();
                }
            }
            let start = Instant::now();
            homes = activation::home::install(plan.homes, problems);
            let elapsed = start.elapsed();
            let mut text = timing(started.elapsed(), secrets);
            if !homes.is_empty() {
                text.push_str(&format!(
                    ", including Home Manager ({} accounts) in {:.2} ms",
                    homes.len(),
                    elapsed.as_secs_f64() * 1e3
                ));
            }
            (plan.tmpfiles, plan.sysctl, Some(text))
        }
        Err(error) => {
            problems.push(format!("cannot activate the system: {error}"));
            (None, None, None)
        }
    };
    let prefetch = prefetch.map(super::prefetch::Pending::activated);
    let directory = system.join("epitaph-firewall");
    let child = match plan.firewall {
        Firewall::Iptables => load(&directory, "fallback.nft"),
        Firewall::Nftables => {
            let child = load(&directory, "ruleset.nft");
            // Preserve the current generation's cleanup for the first reload.
            if let Err(error) = save_deletions(&directory) {
                problems.push(format!("cannot save nftables deletions: {error}"));
            }
            child
        }
    };
    Ok(Some(Pending {
        timing,
        residual,
        homes,
        prefetch,
        firewall: plan.firewall,
        directory,
        child,
        tmpfiles,
        sysctl,
    }))
}

/// `secrets` is the number of agenix secrets and the time their
/// installation took, which `total` includes.
fn timing(total: Duration, secrets: Option<(usize, Duration)>) -> String {
    let ms = |time: Duration| time.as_secs_f64() * 1e3;
    match secrets {
        Some((count, agenix)) => format!(
            "installed {count} agenix secrets in {:.2} ms and the rest of the activation manifest in {:.2} ms",
            ms(agenix),
            ms(total.saturating_sub(agenix)),
        ),
        None => format!("applied the activation manifest in {:.2} ms", ms(total)),
    }
}

fn load(directory: &Path, file: &str) -> io::Result<Child> {
    Command::new(directory.join("nft"))
        .arg("-f")
        .arg(directory.join(file))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

impl Init {
    // Consume the result of pre-dispatch activation only for the original
    // oneshot and generation. A switch restarts the service normally.
    // If Bash has a part in it, the unit's command runs, on the script that
    // leaves the other parts to the helper.
    pub(super) fn boot_home(&mut self, spawn: &mut Spawn) -> Option<Event> {
        if spawn.role != Role::Main {
            return None;
        }
        let (generation, outcome) = self.homes.remove(spawn.group.name.as_str())?;
        let Task::Run(command) = &mut spawn.task else {
            return None;
        };
        if command.arguments.len() != 2 || command.arguments[1] != generation {
            return None;
        }
        match outcome {
            Outcome::Done(success) => Some(Event::OneshotFinished {
                unit: spawn.unit,
                success,
            }),
            Outcome::Partial(script) => {
                command.arguments[1] = script;
                None
            }
        }
    }

    /// Intercept only the packaged no-argument command of the initial job.
    /// Conditions, ordering and the rest of the service lifecycle stay with
    /// the manager. A restart always gets the real executable.
    pub(super) fn boot_sysctl(&mut self, spawn: &Spawn) -> Option<Event> {
        if spawn.role != Role::Main || spawn.group.name.as_str() != SYSCTL {
            return None;
        }
        let plan = self.sysctl.take()?;
        let unit = spawn.unit;
        let Body::Service(service) = &self.manager.config(unit).body else {
            return None;
        };
        let Task::Run(command) = &spawn.task else {
            return None;
        };
        // A drop-in can supply sysctl.extra or give the command its own
        // view of /proc. Let the normal executor set up that environment.
        let exec = &spawn.exec;
        if service.kind != Type::Oneshot
            || !service.remain_after_exit
            || service.start.len() != 1
            || !exec.credentials.is_empty()
            || exec.user.is_some()
            || exec.dynamic_user
            || exec.bounding.is_some()
            || exec.call_filter.is_some()
            || exec.sandbox != Default::default()
            || command.program != plan.program
            || command.arguments.len() != 1
        {
            return None;
        }
        let name = &spawn.group.name;
        if !plan.unchanged(Path::new("/")).unwrap_or(false) {
            self.say(
                Some(name),
                6,
                "sysctl configuration changed, running systemd-sysctl",
            );
            return None;
        }
        let success = plan.apply(Path::new("/proc/sys"), |priority, line| {
            self.say(Some(name), priority, line);
        });
        Some(Event::OneshotFinished { unit, success })
    }

    /// Called before the event loop can reap any children. wait_with_output
    /// drains both pipes even when one fills before the other.
    fn wait_firewall(&mut self, name: &Name, child: io::Result<Child>) -> io::Result<()> {
        let output = child?.wait_with_output()?;
        for (priority, bytes) in [(6, output.stdout), (3, output.stderr)] {
            for line in String::from_utf8_lossy(&bytes).lines() {
                self.say(Some(name), priority, line);
            }
        }
        if !output.status.success() {
            return Err(io::Error::other(format!("nft: {}", output.status)));
        }
        Ok(())
    }

    pub(super) fn record_firewall(&mut self, pending: Pending) -> io::Result<()> {
        if let Some(reader) = pending.prefetch {
            let _ = self.add(super::Source::Prefetch(reader));
        }
        if pending.firewall == Firewall::Iptables {
            // Only the temporary policy is in force. Leave the start job
            // and all its dependencies to the normal boot transaction.
            return self.wait_firewall(&Name::new("firewall.service"), pending.child);
        }
        let name = Name::new("nftables.service");
        let result = self.wait_firewall(&name, pending.child);
        if !self.manager.completed_oneshot(&name, result.is_ok()) {
            self.say(Some(&name), 3, "expected a persistent oneshot service");
        }
        if let Err(error) = result {
            self.say(
                Some(&name),
                3,
                format!("cannot load the configured rules: {error}. Loading the fallback firewall"),
            );
            self.wait_firewall(&name, load(&pending.directory, "fallback.nft"))?;
            // NixOS includes these deletions in the same transaction as
            // replacement rules. A failed retry keeps the fallback intact.
            if let Err(error) = save_fallback() {
                self.say(
                    Some(&name),
                    3,
                    format!("cannot save fallback deletions: {error}"),
                );
            }
        }
        Ok(())
    }
}

fn save_deletions(directory: &Path) -> io::Result<()> {
    fs::create_dir_all("/run/nftables")?;
    fs::write(DELETIONS, fs::read(directory.join("deletions.nft"))?)
}

fn save_fallback() -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(DELETIONS)?;
    file.write_all(b"\ntable inet epitaph-fallback\ndelete table inet epitaph-fallback\n")
}

fn apply(
    system: &Path,
    digest: &str,
    plan: &mut activation::Plan,
    secrets: &mut Option<(usize, Duration)>,
    problems: &mut Vec<String>,
) -> io::Result<()> {
    // A direct boot starts with devtmpfs alone. Mount proc first so we
    // can remount /dev in place and keep the console and device nodes.
    let mut info = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    if info.is_empty() {
        plan.mounts.sort_by_key(|fs| fs.mount_point != "/proc");
    }
    for fs in &plan.mounts {
        let path = &fs.mount_point;
        let mut options = options(&fs.options)?;
        if info
            .lines()
            .any(|line| line.split_whitespace().nth(4) == Some(path))
        {
            options.flags |= libc::MS_REMOUNT;
        } else {
            fs::create_dir_all(path)?;
        }
        sys::mount(&fs.device, path, &fs.fs_type, options.flags, &options.data)
            .map_err(|e| io::Error::new(e.kind(), format!("mount {path}: {e}")))?;
        if path == "/proc" && info.is_empty() {
            info = fs::read_to_string("/proc/self/mountinfo")?;
        }
    }
    // Shell process substitution and scripts use these devtmpfs links.
    for (target, link) in [
        ("/proc/self/fd", "/dev/fd"),
        ("fd/0", "/dev/stdin"),
        ("fd/1", "/dev/stdout"),
        ("fd/2", "/dev/stderr"),
    ] {
        if let Err(error) = symlink(target, link) {
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
    }
    let root = Path::new("/");
    let capabilities = |path: &Path, caps: &[u8]| {
        sys::set_xattr(path.to_str().unwrap(), "security.capability", caps)
    };
    let mut generation = None;
    let mut mount_store = true;
    let bind = || -> io::Result<()> {
        let store = options(&plan.store)?;
        sys::mount(STORE, STORE, "", libc::MS_BIND, "")?;
        sys::mount(
            STORE,
            STORE,
            "",
            libc::MS_REMOUNT | libc::MS_BIND | store.flags,
            &store.data,
        )?;
        Ok(())
    };
    let mut run = |step: &activation::Step, problems: &mut Vec<String>| -> io::Result<()> {
        let name = step.name.as_str();
        if let Some(script) = &step.script {
            match run_script(&system.join(script), system, step, problems) {
                Ok(status) if status.success() => {}
                Ok(status) => problems.push(format!("activation group {name}: {status}")),
                Err(e) => problems.push(format!("cannot run activation group {name}: {e}")),
            }
            return Ok(());
        }
        match name {
            "store" => {
                bind()?;
                mount_store = false;
            }
            "modprobe" | "udevd" | "" => {
                for (path, value) in &plan.parameters {
                    if (name.is_empty() || path.ends_with("/modprobe") == (name == "modprobe"))
                        && Path::new(path).try_exists()?
                    {
                        fs::write(path, value)?;
                    }
                }
            }
            _ => {}
        }
        if let Some(agenix) = &plan.agenix {
            let started = Instant::now();
            let workers = || std::thread::available_parallelism().map_or(1, usize::from);
            let helper = Path::new(DECRYPT);
            match name {
                "" => agenix.install(root, workers(), helper, mount_secrets, problems),
                "agenixNewGeneration" => match agenix.generation(root, mount_secrets, problems) {
                    Ok(number) => generation = Some(number),
                    Err(e) => problems.push(format!("agenix: cannot make a new generation: {e}")),
                },
                "agenixInstall" => {
                    if let Some(number) = generation {
                        agenix.install_generation(root, number, workers(), helper, problems);
                    }
                }
                "agenixChown" => {
                    if let Some(number) = generation {
                        agenix.chown(root, number, problems);
                    }
                }
                _ => return Ok(()),
            }
            secrets.get_or_insert((agenix.secrets(), Duration::ZERO)).1 += started.elapsed();
        }
        Ok(())
    };
    if plan.steps.is_empty() {
        run(
            &activation::Step {
                name: String::new(),
                script: None,
                program: None,
            },
            problems,
        )?;
    }
    plan.apply_steps(root, system, digest, &capabilities, problems, run)?;
    if mount_store {
        bind()?;
    }
    Ok(())
}

/// Keep the console descriptors. A snippet may read from them or leave a
/// child running with them open.
fn run_script(
    script: &Path,
    system: &Path,
    step: &activation::Step,
    problems: &mut Vec<String>,
) -> io::Result<ExitStatus> {
    let program = step.program.as_ref().map(|file| {
        Program::load(&system.join(file), script)
            .ok_or_else(|| io::Error::other("damaged or not for this environment"))?
            .start(script)
    });
    if let Some(Err(error)) = &program {
        // Only a program that did not start may leave its work to the script.
        let name = &step.name;
        problems.push(format!(
            "activation group {name} runs in Bash, not as a program: {error}"
        ));
    }
    if let Some(Ok(pid)) = program {
        return Ok(ExitStatus::from_raw(
            match service_script::sys::wait_child(pid)? {
                Exit::Status(code) => code << 8,
                Exit::Signal { signal, core } => signal | i32::from(core) << 7,
            },
        ));
    }
    Command::new(script)
        .env("HOME", "/root")
        .current_dir("/")
        .status()
}

/// A program that can run here in place of its script.
struct Program {
    program: script::Program,
    environment: Environment,
}

impl Program {
    fn load(file: &Path, script: &Path) -> Option<Self> {
        let data = fs::read_to_string(file).ok()?;
        // The program names the script it was made from.
        let program = script::Program::decode(&data, script.to_str()?, 1)?;
        let mut environment = std::env::vars_os()
            .map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
            .collect::<Option<Environment>>()?;
        environment.insert("HOME".into(), "/root".into());
        if environment
            .get("PWD")
            .is_some_and(|directory| directory == "/")
        {
            // The script starts there and sets it to the same.
            environment.remove("PWD");
        }
        (service_script::ordinary_environment(&environment) && program.accepts(&environment))
            .then_some(Self {
                program,
                environment,
            })
    }

    /// Run it in a child, like the script.
    fn start(self, script: &Path) -> io::Result<libc::pid_t> {
        // SAFETY: this process has one thread, so the child may do anything.
        let pid = sys::check(unsafe { libc::fork() })?;
        if pid == 0 {
            if let Err(error) = std::env::set_current_dir("/") {
                let _ = writeln!(io::stderr(), "enter /: {error}");
                sys::exit(1);
            }
            sys::reset_signals(false);
            let name = script.to_string_lossy();
            super::child::interpret(&self.program, self.environment, &name, &name)
        }
        Ok(pid)
    }
}

/// Like agenix, keep a filesystem of the same type already in place.
fn mount_secrets(fs: &activation::Mount) -> io::Result<()> {
    let path = &fs.mount_point;
    let mounted = fs::read_to_string("/proc/self/mounts")?
        .lines()
        .any(|line| {
            let mut fields = line.split_whitespace().skip(1);
            fields.next() == Some(path) && fields.next() == Some(&fs.fs_type)
        });
    if mounted {
        return Ok(());
    }
    let options = options(&fs.options)?;
    sys::mount(&fs.device, path, &fs.fs_type, options.flags, &options.data)
}

fn options(list: &[String]) -> io::Result<mount::Options> {
    mount::options(&list.join(","))
        .filter(|o| o.propagation == 0)
        .ok_or_else(|| io::Error::other(format!("unsupported activation mount options {list:?}")))
}
