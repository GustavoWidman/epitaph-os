//! Makes Epitaph's service manager the first process of a machine, with the
//! units of an image and those of a test.

use std::fs::{self, OpenOptions, Permissions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};

use crate::stay::make;

const MANAGER: &str = "/etc/kexec-manager";
const TOOLS: [&str; 3] = ["systemctl", "journalctl", NEXT];
/// The units of an image, each after a line with its name.
const UNITS: &str = "/etc/kexec-units";
const DIRECTORY: &str = "/etc/systemd/system";
/// What starts the next kernel.
pub const NEXT: &str = "epitaph-next-kernel";
/// What the last change said.
pub const TOLD: &str = "/run/epitaph/next-kernel.log";
/// Has a line for all that is in the way.
pub const SURVEY: &str = "/sys/kernel/epitaph_handover";
/// The units that a change has stopped, there until they are back.
pub const LIST: &str = "/run/epitaph/next-kernel";

/// Goes on as the service manager, which has the units `own` as well and runs
/// the test as `program test`. A unit may take `stop_limit` to stop. The script
/// `systemctl` stands before the real one, which is in `/real`.
pub fn become_it(program: &str, own: &[(&str, &str)], stop_limit: Duration, systemctl: &str) -> ! {
    make(DIRECTORY);
    let text = must(fs::read_to_string(UNITS), "reading the units");
    let units = text.split("== ").skip(1);
    let units = units.map(|unit| unit.split_once('\n').expect("a unit has a name"));
    // It is still at work when the machine restarts by itself. A job that a
    // signal ends has failed otherwise, and that would turn the machine off
    // before the other units have stopped.
    let test = format!(
        "[Unit]\nRequires=basic.target\nAfter=basic.target\nFailureAction=poweroff-force\n\
         [Service]\nType=oneshot\nSuccessExitStatus=SIGTERM\nExecStart={program} test\n"
    );
    let others = [
        ("default.target", "[Unit]\nWants=test.service\n"),
        ("test.service", test.as_str()),
    ];
    for (name, text) in units.chain(own.iter().copied()).chain(others) {
        must(fs::write(Path::new(DIRECTORY).join(name), text), "a unit");
    }
    let limit = stop_limit.as_secs();
    let limits = format!("[Manager]\nDefaultTimeoutStopSec={limit}s\n");
    must(
        fs::write("/etc/systemd/system.conf", limits),
        "the settings",
    );
    let mode = Permissions::from_mode(0o755);
    must(fs::set_permissions(MANAGER, mode), "making it executable");
    for tool in TOOLS {
        let _ = fs::remove_file(format!("/bin/{tool}"));
        must(symlink(MANAGER, format!("/bin/{tool}")), "linking a tool");
    }
    make("/real");
    must(symlink(MANAGER, "/real/systemctl"), "linking a tool");
    let wrapper = "/bin/systemctl";
    must(fs::remove_file(wrapper), wrapper);
    must(fs::write(wrapper, systemctl), wrapper);
    let mode = Permissions::from_mode(0o755);
    must(fs::set_permissions(wrapper, mode), wrapper);
    let why = Command::new(MANAGER).arg0("/init").exec();
    fail(format!("the manager does not start: {why}"));
}

/// Has the test print to the console, which the host reads. What a service
/// prints goes to the journal.
pub fn to_console() {
    let console = must(
        OpenOptions::new().write(true).open("/dev/console"),
        "/dev/console",
    );
    for own in [1, 2] {
        must(
            call(Sys::dup3, [console.as_raw_fd() as u64, own, 0]),
            "dup3",
        );
    }
}

pub fn tell(what: &[u8]) {
    let manager = std::env::var_os("NOTIFY_SOCKET").expect("a manager");
    let socket = must(UnixDatagram::unbound(), "a socket");
    must(socket.send_to(what, manager), "telling the manager");
}

/// What tells one start of a unit from the next.
pub fn seen(name: &str) -> String {
    let properties = "ActiveState,MainPID,InvocationID,ActiveEnterTimestampMonotonic,\
                      NFileDescriptorStore";
    systemctl(&["show", "--property", properties, name])
}

pub fn is_active(name: &str) -> bool {
    seen(name).contains("ActiveState=active\n")
}

/// Waits until `is_so`, with `what` it waits for.
pub fn until(what: &str, mut is_so: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_so() {
        let is_late = start.elapsed() > Duration::from_secs(40);
        expect(
            is_late,
            false,
            &format!("whether it takes long until {what}"),
        );
        sleep(Duration::from_millis(50));
    }
}

/// Nothing is left of an attempt to start a kernel.
pub fn is_over() {
    expect(Path::new(LIST).exists(), false, "whether there is a list");
    let loaded = "/sys/kernel/kexec_loaded";
    let loaded = must(fs::read_to_string(loaded), loaded);
    expect(loaded.trim(), "0", "whether a kernel is loaded");
}

/// What the look before a change says, what is wrong, and whether another
/// kernel can start.
pub fn look() -> (String, String, bool) {
    let done = run(NEXT, &[]);
    let [out, err] =
        [done.stdout, done.stderr].map(|text| String::from_utf8_lossy(&text).into_owned());
    (out, err, done.status.success())
}

pub fn run(program: &str, arguments: &[&str]) -> Output {
    let mut command = Command::new(program);
    // Nobody runs udev, so the tools make the names of their disks.
    command.args(arguments).env("DM_DISABLE_UDEV", "1");
    must(command.output(), program)
}

pub fn systemctl(arguments: &[&str]) -> String {
    let done = run("systemctl", arguments);
    if !done.status.success() {
        let why = String::from_utf8_lossy(&done.stderr);
        let told = run("journalctl", &["-n", "60", "-o", "cat"]);
        let told = String::from_utf8_lossy(&told.stdout).into_owned();
        fail(format!("systemctl {arguments:?} failed: {why}\n{told}"));
    }
    String::from_utf8_lossy(&done.stdout).into_owned()
}
