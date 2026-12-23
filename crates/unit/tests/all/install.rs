//! The links that enabling, disabling and masking units makes and removes.
//! The expected answers are those of systemd 262 to the same requests.

use crate::common::disk::{Memory, Node};
use crate::common::world::World;
use abi::Errno;
use dbus::Value::{Array, Bool, String as Str, Struct, U64};
use dbus::{field, Kind, Message, Value};
use unit::bus::{path, Caller, Dispatch};
use unit::install::{Change, Disk, Done, Flags, Installer, Outcome};
use unit::load::SEARCH_PATH;
use unit::systemctl::Usage;
use unit::words::Environment;

const APP: &str = "[Install]\nWantedBy=multi-user.target\nAlias=app-alias.service\n";
const APP_FILE: &str = "/usr/lib/systemd/system/app.service";
const WANTS: &str = "/etc/systemd/system/multi-user.target.wants/app.service";
const ALIAS: &str = "/etc/systemd/system/app-alias.service";

impl Memory {
    fn run(
        &self,
        request: impl Fn(&mut Installer<'_, Memory>, &[String]) -> Outcome,
        names: &[&str],
    ) -> (Outcome, Vec<Change>) {
        let host = crate::common::host();
        let search = SEARCH_PATH.map(str::to_string);
        let mut installer = Installer::new(self, &host, &search);
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let outcome = request(&mut installer, &names);
        (outcome, installer.changes)
    }

    fn enable(&self, names: &[&str]) -> (Outcome, Vec<Change>) {
        self.run(|i, names| i.enable(Flags::default(), names), names)
    }

    fn disable(&self, names: &[&str]) -> (Outcome, Vec<Change>) {
        self.run(|i, names| i.disable(Flags::default(), names), names)
    }

    fn mask(&self, names: &[&str]) -> (Outcome, Vec<Change>) {
        self.run(|i, names| i.mask(Flags::default(), names), names)
    }

    fn unmask(&self, names: &[&str]) -> (Outcome, Vec<Change>) {
        self.run(|i, names| i.unmask(Flags::default(), names), names)
    }

    fn set_default(&self, force: bool, name: &str) -> (Outcome, Vec<Change>) {
        self.run(|i, names| i.set_default(force, &names[0]), &[name])
    }
}

fn linked(path: &str, target: &str) -> Change {
    did(Done::Symlink, path, Some(target))
}

fn unlinked(path: &str) -> Change {
    did(Done::Unlink, path, None)
}

fn did(done: Done, path: &str, source: Option<&str>) -> Change {
    Change {
        what: Ok(done),
        path: path.into(),
        source: source.map(str::to_string),
    }
}

fn failed(error: Errno, path: &str, source: Option<&str>) -> Change {
    Change {
        what: Err(error),
        ..did(Done::Symlink, path, source)
    }
}

#[test]
fn enabling_makes_the_links_and_disabling_removes_them() {
    let disk = Memory::new(&[("app.service", APP)]);
    let made = vec![linked(ALIAS, APP_FILE), linked(WANTS, APP_FILE)];
    assert_eq!(disk.enable(&["app.service"]), (Ok(true), made));
    assert_eq!(disk.enable(&["app.service"]), (Ok(true), vec![]));
    let gone = vec![unlinked(ALIAS), unlinked(WANTS)];
    assert_eq!(disk.disable(&["app.service"]), (Ok(true), gone));
    assert!(disk.links().is_empty());
    let empty = disk.stat("/etc/systemd/system/multi-user.target.wants");
    assert_eq!(empty, Err(Errno::ENOENT));
}

#[test]
fn a_unit_without_install_section_changes_nothing() {
    let disk = Memory::new(&[("plain.service", "")]);
    assert_eq!(disk.enable(&["plain.service"]), (Ok(false), vec![]));
    assert_eq!(disk.disable(&["plain.service"]), (Ok(false), vec![]));
    assert_eq!(disk.enable(&[]), (Ok(false), vec![]));
}

#[test]
fn a_name_that_is_no_unit_is_refused() {
    let disk = Memory::new(&[]);
    let refused = |error, name: &str| (Err(error), vec![failed(error, name, None)]);
    let name = "none.service";
    assert_eq!(disk.enable(&[name]), refused(Errno::ENOENT, name));
    assert_eq!(disk.enable(&["bad"]), refused(Errno::EINVAL, "bad"));
    assert_eq!(disk.disable(&["bad"]), refused(Errno::EUCLEAN, "bad"));
    assert_eq!(disk.mask(&["bad"]), (Err(Errno::EINVAL), vec![]));
    assert_eq!(disk.unmask(&["bad"]), (Err(Errno::EINVAL), vec![]));
}

/// The links of a unit whose file is gone go as well.
#[test]
fn links_to_a_missing_unit_are_removed() {
    let disk = Memory::new(&[]);
    disk.link_to(WANTS, APP_FILE);
    let (outcome, changes) = disk.disable(&["app.service"]);
    assert_eq!(outcome, Ok(true));
    assert_eq!(changes.last(), Some(&unlinked(WANTS)));
    assert!(disk.links().is_empty());
}

/// On NixOS the directory is a link into the store, and what is enabled
/// there has its links already.
#[test]
fn a_read_only_directory_takes_no_change() {
    let store = "/nix/store/units";
    let mut disk = Memory::new(&[]);
    disk.put("/etc/systemd/system", Node::Link(store.into()));
    disk.file("/nix/store/systemd/app.service", APP);
    disk.link_to(
        &format!("{store}/app.service"),
        "/nix/store/systemd/app.service",
    );
    disk.link_to(&format!("{store}/app-alias.service"), "app.service");
    let wants = format!("{store}/multi-user.target.wants");
    disk.link_to(&format!("{wants}/app.service"), "../app.service");
    disk.read_only = Some("/nix");
    assert_eq!(disk.enable(&["app.service"]), (Ok(true), vec![]));
    let (outcome, changes) = disk.disable(&["app.service"]);
    assert_eq!(outcome, Err(Errno::EROFS));
    assert_eq!(changes[0], failed(Errno::EROFS, ALIAS, None));
    let (outcome, changes) = disk.mask(&["other.service"]);
    let place = "/etc/systemd/system/other.service";
    assert_eq!(outcome, Err(Errno::EROFS));
    assert_eq!(changes, [failed(Errno::EROFS, place, None)]);
    assert_eq!(disk.links().len(), 4);
}

#[test]
fn a_runtime_change_goes_to_run() {
    let disk = Memory::new(&[("app.service", APP)]);
    let flags = Flags {
        runtime: true,
        ..Flags::default()
    };
    let (_, changes) = disk.run(|i, names| i.enable(flags, names), &["app.service"]);
    let run = |path: &str| path.replace("/etc/", "/run/");
    let made = [linked(&run(ALIAS), APP_FILE), linked(&run(WANTS), APP_FILE)];
    assert_eq!(changes, made);
    // What is enabled in `/run` is not in `/etc`.
    assert_eq!(disk.disable(&["app.service"]), (Ok(true), vec![]));
    let dry = Flags {
        dry_run: true,
        ..flags
    };
    let (_, changes) = disk.run(|i, names| i.disable(dry, names), &["app.service"]);
    assert_eq!(changes, [unlinked(&run(ALIAS)), unlinked(&run(WANTS))]);
    assert_eq!(disk.links().len(), 2);
}

#[test]
fn templates_are_enabled_as_an_instance() {
    let text = "[Install]\nWantedBy=multi-user.target\n";
    let default = format!("{text}DefaultInstance=one\n");
    let disk = Memory::new(&[("with@.service", &default), ("without@.service", text)]);
    let place = |name: &str| format!("/etc/systemd/system/multi-user.target.wants/{name}");
    let file = "/usr/lib/systemd/system/with@.service";
    let (_, changes) = disk.enable(&["with@.service"]);
    assert_eq!(changes, [linked(&place("with@one.service"), file)]);
    let (_, changes) = disk.enable(&["with@two.service"]);
    assert_eq!(changes, [linked(&place("with@two.service"), file)]);
    // The template stands for all of its instances.
    let (_, changes) = disk.disable(&["with@.service"]);
    let gone = [
        unlinked(&place("with@one.service")),
        unlinked(&place("with@two.service")),
    ];
    assert_eq!(changes, gone);
    let (outcome, changes) = disk.enable(&["without@.service"]);
    assert_eq!(outcome, Err(Errno::EIDRM));
    let refused = failed(Errno::EIDRM, "multi-user.target", Some("without@.service"));
    assert_eq!(changes, [refused]);
}

#[test]
fn other_units_come_along() {
    let text = "[Install]\nAlso=%p.socket none.service\n";
    let socket = "[Install]\nWantedBy=sockets.target\n";
    let disk = Memory::new(&[("app.service", text), ("app.socket", socket)]);
    let place = "/etc/systemd/system/sockets.target.wants/app.socket";
    let file = "/usr/lib/systemd/system/app.socket";
    let (outcome, changes) = disk.enable(&["app.service"]);
    assert_eq!(outcome, Ok(true));
    let expected = [
        linked(place, file),
        did(Done::DestinationNotPresent, "sockets.target", Some(file)),
        did(Done::AuxiliaryFailed, "none.service", None),
    ];
    assert_eq!(changes, expected);
    assert_eq!(
        disk.disable(&["app.service"]),
        (Ok(true), vec![unlinked(place)])
    );
}

#[test]
fn drop_ins_add_to_the_install_section() {
    let disk = Memory::new(&[("app.service", "[Install]\nWantedBy=a.target\n")]);
    disk.unit("b.target", "");
    let drop_in = "[Install]\nWantedBy=\nWantedBy=b.target\n";
    disk.file("/etc/systemd/system/app.service.d/b.conf", drop_in);
    let (_, changes) = disk.enable(&["app.service"]);
    let place = "/etc/systemd/system/b.target.wants/app.service";
    assert_eq!(changes, [linked(place, APP_FILE)]);
}

#[test]
fn a_file_elsewhere_is_linked_first() {
    let disk = Memory::new(&[]);
    disk.file("/srv/app.service", APP);
    let here = "/etc/systemd/system/app.service";
    let made = vec![
        linked(here, "/srv/app.service"),
        linked(ALIAS, here),
        linked(WANTS, "/srv/app.service"),
    ];
    assert_eq!(disk.enable(&["/srv/app.service"]), (Ok(true), made));
    let (outcome, _) = disk.disable(&["app.service"]);
    assert_eq!(outcome, Ok(true));
    assert!(disk.links().is_empty());
}

#[test]
fn an_alias_of_another_unit_needs_force() {
    let disk = Memory::new(&[("app.service", APP), ("other.service", "")]);
    let other = "/usr/lib/systemd/system/other.service";
    disk.link_to(ALIAS, other);
    let (outcome, changes) = disk.enable(&["app.service"]);
    assert_eq!(outcome, Err(Errno::EEXIST));
    let expected = [
        failed(Errno::EEXIST, ALIAS, Some(other)),
        linked(WANTS, APP_FILE),
    ];
    assert_eq!(changes, expected);
    let force = Flags {
        force: true,
        ..Flags::default()
    };
    let (outcome, changes) = disk.run(|i, names| i.enable(force, names), &["app.service"]);
    assert_eq!(outcome, Ok(true));
    assert_eq!(changes, [unlinked(ALIAS), linked(ALIAS, APP_FILE)]);
}

#[test]
fn an_alias_has_the_shape_of_the_unit() {
    let disk = Memory::new(&[]);
    for (alias, error) in [
        ("app.service", None),
        ("other.socket", Some(Errno::EXDEV)),
        ("other@.service", Some(Errno::EXDEV)),
        ("a.target.wants/app.service", None),
        ("a.target.wants/other.service", Some(Errno::EXDEV)),
        ("a.target.upholds/app.service", Some(Errno::EXDEV)),
        ("%!.service", Some(Errno::EXDEV)),
    ] {
        disk.unit("app.service", &format!("[Install]\nAlias={alias}\n"));
        let (outcome, _) = disk.enable(&["app.service"]);
        assert_eq!(outcome.err(), error, "{alias}");
    }
}

#[test]
fn masks_are_links_to_null() {
    let disk = Memory::new(&[("app.service", APP)]);
    let here = "/etc/systemd/system/app.service";
    let masked = vec![linked(here, "/dev/null")];
    assert_eq!(disk.mask(&["app.service"]), (Ok(true), masked));
    let refused = vec![failed(Errno::ERFKILL, here, None)];
    let enabled = disk.enable(&["app.service"]);
    assert_eq!(enabled, (Err(Errno::ERFKILL), refused));
    let unmasked = (Ok(false), vec![unlinked(here)]);
    assert_eq!(disk.unmask(&["app.service", "app.service"]), unmasked);
    assert_eq!(disk.unmask(&["app.service"]), (Ok(false), vec![]));
    // A file of the machine's own stays.
    disk.file(here, "");
    let refused = vec![failed(Errno::EEXIST, here, None)];
    assert_eq!(disk.mask(&["app.service"]), (Err(Errno::EEXIST), refused));
    assert_eq!(disk.unmask(&["app.service"]), (Ok(false), vec![]));
}

#[test]
fn units_that_programs_made_stay_as_they_are() {
    let disk = Memory::new(&[]);
    for dir in ["/run/systemd/generator", "/run/systemd/transient"] {
        let path = format!("{dir}/made.service");
        disk.file(&path, APP);
        let refused = vec![failed(Errno::EADDRNOTAVAIL, &path, None)];
        let answer = disk.enable(&["made.service"]);
        assert_eq!(answer, (Err(Errno::EADDRNOTAVAIL), refused));
        disk.remove(&path).unwrap();
    }
    let path = "/run/systemd/generator.early/made.service";
    disk.link_to(path, "/dev/null");
    let noted = did(Done::MaskedByGenerator, "made.service", Some(path));
    assert_eq!(disk.unmask(&["made.service"]), (Ok(false), vec![noted]));
}

#[test]
fn the_default_target_is_a_link() {
    let disk = Memory::new(&[("other.target", "")]);
    let default = |disk: &Memory| {
        let host = crate::common::host();
        let search = SEARCH_PATH.map(str::to_string);
        let name = Installer::new(disk, &host, &search).default_target();
        name.map(|name| name.to_string())
    };
    assert_eq!(default(&disk), Err(Errno::ENOENT));
    let here = "/etc/systemd/system/default.target";
    let file = |name: &str| format!("/usr/lib/systemd/system/{name}");
    let made = vec![linked(here, &file("multi-user.target"))];
    let answer = disk.set_default(false, "multi-user.target");
    assert_eq!(answer, (Ok(true), made));
    assert_eq!(default(&disk).as_deref(), Ok("multi-user.target"));
    let (outcome, _) = disk.set_default(false, "other.target");
    assert_eq!(outcome, Err(Errno::EEXIST));
    let (outcome, _) = disk.set_default(true, "other.target");
    assert_eq!(outcome, Ok(true));
    assert_eq!(default(&disk).as_deref(), Ok("other.target"));
    for name in ["default.target", "app.service", "bad"] {
        assert_eq!(disk.set_default(true, name), (Err(Errno::EINVAL), vec![]));
    }
    // A link in the configured directory has no file of its own to link to.
    disk.link_to("/etc/systemd/system/own.target", "/srv/own.target");
    disk.file("/srv/own.target", "");
    let refused = vec![failed(Errno::ELOOP, "own.target", None)];
    assert_eq!(
        disk.set_default(true, "own.target"),
        (Err(Errno::ELOOP), refused)
    );
}

fn list(names: &[&str]) -> Value {
    Array("s".into(), names.iter().map(|name| text(name)).collect())
}

fn text(text: &str) -> Value {
    Str(text.into())
}

fn steps(steps: &[(&str, &str, &str)]) -> Value {
    let step = |(what, path, source): &(&str, &str, &str)| {
        Struct(vec![text(what), text(path), text(source)])
    };
    Array("(sss)".into(), steps.iter().map(step).collect())
}

impl Memory {
    /// The body of the reply to a call, or the name and text of its error,
    /// and whether files changed.
    fn call(&self, member: &str, body: Vec<Value>) -> (Result<Vec<Value>, [String; 2]>, bool) {
        let mut world = World::new(&[]);
        let caller = Caller {
            client: 1,
            pid: 0,
            stream: &|_, _| None,
            resolve: &|_| unreachable!(),
            uid: Some(1000),
            owner: &|_| unreachable!(),
            owns: &|_, _| unreachable!(),
            unit_of: &|_, _| None,
            environment: &Environment::new(),
            measure: &|_| (Usage::default(), 0),
        };
        let call = Message::method_call(7, path::MANAGER, member).body(body);
        let (reply, changed) = match world.manager.dispatch(&call, &caller) {
            Dispatch::Reply(reply) => (reply, false),
            Dispatch::Files(call) => {
                let asks = ["GetDefaultTarget", "GetUnitFileLinks"].contains(&member);
                assert_eq!(call.privileged(), !asks);
                let answer = world.manager.work(&call, self);
                (answer.message, answer.changed)
            }
            Dispatch::Event(_) => panic!("{member} is no call about unit files"),
        };
        assert_eq!(
            reply.header.field(field::REPLY_SERIAL),
            Some(&Value::U32(7))
        );
        if reply.header.kind == Kind::MethodReturn {
            return (Ok(reply.body), changed);
        }
        let (Some(Str(name)), [Str(text)]) =
            (reply.header.field(field::ERROR_NAME), reply.body.as_slice())
        else {
            panic!("{reply:?}")
        };
        (Err([name.clone(), text.clone()]), changed)
    }

    fn error(&self, member: &str, body: Vec<Value>) -> [String; 2] {
        self.call(member, body).0.unwrap_err()
    }
}

#[test]
fn calls_answer_with_the_changes() {
    let disk = Memory::new(&[("app.service", APP), ("plain.service", "")]);
    let made = steps(&[("symlink", ALIAS, APP_FILE), ("symlink", WANTS, APP_FILE)]);
    let gone = steps(&[("unlink", ALIAS, ""), ("unlink", WANTS, "")]);
    let app = || list(&["app.service"]);
    let enable = |names| vec![names, Bool(false), Bool(false)];
    let answer = disk.call("EnableUnitFiles", enable(app()));
    assert_eq!(answer, (Ok(vec![Bool(true), made.clone()]), true));
    let answer = disk.call("EnableUnitFiles", enable(app()));
    assert_eq!(answer, (Ok(vec![Bool(true), steps(&[])]), false));
    let answer = disk.call("EnableUnitFiles", enable(list(&["plain.service"])));
    assert_eq!(answer, (Ok(vec![Bool(false), steps(&[])]), false));
    let answer = disk.call("DisableUnitFiles", vec![app(), Bool(false)]);
    assert_eq!(answer, (Ok(vec![gone.clone()]), true));
    let answer = disk.call("EnableUnitFilesWithFlags", vec![app(), U64(2)]);
    assert_eq!(answer, (Ok(vec![Bool(true), made]), true));
    let member = "DisableUnitFilesWithFlagsAndInstallInfo";
    let answer = disk.call(member, vec![app(), U64(0)]);
    assert_eq!(answer, (Ok(vec![Bool(true), gone]), true));
    let answer = disk.call("DisableUnitFilesWithFlags", vec![app(), U64(0)]);
    assert_eq!(answer, (Ok(vec![steps(&[])]), false));
    let mask = "/etc/systemd/system/app.service";
    let answer = disk.call("MaskUnitFiles", enable(app()));
    let masked = steps(&[("symlink", mask, "/dev/null")]);
    assert_eq!(answer, (Ok(vec![masked]), true));
    let answer = disk.call("UnmaskUnitFiles", vec![app(), Bool(false)]);
    assert_eq!(answer, (Ok(vec![steps(&[("unlink", mask, "")])]), true));
}

#[test]
fn calls_name_and_set_the_default_target() {
    let disk = Memory::new(&[("graphical.target", "")]);
    let missing = [
        "org.freedesktop.DBus.Error.FileNotFound",
        "No such file or directory",
    ];
    assert_eq!(disk.error("GetDefaultTarget", vec![]), missing);
    let set = |name: &str| vec![text(name), Bool(false)];
    let link = "/etc/systemd/system/default.target";
    let file = "/usr/lib/systemd/system/graphical.target";
    let answer = disk.call("SetDefaultTarget", set("graphical.target"));
    let made = steps(&[("symlink", link, file)]);
    assert_eq!(answer, (Ok(vec![made]), true));
    let answer = disk.call("GetDefaultTarget", vec![]);
    assert_eq!(answer, (Ok(vec![text("graphical.target")]), false));
    let refused = ["org.freedesktop.DBus.Error.InvalidArgs", "Invalid argument"];
    assert_eq!(disk.error("SetDefaultTarget", set("app.service")), refused);
}

#[test]
fn calls_that_fail_tell_why() {
    let mut disk = Memory::new(&[("app.service", APP)]);
    let enable = |name: &str| vec![list(&[name]), Bool(false), Bool(false)];
    let missing = [
        "org.freedesktop.systemd1.NoSuchUnit",
        "Unit none.service does not exist",
    ];
    assert_eq!(
        disk.error("EnableUnitFiles", enable("none.service")),
        missing
    );
    let invalid = "org.freedesktop.DBus.Error.InvalidArgs";
    let bad = disk.error("EnableUnitFiles", enable("bad"));
    assert_eq!(bad, [invalid, "File bad: Invalid argument"]);
    let bad = disk.error("DisableUnitFiles", vec![list(&["bad"]), Bool(false)]);
    let setting = "org.freedesktop.systemd1.BadUnitSetting";
    assert_eq!(bad, [setting, "Invalid unit name bad"]);
    let bad = disk.error("MaskUnitFiles", enable("bad"));
    assert_eq!(bad, [invalid, "Invalid argument"]);
    // A flag that nobody knows, and one that has no meaning to a call.
    for (member, flags) in [
        ("EnableUnitFilesWithFlags", 256),
        ("DisableUnitFilesWithFlags", 2),
    ] {
        let bad = disk.error(member, vec![list(&["app.service"]), U64(flags)]);
        assert_eq!(bad, [invalid, "Invalid argument"]);
    }
    disk.read_only = Some("/etc");
    let (answer, changed) = disk.call("EnableUnitFiles", enable("app.service"));
    let text = format!("File {ALIAS}: Read-only file system");
    assert_eq!(answer.unwrap_err(), ["System.Error.EROFS", &text]);
    assert!(!changed);
}

#[test]
fn a_linked_file_is_enabled_anew_from_its_path() {
    let disk = Memory::new(&[]);
    disk.file("/srv/app.service", APP);
    let here = "/etc/systemd/system/app.service";
    let answer = disk.call(
        "LinkUnitFiles",
        vec![list(&["/srv/app.service"]), Bool(false), Bool(false)],
    );
    let made = steps(&[("symlink", here, "/srv/app.service")]);
    assert_eq!(answer, (Ok(vec![made]), true));
    let body = vec![list(&["/srv/app.service"]), Bool(false), Bool(false)];
    let (answer, changed) = disk.call("ReenableUnitFiles", body);
    let made = steps(&[
        ("unlink", here, ""),
        ("symlink", here, "/srv/app.service"),
        ("symlink", ALIAS, here),
        ("symlink", WANTS, "/srv/app.service"),
    ]);
    assert_eq!((answer, changed), (Ok(vec![Bool(true), made]), true));
}

#[test]
fn only_a_unit_file_elsewhere_can_be_linked() {
    let disk = Memory::new(&[("app.service", APP)]);
    disk.file("/srv/notes", "");
    disk.file("/usr/lib/systemd/system/more/deep.service", "");
    disk.link_to("/srv/link.service", APP_FILE);
    let link = |path: &str| vec![list(&[path]), Bool(false), Bool(false)];
    let setting = "org.freedesktop.systemd1.BadUnitSetting";
    let bad = disk.error("LinkUnitFiles", link("/srv/notes"));
    assert_eq!(bad, [setting, "Invalid unit name /srv/notes"]);
    let bad = disk.error("LinkUnitFiles", link("app.service"));
    let invalid = "org.freedesktop.DBus.Error.InvalidArgs";
    assert_eq!(bad, [invalid, "File app.service: Invalid argument"]);
    let text = "Refusing to operate on linked unit file /srv/link.service";
    let bad = disk.error("LinkUnitFiles", link("/srv/link.service"));
    assert_eq!(bad, ["org.freedesktop.systemd1.UnitLinked", text]);
    let deep = "/usr/lib/systemd/system/more/deep.service";
    let text = format!("File '{deep}' is under the systemd unit hierarchy already");
    let bad = disk.error("LinkUnitFiles", link(deep));
    assert_eq!(bad, ["org.freedesktop.systemd1.UnitBadPath", &text]);
    assert_eq!(
        disk.call("LinkUnitFiles", link(APP_FILE)).0,
        Ok(vec![steps(&[])])
    );
}

#[test]
fn a_dependency_is_added_without_an_install_section() {
    let disk = Memory::new(&[("plain.service", "")]);
    let call = |kind: &str| {
        let names = list(&["plain.service"]);
        let target = text("multi-user.target");
        let body = vec![names, target, text(kind), Bool(false), Bool(false)];
        disk.call("AddDependencyUnitFiles", body)
    };
    let file = "/usr/lib/systemd/system/plain.service";
    for (kind, dir) in [("Wants", "wants"), ("Requires", "requires")] {
        let place = format!("/etc/systemd/system/multi-user.target.{dir}/plain.service");
        let made = steps(&[("symlink", &place, file)]);
        assert_eq!(call(kind), (Ok(vec![made]), true));
    }
    assert!(call("After").0.is_err());
}

#[test]
fn presets_enable_and_disable() {
    let disk = Memory::new(&[
        ("app.service", APP),
        ("off.service", APP),
        ("own.service", APP),
    ]);
    let template = "[Install]\nWantedBy=multi-user.target\n";
    disk.unit("many@.service", template);
    disk.unit("loose@.service", template);
    disk.file(
        "/usr/lib/systemd/system-preset/50-a.preset",
        "enable app.service\ndisable app.*\nenable many@.service one two\nenable loose@.service\n\
         enable off.service extra\nignore own.*\ndisable *\n",
    );
    let wants = |name: &str| format!("/etc/systemd/system/multi-user.target.wants/{name}");
    disk.link_to(&wants("off.service"), "/usr/lib/systemd/system/off.service");
    let all = |mode: &str| {
        let body = vec![text(mode), Bool(false), Bool(false)];
        disk.call("PresetAllUnitFiles", body)
    };
    assert!(all("some").0.is_err());
    let gone = steps(&[("unlink", &wants("off.service"), "")]);
    assert_eq!(all("disable-only"), (Ok(vec![gone]), true));
    let many = "/usr/lib/systemd/system/many@.service";
    let made = steps(&[
        ("symlink", ALIAS, APP_FILE),
        ("symlink", WANTS, APP_FILE),
        ("symlink", &wants("many@one.service"), many),
        ("symlink", &wants("many@two.service"), many),
    ]);
    // A template without an instance is left out.
    assert_eq!(all("full"), (Ok(vec![made]), true));
    assert_eq!(all("").0, Ok(vec![steps(&[])]));
    let body = vec![list(&["app.service"]), Bool(false), Bool(false)];
    let answer = disk.call("PresetUnitFiles", body);
    assert_eq!(answer, (Ok(vec![Bool(true), steps(&[])]), false));
}

#[test]
fn a_reverted_unit_is_that_of_its_vendor() {
    let disk = Memory::new(&[("app.service", APP)]);
    let own = "/etc/systemd/system/app.service";
    disk.file(own, "");
    disk.file("/run/systemd/system/app.service.d/more.conf", "");
    disk.file("/usr/lib/systemd/system/app.service.d/vendor.conf", "");
    disk.link_to("/etc/systemd/system/other.service", "app.service");
    let answer = disk.call("RevertUnitFiles", vec![list(&["app.service"])]);
    let drop_ins = "/run/systemd/system/app.service.d";
    let gone = steps(&[
        ("unlink", &format!("{drop_ins}/more.conf"), ""),
        ("unlink", drop_ins, ""),
        ("unlink", own, ""),
        ("unlink", "/etc/systemd/system/other.service", ""),
    ]);
    assert_eq!(answer, (Ok(vec![gone]), true));
    assert!(disk
        .stat("/usr/lib/systemd/system/app.service.d/vendor.conf")
        .is_ok());
    // One that only people have stays.
    disk.file("/etc/systemd/system/mine.service", "");
    let answer = disk.call("RevertUnitFiles", vec![list(&["mine.service"])]);
    assert_eq!(answer, (Ok(vec![steps(&[])]), false));
}

#[test]
fn the_links_of_a_unit_are_told_and_stay() {
    let disk = Memory::new(&[("app.service", APP)]);
    assert_eq!(disk.enable(&["app.service"]).0, Ok(true));
    let answer = disk.call("GetUnitFileLinks", vec![text("app.service"), Bool(false)]);
    assert_eq!(answer, (Ok(vec![list(&[ALIAS, WANTS])]), false));
    assert_eq!(disk.links().len(), 2);
}
