//! The same method signatures check incoming calls and describe them to clients.

use super::path::bus_label_escape;
use super::{Error, Inputs, Object};
use crate::load::Files;
use crate::manager::Manager;
use crate::name::Kind;

pub(super) const MANAGER: &str = "org.freedesktop.systemd1.Manager";
pub(super) const SCOPE: &str = "org.freedesktop.systemd1.Scope";
pub(super) const UNIT: &str = "org.freedesktop.systemd1.Unit";
pub(super) const LOG_CONTROL: &str = "org.freedesktop.LogControl1";
pub(super) const JOB: &str = "org.freedesktop.systemd1.Job";
pub(super) const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
pub(super) const PEER: &str = "org.freedesktop.DBus.Peer";
pub(super) const INTROSPECT: &str = "org.freedesktop.DBus.Introspectable";
pub(super) const DBUS: &str = "org.freedesktop.DBus";

pub(super) fn specific(kind: Kind) -> &'static str {
    match kind {
        Kind::Service => "org.freedesktop.systemd1.Service",
        Kind::Socket => "org.freedesktop.systemd1.Socket",
        Kind::Target => "org.freedesktop.systemd1.Target",
        Kind::Device => "org.freedesktop.systemd1.Device",
        Kind::Mount => "org.freedesktop.systemd1.Mount",
        Kind::Automount => "org.freedesktop.systemd1.Automount",
        Kind::Swap => "org.freedesktop.systemd1.Swap",
        Kind::Timer => "org.freedesktop.systemd1.Timer",
        Kind::Path => "org.freedesktop.systemd1.Path",
        Kind::Slice => "org.freedesktop.systemd1.Slice",
        Kind::Scope => SCOPE,
    }
}

// The name, the types of the arguments, and those of the results with a
// space between.
type Method = (&'static str, &'static [&'static str], &'static str);

pub(super) fn methods(interface: &str) -> &'static [Method] {
    match interface {
        MANAGER => &[
            ("GetUnit", &["s"], "o"),
            ("LoadUnit", &["s"], "o"),
            ("GetUnitByPID", &["u"], "o"),
            ("GetJob", &["u"], "o"),
            ("CancelJob", &["u"], ""),
            ("ClearJobs", &[], ""),
            ("StartTransientUnit", &["s", "s", "a(sv)", "a(sa(sv))"], "o"),
            ("SetUnitProperties", &["s", "b", "a(sv)"], ""),
            ("AbandonScope", &["s"], ""),
            ("AttachProcessesToUnit", &["s", "s", "au"], ""),
            ("RefUnit", &["s"], ""),
            ("UnrefUnit", &["s"], ""),
            ("StartUnit", &["s", "s"], "o"),
            ("StopUnit", &["s", "s"], "o"),
            ("RestartUnit", &["s", "s"], "o"),
            ("ReloadUnit", &["s", "s"], "o"),
            ("TryRestartUnit", &["s", "s"], "o"),
            ("ReloadOrRestartUnit", &["s", "s"], "o"),
            ("ReloadOrTryRestartUnit", &["s", "s"], "o"),
            ("KillUnit", &["s", "s", "i"], ""),
            ("QueueSignalUnit", &["s", "s", "i", "i"], ""),
            ("CleanUnit", &["s", "as"], ""),
            ("FreezeUnit", &["s"], ""),
            ("ThawUnit", &["s"], ""),
            ("ResetFailedUnit", &["s"], ""),
            ("ResetFailed", &[], ""),
            ("ListUnits", &[], "a(ssssssouso)"),
            ("ListUnitsFiltered", &["as"], "a(ssssssouso)"),
            ("ListUnitsByPatterns", &["as", "as"], "a(ssssssouso)"),
            ("ListUnitsByNames", &["as"], "a(ssssssouso)"),
            ("ListJobs", &[], "a(usssoo)"),
            ("GetJobAfter", &["u"], "a(usssoo)"),
            ("GetJobBefore", &["u"], "a(usssoo)"),
            ("SetEnvironment", &["as"], ""),
            ("UnsetEnvironment", &["as"], ""),
            ("UnsetAndSetEnvironment", &["as", "as"], ""),
            ("Subscribe", &[], ""),
            ("Unsubscribe", &[], ""),
            ("Reload", &[], ""),
            ("Reexecute", &[], ""),
            ("EnableUnitFiles", &["as", "b", "b"], "b a(sss)"),
            ("DisableUnitFiles", &["as", "b"], "a(sss)"),
            ("EnableUnitFilesWithFlags", &["as", "t"], "b a(sss)"),
            ("DisableUnitFilesWithFlags", &["as", "t"], "a(sss)"),
            (
                "DisableUnitFilesWithFlagsAndInstallInfo",
                &["as", "t"],
                "b a(sss)",
            ),
            ("MaskUnitFiles", &["as", "b", "b"], "a(sss)"),
            ("UnmaskUnitFiles", &["as", "b"], "a(sss)"),
            ("SetDefaultTarget", &["s", "b"], "a(sss)"),
            ("GetDefaultTarget", &[], "s"),
            ("GetUnitFileState", &["s"], "s"),
            ("GetUnitFileLinks", &["s", "b"], "as"),
            ("ReenableUnitFiles", &["as", "b", "b"], "b a(sss)"),
            ("LinkUnitFiles", &["as", "b", "b"], "a(sss)"),
            ("PresetUnitFiles", &["as", "b", "b"], "b a(sss)"),
            (
                "PresetUnitFilesWithMode",
                &["as", "s", "b", "b"],
                "b a(sss)",
            ),
            ("PresetAllUnitFiles", &["s", "b", "b"], "a(sss)"),
            ("RevertUnitFiles", &["as"], "a(sss)"),
            (
                "AddDependencyUnitFiles",
                &["as", "s", "s", "b", "b"],
                "a(sss)",
            ),
            ("ListUnitFiles", &[], "a(ss)"),
            ("ListUnitFilesByPatterns", &["as", "as"], "a(ss)"),
        ],
        UNIT => &[
            ("SetProperties", &["b", "a(sv)"], ""),
            ("Ref", &[], ""),
            ("Unref", &[], ""),
            ("Start", &["s"], "o"),
            ("Stop", &["s"], "o"),
            ("Restart", &["s"], "o"),
            ("Reload", &["s"], "o"),
            ("TryRestart", &["s"], "o"),
            ("ReloadOrRestart", &["s"], "o"),
            ("ReloadOrTryRestart", &["s"], "o"),
            ("Kill", &["s", "i"], ""),
            ("QueueSignal", &["s", "i", "i"], ""),
            ("Clean", &["as"], ""),
            ("Freeze", &[], ""),
            ("Thaw", &[], ""),
            ("ResetFailed", &[], ""),
        ],
        SCOPE => &[("Abandon", &[], "")],
        JOB => &[
            ("Cancel", &[], ""),
            ("GetAfter", &[], "a(usssoo)"),
            ("GetBefore", &[], "a(usssoo)"),
        ],
        PROPERTIES => &[
            ("Get", &["s", "s"], "v"),
            ("GetAll", &["s"], "a{sv}"),
            ("Set", &["s", "s", "v"], ""),
        ],
        PEER => &[("Ping", &[], ""), ("GetMachineId", &[], "s")],
        INTROSPECT => &[("Introspect", &[], "s")],
        DBUS => &[("AddMatch", &["s"], ""), ("RemoveMatch", &["s"], "")],
        _ => &[],
    }
}

fn signals(interface: &str) -> &'static [(&'static str, &'static [&'static str])] {
    match interface {
        MANAGER => &[
            ("UnitNew", &["s", "o"]),
            ("UnitRemoved", &["s", "o"]),
            ("JobNew", &["u", "o", "s"]),
            ("JobRemoved", &["u", "o", "s", "s"]),
            ("Reloading", &["b"]),
            ("UnitFilesChanged", &[]),
            ("StartupFinished", &["t", "t", "t", "t", "t", "t"]),
        ],
        SCOPE => &[("RequestStop", &[])],
        PROPERTIES => &[("PropertiesChanged", &["s", "a{sv}", "as"])],
        _ => &[],
    }
}

impl<F: Files> Manager<F> {
    pub(super) fn interfaces(&self, object: Object) -> Vec<&'static str> {
        let mut names = match object {
            Object::Manager => vec![MANAGER],
            Object::Unit(id) => vec![UNIT, specific(self.name_of(id).kind())],
            Object::Job(_) => vec![JOB],
            Object::LogControl => vec![LOG_CONTROL],
        };
        names.extend([PROPERTIES, PEER, INTROSPECT]);
        names
    }

    pub(super) fn introspect(&self, object: Object, inputs: &Inputs<'_>) -> Result<String, Error> {
        let mut xml = String::from("<node>");
        for interface in self.interfaces(object) {
            xml.push_str(&format!(r#"<interface name="{interface}">"#));
            for (name, args, results) in methods(interface) {
                xml.push_str(&format!(r#"<method name="{name}">"#));
                for arg in *args {
                    xml.push_str(&format!(r#"<arg type="{arg}" direction="in"/>"#));
                }
                for result in results.split_whitespace() {
                    xml.push_str(&format!(r#"<arg type="{result}" direction="out"/>"#));
                }
                xml.push_str("</method>");
            }
            for (name, args) in signals(interface) {
                xml.push_str(&format!(r#"<signal name="{name}">"#));
                for arg in *args {
                    xml.push_str(&format!(r#"<arg type="{arg}"/>"#));
                }
                xml.push_str("</signal>");
            }
            if !matches!(interface, PROPERTIES | PEER | INTROSPECT) {
                for property in self.get_all(object, interface, inputs)? {
                    let access = match property.name {
                        "LogLevel" => "readwrite",
                        _ => "read",
                    };
                    xml.push_str(&format!(
                        r#"<property name="{}" type="{}" access="{access}"/>"#,
                        property.name, property.kind
                    ));
                }
            }
            xml.push_str("</interface>");
        }
        if object == Object::Manager {
            xml.push_str(r#"<node name="unit"/><node name="job"/>"#);
        }
        xml.push_str("</node>");
        Ok(xml)
    }

    /// Intermediate nodes let a client walk the tree starting at /.
    pub(super) fn children_xml(&self, path: &str) -> Option<String> {
        let mut xml = String::from("<node>");
        let mut child = |label: &str| xml.push_str(&format!(r#"<node name="{label}"/>"#));
        match path {
            "/" => child("org"),
            "/org" => child("freedesktop"),
            "/org/freedesktop" => {
                child("LogControl1");
                child("systemd1");
            }
            "/org/freedesktop/systemd1/unit" => {
                for unit in self.list() {
                    child(&bus_label_escape(unit.name.as_str()));
                }
            }
            "/org/freedesktop/systemd1/job" => {
                for id in self.jobs.keys() {
                    child(&id.to_string());
                }
            }
            _ => return None,
        }
        xml.push_str("</node>");
        Some(xml)
    }
}
