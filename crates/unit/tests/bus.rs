use dbus::Value;
use unit::bus::path::{
    bus_label_escape, bus_label_unescape, job_path, parse_job_path, parse_unit_path, unit_path,
};
use unit::bus::Error;
use unit::name::Name;

#[test]
fn labels() {
    // The first seven pairs are from systemd's test-bus-marshal.c.
    for (text, label) in [
        ("foo123bar", "foo123bar"),
        ("foo.bar", "foo_2ebar"),
        ("foo_2ebar", "foo_5f2ebar"),
        ("", "_"),
        ("_", "_5f"),
        ("1", "_31"),
        (":1", "_3a1"),
        ("12a_B@é", "_312a_5fB_40_c3_a9"),
    ] {
        assert_eq!(bus_label_escape(text), label);
        assert_eq!(bus_label_unescape(label).as_deref(), Some(text));
    }
    assert_eq!(
        bus_label_unescape("a_2E_zz_f_").as_deref(),
        Some("a._zz_f_")
    );
    assert_eq!(bus_label_unescape("_ff"), None);
}

#[test]
fn paths() {
    let name = Name::new("7-ab@x_y.service");
    assert_eq!(
        unit_path(&name),
        Value::ObjectPath("/org/freedesktop/systemd1/unit/_37_2dab_40x_5fy_2eservice".into())
    );
    assert_eq!(parse_unit_path(&unit_path(&name)), Some(name));
    assert_eq!(
        job_path(42),
        Value::ObjectPath("/org/freedesktop/systemd1/job/42".into())
    );
    for id in [1, 42, u32::MAX] {
        assert_eq!(parse_job_path(&job_path(id)), Some(id));
    }
    for bad in [
        "unit/a_2eservice/b",
        "unit/foo.service",
        "unit/_ff",
        "job/4294967296",
        "job/+2",
        "job/1/2",
    ] {
        let path = Value::ObjectPath(format!("/org/freedesktop/systemd1/{bad}"));
        assert_eq!(parse_unit_path(&path), None);
        assert_eq!(parse_job_path(&path), None);
    }
}

#[test]
fn error_names() {
    assert_eq!(
        Error::TransactionIsDestructive.name(),
        "org.freedesktop.systemd1.TransactionIsDestructive"
    );
    assert_eq!(
        Error::PropertyReadOnly.name(),
        "org.freedesktop.DBus.Error.PropertyReadOnly"
    );
}
