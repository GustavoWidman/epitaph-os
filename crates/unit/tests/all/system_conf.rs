//! `system.conf`: which files it is made of, and what its `Default*=` give a
//! unit that says nothing itself.

use crate::common::Tree;
use unit::config::exec::{Limit, Stream, LIMITS};
use unit::config::resources::OomPolicy;
use unit::config::{Body, Unit};
use unit::load::Loader;
use unit::manager::InheritedLimits;
use unit::name::Name;
use unit::system_conf::{self, Kernel, SystemConf, UnitDefaults};
use unit::value::{INFINITY, SEC};

fn resource(name: &str) -> usize {
    LIMITS.iter().position(|it| *it == name).unwrap()
}

/// A kernel as it gives its first process its limits.
fn kernel() -> Kernel {
    let mut limits: InheritedLimits = [(INFINITY, INFINITY); LIMITS.len()];
    limits[resource("NOFILE")] = (1024, 4096);
    limits[resource("CORE")] = (0, INFINITY);
    limits[resource("MEMLOCK")] = (64 << 10, 64 << 10);
    Kernel {
        limits,
        nr_open: 1 << 30,
        tasks: 10_000,
    }
}

fn read(text: &str) -> (UnitDefaults, Vec<String>) {
    let text = format!("[Manager]\n{text}");
    SystemConf::parse([("system.conf", &*text)]).unit_defaults(&kernel())
}

/// The defaults of `text`, which has nothing to complain of.
fn defaults(text: &str) -> UnitDefaults {
    let (defaults, problems) = read(text);
    assert_eq!(problems, [""; 0], "{text}");
    defaults
}

fn limit(defaults: &UnitDefaults, name: &str) -> Option<(u64, u64)> {
    defaults.limits[resource(name)]
}

#[test]
fn made_of_one_file_and_every_drop_in() {
    let there = ["/etc/systemd/system.conf", "/usr/lib/systemd/system.conf"];
    let list = |dir: &str| -> Vec<String> {
        let names: &[&str] = match dir {
            "/etc/systemd/system.conf.d" => &["50-b.conf", "note.txt"],
            "/run/systemd/system.conf.d" => &["10-a.conf", "50-b.conf"],
            "/usr/lib/systemd/system.conf.d" => &["10-a.conf", "90-c.conf"],
            _ => &[],
        };
        names.iter().map(|name| name.to_string()).collect()
    };
    let files = system_conf::files(|path| there.contains(&path), list);
    assert_eq!(
        files,
        [
            "/etc/systemd/system.conf",
            "/run/systemd/system.conf.d/10-a.conf",
            "/etc/systemd/system.conf.d/50-b.conf",
            "/usr/lib/systemd/system.conf.d/90-c.conf",
        ]
    );
}

#[test]
fn the_limits_of_systemd_without_a_setting() {
    let defaults = defaults("");
    assert_eq!(limit(&defaults, "NOFILE"), Some((1024, 512 << 10)));
    assert_eq!(limit(&defaults, "MEMLOCK"), Some((8 << 20, 8 << 20)));
    assert_eq!(limit(&defaults, "CORE"), Some((INFINITY, INFINITY)));
    assert_eq!(limit(&defaults, "NPROC"), None);
    assert_eq!(defaults.tasks_max, Some(1500));

    let mut small = kernel();
    small.nr_open = 4096;
    let (defaults, _) = SystemConf::default().unit_defaults(&small);
    assert_eq!(limit(&defaults, "NOFILE"), Some((1024, 4096)));
}

#[test]
fn a_limit_is_taken_as_written() {
    let defaults = defaults(
        "DefaultLimitNOFILE=4096:8192\n\
         DefaultLimitCORE=0\n\
         DefaultLimitCPU=1min\n\
         DefaultLimitMEMLOCK=infinity\n\
         DefaultLimitNPROC=100:infinity\n",
    );
    assert_eq!(limit(&defaults, "NOFILE"), Some((4096, 8192)));
    assert_eq!(limit(&defaults, "CORE"), Some((0, 0)));
    assert_eq!(limit(&defaults, "CPU"), Some((60, 60)));
    assert_eq!(limit(&defaults, "MEMLOCK"), Some((INFINITY, INFINITY)));
    assert_eq!(limit(&defaults, "NPROC"), Some((100, INFINITY)));
}

#[test]
fn a_later_file_wins_and_an_empty_value_takes_back() {
    let settings = SystemConf::parse([
        (
            "system.conf",
            "[Manager]\nDefaultLimitNOFILE=10\nDefaultTasksMax=7\n\
             DefaultEnvironment=A=1 B=2\nDefaultTimeoutStopSec=5s",
        ),
        (
            "system.conf.d/a.conf",
            "[Manager]\nDefaultLimitNOFILE=20\nDefaultTimeoutStopSec=\n\
             DefaultEnvironment=\nDefaultEnvironment=\"C=3 4\"",
        ),
    ]);
    let (defaults, problems) = settings.unit_defaults(&kernel());
    assert_eq!(problems, [""; 0]);
    assert_eq!(limit(&defaults, "NOFILE"), Some((20, 20)));
    assert_eq!(defaults.tasks_max, Some(7));
    assert_eq!(defaults.stop_timeout, 90 * SEC);
    let environment = settings.environment("DefaultEnvironment");
    assert_eq!(
        environment.into_iter().collect::<Vec<_>>(),
        [("C".to_string(), "3 4".to_string())]
    );
}

#[test]
fn says_what_is_not_followed() {
    let (defaults, problems) = read(
        "KExecWatchdogSec=30s\n\
         NoNewPrivileges=no\n\
         DefaultMemoryPressureWatch=auto\n\
         DefaultCPUPressureWatch=auto\n\
         DefaultIOPressureWatch=auto\n\
         DefaultIOAccounting=yes\n\
         DefaultLimitNOFILE=many\n\
         DefaultLimitNPROC=2:1\n\
         DefaultTimeoutSec=1\n",
    );
    assert!(defaults.io_accounting);
    assert_eq!(limit(&defaults, "NOFILE"), Some((1024, 512 << 10)));
    assert_eq!(
        problems,
        [
            "system.conf: KExecWatchdogSec= is not supported",
            "system.conf: DefaultLimitNOFILE=many: not a resource limit",
            "system.conf: DefaultLimitNPROC=2:1: the soft limit is above the hard one",
            "system.conf: DefaultTimeoutSec=1: unknown setting",
        ]
    );
}

/// Loads `name` under a manager with these settings.
fn load(settings: &str, units: &[(&str, &str)], name: &str) -> Unit {
    let mut loader: Loader<Tree> = Tree::units(units).loader();
    loader.set_defaults(defaults(settings));
    loader.load(&Name::new(name))
}

fn limits_of(unit: &Unit, name: &str) -> Vec<Limit> {
    let Body::Service(service) = &unit.body else {
        panic!("not a service");
    };
    let resource = resource(name) as u32;
    let limits = service.exec.limits.iter();
    limits
        .filter(|it| it.resource == resource)
        .copied()
        .collect()
}

#[test]
fn a_unit_has_the_defaults_unless_it_says_otherwise() {
    let settings = "DefaultLimitNOFILE=100:200\n\
                    DefaultTimeoutStartSec=7s\n\
                    DefaultTimeoutStopSec=8s\n\
                    DefaultTimeoutAbortSec=9s\n\
                    DefaultRestartSec=3s\n\
                    DefaultStartLimitIntervalSec=1min\n\
                    DefaultStartLimitBurst=2\n\
                    DefaultTasksMax=50\n\
                    DefaultOOMPolicy=continue\n\
                    DefaultOOMScoreAdjust=-100\n\
                    DefaultStandardOutput=null\n";
    let units = [
        ("plain.service", "[Service]\nExecStart=/bin/true\n"),
        (
            "own.service",
            "[Unit]\nStartLimitBurst=9\n\
             [Service]\nExecStart=/bin/true\nLimitNOFILE=300\nTimeoutStartSec=1s\n\
             TimeoutStopSec=2s\nRestartSec=4s\nTasksMax=infinity\nOOMPolicy=stop\n\
             OOMScoreAdjust=5\nStandardOutput=journal\n",
        ),
        (
            "once.service",
            "[Service]\nType=oneshot\nExecStart=/bin/true\nLimitNOFILE=300\nLimitNOFILE=\n",
        ),
    ];
    let service = |unit: &Unit| match &unit.body {
        Body::Service(service) => (**service).clone(),
        _ => panic!("not a service"),
    };

    let plain = load(settings, &units, "plain.service");
    let limit = |soft, hard| Limit {
        resource: resource("NOFILE") as u32,
        soft,
        hard,
    };
    assert_eq!(limits_of(&plain, "NOFILE"), [limit(100, 200)]);
    assert_eq!(plain.start_limit_interval, 60 * SEC);
    assert_eq!(plain.start_limit_burst, 2);
    assert_eq!(plain.resources.tasks_max, Some(50));
    assert_eq!(plain.resources.oom_policy(), OomPolicy::Continue);
    let it = service(&plain);
    assert_eq!(it.start_timeout(), 7 * SEC);
    assert_eq!(it.stop_timeout, 8 * SEC);
    assert_eq!(it.abort_timeout, Some(9 * SEC));
    assert_eq!(it.restart_delay, 3 * SEC);
    assert_eq!(it.exec.oom_score_adjust, Some(-100));
    assert_eq!(it.exec.stdout, Stream::Null);

    let own = load(settings, &units, "own.service");
    assert_eq!(limits_of(&own, "NOFILE"), [limit(300, 300)]);
    assert_eq!(own.start_limit_burst, 9);
    assert_eq!(own.resources.tasks_max, Some(INFINITY));
    assert_eq!(own.resources.oom_policy(), OomPolicy::Stop);
    let it = service(&own);
    assert_eq!(it.start_timeout(), SEC);
    assert_eq!(it.stop_timeout, 2 * SEC);
    assert_eq!(it.restart_delay, 4 * SEC);
    assert_eq!(it.exec.oom_score_adjust, Some(5));
    assert_eq!(it.exec.stdout, Stream::Journal);

    // An empty value goes back to the default, and a `oneshot` service may
    // take for ever.
    let once = load(settings, &units, "once.service");
    assert_eq!(limits_of(&once, "NOFILE"), [limit(100, 200)]);
    assert_eq!(service(&once).start_timeout(), INFINITY);
}

#[test]
fn every_kind_of_unit_has_them() {
    let settings = "DefaultTimeoutStartSec=7s\nDefaultDeviceTimeoutSec=6s\n\
                    DefaultTimerAccuracySec=1s\nDefaultTasksMax=50\n";
    let units = [
        ("a.socket", "[Socket]\nListenStream=/run/a\n"),
        ("a.timer", "[Timer]\nOnBootSec=1\n"),
        ("data.mount", "[Mount]\nWhat=/dev/vda\nWhere=/data\n"),
    ];
    let body = |name| load(settings, &units, name).body;
    assert!(matches!(body("a.socket"), Body::Socket(it) if it.timeout == 7 * SEC));
    assert!(matches!(body("a.timer"), Body::Timer(it) if it.accuracy == SEC));
    assert!(matches!(body("data.mount"), Body::Mount(it) if it.timeout == Some(7 * SEC)));
    let device = load(settings, &units, "dev-vda.device");
    assert_eq!(device.job_timeout, 6 * SEC);
    let tasks = |name| load(settings, &units, name).resources.tasks_max;
    assert_eq!(tasks("data.mount"), Some(50));
    assert_eq!(tasks("system.slice"), None);
}

#[test]
fn a_service_that_turns_out_to_be_oneshot_may_take_for_ever() {
    // No `Type=` and no `ExecStart=`, which makes it `oneshot`.
    let unit = "[Service]\nExecStartPre=/bin/true\nExecStop=/bin/true\nRemainAfterExit=yes\n";
    for settings in ["", "DefaultTimeoutStartSec=7s\n"] {
        let unit = load(settings, &[("setup.service", unit)], "setup.service");
        let Body::Service(service) = &unit.body else {
            panic!("not a service");
        };
        assert_eq!(service.start_timeout(), INFINITY, "{settings:?}");
    }
}
