use super::*;
use std::path::PathBuf;
use std::thread;

#[test]
fn failure_is_local() {
    let user = |name: &str, program: &str| Home {
        name: name.into(),
        unit: name.into(),
        generation: "generation".into(),
        setpriv: program.into(),
        uid: 1,
        gid: 1,
        groups: "1".into(),
        plan: "plan".into(),
        pending: "queue".into(),
        partial: None,
    };
    let mut problems = Vec::new();
    let results = install(
        vec![
            user("missing", "/no-such-helper"),
            user("ok", "/usr/bin/true"),
            user("bad", "/usr/bin/false"),
        ],
        &mut problems,
    );
    assert_eq!(results["ok"].1, Outcome::Done(true));
    assert_eq!(results["missing"].1, Outcome::Done(false));
    assert_eq!(results["bad"].1, Outcome::Done(false));
    assert_eq!(problems.len(), 2);
}

#[test]
fn a_home_with_bash_in_it_is_left_to_its_unit() {
    let directory = std::env::temp_dir().join(format!("home-partial-{}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let queue = directory.join("queue").to_str().unwrap().to_owned();
    let user = |name: &str, program: &str, pending: &str| Home {
        name: name.into(),
        unit: name.into(),
        generation: "generation".into(),
        setpriv: program.into(),
        uid: 1,
        gid: 1,
        groups: "1".into(),
        plan: "plan".into(),
        pending: pending.into(),
        partial: Some(format!("script-{name}")),
    };
    let mut problems = Vec::new();
    let homes = vec![
        // Its helper would fail, and has nothing to look at.
        user("idle", "/no-such-helper", ""),
        user("later", "/bin/echo", &queue),
        user("bad", "/usr/bin/false", &queue),
    ];
    let results = install(homes, &mut problems);
    let partial = |name: &str| {
        (
            "generation".into(),
            Outcome::Partial(format!("script-{name}")),
        )
    };
    let expected = ["idle", "later"].map(|name| (name.to_owned(), partial(name)));
    assert_eq!(results, Results::from(expected));
    assert_eq!(problems.len(), 1, "{problems:?}");
    let asked = fs::read_to_string(&queue).unwrap();
    assert!(asked.trim_end().ends_with("home-activate plan --step look"));
    fs::remove_dir_all(directory).unwrap();
}

/// Stands in for setpriv and the helper. What it does is the plan's name.
const HELPER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/home-helper.sh");

/// Homes whose helpers do what their names say, and the directory where each
/// leaves its results.
struct Homes(PathBuf);

impl Homes {
    fn new(test: &str) -> Self {
        let directory = std::env::temp_dir().join(format!("{test}-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        Homes(directory)
    }

    fn install(&self, limit: Duration, names: &[&str]) -> (Results, Vec<String>, Duration) {
        let homes = names.iter().map(|name| Home {
            name: format!("user-{name}"),
            unit: format!("{name}.service"),
            generation: "generation".into(),
            setpriv: HELPER.into(),
            uid: 1,
            gid: 1,
            groups: "1".into(),
            plan: self.0.join(name).to_str().unwrap().into(),
            pending: self.pending(name).to_str().unwrap().into(),
            partial: None,
        });
        let mut problems = Vec::new();
        let start = Instant::now();
        let results = install_within(limit, homes.collect(), &mut problems);
        (results, problems, start.elapsed())
    }

    fn pending(&self, name: &str) -> PathBuf {
        self.0.join(format!("{name}.pending"))
    }

    /// Whether the processes of a helper, which write to a file for as long
    /// as they run, have ended or do so soon.
    fn has_ended(&self, name: &str) -> bool {
        let size = || {
            fs::metadata(self.0.join(format!("{name}.beat")))
                .unwrap()
                .len()
        };
        assert!(size() > 0, "{name} never ran");
        (0..50).any(|_| {
            let before = size();
            thread::sleep(Duration::from_millis(100));
            size() == before
        })
    }
}

impl Drop for Homes {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const SHORT: Duration = Duration::from_secs(1);
const LONG: Duration = Duration::from_secs(60);

/// The home of `name` is left to its unit, and the log says whose it is.
fn is_left(name: &str, reason: &str, results: &Results, problems: &[String]) {
    assert!(!results.contains_key(&format!("{name}.service")));
    let problem = format!("Home Manager for user-{name}: killed, as {reason}");
    assert!(
        problems.iter().any(|it| it.starts_with(&problem)),
        "{problems:?}"
    );
}

#[test]
fn a_helper_that_never_ends_is_killed() {
    let homes = Homes::new("home-endless");
    let (results, problems, time) = homes.install(SHORT, &["endless", "mute"]);
    assert!(time < LONG / 2, "{time:?}");
    for name in ["endless", "mute"] {
        is_left(name, "it was not done after 1s", &results, &problems);
        assert!(homes.has_ended(name), "{name}");
    }
}

#[test]
fn a_helper_that_writes_without_end_is_killed() {
    let homes = Homes::new("home-loud");
    let (results, problems, time) = homes.install(LONG, &["loud", "loud-errors"]);
    assert!(time < LONG / 2, "{time:?}");
    for name in ["loud", "loud-errors"] {
        is_left(
            name,
            "it wrote more than 1048576 bytes",
            &results,
            &problems,
        );
        assert!(!homes.pending(name).exists());
    }
}

#[test]
fn what_a_helper_leaves_behind_is_killed() {
    let homes = Homes::new("home-behind");
    let (results, problems, time) = homes.install(SHORT, &["behind"]);
    assert!(time < LONG / 2, "{time:?}");
    is_left("behind", "it was not done after 1s", &results, &problems);
    assert!(homes.has_ended("behind"));
}

#[test]
fn one_home_does_not_hold_up_the_others() {
    let homes = Homes::new("home-others");
    let names = ["endless", "first", "loud", "behind", "second"];
    let (results, problems, _) = homes.install(SHORT, &names);
    let done = ("generation".to_owned(), Outcome::Done(true));
    let expected = ["first.service", "second.service"].map(|unit| (unit.to_owned(), done.clone()));
    assert_eq!(results, Results::from(expected));
    assert_eq!(problems.len(), 3, "{problems:?}");
    for name in ["first", "second"] {
        let pending = fs::read_to_string(homes.pending(name)).unwrap();
        assert_eq!(pending, format!("work for {name}\n"));
    }
}
