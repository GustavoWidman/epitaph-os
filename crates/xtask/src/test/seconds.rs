//! How long each test takes on a runner of GitHub. `--shard` divides the tests
//! by it, and the longest boot of a run starts first.

use std::collections::HashMap;
use std::time::Duration;

use super::catalog::{Boot, BootKind, Kernel};

const TABLE: &str = include_str!("seconds.txt");
/// For a test that the table does not have, on a boot that it does not have.
const SHORT: Duration = Duration::from_millis(200);
/// What a test may have of the seconds that the short ones of its boot take
/// together, as few of them may be left.
const NOT_SHORT: Duration = Duration::from_secs(2);

pub(super) struct Seconds {
    columns: Vec<&'static str>,
    rows: HashMap<&'static str, Vec<Option<u32>>>,
}

impl Seconds {
    pub(super) fn load() -> Self {
        Self::parse(TABLE)
    }

    fn parse(text: &'static str) -> Self {
        let mut lines = text.lines().filter(|line| !line.starts_with('#'));
        let head = lines.next().unwrap_or_default();
        let columns = head.split_whitespace().skip(1).collect();
        let rows = lines
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                let name = words.next()?;
                Some((name, words.map(|word| word.parse().ok()).collect()))
            })
            .collect();
        Self { columns, rows }
    }

    /// What the table has for `name` on the machine of `boot`. Linux takes about
    /// as long as Epitaph where nobody has timed it.
    pub(super) fn find(&self, boot: &Boot, name: &str) -> Option<Duration> {
        let row = self.rows.get(name)?;
        let arch = boot.target.as_str();
        let alone = if boot.cpus == 1 { "-1cpu" } else { "" };
        let linux = (boot.kernel == Kernel::Linux).then(|| format!("linux-{arch}"));
        linux
            .into_iter()
            .chain([format!("{arch}{alone}"), arch.to_string()])
            .find_map(|column| {
                let place = self.columns.iter().position(|it| *it == column)?;
                *row.get(place)?
            })
            .map(|seconds| Duration::from_secs(seconds.into()))
    }

    /// How long each of `names` takes in `boot`, which has them all. The row of
    /// a boot is for those of its tests together that have none.
    pub(super) fn each(&self, boot: &Boot, names: &[String]) -> Vec<Duration> {
        let known: Vec<_> = names.iter().map(|name| self.find(boot, name)).collect();
        let others = known.iter().filter(|it| it.is_none()).count() as u32;
        let short = match self.find(boot, &boot.name()) {
            Some(together) if others > 0 => (together / others).min(NOT_SHORT),
            _ => SHORT,
        };
        known.into_iter().map(|it| it.unwrap_or(short)).collect()
    }

    /// How long `boot` takes, as far as anybody knows.
    pub(super) fn of(&self, boot: &Boot) -> Duration {
        let script = boot.scripts.iter().find(|script| script.is_alone());
        let name = match (script, boot.variant.alone) {
            (Some(script), _) => script.name.clone(),
            (None, Some(test)) => test.to_string(),
            (None, None) => boot.name(),
        };
        let is_one = !matches!(boot.kind, BootKind::Image(_))
            || boot.reports_unknown()
            || boot.variant.alone.is_some()
            || script.is_some();
        if is_one {
            return self.find(boot, &name).unwrap_or_else(|| boot.likely_time());
        }
        let names: Vec<String> = boot.known_names().skip(1).collect();
        self.each(boot, &names).into_iter().sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::Flavor;
    use crate::platform::{Accel, Target};
    use crate::test::catalog::{self, Suites};
    use crate::test::select;

    fn boots(scripts: &[crate::test::expect::Script]) -> Vec<Boot<'_>> {
        let machines = [(Target::X86_64, Accel::Kvm), (Target::Aarch64, Accel::Tcg)];
        let kernels = [Kernel::Linux, Kernel::Epitaph];
        catalog::boots(&machines, &kernels, scripts, &Suites::load().unwrap())
    }

    #[test]
    fn every_row_has_something_for_each_column() {
        let seconds = Seconds::load();
        assert!(seconds.columns.contains(&"x86_64"));
        for (name, row) in &seconds.rows {
            assert_eq!(row.len(), seconds.columns.len(), "{name}");
            assert!(row.iter().any(|it| it.is_some()), "{name}");
        }
    }

    #[test]
    fn a_column_is_for_a_kernel_a_machine_and_its_cpus() {
        const TABLE: &str = "# seconds\n\
             test x86_64 x86_64-1cpu aarch64 aarch64-1cpu linux-x86_64\n\
             user::long 4 5 6 - 8\n\
             boot::user 1 2 3 4 5\n";
        let seconds = Seconds::parse(TABLE);
        let scripts = catalog::scripts(Flavor::Debug).unwrap();
        let user = |kernel, target, cpus| {
            let found = select(boots(&scripts), &["user::rseq".into()]);
            let mut found = found
                .into_iter()
                .filter(|boot| (boot.kernel, boot.target, boot.cpus) == (kernel, target, cpus));
            let boot = found.next().unwrap();
            let long = seconds.find(&boot, "user::long").unwrap().as_secs();
            let names = ["user::long".into(), "user::a".into(), "user::b".into()];
            (long, seconds.each(&boot, &names)[1].as_millis())
        };
        assert_eq!(user(Kernel::Epitaph, Target::X86_64, 4), (4, 500));
        assert_eq!(user(Kernel::Epitaph, Target::X86_64, 1), (5, 1000));
        assert_eq!(user(Kernel::Epitaph, Target::Aarch64, 1), (6, 2000));
        assert_eq!(user(Kernel::Linux, Target::X86_64, 4), (8, 2000));
        assert_eq!(user(Kernel::Linux, Target::Aarch64, 4), (6, 1500));
    }
}
