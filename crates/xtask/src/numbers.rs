//! `cargo xtask numbers`: writes the tables and charts of the documents from
//! the timings in `docs/assets/numbers.txt`.
//!
//! A document has a place for each between `<!-- table: NAME -->` or
//! `<!-- chart: NAME -->` and `<!-- end -->`.

mod chart;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::utils::workspace_root;
use chart::{Chart, Look};

const SOURCE: &str = "docs/assets/numbers.txt";
/// The documents that have places for tables and charts.
const DOCUMENTS: [&str; 2] = ["readme.md", "docs/performance.md"];
const CHARTS: [&str; 3] = ["wait", "speed", "proxy"];
const TABLE: &str = "<!-- table: ";
const CHART: &str = "<!-- chart: ";
const END: &str = "<!-- end -->";

/// What the rounds of a timing say of Epitaph.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Verdict {
    Better,
    Worse,
    /// The rounds of the two kernels overlap.
    Same,
}

#[derive(Debug)]
struct Row {
    name: String,
    linux: Option<String>,
    epitaph: String,
    verdict: Option<Verdict>,
    /// The chart that has it, and its name there.
    chart: Option<(String, String)>,
}

#[derive(Debug)]
enum Line {
    Group(String),
    Row(Row),
}

#[derive(Default)]
struct Numbers {
    /// The versions, and how many of all results are better, worse or the same.
    facts: BTreeMap<String, String>,
    tables: BTreeMap<String, Vec<Line>>,
}

/// The number in a cell such as `15,000 requests/s`.
fn value(cell: &str) -> Option<f64> {
    let digits = cell.split_whitespace().find_map(|word| {
        let end = word.find(|c: char| !c.is_ascii_digit() && c != ',' && c != '.');
        let number = word[..end.unwrap_or(word.len())].replace(',', "");
        number.parse().ok()
    });
    digits.filter(|&number| number > 0.0)
}

impl Row {
    fn parse(line: &str) -> Option<Row> {
        let mut fields = line.split('|').map(str::trim);
        let name = fields.next()?.to_string();
        let linux = fields.next()?;
        let epitaph = fields.next()?.to_string();
        let verdict = match fields.next()? {
            "better" => Some(Verdict::Better),
            "worse" => Some(Verdict::Worse),
            "same" => Some(Verdict::Same),
            "" => None,
            _ => return None,
        };
        let chart = match fields.next() {
            Some(field) => {
                let (chart, name) = field.split_once(": ")?;
                Some((chart.to_string(), name.to_string()))
            }
            None => None,
        };
        let row = Row {
            name,
            linux: (!linux.is_empty()).then(|| linux.to_string()),
            epitaph,
            verdict,
            chart,
        };
        value(&row.epitaph)?;
        let agrees = match (row.speed(), row.verdict) {
            (Some(speed), Some(Verdict::Better)) => speed > 1.0,
            (Some(speed), Some(Verdict::Worse)) => speed < 1.0,
            (speed, verdict) => speed.is_some() == verdict.is_some(),
        };
        (agrees && fields.next().is_none()).then_some(row)
    }

    /// How many times as good Epitaph is as Linux. More is better of a rate,
    /// and of proxies, whose requests per second have no unit.
    fn speed(&self) -> Option<f64> {
        let linux = self.linux.as_deref()?;
        let speed = value(&self.epitaph)? / value(linux)?;
        let is_rate = linux.ends_with("/s") || !linux.contains(' ');
        Some(if is_rate { speed } else { 1.0 / speed })
    }
}

impl Numbers {
    fn parse(text: &str) -> Result<Numbers, String> {
        let mut numbers = Numbers::default();
        let mut table: Option<&mut Vec<Line>> = None;
        for (at, line) in text.lines().enumerate() {
            let bad = || format!("{SOURCE}:{}: what is `{line}`?", at + 1);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[') {
                let name = name.strip_suffix(']').ok_or_else(bad)?;
                table = Some(numbers.tables.entry(name.to_string()).or_default());
            } else if let Some(table) = &mut table {
                table.push(match line.strip_prefix("= ") {
                    Some(group) => Line::Group(group.to_string()),
                    None => Line::Row(Row::parse(line).ok_or_else(bad)?),
                });
            } else {
                let (name, fact) = line.split_once(' ').ok_or_else(bad)?;
                numbers.facts.insert(name.to_string(), fact.to_string());
            }
        }
        Ok(numbers)
    }

    fn fact(&self, name: &str) -> &str {
        self.facts.get(name).map_or("?", String::as_str)
    }

    /// The table `name` in Markdown.
    fn table(&self, name: &str) -> Option<String> {
        let mut text = "| | Linux | Epitaph |\n| --- | --- | --- |\n".to_string();
        for line in self.tables.get(name)? {
            match line {
                Line::Group(group) => writeln!(text, "| **{group}** | | |"),
                Line::Row(row) => match &row.linux {
                    Some(linux) => writeln!(text, "| {} | {linux} | {} |", row.name, row.epitaph),
                    None => writeln!(text, "| {} | | {} |", row.name, row.epitaph),
                },
            }
            .expect("a string takes all");
        }
        Some(text)
    }

    fn chart<'a>(&'a self, name: &'a str) -> Chart<'a> {
        let rows = self
            .tables
            .values()
            .flatten()
            .filter_map(|line| match line {
                Line::Row(row) => row
                    .chart
                    .as_ref()
                    .filter(|(chart, _)| chart == name)
                    .map(|(_, label)| (label.as_str(), row)),
                Line::Group(_) => None,
            });
        Chart::new(name, rows.collect(), self)
    }

    /// The picture of the chart `name`, for a document `depth` directories down.
    fn picture(&self, name: &str, depth: usize) -> Option<String> {
        CHARTS.contains(&name).then_some(())?;
        let base = format!(
            "{}{name}",
            if depth == 0 {
                "docs/assets/"
            } else {
                "assets/"
            }
        );
        let alt = self.chart(name).says();
        // GitHub makes every source with `dark` match for whoever has chosen its
        // dark theme, whatever else the source asks, so the wide one is first.
        let mut text = "<p>\n<picture>\n".to_string();
        for (look, media) in [
            (
                Look::WIDE_DARK,
                "(min-width: 501px) and (prefers-color-scheme: dark)",
            ),
            (Look::NARROW_DARK, "(prefers-color-scheme: dark)"),
            (Look::NARROW, "(max-width: 500px)"),
        ] {
            let file = format!("{base}{}.svg", look.suffix);
            writeln!(text, "  <source media=\"{media}\" srcset=\"{file}\">")
                .expect("a string takes all");
        }
        Some(text + &format!("  <img src=\"{base}.svg\" alt=\"{alt}\">\n</picture>\n</p>\n"))
    }

    /// `document` with everything between its markers written anew.
    fn fill(&self, document: &str, depth: usize) -> Result<String, String> {
        let mut text = String::new();
        let mut rest = document;
        while let Some(at) = [TABLE, CHART]
            .iter()
            .filter_map(|begin| rest.find(begin))
            .min()
        {
            let (before, marker) = rest.split_at(at);
            let bad = || {
                let line = marker.lines().next().unwrap_or_default();
                format!("`{line}` names no table and no chart, or has no `{END}`")
            };
            let (line, inside) = marker.split_once('\n').ok_or_else(bad)?;
            let name = |begin| line.strip_prefix(begin)?.strip_suffix(" -->");
            let place = match (name(TABLE), name(CHART)) {
                (Some(table), _) => self.table(table),
                (_, Some(chart)) => self.picture(chart, depth),
                _ => None,
            };
            let place = place.ok_or_else(bad)?;
            rest = &inside[inside.find(END).ok_or_else(bad)?..];
            write!(text, "{before}{line}\n\n{place}\n").expect("a string takes all");
        }
        Ok(text + rest)
    }

    /// Every file made from the numbers, below `root`.
    fn files(&self, root: &Path) -> Result<Vec<(PathBuf, String)>, String> {
        let mut files = Vec::new();
        for name in CHARTS {
            let chart = self.chart(name);
            for look in Look::ALL {
                let path = format!("docs/assets/{name}{}.svg", look.suffix);
                files.push((root.join(path), chart.draw(&look)));
            }
        }
        for document in DOCUMENTS {
            let path = root.join(document);
            let text = self
                .fill(&read(&path)?, document.matches('/').count())
                .map_err(|err| format!("{document}: {err}"))?;
            files.push((path, text));
        }
        Ok(files)
    }
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|err| format!("reading {}: {err}", path.display()))
}

fn load(root: &Path) -> Result<Numbers, String> {
    Numbers::parse(&read(&root.join(SOURCE))?)
}

pub(crate) fn numbers() -> Result<(), String> {
    let root = workspace_root();
    for (path, text) in load(&root)?.files(&root)? {
        fs::write(&path, text).map_err(|err| format!("writing {}: {err}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents_have_the_numbers_of_the_file() {
        let root = workspace_root();
        for (path, text) in load(&root).unwrap().files(&root).unwrap() {
            assert!(
                read(&path).is_ok_and(|there| there == text),
                "{} is out of date: run `cargo xtask numbers`",
                path.display()
            );
        }
    }

    /// The speed chart is as good and as bad as all results together.
    #[test]
    fn the_speed_chart_shows_each_verdict_as_often_as_the_results_have_it() {
        let numbers = load(&workspace_root()).unwrap();
        let chart = numbers.chart("speed");
        let count = |fact: &str| numbers.fact(fact).parse::<f64>().unwrap();
        let all = count("better") + count("worse") + count("same");
        for (fact, verdict) in [
            ("better", Verdict::Better),
            ("worse", Verdict::Worse),
            ("same", Verdict::Same),
        ] {
            let shown = chart
                .rows
                .iter()
                .filter(|(_, row)| row.verdict == Some(verdict));
            let due = count(fact) / all * chart.rows.len() as f64;
            assert!(
                (shown.count() as f64 - due).abs() < 1.0,
                "{fact}: {due:.1} are due"
            );
        }
    }

    #[test]
    fn rows_say_how_many_times_as_good_epitaph_is() {
        let speed = |line| Row::parse(line).unwrap().speed().unwrap();
        assert_eq!(speed("a | 10 µs | 5 µs | better"), 2.0);
        assert_eq!(speed("a | 1,000/s | 500/s | worse"), 0.5);
        assert_eq!(speed("a | 1,000 MiB/s | 2,000 MiB/s | better"), 2.0);
        assert_eq!(speed("a | 1,000 | 2,000 | better | proxy: b"), 2.0);
    }

    #[test]
    fn a_row_that_contradicts_itself_is_refused() {
        for line in [
            "a | 10 µs | 5 µs | worse",
            "a | 10 µs | 5 µs | faster",
            "a | 10 µs | 5 µs |",
            "a | | 5 µs | better",
            "a | 10 µs | none | same",
            "a | 10 µs | 5 µs | better | speed",
            "a | 10 µs | 5 µs | better | speed: b | c",
        ] {
            assert!(Row::parse(line).is_none(), "{line}");
        }
    }

    #[test]
    fn only_what_is_between_the_markers_changes() {
        let numbers = Numbers::parse("[t]\na | 2 µs | 1 µs | better\n").unwrap();
        let filled = numbers
            .fill("x\n<!-- table: t -->\nold\n<!-- end -->\ny\n", 0)
            .unwrap();
        assert_eq!(
            filled,
            "x\n<!-- table: t -->\n\n| | Linux | Epitaph |\n| --- | --- | --- |\n\
             | a | 2 µs | 1 µs |\n\n<!-- end -->\ny\n"
        );
        assert_eq!(numbers.fill(&filled, 0).unwrap(), filled);
        assert!(numbers
            .fill("<!-- table: u -->\n<!-- end -->\n", 0)
            .is_err());
        assert!(numbers
            .fill("<!-- chart: t -->\n<!-- end -->\n", 0)
            .is_err());
        assert!(numbers.fill("<!-- table: t -->\n", 0).is_err());
    }
}
