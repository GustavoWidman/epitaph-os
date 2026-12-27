//! Bar charts as SVG files that need no script and no font of their own.

use std::fmt::Write as _;

use super::{value, Numbers, Row, Verdict};

const RUST: &str = "#d9602a";
const GRAY: &str = "#8f8f8f";
const BLUE: &str = "#338ced";
/// How thick a bar is, and what a row of the speed chart and one of two bars take.
const BAR: f64 = 14.0;
const ROW: f64 = 24.0;
const PAIR: f64 = 46.0;
/// The room above the bars for the legend, and below them for the axis.
const TOP: f64 = 38.0;
const BOTTOM: f64 = 26.0;
/// The least and the greatest speed that the axis has room for.
const SLOWEST: f64 = 0.14;
const FASTEST: f64 = 8.0;

/// One of the versions of a chart: for a desktop or a phone, light or dark.
pub(super) struct Look {
    /// What its file name has after that of the chart.
    pub(super) suffix: &'static str,
    width: f64,
    /// Where the bars begin.
    left: f64,
    /// How many steps the axis of a linear chart has at most.
    steps: f64,
    text: &'static str,
    muted: &'static str,
    grid: &'static str,
    /// The bars of rounds that overlap. The gray of Linux would say that it won.
    even: &'static str,
    /// The page behind it, which keeps the lines of the axis off the text.
    page: &'static str,
}

impl Look {
    pub(super) const WIDE: Look = Look {
        suffix: "",
        width: 712.0,
        left: 250.0,
        steps: 5.0,
        text: "#1f2328",
        muted: "#59636e",
        grid: "#d1d9e0",
        even: "#bfc7d0",
        page: "#ffffff",
    };
    pub(super) const WIDE_DARK: Look = Look {
        suffix: "-dark",
        text: "#f0f6fc",
        muted: "#9198a1",
        grid: "#3d444d",
        even: "#5d6673",
        page: "#0d1117",
        ..Look::WIDE
    };
    pub(super) const NARROW: Look = Look {
        suffix: "-narrow",
        width: 400.0,
        left: 172.0,
        steps: 3.0,
        ..Look::WIDE
    };
    pub(super) const NARROW_DARK: Look = Look {
        suffix: "-narrow-dark",
        width: Look::NARROW.width,
        left: Look::NARROW.left,
        steps: Look::NARROW.steps,
        ..Look::WIDE_DARK
    };
    pub(super) const ALL: [Look; 4] =
        [Look::WIDE, Look::WIDE_DARK, Look::NARROW, Look::NARROW_DARK];

    /// Room for the number behind the longest bar.
    fn right(&self) -> f64 {
        self.width - 52.0
    }
}

pub(super) struct Chart<'a> {
    name: &'a str,
    /// The best speed first, or the longest bar.
    pub(super) rows: Vec<(&'a str, &'a Row)>,
    numbers: &'a Numbers,
}

impl<'a> Chart<'a> {
    pub(super) fn new(
        name: &'a str,
        mut rows: Vec<(&'a str, &'a Row)>,
        numbers: &'a Numbers,
    ) -> Chart<'a> {
        let key = |row: &Row| match name {
            "speed" => row.speed().unwrap_or(1.0),
            _ => longest(row),
        };
        rows.sort_by(|(_, a), (_, b)| key(b).total_cmp(&key(a)));
        Chart {
            name,
            rows,
            numbers,
        }
    }

    /// The chart in words, for its title and for whoever sees no pictures.
    pub(super) fn says(&self) -> String {
        let intro = match self.name {
            "speed" => "how many times as fast epitaph is as linux",
            "proxy" => "requests per second through a reverse proxy, answers of 1 KiB",
            _ => "the time until each is done",
        };
        let rows = self.rows.iter().map(|(label, row)| {
            let epitaph = &row.epitaph;
            match (&row.linux, row.speed()) {
                (_, Some(speed)) if self.name == "speed" => format!("{label} {}", times(speed)),
                (Some(linux), _) => format!("{label}: linux {linux}, epitaph {epitaph}"),
                (None, _) => format!("{label}: epitaph {epitaph}"),
            }
        });
        let separator = if self.name == "speed" { ", " } else { "; " };
        let rows = rows.collect::<Vec<_>>().join(separator);
        escape(&format!("{intro}. {rows}."))
    }

    pub(super) fn draw(&self, look: &Look) -> String {
        let (body, height) = match self.name {
            "speed" => self.speeds(look),
            _ => self.pairs(look),
        };
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{height}\" \
             viewBox=\"0 0 {w} {height}\" role=\"img\">\n<title>{}</title>\n<style>\n\
             text {{ font: 13px -apple-system, BlinkMacSystemFont, \"Segoe UI\", \"Noto Sans\", \
             Helvetica, Arial, sans-serif; fill: {}; stroke: {}; stroke-width: 4px; \
             stroke-linejoin: round; paint-order: stroke; }}\n\
             .muted {{ font-size: 12px; fill: {}; }}\n.end {{ text-anchor: end; }}\n\
             .middle {{ text-anchor: middle; }}\nline {{ stroke: {}; }}\n\
             .base {{ stroke: {}; }}\n</style>\n{body}</svg>\n",
            self.says(),
            look.text,
            look.page,
            look.muted,
            look.grid,
            look.muted,
            w = look.width,
        )
    }

    /// A bar for each row from the line of the same speed, on a logarithmic axis.
    fn speeds(&self, look: &Look) -> (String, f64) {
        let height = TOP + ROW * self.rows.len() as f64 + BOTTOM;
        let per_doubling = (look.right() + 18.0 - look.left) / (FASTEST / SLOWEST).log2();
        let x = |speed: f64| look.left + (speed / SLOWEST).log2() * per_doubling;
        let faster = format!("epitaph {} is faster", self.numbers.fact("epitaph"));
        let mut body = legend(&[
            (RUST, &faster),
            (BLUE, "slower"),
            (look.even, "rounds overlap"),
        ]);
        for (speed, label) in [
            (0.25, "¼×"),
            (0.5, "½×"),
            (1.0, "same"),
            (2.0, "2×"),
            (4.0, "4×"),
            (8.0, "8×"),
        ] {
            axis(&mut body, x(speed), height, label, speed == 1.0);
        }
        for (at, (label, row)) in self.rows.iter().enumerate() {
            let y = TOP + ROW * at as f64 + (ROW - BAR) / 2.0;
            let speed = row.speed().unwrap_or(1.0);
            let color = match row.verdict {
                Some(Verdict::Better) => RUST,
                Some(Verdict::Worse) => BLUE,
                _ => look.even,
            };
            text(&mut body, look.left - 10.0, y, "end", label);
            bar(&mut body, x(1.0), x(speed), y, color);
            let (end, class) = match speed < 0.995 {
                true => (x(speed) - 6.0, "end"),
                false => (x(speed).max(x(1.0)) + 6.0, ""),
            };
            text(&mut body, end, y, class, &times(speed));
        }
        (body, height)
    }

    /// A bar for each kernel in each row, on an axis from zero.
    fn pairs(&self, look: &Look) -> (String, f64) {
        let height = TOP + PAIR * self.rows.len() as f64 + BOTTOM;
        let most = self
            .rows
            .iter()
            .map(|(_, row)| longest(row))
            .fold(1.0, f64::max);
        let x = |value: f64| look.left + value / most * (look.right() - look.left);
        let linux = format!("linux {}", self.numbers.fact("linux"));
        let epitaph = format!("epitaph {}", self.numbers.fact("epitaph"));
        let mut body = legend(&[(GRAY, &linux), (RUST, &epitaph)]);
        let unit = self
            .rows
            .first()
            .and_then(|(_, row)| row.epitaph.split_once(' '));
        let unit = unit.map_or("", |(_, unit)| unit);
        let step = step(most, look.steps);
        for tick in (0..)
            .map(|n| f64::from(n) * step)
            .take_while(|&tick| tick <= most)
        {
            axis(&mut body, x(tick), height, &short(tick, unit), tick == 0.0);
        }
        for (at, (label, row)) in self.rows.iter().enumerate() {
            let middle = TOP + PAIR * (at as f64 + 0.5);
            text(
                &mut body,
                look.left - 10.0,
                middle - BAR / 2.0,
                "end",
                label,
            );
            // Two bars have two pixels between them.
            let (above, below) = match row.linux {
                Some(_) => (middle - BAR - 1.0, middle + 1.0),
                None => (middle, middle - BAR / 2.0),
            };
            let linux = row.linux.as_deref().map(|cell| (cell, above, GRAY));
            for (cell, y, color) in linux
                .into_iter()
                .chain([(row.epitaph.as_str(), below, RUST)])
            {
                let value = value(cell).unwrap_or_default();
                bar(&mut body, x(0.0), x(value), y, color);
                text(&mut body, x(value) + 6.0, y, "", &short(value, unit));
            }
        }
        (body, height)
    }
}

fn longest(row: &Row) -> f64 {
    let cells = [row.linux.as_deref(), Some(&row.epitaph)];
    cells
        .into_iter()
        .flatten()
        .filter_map(value)
        .fold(0.0, f64::max)
}

/// The least of 1, 2, 5, 10, 20 and so on that divides `most` into `steps`
/// parts at most.
fn step(most: f64, steps: f64) -> f64 {
    let mut scale = 1.0;
    loop {
        for factor in [1.0, 2.0, 5.0] {
            if most / (factor * scale) <= steps {
                return factor * scale;
            }
        }
        scale *= 10.0;
    }
}

fn short(value: f64, unit: &str) -> String {
    match (value, unit) {
        (0.0, _) => "0".to_string(),
        (_, "") => format!("{:.0}K", value / 1000.0),
        _ => format!("{value} {unit}"),
    }
}

fn times(speed: f64) -> String {
    match speed < 0.995 {
        true => format!("{speed:.2}×"),
        false => format!("{speed:.1}×"),
    }
}

fn escape(text: &str) -> String {
    let text = text.replace('&', "&amp;").replace('<', "&lt;");
    text.replace('"', "&quot;")
}

/// A line of text beside or in the bar whose top is at `y`.
fn text(body: &mut String, x: f64, y: f64, class: &str, text: &str) {
    let class = match class {
        "" => String::new(),
        class => format!(" class=\"{class}\""),
    };
    let y = y + BAR / 2.0 + 4.5;
    writeln!(
        body,
        "<text x=\"{x:.1}\" y=\"{y:.1}\"{class}>{}</text>",
        escape(text)
    )
    .expect("a string takes all");
}

/// A line up from the axis, and its name below.
fn axis(body: &mut String, x: f64, height: f64, name: &str, base: bool) {
    let class = if base { " class=\"base\"" } else { "" };
    let bottom = height - BOTTOM + 2.0;
    writeln!(
        body,
        "<line x1=\"{x:.1}\" x2=\"{x:.1}\" y1=\"{TOP}\" y2=\"{bottom}\"{class}/>"
    )
    .expect("a string takes all");
    text(body, x, height - BAR - 5.0, "muted middle", name);
}

/// A bar from `from`, where it is square, to `to`, where it is round.
fn bar(body: &mut String, from: f64, to: f64, y: f64, color: &str) {
    // What is as fast has a mark too.
    let to = if (to - from).abs() < 2.0 {
        from + 2.0
    } else {
        to
    };
    let r = (to - from).abs().min(4.0);
    let (inner, sweep) = if to > from { (to - r, 1) } else { (to + r, 0) };
    writeln!(
        body,
        "<path fill=\"{color}\" d=\"M{from:.1} {y:.1}H{inner:.1}a{r:.1} {r:.1} 0 0 {sweep} {dx:.1} \
         {r:.1}V{low:.1}a{r:.1} {r:.1} 0 0 {sweep} {back:.1} {r:.1}H{from:.1}Z\"/>",
        dx = to - inner,
        back = inner - to,
        low = y + BAR - r,
    )
    .expect("a string takes all");
}

fn legend(entries: &[(&str, &str)]) -> String {
    let mut body = String::new();
    let mut x = 0.0;
    for (color, name) in entries {
        writeln!(
            body,
            "<rect x=\"{x:.1}\" y=\"5\" width=\"10\" height=\"10\" rx=\"2\" fill=\"{color}\"/>"
        )
        .expect("a string takes all");
        text(&mut body, x + 16.0, 3.0, "", name);
        // Wide enough for the widest font of the list.
        x += 36.0 + 6.6 * name.chars().count() as f64;
    }
    body
}
