//! A terminal in the form that the next kernel reads, and back.

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::str;

use handover::{
    parts::{
        self, Characters, Screen, ScreenCursor, ScreenModes, ScreenPage, ScreenText, Sequence,
        TextMarks, TextRun, TextStyle, Typing, Within,
    },
    Bytes, Why,
};
use unicode_width::UnicodeWidthChar;

use super::{CursorShape, State, Terminal};
use crate::{
    grid::{Charset, Cursor, Page},
    Cell, Color, Style,
};

/// A copy of what a terminal has in lists. Others wait for the lock of that
/// with interrupts masked, so whoever holds it gets no memory for the copy,
/// but hears that there is too little.
#[derive(Default)]
pub struct Copy {
    /// Of the page that is there to see, and of the other one.
    pages: [Text; 2],
    tabs: Vec<u16>,
    character: Vec<u8>,
}

/// The lines of one page, as [`ScreenText`] has them, but all of them.
#[derive(Default)]
struct Text {
    lines: Vec<u32>,
    runs: Vec<TextRun>,
    bytes: Vec<u8>,
    /// How many of each the page had when somebody last copied it.
    needs: [usize; 3],
}

impl Copy {
    /// Asks for the memory that the last copy lacked, for a terminal of so many
    /// `columns`.
    pub fn make_room(&mut self, columns: usize) -> Result<(), Why> {
        self.tabs.clear();
        reserve(&mut self.tabs, columns)?;
        self.character.clear();
        reserve(&mut self.character, char::MAX_LEN_UTF8)?;
        self.pages.iter_mut().try_for_each(|text| {
            text.clear();
            let [lines, runs, bytes] = text.needs;
            reserve(&mut text.lines, lines)?;
            reserve(&mut text.runs, runs)?;
            reserve(&mut text.bytes, bytes)
        })
    }

    /// Puts what [`Terminal::recorded`] copied into the `screen` that it gave,
    /// and the text into `texts`, behind that of all terminals before.
    pub fn put_into(self, screen: &mut Screen, texts: &mut Vec<ScreenText>) -> Result<(), Why> {
        screen.tabs = self.tabs;
        screen.sequence.character = Bytes(self.character);
        for (text, is_hidden) in self.pages.iter().zip([false, true]) {
            text.put_into(screen.terminal, is_hidden, texts)?;
        }
        Ok(())
    }
}

impl Text {
    fn clear(&mut self) {
        self.lines.clear();
        self.runs.clear();
        self.bytes.clear();
    }

    /// `None` without room.
    fn copy(&mut self, page: &Page) -> Option<()> {
        self.clear();
        let mut needs = [0; 3];
        for line in page.lines() {
            needs[0] += 1;
            for run in runs(line) {
                needs[1] += 1;
                needs[2] += run.iter().map(|cell| cell.ch.len_utf8()).sum::<usize>();
            }
        }
        self.needs = needs;
        let has = [
            self.lines.capacity(),
            self.runs.capacity(),
            self.bytes.capacity(),
        ];
        if needs.iter().zip(has).any(|(&needs, has)| needs > has) {
            return None;
        }
        for line in page.lines() {
            self.lines.push(filled(line).len() as u32);
            for run in runs(line) {
                self.runs.push(TextRun {
                    cells: run.len() as u16,
                    style: recorded_style(run[0].style),
                });
                for cell in run {
                    let character = &mut [0; char::MAX_LEN_UTF8];
                    let character = cell.ch.encode_utf8(character);
                    self.bytes.extend_from_slice(character.as_bytes());
                }
            }
        }
        Some(())
    }

    /// Each of the sections has whole lines.
    fn put_into(
        &self,
        terminal: u32,
        is_hidden: bool,
        texts: &mut Vec<ScreenText>,
    ) -> Result<(), Why> {
        let bytes = str::from_utf8(&self.bytes).expect("characters");
        let (mut lines, mut runs, mut rest) = (&self.lines[..], &self.runs[..], bytes);
        while !lines.is_empty() {
            let (mut own, mut own_runs, mut len) = (0, 0, 0);
            for &line in lines {
                if len >= ScreenText::MOST {
                    break;
                }
                own += 1;
                len += size_of::<u32>();
                let mut cells = line;
                while cells != 0 {
                    let run = u32::from(runs[own_runs].cells);
                    cells -= run;
                    own_runs += 1;
                    len += TextRun::BYTES;
                }
                len += line as usize;
            }
            let cells: usize = runs[..own_runs]
                .iter()
                .map(|run| usize::from(run.cells))
                .sum();
            let end = rest.char_indices().nth(cells);
            let end = end.map_or(rest.len(), |(at, _)| at);
            reserve(texts, 1)?;
            texts.push(ScreenText {
                terminal,
                is_hidden,
                lines: list(&lines[..own])?,
                runs: list(&runs[..own_runs])?,
                text: Bytes(list(&rest.as_bytes()[..end])?),
            });
            (lines, runs, rest) = (&lines[own..], &runs[own_runs..], &rest[end..]);
        }
        Ok(())
    }
}

/// What of `line` is not as it was before anybody wrote there.
fn filled(line: &[Cell]) -> &[Cell] {
    let blank = Cell::blank(Style::default());
    let last = line.iter().rposition(|cell| *cell != blank);
    &line[..last.map_or(0, |last| last + 1)]
}

/// The cells of `line` that look alike.
fn runs(line: &[Cell]) -> impl Iterator<Item = &[Cell]> {
    filled(line).chunk_by(|one, next| one.style == next.style)
}

fn reserve<T>(list: &mut Vec<T>, more: usize) -> Result<(), Why> {
    list.try_reserve_exact(more).map_err(|_| Why::NoMemory)
}

fn list<T: Clone>(items: &[T]) -> Result<Vec<T>, Why> {
    let mut all = Vec::new();
    reserve(&mut all, items.len())?;
    all.extend_from_slice(items);
    Ok(all)
}

impl Terminal {
    /// All but the palette, the terminal that it is and what the keyboard has,
    /// for which there is nothing here. `None` if `copy` has no room for what
    /// is in lists.
    pub fn recorded(&self, copy: &mut Copy) -> Option<Screen> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Terminal {
            page,
            main,
            state,
            params,
            param,
            prefix,
            palette_digits,
            utf8,
            pending,
            len,
            mapping,
            display_controls,
            insert,
            newline,
            wrap,
            origin,
            visible,
            keypad,
            application_cursor,
            mouse,
            bracketed,
            shape,
            tabs,
            // Whoever writes takes them.
            replies: _,
            default,
            reverse,
            // It is with the colors of all consoles.
            colors: _,
            underline,
            dim,
        } = self;
        let [first, second] = &mut copy.pages;
        // Both, so that one more try is enough.
        let first = first.copy(page);
        let second = match main {
            Some(main) => second.copy(main),
            None => {
                second.clear();
                second.needs = [0; 3];
                Some(())
            }
        };
        first.and(second)?;
        copy.tabs.clear();
        copy.character.clear();
        if copy.tabs.capacity() < tabs.len() || copy.character.capacity() < *len {
            return None;
        }
        let stops = (0..).zip(tabs).filter(|(_, is_stop)| **is_stop);
        copy.tabs.extend(stops.map(|(at, _)| at));
        copy.character.extend_from_slice(&pending[..*len]);
        let modes = [
            (*utf8, ScreenModes::UTF8),
            (*display_controls, ScreenModes::SHOWS_CONTROLS),
            (*insert, ScreenModes::INSERTS),
            (*newline, ScreenModes::RETURNS),
            (*wrap, ScreenModes::WRAPS),
            (*origin, ScreenModes::IS_RELATIVE),
            (*visible, ScreenModes::HAS_CURSOR),
            (*keypad, ScreenModes::KEYPAD),
            (*application_cursor, ScreenModes::CURSOR_KEYS),
            (*mouse, ScreenModes::MOUSE),
            (*bracketed, ScreenModes::PASTE),
            (*reverse, ScreenModes::REVERSE),
        ];
        let modes = modes.iter().filter(|(is_on, _)| *is_on);
        Some(Screen {
            terminal: 0,
            columns: page.cols as u32,
            rows: page.rows as u32,
            is_whole: false,
            page: recorded_page(page),
            hidden: main.as_deref().map(recorded_page),
            modes: modes.fold(ScreenModes::default(), |all, (_, mode)| all.with(*mode)),
            shape: recorded_shape(*shape),
            tabs: Vec::new(),
            usual: recorded_style(*default),
            underline: *underline,
            dim: *dim,
            sequence: Sequence {
                within: recorded_state(*state),
                place: *param as u8,
                numbers: *params,
                prefix: *prefix,
                color: *palette_digits,
                character: Bytes(Vec::new()),
                mapping: (*mapping).into(),
            },
            typing: Typing {
                locks: 0,
                sticky: 0,
                composes: false,
                accent: None,
                number: None,
            },
        })
    }

    /// The terminal that the last kernel recorded as `screen`, with `texts` on
    /// the page that is there to see and on the other one. Somebody has checked
    /// them. It keeps `history` lines above those in sight, and has the usual
    /// palette.
    pub fn left(
        screen: &Screen,
        texts: [&[ScreenText]; 2],
        history: usize,
    ) -> Result<Terminal, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Screen {
            columns,
            rows,
            // The kernel has them.
            terminal: _,
            is_whole: _,
            typing: _,
            page,
            hidden,
            modes,
            shape,
            tabs,
            usual,
            underline,
            dim,
            sequence,
        } = screen;
        let Sequence {
            within,
            place,
            numbers,
            prefix,
            color,
            character,
            mapping,
        } = sequence;
        let (columns, rows) = (*columns as usize, *rows as usize);
        let page_of = |own: &ScreenPage, texts, history| {
            let lines = lines_of(texts, columns, rows + history)?;
            Ok(page_again(own, columns, rows, history, lines))
        };
        // Nobody sees what scrolls out of the other page.
        let (page, main) = match hidden {
            None => (page_of(page, texts[0], history)?, None),
            Some(hidden) => {
                let main = page_of(hidden, texts[1], history)?;
                (page_of(page, texts[0], 0)?, Some(Box::new(main)))
            }
        };
        let mut stops = Vec::new();
        reserve(&mut stops, columns)?;
        stops.resize(columns, false);
        for &at in tabs {
            stops[usize::from(at)] = true;
        }
        let len = character.0.len();
        let mut pending = [0; char::MAX_LEN_UTF8];
        pending[..len].copy_from_slice(&character.0);
        let new = Terminal::new(1, 1, 0);
        Ok(Terminal {
            page,
            main,
            state: state_again(within),
            params: *numbers,
            param: (*place).into(),
            prefix: *prefix,
            palette_digits: *color,
            utf8: modes.contains(ScreenModes::UTF8),
            pending,
            len,
            mapping: *mapping as u16,
            display_controls: modes.contains(ScreenModes::SHOWS_CONTROLS),
            insert: modes.contains(ScreenModes::INSERTS),
            newline: modes.contains(ScreenModes::RETURNS),
            wrap: modes.contains(ScreenModes::WRAPS),
            origin: modes.contains(ScreenModes::IS_RELATIVE),
            visible: modes.contains(ScreenModes::HAS_CURSOR),
            keypad: modes.contains(ScreenModes::KEYPAD),
            application_cursor: modes.contains(ScreenModes::CURSOR_KEYS),
            mouse: modes.contains(ScreenModes::MOUSE),
            bracketed: modes.contains(ScreenModes::PASTE),
            shape: shape_again(shape),
            tabs: stops,
            replies: Vec::new(),
            default: style_again(usual),
            reverse: modes.contains(ScreenModes::REVERSE),
            colors: new.colors,
            underline: *underline,
            dim: *dim,
        })
    }
}

fn recorded_page(page: &Page) -> ScreenPage {
    ScreenPage {
        scrolled: page.offset as u32,
        region: [page.region.start as u32, page.region.end as u32],
        cursor: recorded_cursor(&page.cursor),
        saved: recorded_cursor(&page.saved),
    }
}

fn page_again(
    own: &ScreenPage,
    columns: usize,
    rows: usize,
    history: usize,
    lines: VecDeque<Vec<Cell>>,
) -> Page {
    let ScreenPage {
        scrolled,
        region: [first, end],
        cursor,
        saved,
    } = own;
    let mut page = Page::with_lines(columns, rows, history, lines);
    page.offset = (*scrolled as usize).min(page.history());
    page.region = *first as usize..*end as usize;
    page.cursor = cursor_again(cursor);
    page.saved = cursor_again(saved);
    page
}

/// The last `most` lines of `texts`.
fn lines_of(texts: &[ScreenText], columns: usize, most: usize) -> Result<VecDeque<Vec<Cell>>, Why> {
    let count: usize = texts.iter().map(|text| text.lines.len()).sum();
    let mut skipped = count.saturating_sub(most);
    let mut all = VecDeque::new();
    let has_room = all.try_reserve_exact(count - skipped);
    has_room.map_err(|_| Why::NoMemory)?;
    for text in texts {
        let characters = str::from_utf8(&text.text.0).map_err(|_| Why::Value("no UTF-8"))?;
        let styles = text.runs.iter().flat_map(|run| {
            let style = style_again(&run.style);
            (0..run.cells).map(move |_| style)
        });
        let mut cells = characters.chars().zip(styles);
        for &len in &text.lines {
            let own = cells.by_ref().take(len as usize);
            if skipped > 0 {
                skipped -= 1;
                own.for_each(drop);
                continue;
            }
            let mut line = Vec::new();
            if len != 0 {
                reserve(&mut line, columns)?;
                line.extend(own.map(|(ch, style)| Cell {
                    ch,
                    style,
                    width: 1,
                }));
                line.resize(columns, Cell::blank(Style::default()));
                widen(&mut line);
            }
            all.push_back(line);
        }
    }
    Ok(all)
}

/// Has each wide character take the cell behind it, which has a space.
fn widen(line: &mut [Cell]) {
    let mut at = 0;
    while let Some([one, next]) = line.get_mut(at..).and_then(|rest| rest.first_chunk_mut()) {
        let is_wide = one.ch.width() == Some(2) && next.ch == ' ' && next.style == one.style;
        if is_wide {
            (one.width, next.width) = (2, 0);
        }
        at += usize::from(one.width);
    }
}

fn recorded_cursor(own: &Cursor) -> ScreenCursor {
    let Cursor {
        x,
        y,
        style,
        sets: [first, second],
        active,
        wrap,
    } = own;
    ScreenCursor {
        column: *x as u32,
        row: *y as u32,
        is_past_end: *wrap,
        style: recorded_style(*style),
        first: recorded_set(*first),
        second: recorded_set(*second),
        is_in_second: *active == 1,
    }
}

fn cursor_again(own: &ScreenCursor) -> Cursor {
    let ScreenCursor {
        column,
        row,
        is_past_end,
        style,
        first,
        second,
        is_in_second,
    } = own;
    Cursor {
        x: *column as usize,
        y: *row as usize,
        style: style_again(style),
        sets: [set_again(first), set_again(second)],
        active: (*is_in_second).into(),
        wrap: *is_past_end,
    }
}

fn recorded_style(Style { fg, bg, flags }: Style) -> TextStyle {
    let color = |color| match color {
        Color::Indexed(number) => number.into(),
        Color::Rgb(red, green, blue) => TextStyle::RGB | u32::from_be_bytes([0, red, green, blue]),
    };
    TextStyle {
        foreground: color(fg),
        background: color(bg),
        marks: MARKS
            .iter()
            .filter(|(flag, _)| flags & flag != 0)
            .fold(TextMarks::default(), |all, (_, mark)| all.with(*mark)),
    }
}

fn style_again(own: &TextStyle) -> Style {
    let color = |color: u32| match color.to_be_bytes() {
        [0, _, _, number] => Color::Indexed(number),
        [_, red, green, blue] => Color::Rgb(red, green, blue),
    };
    Style {
        fg: color(own.foreground),
        bg: color(own.background),
        flags: MARKS
            .iter()
            .filter(|(_, mark)| own.marks.contains(*mark))
            .fold(0, |all, (flag, _)| all | flag),
    }
}

const MARKS: [(u8, TextMarks); 6] = [
    (Style::BOLD, TextMarks::BOLD),
    (Style::DIM, TextMarks::DIM),
    (Style::ITALIC, TextMarks::ITALIC),
    (Style::UNDERLINE, TextMarks::UNDERLINE),
    (Style::BLINK, TextMarks::BLINK),
    (Style::REVERSE, TextMarks::REVERSE),
];

fn recorded_set(set: Charset) -> Characters {
    match set {
        Charset::Latin => Characters::Latin,
        Charset::Graphics => Characters::Graphics,
        Charset::Ibm => Characters::Ibm,
    }
}

fn set_again(own: &Characters) -> Charset {
    match own {
        Characters::Latin => Charset::Latin,
        Characters::Graphics => Charset::Graphics,
        Characters::Ibm => Charset::Ibm,
    }
}

fn recorded_shape(shape: CursorShape) -> parts::CursorShape {
    match shape {
        CursorShape::Hidden => parts::CursorShape::Hidden,
        CursorShape::Underline => parts::CursorShape::Underline,
        CursorShape::LowerThird => parts::CursorShape::LowerThird,
        CursorShape::LowerHalf => parts::CursorShape::LowerHalf,
        CursorShape::TwoThirds => parts::CursorShape::TwoThirds,
        CursorShape::Block => parts::CursorShape::Block,
        CursorShape::Bar => parts::CursorShape::Bar,
    }
}

fn shape_again(own: &parts::CursorShape) -> CursorShape {
    match own {
        parts::CursorShape::Hidden => CursorShape::Hidden,
        parts::CursorShape::Underline => CursorShape::Underline,
        parts::CursorShape::LowerThird => CursorShape::LowerThird,
        parts::CursorShape::LowerHalf => CursorShape::LowerHalf,
        parts::CursorShape::TwoThirds => CursorShape::TwoThirds,
        parts::CursorShape::Block => CursorShape::Block,
        parts::CursorShape::Bar => CursorShape::Bar,
    }
}

fn recorded_state(state: State) -> Within {
    match state {
        State::Text => Within::Text,
        State::Escape => Within::Escape,
        State::Designate(which) => Within::Designation(which),
        State::Csi => Within::Numbers,
        State::FunctionKey => Within::FunctionKey,
        State::Osc => Within::Command,
        State::Palette => Within::Color,
        State::String => Within::Ignored,
    }
}

fn state_again(own: &Within) -> State {
    match own {
        Within::Text => State::Text,
        Within::Escape => State::Escape,
        Within::Designation(which) => State::Designate(*which),
        Within::Numbers => State::Csi,
        Within::FunctionKey => State::FunctionKey,
        Within::Command => State::Osc,
        Within::Color => State::Palette,
        Within::Ignored => State::String,
    }
}
