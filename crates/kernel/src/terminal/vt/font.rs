//! Font ioctls use whole bytes per row and, unless requested otherwise,
//! 32 rows per character. The renderer needs just the rows in use.
use super::command::*;
use super::{changed, record, switch, Terminal};
use crate::{display, uaccess};
use abi::{Errno, Winsize};
use alloc::{sync::Arc, vec, vec::Vec};
use handover::{parts::ConsoleFont, Bytes};
use screen::Font;
use vfs::Result;

/// An immutable renderer snapshot, shared until the console changes font.
#[derive(Clone)]
pub(super) struct Face {
    /// Pixels per glyph across the row.
    pub(super) width: usize,
    /// Scanlines per glyph.
    pub(super) height: usize,
    data: Vec<u8>,
    map: Vec<[u16; 2]>,
}

impl Face {
    /// The same initial font for every terminal.
    pub(super) fn builtin() -> Arc<Self> {
        static DEFAULT: spin::Once<Arc<Face>> = spin::Once::new();
        DEFAULT
            .call_once(|| {
                let font = Font::parse(screen::SMALL).unwrap();
                let map = font
                    .aliases()
                    .iter()
                    .filter_map(|&(ch, index)| Some([u16::try_from(ch as u32).ok()?, index as u16]))
                    .collect();
                Arc::new(Self {
                    width: font.width(),
                    height: font.height(),
                    data: font.bitmaps().to_vec(),
                    map,
                })
            })
            .clone()
    }

    pub(super) fn recorded(&self) -> Result<ConsoleFont> {
        Ok(ConsoleFont {
            width: self.width as u32,
            height: self.height as u32,
            glyphs: Bytes(record::list(&self.data)?),
            characters: record::list(&self.map)?,
        })
    }

    pub(super) fn again(left: &ConsoleFont) -> Face {
        Face {
            width: left.width as usize,
            height: left.height as usize,
            data: left.glyphs.0.clone(),
            map: left.characters.clone(),
        }
    }

    /// Borrow the glyph rows and resolve Unicode aliases for drawing.
    pub(super) fn font(&self) -> Font<'_> {
        Font::bitmap(self.width, self.height, &self.data, &self.map).unwrap()
    }

    fn stride(&self) -> usize {
        self.width.div_ceil(8) * self.height
    }

    fn count(&self) -> usize {
        (self.data.len() / self.stride()).min(512)
    }
}

/// A size as a terminal has it, whose pixels are only there with a screen.
pub(super) fn window(columns: usize, rows: usize, face: &Face) -> Winsize {
    let pixels = |count: usize, each| display::get().map_or(0, |_| (count * each) as u16);
    Winsize {
        ws_row: rows as u16,
        ws_col: columns as u16,
        ws_xpixel: pixels(columns, face.width),
        ws_ypixel: pixels(rows, face.height),
    }
}

/// The most cells of a console.
const CELLS: usize = 65536;

/// Install a new grid and send SIGWINCH after dropping the line lock. A count
/// of zero is what fits on the screen, or stays as it is without one.
pub(super) fn resize(tty: &Terminal, rows: u16, cols: u16, face: Option<Arc<Face>>) -> Result<()> {
    let (signal, group) = {
        let mut state = tty.state.lock();
        let screen = state.screen.as_mut().unwrap();
        let font = face.as_ref().unwrap_or(&screen.face);
        let display = display::get();
        let ([width, height], [most_cols, most_rows]) = match display {
            Some(display) => {
                let fits = [display.width / font.width, display.height / font.height];
                (fits, fits)
            }
            None => ([screen.cells.cols(), screen.cells.rows()], [CELLS; 2]),
        };
        let cols = if cols == 0 { width } else { cols as usize };
        let rows = if rows == 0 { height } else { rows as usize };
        if cols == 0 || rows == 0 || cols > most_cols || rows > most_rows || rows * cols > CELLS {
            return Err(Errno::EINVAL);
        }
        let size = window(cols, rows, font);
        if let Some(face) = face {
            screen.face = face
        }
        screen.cells.resize(cols, rows);
        (state.tty.set_window_size(size), state.foreground())
    };
    if let Some(signal) = signal {
        super::super::signal_group(group, signal);
        switch::event(VT_EVENT_RESIZE, tty.dev.minor, tty.dev.minor);
    }
    changed(tty.dev.minor);
    Ok(())
}

/// Without a screen there is no font to read or change.
fn has_font() -> Result<()> {
    display::get().map(|_| ()).ok_or(Errno::ENOSYS)
}

fn operation(tty: &Terminal, arg: u64, face: Arc<Face>, permit: bool) -> Result<()> {
    let [op, flags, width, height, count] = uaccess::read::<[u32; 5]>(arg)?;
    if !permit && !matches!(op, KD_FONT_OP_GET | KD_FONT_OP_GET_TALL) {
        return Err(Errno::EPERM);
    }
    let ptr = uaccess::read::<u64>(arg + 24)?;
    match op {
        KD_FONT_OP_SET | KD_FONT_OP_SET_TALL => {
            let height = height as usize;
            let width = width as usize;
            if !(1..=32).contains(&width)
                || !(1..=32).contains(&height)
                || !matches!(count, 256 | 512)
            {
                return Err(Errno::EINVAL);
            }
            has_font()?;
            let row = width.div_ceil(8);
            let stride = row
                * if op == KD_FONT_OP_SET_TALL {
                    height
                } else {
                    32
                };
            let bytes = uaccess::read_vec(ptr, stride * count as usize)?;
            let data = bytes
                .chunks_exact(stride)
                .flat_map(|glyph| glyph[..row * height].iter().copied())
                .collect();
            let font = Arc::new(Face {
                width,
                height,
                data,
                map: face.map.clone(),
            });
            resize(tty, 0, 0, Some(font))
        }
        KD_FONT_OP_GET | KD_FONT_OP_GET_TALL => {
            has_font()?;
            if ptr != 0 {
                if width < face.width as u32
                    || height < face.height as u32
                    || count < face.count() as u32
                {
                    return Err(Errno::ENOSPC);
                }
                let stride = face.width.div_ceil(8)
                    * if op == KD_FONT_OP_GET_TALL {
                        face.height
                    } else {
                        32
                    };
                let mut expanded = vec![0; stride * face.count()];
                for (out, glyph) in expanded
                    .chunks_exact_mut(stride)
                    .zip(face.data.chunks_exact(face.stride()))
                {
                    out[..glyph.len()].copy_from_slice(glyph);
                }
                uaccess::copy_to_user(ptr, &expanded)?;
            }
            uaccess::write_all(
                arg,
                &[
                    op,
                    flags,
                    face.width as u32,
                    face.height as u32,
                    face.count() as u32,
                ],
            )
        }
        KD_FONT_OP_SET_DEFAULT => {
            has_font()?;
            resize(tty, 0, 0, Some(Face::builtin()))
        }
        _ => Err(Errno::EINVAL),
    }
}

/// Font, Unicode mapping and palette requests.
pub(super) fn ioctl(tty: &Terminal, cmd: u32, arg: u64, permit: bool) -> Result<()> {
    let mut face = tty.state.lock().screen.as_ref().unwrap().face.clone();
    match cmd {
        KDFONTOP => return operation(tty, arg, face, permit),
        PIO_FONTRESET => return resize(tty, 0, 0, Some(Face::builtin())),
        GIO_UNIMAP => {
            let capacity = uaccess::read::<u16>(arg)? as usize;
            let pairs: Vec<_> = face
                .map
                .iter()
                .copied()
                .filter(|pair| (pair[1] as usize) < face.count())
                .collect();
            uaccess::write(arg, &(pairs.len() as u16))?;
            if capacity < pairs.len() {
                return Err(Errno::ENOMEM);
            }
            return uaccess::write_all(uaccess::read(arg + 8)?, &pairs);
        }
        PIO_UNIMAP => {
            let count = uaccess::read::<u16>(arg)? as usize;
            let mut pairs = vec![[0u16; 2]; count];
            uaccess::read_all(uaccess::read(arg + 8)?, &mut pairs)?;
            let map = &mut Arc::make_mut(&mut face).map;
            pairs.extend_from_slice(map);
            pairs.sort_by_key(|pair| pair[0]);
            pairs.dedup_by_key(|pair| pair[0]);
            *map = pairs;
        }
        PIO_UNIMAPCLR => Arc::make_mut(&mut face).map.clear(),
        GIO_CMAP => {
            let palette = tty.state.lock().screen.as_ref().unwrap().cells.palette();
            return uaccess::copy_to_user(arg, &palette);
        }
        PIO_CMAP => {
            let palette = uaccess::read::<[u8; 48]>(arg)?;
            let terminals = super::TERMINALS.lock().clone();
            for terminal in terminals.iter().flatten() {
                terminal
                    .state
                    .lock()
                    .screen
                    .as_mut()
                    .unwrap()
                    .cells
                    .set_palette(palette);
            }
            changed(super::active());
            return Ok(());
        }
        _ => return Err(Errno::ENOTTY),
    }
    tty.state.lock().screen.as_mut().unwrap().face = face;
    changed(tty.dev.minor);
    Ok(())
}
