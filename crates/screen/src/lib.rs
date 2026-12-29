//! Linux console output in memory, independent of the tty and display hardware.
//!
//! Feed [Terminal::write] the output of the tty, after output processing.
//! Drain [Terminal::take_replies] after each batch and deliver the bytes as
//! input. Printable ASCII is handled in runs. UTF-8 can span writes, and a
//! final [Terminal::finish] flushes an incomplete character. Each cell holds
//! one scalar. Wide characters reserve a second cell and zero-width marks
//! are skipped. The terminal accepts Linux console controls, including the
//! PC graphics mapping selected by terminfo, and the 1049 alternate page.
//! Mouse, paste, keyboard and power-management requests have no display effect.
//!
//! Parse [SMALL] or [LARGE] with [Font::parse]. Divide the display dimensions
//! by the glyph dimensions to get the number of whole columns and rows.
//! [Renderer::draw] can run less frequently than the writer. It needs only
//! shared access to the terminal while it writes runs to [Surface]. A driver
//! that has lost its framebuffer contents calls [Renderer::invalidate].
//! [panic_screen] works independently of both objects and the allocator.
//!
//! Run `cargo bench -p screen --bench console` for host throughput and full
//! redraws into ordinary memory. Each result is the median of eleven runs.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod font;
pub use font::{Font, LARGE, SMALL};

mod grid;
mod terminal;
pub use grid::{Cell, Color, Style};
#[cfg(feature = "record")]
pub use terminal::Copy;
pub use terminal::{CursorShape, Terminal};

mod render;
pub use render::{panic_screen, PixelFormat, Renderer, Surface};
