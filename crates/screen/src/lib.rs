//! Linux console output in memory, independent of the tty and display hardware.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod font;
pub use font::{Font, LARGE, SMALL};

mod grid;
mod terminal;
pub use grid::{Cell, Color, Style};
pub use terminal::{CursorShape, Terminal};

mod render;
pub use render::{panic_screen, PixelFormat, Renderer, Surface};
