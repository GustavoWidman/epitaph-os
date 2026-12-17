//! The screen that the firmware set up: rows of pixels in memory that it
//! shows. What is on it, the crate `screen` draws.

use epitaph_boot::{BootInfo, Framebuffer, UEFI_MEMORY_WB, UEFI_MEMORY_WC};
use screen::{PixelFormat, Surface};
use spin::Once;

use crate::{
    kprintln, log,
    mm::{self, paging, paging::PageFlags, PhysAddr},
    sync::IrqSpinLock,
};

const PIXEL: usize = size_of::<u32>();

static DISPLAY: Once<Display> = Once::new();

/// A place to draw, for whoever wants to. Two who draw at once leave a mix of
/// both.
#[derive(Clone, Copy)]
pub struct Display {
    start: usize,
    pub width: usize,
    pub height: usize,
    /// The pixels from the start of one row to that of the next.
    stride: usize,
    pub format: PixelFormat,
}

/// Maps the screen's memory, if there is a screen.
pub(crate) fn init(boot_info: &BootInfo) {
    let found = boot_info.framebuffer;
    if found.phys == 0 {
        return;
    }
    match Display::map(&found, caching(boot_info)) {
        Ok(display) => {
            let Display { width, height, .. } = *DISPLAY.call_once(|| display);
            crate::terminal::console::select();
            kprintln!("Epitaph screen width={width} height={height}");
        }
        Err(why) => log!(Warning, "Epitaph screen: {why}"),
    }
}

pub fn get() -> Option<Display> {
    DISPLAY.get().copied()
}

/// How to cache the screen's memory. That of a card is best written to past
/// the cache. A virtual machine's screen can be in its ordinary memory, which
/// the host reads through its cache; then the firmware says that nothing else
/// is allowed.
fn caching(boot_info: &BootInfo) -> PageFlags {
    let phys = boot_info.framebuffer.phys;
    let allowed = mm::memory_map(boot_info)
        .find(|range| (range.physical_start..range.end()).contains(&phys))
        .map_or(UEFI_MEMORY_WC, |range| range.attributes);
    match allowed & (UEFI_MEMORY_WC | UEFI_MEMORY_WB) {
        UEFI_MEMORY_WB => PageFlags::READ,
        _ => PageFlags::COMBINE,
    }
}

impl Display {
    fn map(found: &Framebuffer, kind: PageFlags) -> Result<Display, &'static str> {
        let [width, height, stride] =
            [found.width, found.height, found.stride].map(|pixels| pixels as usize);
        let len = stride
            .checked_mul(height)
            .and_then(|pixels| pixels.checked_mul(PIXEL))
            .filter(|&len| len != 0 && len as u64 <= found.len)
            .ok_or("its memory is shorter than its rows")?;
        if width > stride || !found.phys.is_multiple_of(PIXEL as u64) {
            return Err("its rows overlap or start amid a pixel");
        }
        let start = paging::map_device(PhysAddr::new(found.phys), len, kind)
            .map_err(|_| "cannot map its memory")?;
        Ok(Display {
            start: start.as_u64() as usize,
            width,
            height,
            stride,
            format: match [found.red, found.green, found.blue] {
                [0xff, 0xff00, 0xff_0000] => PixelFormat::Rgbx,
                [0xff_0000, 0xff00, 0xff] => PixelFormat::Bgrx,
                [red, green, blue] => PixelFormat::Masks { red, green, blue },
            },
        })
    }
}

impl Surface for Display {
    /// Writes two pixels at a time, which fill the CPU's buffers for writes
    /// that it puts together. What would be outside the screen is left out.
    fn row(&mut self, y: usize, x: usize, pixels: &[u32]) {
        if y >= self.height || x >= self.width {
            return;
        }
        let pixels = &pixels[..pixels.len().min(self.width - x)];
        let at = self.start + (y * self.stride + x) * PIXEL;
        let (first, rest) = pixels.split_at((at % 8 / PIXEL).min(pixels.len()));
        let (pairs, last) = rest.as_chunks::<2>();
        // SAFETY: the pixels are on the screen, whose memory is mapped for
        // good and which nobody has a reference to.
        unsafe {
            let mut to = at as *mut u32;
            for &pixel in first {
                to.write_volatile(pixel);
                to = to.add(1);
            }
            for &[left, right] in pairs {
                let pair = u64::from(left) | u64::from(right) << 32;
                to.cast::<u64>().write_volatile(pair);
                to = to.add(2);
            }
            for &pixel in last {
                to.write_volatile(pixel);
            }
        }
    }
}

/// The most of the log that goes on the screen at the end.
const END: usize = 16 << 10;

/// Shows the end of the log, for a kernel that goes no further. Other CPUs
/// have stopped.
pub(crate) fn show_log() {
    static TEXT: IrqSpinLock<[u8; END]> = IrqSpinLock::new([0; END]);
    let (Some(mut display), Some(mut text)) = (get(), TEXT.lock_patiently()) else {
        return;
    };
    let len = log::tail(&mut text[..]);
    let text = &mut text[..len];
    for byte in &mut *text {
        if !byte.is_ascii() {
            *byte = b'?';
        }
    }
    let text = core::str::from_utf8(text).unwrap_or_default();
    let Display {
        width,
        height,
        format,
        ..
    } = display;
    screen::panic_screen(&mut display, format, width, height, text);
}
