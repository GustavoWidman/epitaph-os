//! The screen, for which the firmware has a mode and a place in memory.

use epitaph_boot::Framebuffer;
use uefi::boot::{self, OpenProtocolAttributes, OpenProtocolParams};
use uefi::proto::console::gop::{GraphicsOutput, PixelBitmask, PixelFormat};

/// The first screen, in the mode that it is in. Firmware picks the one the
/// screen says it is made for.
pub(super) fn find() -> Framebuffer {
    look().unwrap_or_default()
}

fn look() -> Option<Framebuffer> {
    let params = OpenProtocolParams {
        handle: boot::get_handle_for_protocol::<GraphicsOutput>().ok()?,
        agent: boot::image_handle(),
        controller: None,
    };
    // SAFETY: the firmware's console goes on using the screen, as nothing
    // here changes its mode, and the handle stays while the firmware runs.
    let opened = unsafe {
        boot::open_protocol::<GraphicsOutput>(params, OpenProtocolAttributes::GetProtocol)
    };
    let mut output = opened.ok()?;
    let mode = output.current_mode_info();
    let colors = match mode.pixel_format() {
        PixelFormat::Rgb => PixelBitmask {
            red: 0xff,
            green: 0xff00,
            blue: 0xff_0000,
            reserved: 0,
        },
        PixelFormat::Bgr => PixelBitmask {
            red: 0xff_0000,
            green: 0xff00,
            blue: 0xff,
            reserved: 0,
        },
        PixelFormat::Bitmask => mode.pixel_bitmask()?,
        // The firmware draws, and is gone once the kernel runs.
        PixelFormat::BltOnly => return None,
    };
    let (width, height) = mode.resolution();
    let mut memory = output.frame_buffer();
    Some(Framebuffer {
        phys: memory.as_mut_ptr() as u64,
        len: memory.size() as u64,
        width: width as u32,
        height: height as u32,
        stride: mode.stride() as u32,
        red: colors.red,
        green: colors.green,
        blue: colors.blue,
    })
}
