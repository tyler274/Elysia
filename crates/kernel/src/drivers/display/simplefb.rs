#![forbid(unsafe_code)]
#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
//! Early UEFI GOP / `simpledrm` linear framebuffer console with Elysia boot
//! splash and interactive TTY0 rendering (`DAB-238`, `DAB-637`).
//!
//! Built entirely without `unsafe`. When a UEFI GOP framebuffer descriptor is
//! supplied, it is validated via [`elysia_lib::pci::amd::validate_gop_framebuffer`]
//! before configuring the console geometry; otherwise a compact `640x400`
//! software shadow framebuffer keeps early splash and TTY0 text state active
//! cleanly in headless/QEMU environments.

use alloc::{sync::Arc, sync::Weak, vec, vec::Vec};
use core::fmt::{self, Write};
use elysia_lib::pci::amd::{GopFramebuffer, GopPixelFormat, validate_gop_framebuffer};
use log::{info, warn};

use crate::{
    console::{Console, set_console_input_handler, tty::TtyInputHandler},
    sync::{OnceLock, SpinLock},
};

/// Default headless shadow framebuffer dimensions when no GOP descriptor is passed.
pub const DEFAULT_FB_WIDTH: usize = 640;
/// Default headless shadow framebuffer height in pixels.
pub const DEFAULT_FB_HEIGHT: usize = 400;
/// Maximum shadow framebuffer size allocated in early boot (4 MiB).
pub const MAX_SHADOW_FB_BYTES: usize = 4 * 1024 * 1024;
/// Character cell width in pixels.
pub const GLYPH_WIDTH: usize = 8;
/// Character cell height in pixels.
pub const GLYPH_HEIGHT: usize = 8;
/// Height of the top Elysia crystalline splash banner in pixels.
pub const SPLASH_HEADER_HEIGHT: usize = 40;

// Elysia / PhiLia093 palette (RGBA8888).
const COLOR_BG: [u8; 4] = [0x18, 0x12, 0x22, 0xFF]; // deep twilight plum
const COLOR_FG: [u8; 4] = [0xFA, 0xF6, 0xFF, 0xFF]; // pearlescent white
const COLOR_SAKURA: [u8; 4] = [0xF4, 0xB8, 0xD0, 0xFF]; // sakura pink
const COLOR_GOLD: [u8; 4] = [0xE8, 0xC9, 0x8A, 0xFF]; // champagne gold

/// Metadata snapshot of the initialized early GOP / `simpledrm` console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimpleFbInfo {
    /// Active width in pixels.
    pub width: usize,
    /// Active height in pixels.
    pub height: usize,
    /// Byte stride per scanline (`>= width * 4`).
    pub pitch_bytes: usize,
    /// Pixel format byte ordering (`true` = BGRx/BGRA, `false` = RGBx/RGBA).
    pub is_bgra: bool,
    /// Text grid width in character cells.
    pub cols: usize,
    /// Text grid height in character cells (below splash banner).
    pub rows: usize,
    /// Physical base address when backed by a validated UEFI GOP framebuffer.
    pub gop_phys_base: Option<u64>,
    /// Whether the Elysia crystalline boot splash was rendered.
    pub splash_rendered: bool,
}

struct SimpleFbInner {
    info: SimpleFbInfo,
    pixels: Vec<u8>,
    cursor_col: usize,
    cursor_row: usize,
    chars_written: u64,
}

impl SimpleFbInner {
    fn encode_pixel(&self, rgba: [u8; 4]) -> [u8; 4] {
        if self.info.is_bgra {
            [rgba[2], rgba[1], rgba[0], rgba[3]]
        } else {
            rgba
        }
    }

    fn put_pixel(&mut self, x: usize, y: usize, rgba: [u8; 4]) {
        if x >= self.info.width || y >= self.info.height {
            return;
        }
        let Some(row_off) = y.checked_mul(self.info.pitch_bytes) else {
            return;
        };
        let Some(off) = x.checked_mul(4).and_then(|dx| row_off.checked_add(dx)) else {
            return;
        };
        let px = self.encode_pixel(rgba);
        let Some(dst) = self.pixels.get_mut(off..off + 4) else {
            return;
        };
        dst.copy_from_slice(&px);
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, rgba: [u8; 4]) {
        let px = self.encode_pixel(rgba);
        let y_end = y.saturating_add(h).min(self.info.height);
        let x_end = x.saturating_add(w).min(self.info.width);
        for row in y..y_end {
            let Some(row_off) = row.checked_mul(self.info.pitch_bytes) else {
                break;
            };
            for col in x..x_end {
                let off = row_off + col * 4;
                if let Some(dst) = self.pixels.get_mut(off..off + 4) {
                    dst.copy_from_slice(&px);
                }
            }
        }
    }

    fn draw_glyph(&mut self, col: usize, row: usize, ch: u8, fg: [u8; 4], bg: [u8; 4]) {
        let px = col.saturating_mul(GLYPH_WIDTH);
        let py = SPLASH_HEADER_HEIGHT.saturating_add(row.saturating_mul(GLYPH_HEIGHT));
        self.draw_glyph_at(px, py, ch, fg, bg);
    }

    fn draw_glyph_at(&mut self, px: usize, py: usize, ch: u8, fg: [u8; 4], bg: [u8; 4]) {
        let glyph = glyph_8x8(ch);
        for (dy, bits) in glyph.iter().enumerate() {
            for dx in 0..GLYPH_WIDTH {
                let set = (bits & (0x80u8 >> dx)) != 0;
                self.put_pixel(px + dx, py + dy, if set { fg } else { bg });
            }
        }
    }

    fn draw_text_at(&mut self, x: usize, y: usize, text: &str, fg: [u8; 4], bg: [u8; 4]) {
        for (i, b) in text.bytes().enumerate() {
            self.draw_glyph_at(x + i * GLYPH_WIDTH, y, b, fg, bg);
        }
    }

    fn render_elysia_splash(&mut self) {
        let w = self.info.width;
        let h = self.info.height;
        self.fill_rect(0, 0, w, h, COLOR_BG);
        // Sakura pink top band + champagne gold divider.
        self.fill_rect(0, 0, w, 4, COLOR_SAKURA);
        self.fill_rect(0, SPLASH_HEADER_HEIGHT.saturating_sub(2), w, 2, COLOR_GOLD);
        // Crystalline emblem block on the left.
        self.fill_rect(12, 10, 16, 16, COLOR_SAKURA);
        self.fill_rect(16, 14, 8, 8, COLOR_GOLD);
        self.fill_rect(18, 16, 4, 4, COLOR_FG);
        self.draw_text_at(40, 14, "Elysia OS - PhiLia093 TTY0", COLOR_FG, COLOR_BG);
        self.info.splash_rendered = true;
    }

    fn scroll_up_one_row(&mut self) {
        let top = SPLASH_HEADER_HEIGHT;
        let text_h = self.info.rows.saturating_mul(GLYPH_HEIGHT);
        if text_h <= GLYPH_HEIGHT {
            return;
        }
        let pitch = self.info.pitch_bytes;
        let row_bytes = self.info.width.saturating_mul(4).min(pitch);
        for dy in 0..(text_h - GLYPH_HEIGHT) {
            let src_y = top + dy + GLYPH_HEIGHT;
            let dst_y = top + dy;
            let (Some(src_off), Some(dst_off)) =
                (src_y.checked_mul(pitch), dst_y.checked_mul(pitch))
            else {
                break;
            };
            if src_off + row_bytes <= self.pixels.len() && dst_off + row_bytes <= self.pixels.len()
            {
                self.pixels
                    .copy_within(src_off..src_off + row_bytes, dst_off);
            }
        }
        let clear_y = top + text_h - GLYPH_HEIGHT;
        self.fill_rect(0, clear_y, self.info.width, GLYPH_HEIGHT, COLOR_BG);
    }

    fn newline(&mut self) {
        self.cursor_col = 0;
        if self.cursor_row + 1 < self.info.rows {
            self.cursor_row += 1;
        } else {
            self.scroll_up_one_row();
        }
    }

    fn put_char(&mut self, c: char) {
        self.chars_written = self.chars_written.saturating_add(1);
        match c {
            '\r' => self.cursor_col = 0,
            '\n' => self.newline(),
            '\x08' | '\x7f' => {
                if self.cursor_col > 0 {
                    self.cursor_col -= 1;
                    self.draw_glyph(self.cursor_col, self.cursor_row, b' ', COLOR_FG, COLOR_BG);
                }
            }
            '\t' => {
                let next = (self.cursor_col + 4) & !3;
                if next >= self.info.cols {
                    self.newline();
                } else {
                    self.cursor_col = next;
                }
            }
            ch => {
                let b = if ch.is_ascii() { ch as u8 } else { b'?' };
                if self.cursor_col >= self.info.cols {
                    self.newline();
                }
                self.draw_glyph(self.cursor_col, self.cursor_row, b, COLOR_FG, COLOR_BG);
                self.cursor_col += 1;
            }
        }
    }
}

/// Pure-safe early UEFI GOP / `simpledrm` console implementing [`Console`].
pub struct SimpleFbConsole {
    inner: SpinLock<SimpleFbInner>,
}

impl SimpleFbConsole {
    /// Creates a console backed by a linear shadow framebuffer.
    ///
    /// When `gop` is `Some` and passes [`validate_gop_framebuffer`], adopts its
    /// geometry and pixel format (clamped to [`MAX_SHADOW_FB_BYTES`]).
    #[must_use]
    pub fn new(gop: Option<GopFramebuffer>) -> Self {
        let (width, height, pitch_bytes, is_bgra, gop_phys_base) = match gop {
            Some(raw) => match validate_gop_framebuffer(raw) {
                Ok(valid) => {
                    let w = valid.width() as usize;
                    let h = valid.height() as usize;
                    let pitch = valid.pitch_bytes() as usize;
                    let total = pitch.saturating_mul(h);
                    if total > 0 && total <= MAX_SHADOW_FB_BYTES {
                        let bgra = matches!(valid.format(), GopPixelFormat::Bgrx8888);
                        (w, h, pitch, bgra, Some(valid.base_phys()))
                    } else {
                        warn!(
                            "simplefb: GOP {w}x{h} exceeds shadow cap ({MAX_SHADOW_FB_BYTES} bytes); using {DEFAULT_FB_WIDTH}x{DEFAULT_FB_HEIGHT} fallback"
                        );
                        (
                            DEFAULT_FB_WIDTH,
                            DEFAULT_FB_HEIGHT,
                            DEFAULT_FB_WIDTH * 4,
                            false,
                            Some(valid.base_phys()),
                        )
                    }
                }
                Err(e) => {
                    warn!("simplefb: ignoring invalid GOP descriptor: {e:?}");
                    (
                        DEFAULT_FB_WIDTH,
                        DEFAULT_FB_HEIGHT,
                        DEFAULT_FB_WIDTH * 4,
                        false,
                        None,
                    )
                }
            },
            None => (
                DEFAULT_FB_WIDTH,
                DEFAULT_FB_HEIGHT,
                DEFAULT_FB_WIDTH * 4,
                false,
                None,
            ),
        };

        let cols = (width / GLYPH_WIDTH).max(1);
        let rows = (height.saturating_sub(SPLASH_HEADER_HEIGHT) / GLYPH_HEIGHT).max(1);
        let mut inner = SimpleFbInner {
            info: SimpleFbInfo {
                width,
                height,
                pitch_bytes,
                is_bgra,
                cols,
                rows,
                gop_phys_base,
                splash_rendered: false,
            },
            pixels: vec![0u8; pitch_bytes.saturating_mul(height)],
            cursor_col: 0,
            cursor_row: 0,
            chars_written: 0,
        };
        inner.render_elysia_splash();
        Self {
            inner: SpinLock::new(inner),
        }
    }

    /// Returns a snapshot of the active framebuffer geometry and splash state.
    pub fn info(&self) -> SimpleFbInfo {
        self.inner.lock_save_irq().info
    }

    /// Returns the total count of characters written to the framebuffer TTY0.
    pub fn chars_written(&self) -> u64 {
        self.inner.lock_save_irq().chars_written
    }

    /// Reads the encoded 4-byte pixel at `(x, y)` if in bounds.
    pub fn pixel_at(&self, x: usize, y: usize) -> Option<[u8; 4]> {
        let inner = self.inner.lock_save_irq();
        if x >= inner.info.width || y >= inner.info.height {
            return None;
        }
        let off = y.checked_mul(inner.info.pitch_bytes)?.checked_add(x * 4)?;
        let src = inner.pixels.get(off..off + 4)?;
        Some([src[0], src[1], src[2], src[3]])
    }
}

impl Write for SimpleFbInner {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            self.put_char(c);
        }
        Ok(())
    }
}

impl Console for SimpleFbConsole {
    fn write_char(&self, c: char) {
        self.inner.lock_save_irq().put_char(c);
    }

    fn write_fmt(&self, args: fmt::Arguments) -> fmt::Result {
        self.inner.lock_save_irq().write_fmt(args)
    }

    fn write_buf(&self, buf: &[u8]) {
        let mut inner = self.inner.lock_save_irq();
        for &b in buf {
            inner.put_char(b as char);
        }
    }

    fn register_input_handler(&self, handler: Weak<dyn TtyInputHandler>) {
        set_console_input_handler(handler);
    }
}

static EARLY_SIMPLEFB: OnceLock<Arc<SimpleFbConsole>> = OnceLock::new();

/// Initializes the global early Elysia GOP / `simpledrm` boot-splash console once.
pub fn probe_early_console(gop: Option<GopFramebuffer>) -> Arc<SimpleFbConsole> {
    EARLY_SIMPLEFB
        .get_or_init(|| {
            let console = Arc::new(SimpleFbConsole::new(gop));
            let info = console.info();
            let _ = console.write_fmt(format_args!(
                "Elysia simplefb ready: {}x{} ({}x{} TTY0 cells)\n",
                info.width, info.height, info.cols, info.rows
            ));
            info!(
                "simplefb: Elysia splash console online {}x{} pitch={} bgra={} cols={} rows={} gop_base={:?}",
                info.width,
                info.height,
                info.pitch_bytes,
                info.is_bgra,
                info.cols,
                info.rows,
                info.gop_phys_base
            );
            console
        })
        .clone()
}

/// Returns the global early Elysia framebuffer console if initialized.
pub fn early_console() -> Option<Arc<SimpleFbConsole>> {
    EARLY_SIMPLEFB.get().cloned()
}

/// Compact 8x8 monochrome glyph lookup for printable ASCII (`0x20..=0x7e`).
fn glyph_8x8(ch: u8) -> [u8; GLYPH_HEIGHT] {
    match ch {
        b' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        b'-' => [0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00],
        b':' => [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00],
        b'0' => [0x3C, 0x66, 0x6E, 0x76, 0x66, 0x66, 0x3C, 0x00],
        b'1' => [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00],
        b'2' => [0x3C, 0x66, 0x06, 0x1C, 0x30, 0x66, 0x7E, 0x00],
        b'3' => [0x3C, 0x66, 0x06, 0x1C, 0x06, 0x66, 0x3C, 0x00],
        b'4' => [0x0C, 0x1C, 0x3C, 0x6C, 0x7E, 0x0C, 0x0C, 0x00],
        b'5' => [0x7E, 0x60, 0x7C, 0x06, 0x06, 0x66, 0x3C, 0x00],
        b'6' => [0x1C, 0x30, 0x60, 0x7C, 0x66, 0x66, 0x3C, 0x00],
        b'7' => [0x7E, 0x66, 0x0C, 0x18, 0x18, 0x18, 0x18, 0x00],
        b'8' => [0x3C, 0x66, 0x66, 0x3C, 0x66, 0x66, 0x3C, 0x00],
        b'9' => [0x3C, 0x66, 0x66, 0x3E, 0x06, 0x0C, 0x38, 0x00],
        b'A' | b'a' => [0x18, 0x3C, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x00],
        b'B' | b'b' => [0x7C, 0x66, 0x66, 0x7C, 0x66, 0x66, 0x7C, 0x00],
        b'C' | b'c' => [0x3C, 0x66, 0x60, 0x60, 0x60, 0x66, 0x3C, 0x00],
        b'D' | b'd' => [0x78, 0x6C, 0x66, 0x66, 0x66, 0x6C, 0x78, 0x00],
        b'E' | b'e' => [0x7E, 0x60, 0x60, 0x78, 0x60, 0x60, 0x7E, 0x00],
        b'F' | b'f' => [0x7E, 0x60, 0x60, 0x78, 0x60, 0x60, 0x60, 0x00],
        b'G' | b'g' => [0x3C, 0x66, 0x60, 0x6E, 0x66, 0x66, 0x3E, 0x00],
        b'H' | b'h' => [0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x00],
        b'I' | b'i' => [0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        b'J' | b'j' => [0x1E, 0x0C, 0x0C, 0x0C, 0x6C, 0x6C, 0x38, 0x00],
        b'K' | b'k' => [0x66, 0x6C, 0x78, 0x70, 0x78, 0x6C, 0x66, 0x00],
        b'L' | b'l' => [0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x7E, 0x00],
        b'M' | b'm' => [0x63, 0x77, 0x7F, 0x6B, 0x63, 0x63, 0x63, 0x00],
        b'N' | b'n' => [0x66, 0x76, 0x7E, 0x7E, 0x6E, 0x66, 0x66, 0x00],
        b'O' | b'o' => [0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
        b'P' | b'p' => [0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60, 0x00],
        b'Q' | b'q' => [0x3C, 0x66, 0x66, 0x66, 0x6E, 0x3C, 0x0E, 0x00],
        b'R' | b'r' => [0x7C, 0x66, 0x66, 0x7C, 0x6C, 0x66, 0x66, 0x00],
        b'S' | b's' => [0x3C, 0x66, 0x60, 0x3C, 0x06, 0x66, 0x3C, 0x00],
        b'T' | b't' => [0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00],
        b'U' | b'u' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
        b'V' | b'v' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00],
        b'W' | b'w' => [0x63, 0x63, 0x63, 0x6B, 0x7F, 0x77, 0x63, 0x00],
        b'X' | b'x' => [0x66, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x66, 0x00],
        b'Y' | b'y' => [0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x18, 0x00],
        b'Z' | b'z' => [0x7E, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x7E, 0x00],
        b'(' => [0x0C, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0C, 0x00],
        b')' => [0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0x00],
        _ => [0x00, 0x3C, 0x42, 0x5A, 0x5A, 0x42, 0x3C, 0x00],
    }
}
