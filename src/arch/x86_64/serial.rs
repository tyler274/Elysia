//! Early and runtime 16550 UART serial console on x86_64 `COM1` (`0x3f8`).

use alloc::sync::Weak;
use core::{
    arch::asm,
    fmt::{self, Write},
};

use crate::{
    console::{Console, tty::TtyInputHandler},
    sync::SpinLock,
};

/// Standard PC/Firecracker COM1 I/O port base address.
pub const COM1_PORT: u16 = 0x3f8;

#[inline]
unsafe fn outb(port: u16, val: u8) {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") val,
            options(nomem, nostack, preserves_flags),
        );
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    unsafe {
        asm!(
            "in al, dx",
            in("dx") port,
            out("al") val,
            options(nomem, nostack, preserves_flags),
        );
    }
    val
}

/// Low-level polling 16550 UART writer.
pub struct Uart16550 {
    base: u16,
}

impl Uart16550 {
    pub const fn new(base: u16) -> Self {
        Self { base }
    }

    /// Initializes the 16550 UART for 115200 baud, 8N1, FIFO enabled, polling mode.
    pub fn init(&self) {
        unsafe {
            outb(self.base + 1, 0x00); // Disable interrupts (IER)
            outb(self.base + 3, 0x80); // Enable DLAB (LCR)
            outb(self.base, 0x01); // Divisor low byte = 1 (115200 baud)
            outb(self.base + 1, 0x00); // Divisor high byte = 0
            outb(self.base + 3, 0x03); // 8 bits, no parity, 1 stop bit (8N1)
            outb(self.base + 2, 0xC7); // Enable FIFO, clear RX/TX, 14-byte threshold
            outb(self.base + 4, 0x0B); // IRQs enabled (OUT2), RTS/DSR set
        }
    }

    #[inline]
    fn is_tx_empty(&self) -> bool {
        // Line Status Register (offset +5), bit 5 = Transmitter Holding Register Empty.
        (unsafe { inb(self.base + 5) } & 0x20) != 0
    }

    /// Writes a single raw byte to the UART transmit holding register.
    pub fn write_byte(&self, byte: u8) {
        while !self.is_tx_empty() {
            core::hint::spin_loop();
        }
        unsafe {
            outb(self.base, byte);
        }
    }

    /// Writes a byte slice to the UART.
    pub fn write_bytes(&self, bytes: &[u8]) {
        for &b in bytes {
            self.write_byte(b);
        }
    }
}

impl Write for Uart16550 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut prev = 0u8;
        for b in s.bytes() {
            if b == b'\n' && prev != b'\r' {
                self.write_byte(b'\r');
            }
            self.write_byte(b);
            prev = b;
        }
        Ok(())
    }
}

static COM1: SpinLock<Uart16550> = SpinLock::new(Uart16550::new(COM1_PORT));

/// Initializes `COM1` for early boot serial logging.
pub fn init() {
    COM1.lock_save_irq().init();
}

/// Writes formatted output to `COM1` under the IRQ-safe serial spinlock.
pub fn write_fmt(args: fmt::Arguments<'_>) {
    let mut uart = COM1.lock_save_irq();
    let _ = uart.write_fmt(args);
}

/// Lockless emergency writer for panic and fatal exception handlers (e.g. `#DF`),
/// where `COM1` may already be locked on the faulting CPU.
pub fn emergency_write_fmt(args: fmt::Arguments<'_>) {
    let mut uart = Uart16550::new(COM1_PORT);
    let _ = uart.write_fmt(args);
}

/// Moss `Console` implementation backed by `COM1`.
pub struct Com1Console;

impl Console for Com1Console {
    fn write_char(&self, c: char) {
        let mut buf = [0u8; 4];
        let s = c.encode_utf8(&mut buf);
        let mut uart = COM1.lock_save_irq();
        let _ = uart.write_str(s);
    }

    fn write_fmt(&self, args: fmt::Arguments) -> fmt::Result {
        COM1.lock_save_irq().write_fmt(args)
    }

    fn write_buf(&self, buf: &[u8]) {
        COM1.lock_save_irq().write_bytes(buf);
    }

    fn register_input_handler(&self, _handler: Weak<dyn TtyInputHandler>) {}
}

#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {
        $crate::arch::x86_64::serial::write_fmt(core::format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! serial_println {
    () => {
        $crate::arch::x86_64::serial::write_fmt(core::format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::arch::x86_64::serial::write_fmt(core::format_args!("{}\n", core::format_args!($($arg)*)))
    };
}
