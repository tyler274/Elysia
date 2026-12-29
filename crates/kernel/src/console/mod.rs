use ::tty::BufConsole;
use alloc::sync::{Arc, Weak};
use core::{
    cell::SyncUnsafeCell,
    fmt::{self, Write},
    str,
};
use elysia_lib::{driver::CharDevDescriptor, error::KernelError};
use log::{LevelFilter, Log};
use tty::TtyInputHandler;

use crate::{drivers::timer::uptime, sync::SpinLock};

pub mod chardev;
pub mod tty;

#[cfg(target_arch = "x86_64")]
const BUF_CONSOLE_SZ: usize = 64 * 1024;
#[cfg(not(target_arch = "x86_64"))]
const BUF_CONSOLE_SZ: usize = 16 * 1024 * 1024;

/// Trait for a console device.
pub trait Console: Send + Sync {
    fn write_char(&self, c: char);
    fn write_fmt(&self, args: fmt::Arguments) -> fmt::Result;
    fn write_buf(&self, buf: &[u8]);

    /// Registers a handler that will receive input bytes.
    fn register_input_handler(&self, handler: Weak<dyn TtyInputHandler>);
}

static EARLY_BOOT_BUFFER: SyncUnsafeCell<BufConsole<BUF_CONSOLE_SZ>> =
    SyncUnsafeCell::new(BufConsole::EMPTY);

/// Current console state.
enum ConsoleState {
    /// Early boot, messages are written to a temporary memory buffer.
    Buffered,
    /// A real console driver has been initialized.
    Device(Arc<dyn Console>, CharDevDescriptor),
}

static CONSOLE: SpinLock<ConsoleState> = SpinLock::new(ConsoleState::Buffered);
static CONSOLE_INPUT_HANDLER: SpinLock<Option<Weak<dyn TtyInputHandler>>> = SpinLock::new(None);

/// Registers the active TTY input handler so keyboard drivers (for example USB
/// xHCI HID keyboards) can deliver decoded VT/TTY0 bytes even when the active
/// output console is a serial port or early framebuffer.
pub fn set_console_input_handler(handler: Weak<dyn TtyInputHandler>) {
    *CONSOLE_INPUT_HANDLER.lock_save_irq() = Some(handler);
}

/// Delivers one decoded keystroke byte to the registered TTY0 input handler, if any.
///
/// Upgrades the weak reference under the lock and invokes `push_byte` after
/// releasing the lock to avoid lock-order nesting.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub fn push_console_input_byte(byte: u8) {
    let handler = CONSOLE_INPUT_HANDLER
        .lock_save_irq()
        .as_ref()
        .and_then(Weak::upgrade);
    if let Some(h) = handler {
        h.push_byte(byte);
    }
}

/// Writes formatted output to the active console.
pub fn write_fmt(args: fmt::Arguments) -> fmt::Result {
    let console_state = CONSOLE.lock_save_irq();

    match *console_state {
        ConsoleState::Buffered => {
            // SAFETY: The lock on CONSOLE_STATE ensures that no other thread
            // can be reading or writing to the buffer at the same time.
            unsafe { (*EARLY_BOOT_BUFFER.get()).write_fmt(args) }
        }
        ConsoleState::Device(ref console, _) => console.write_fmt(args),
    }
}

/// Switches the active console from buffer to a real device and flushes output.
pub fn set_active_console(
    console: Arc<dyn Console>,
    char_dev: CharDevDescriptor,
) -> Result<(), KernelError> {
    let mut console_state = CONSOLE.lock_save_irq();

    let old_state = core::mem::replace(
        &mut *console_state,
        ConsoleState::Device(console.clone(), char_dev),
    );

    // If the old state was the buffer, flush its contents to the new device.
    if let ConsoleState::Buffered = old_state {
        // SAFETY: We still hold the lock, and since we just transitioned the
        // state away from `Buffered`, we have exclusive, one-time access to
        // read the buffer's contents. No new writers can appear.
        let buf_contents = unsafe { (*EARLY_BOOT_BUFFER.get()).data() };

        if let Ok(s) = str::from_utf8(buf_contents) {
            let _ = console.write_fmt(format_args!("{s}"));
        }
    }

    Ok(())
}

struct ConsoleLogger;
static CONSOLE_LOGGER: ConsoleLogger = ConsoleLogger;

impl Log for ConsoleLogger {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        let uptime = uptime();
        let args = format_args!(
            "[{:5}.{:06}] {}: {}\r\n",
            uptime.as_secs(),
            uptime.subsec_micros(),
            record
                .module_path()
                .map(|x| x.strip_prefix("elysia::").unwrap_or(x))
                .unwrap_or(""),
            *record.args()
        );
        crate::kernel::kmsg::write_fmt(args);
        let _ = write_fmt(args);
    }
    fn flush(&self) {}
}

pub fn setup_console_logger() {
    let _ = log::set_logger(&CONSOLE_LOGGER);
    log::set_max_level(LevelFilter::Trace);
}
