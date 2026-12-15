use core::fmt::{self, Write};

// On x86_64, COM1 serial is active from the first line of early boot and
// becomes the active console immediately after heap init. Keeping the static
// `.bss` buffer compact (64 KiB) keeps the physical kernel footprint well below
// OVMF's 8 MiB ACPI NVS / SMM firmware window (`0x0080_0000+`).
#[cfg(target_arch = "x86_64")]
const BUF_CONSOLE_SZ: usize = 64 * 1024;
#[cfg(not(target_arch = "x86_64"))]
const BUF_CONSOLE_SZ: usize = 16 * 1024 * 1024;

/// A fixed-size buffer console.
pub(super) struct BufConsole {
    data: [u8; BUF_CONSOLE_SZ],
    ptr: usize,
}

impl BufConsole {
    // Only evaluated in a `static` initializer (`EARLY_BOOT_BUFFER`), never on a runtime stack.
    #[allow(clippy::large_unopt_stack_frames)]
    pub const fn new() -> Self {
        Self {
            data: [0; BUF_CONSOLE_SZ],
            ptr: 0,
        }
    }

    pub fn data(&self) -> &[u8] {
        &self.data[..self.ptr]
    }
}

impl Write for BufConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let available = BUF_CONSOLE_SZ.saturating_sub(self.ptr);
        let len = core::cmp::min(available, s.len());
        self.data[self.ptr..self.ptr + len].copy_from_slice(&s.as_bytes()[..len]);
        self.ptr += len;
        Ok(())
    }
}
