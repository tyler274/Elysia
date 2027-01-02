use core::arch::asm;
use core::fmt;

pub use elysia_lib::arm64_esr::{AbortIss, Exception, Ifsc, IfscCategory, SvcIss, decode_esr};

fn read_far_el1() -> u64 {
    let far_val;
    // SAFETY: Reading `FAR_EL1` in EL1 exception context has no memory side effects.
    unsafe {
        asm!("mrs {}, far_el1", out(reg) far_val, options(nomem, nostack, preserves_flags));
    }
    far_val
}

/// Represents the raw Exception Syndrome Register (`ESR_EL1`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Esr {
    value: u64,
}

impl Esr {
    /// Read the current `ESR_EL1` value.
    pub fn read_el1() -> Self {
        let value;
        // SAFETY: Reading `ESR_EL1` in EL1 exception context has no memory side effects.
        unsafe {
            asm!("mrs {}, esr_el1", out(reg) value, options(nomem, nostack, preserves_flags));
        }
        Self { value }
    }

    /// Get the raw, undecoded ESR value.
    pub fn raw(&self) -> u64 {
        self.value
    }

    /// Decode the raw ESR value into a structured [`Exception`].
    pub fn decode(self) -> Exception {
        decode_esr(self.value, read_far_el1)
    }
}

impl fmt::Debug for Esr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Esr")
            .field("value", &format_args!("{:#x}", self.value))
            .field("decoded", &self.decode())
            .finish()
    }
}
