use crate::drivers::fdt_prober::get_fdt;
use core::arch::naked_asm;
use elysia_lib::{
    error::{KernelError, Result},
    memory::address::PA,
};

pub struct PSCIEntry {
    pub method: PSCIMethod,
    pub cpu_on_id: Option<u32>,
}

pub enum PSCIMethod {
    Hvc,
    Smc,
}

const CPU_ON_ID: u32 = 0xc400_0003;
/// PSCI 1.0+ `CPU_OFF` function identifier (32-bit SMC/HVC calling convention).
#[allow(dead_code)]
pub const PSCI_CPU_OFF_ID: u32 = 0x8400_0002;

static PSCI: crate::sync::OnceLock<PSCIEntry> = crate::sync::OnceLock::new();

pub fn init() {
    match PSCIEntry::from_fdt() {
        Ok(entry) => {
            let _ = PSCI.set(entry);
        }
        Err(err) => log::warn!("PSCI unavailable: {err}"),
    }
}

pub fn entry() -> Option<&'static PSCIEntry> {
    PSCI.get()
}

impl PSCIEntry {
    fn from_fdt() -> Result<Self> {
        let fdt = get_fdt();
        let node = fdt
            .get_node_by_name("psci")
            .ok_or(KernelError::Other("psci node missing"))?;
        let method = match node.find_property("method").map(|x| x.str()) {
            Some("hvc") => PSCIMethod::Hvc,
            Some("smc") => PSCIMethod::Smc,
            _ => return Err(KernelError::Other("Unknown method in psci node")),
        };
        let cpu_on_id = node.find_property("cpu_on").map(|x| x.u32());
        Ok(Self { method, cpu_on_id })
    }

    /// Issues a firmware-advertised PSCI call (`HVC` or `SMC`) with zero extra args.
    fn call_no_args(&self, id: u32) -> i64 {
        // SAFETY: Uses the firmware-advertised conduit; callers ensure hardware
        // preconditions for zero-arg lifecycle calls (`SYSTEM_OFF`/`CPU_OFF`).
        unsafe {
            match self.method {
                PSCIMethod::Hvc => do_psci_hyp_call(id, 0, 0, 0),
                PSCIMethod::Smc => do_psci_smc_call(id, 0, 0, 0),
            }
        }
    }

    pub fn system_off(&self) {
        const SYSTEM_OFF: u32 = 0x8400_0008;
        let status = self.call_no_args(SYSTEM_OFF);
        log::error!("PSCI SYSTEM_OFF returned {status}");
    }

    /// Powers down the calling secondary CPU via PSCI `CPU_OFF`.
    ///
    /// On success this call does not return. If firmware refuses (for example
    /// on the boot CPU or an active target), returns the signed PSCI error code.
    #[allow(dead_code)]
    pub fn cpu_off(&self) -> i64 {
        let status = self.call_no_args(PSCI_CPU_OFF_ID);
        log::error!("PSCI CPU_OFF unexpectedly returned {status}");
        status
    }
}

pub fn boot_secondary_psci(entry: &PSCIEntry, core_id: usize, entry_fn: PA, ctx: PA) {
    let method_id = entry.cpu_on_id.unwrap_or(CPU_ON_ID);

    match entry.method {
        PSCIMethod::Hvc => unsafe {
            do_psci_hyp_call(
                method_id,
                core_id as _,
                entry_fn.value() as _,
                ctx.value() as _,
            )
        },
        PSCIMethod::Smc => unsafe {
            do_psci_smc_call(
                method_id,
                core_id as _,
                entry_fn.value() as _,
                ctx.value() as _,
            )
        },
    };
}

#[unsafe(naked)]
pub unsafe extern "C" fn do_psci_hyp_call(id: u32, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    naked_asm!("hvc #0", "ret")
}

#[unsafe(naked)]
pub unsafe extern "C" fn do_psci_smc_call(id: u32, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    naked_asm!("smc #0", "ret")
}
