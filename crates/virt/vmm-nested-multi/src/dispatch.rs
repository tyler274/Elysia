//! Unified multi-arch nested virtualization depth and transition dispatcher.
//!
//! Coordinates [`crate::vmcs12`], [`crate::arm64_nv2`], [`crate::riscv_h`], and
//! [`crate::hyperv`] under a single fail-closed nesting-depth ceiling
//! ([`MAX_NESTED_DEPTH`]) so no architecture path can exceed `L0 -> L1 -> L2`
//! or transition across mismatched architectures.

use crate::{
    arm64_nv2::{Arm64Nv2Error, Arm64Nv2State, enter_l2_nv2, exit_l2_nv2},
    hyperv::{HypervError, MAX_NESTED_DEPTH, validate_hvsock_cid_isolation, validate_nested_depth},
    riscv_h::{RiscvHError, RiscvHState, reflect_vs_trap, validate_riscv_h_entry},
    vmcs12::{Vmcs12Error, Vmcs12State, VmxExitReason, enter_l2, reflect_vmexit},
};

/// Active nested virtualization hardware architecture bound to a [`NestedVcpuCtx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestedArch {
    /// Intel VT-x `VMCS12` or Hyper-V enlightened `eVMCS` v1.
    Vmx12,
    /// ARMv8.4 nested virtualization (`HCR_EL2.NV2` + `VNCR_EL2`).
    Arm64Nv2,
    /// RISC-V `H`-extension (`hstatus` / `hgatp` / VS-mode traps).
    RiscvH,
}

/// Errors returned by [`NestedVcpuCtx`] multi-arch dispatch checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestedDispatchError {
    /// Nesting depth would exceed [`MAX_NESTED_DEPTH`].
    DepthExceeded,
    /// Transition method does not match the context's bound [`NestedArch`].
    ArchMismatch,
    /// Attempted to enter L2 while an L2 guest is already executing.
    AlreadyInL2,
    /// Attempted to exit L2 while not executing an L2 guest.
    NotInL2,
    /// Intel `VMCS12` / `eVMCS` validation failure.
    Vmcs12(Vmcs12Error),
    /// ARM64 `NV2` / `VNCR_EL2` validation failure.
    Arm64Nv2(Arm64Nv2Error),
    /// RISC-V `H`-extension validation failure.
    RiscvH(RiscvHError),
    /// Hyper-V `hv_vmbus` / `hv_sock` policy failure.
    Hyperv(HypervError),
}

/// Unified per-vCPU nested virtualization depth and transition tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NestedVcpuCtx {
    arch: NestedArch,
    depth: u8,
    in_l2: bool,
    exit_count: u64,
}

impl NestedVcpuCtx {
    /// Constructs a new context bound to `arch` at starting nesting `depth`.
    ///
    /// Fails with [`NestedDispatchError::DepthExceeded`] if `depth > MAX_NESTED_DEPTH`.
    pub const fn new(arch: NestedArch, depth: u8) -> Result<Self, NestedDispatchError> {
        if validate_nested_depth(depth).is_err() {
            return Err(NestedDispatchError::DepthExceeded);
        }
        Ok(Self {
            arch,
            depth,
            in_l2: false,
            exit_count: 0,
        })
    }

    /// Returns the architecture bound to this context.
    #[inline]
    #[must_use]
    pub const fn arch(&self) -> NestedArch {
        self.arch
    }

    /// Returns the current nesting depth (`0..=MAX_NESTED_DEPTH`).
    #[inline]
    #[must_use]
    pub const fn depth(&self) -> u8 {
        self.depth
    }

    /// Returns `true` when an L2 guest is currently executing.
    #[inline]
    #[must_use]
    pub const fn is_in_l2(&self) -> bool {
        self.in_l2
    }

    /// Returns the total number of reflected L2-to-L1 exits observed.
    #[inline]
    #[must_use]
    pub const fn exit_count(&self) -> u64 {
        self.exit_count
    }

    const fn prepare_enter(&self, expected: NestedArch) -> Result<u8, NestedDispatchError> {
        if !matches!(
            (self.arch, expected),
            (NestedArch::Vmx12, NestedArch::Vmx12)
                | (NestedArch::Arm64Nv2, NestedArch::Arm64Nv2)
                | (NestedArch::RiscvH, NestedArch::RiscvH)
        ) {
            return Err(NestedDispatchError::ArchMismatch);
        }
        if self.in_l2 {
            return Err(NestedDispatchError::AlreadyInL2);
        }
        let next = match self.depth.checked_add(1) {
            Some(v) => v,
            None => return Err(NestedDispatchError::DepthExceeded),
        };
        if validate_nested_depth(next).is_err() {
            return Err(NestedDispatchError::DepthExceeded);
        }
        Ok(next)
    }

    const fn prepare_exit(&self, expected: NestedArch) -> Result<u8, NestedDispatchError> {
        if !matches!(
            (self.arch, expected),
            (NestedArch::Vmx12, NestedArch::Vmx12)
                | (NestedArch::Arm64Nv2, NestedArch::Arm64Nv2)
                | (NestedArch::RiscvH, NestedArch::RiscvH)
        ) {
            return Err(NestedDispatchError::ArchMismatch);
        }
        if !self.in_l2 {
            return Err(NestedDispatchError::NotInL2);
        }
        match self.depth.checked_sub(1) {
            Some(v) => Ok(v),
            None => Err(NestedDispatchError::NotInL2),
        }
    }

    /// Validates and enters an Intel `VMCS12` / `eVMCS` L2 guest.
    pub fn enter_l2_vmx(
        &mut self,
        state: &mut Vmcs12State,
        cr0_fixed0: u64,
        cr0_fixed1: u64,
        cr4_fixed0: u64,
        cr4_fixed1: u64,
    ) -> Result<(), NestedDispatchError> {
        let next = self.prepare_enter(NestedArch::Vmx12)?;
        enter_l2(state, cr0_fixed0, cr0_fixed1, cr4_fixed0, cr4_fixed1)
            .map_err(NestedDispatchError::Vmcs12)?;
        self.depth = next;
        self.in_l2 = true;
        Ok(())
    }

    /// Reflects an Intel `VMCS12` / `eVMCS` VM-exit back to L1.
    pub fn exit_l2_vmx(
        &mut self,
        state: &mut Vmcs12State,
        reason: VmxExitReason,
        qualification: u64,
        guest_rip: u64,
    ) -> Result<(), NestedDispatchError> {
        let prev = self.prepare_exit(NestedArch::Vmx12)?;
        reflect_vmexit(state, reason, qualification, guest_rip)
            .map_err(NestedDispatchError::Vmcs12)?;
        self.depth = prev;
        self.in_l2 = false;
        self.exit_count = self.exit_count.saturating_add(1);
        Ok(())
    }

    /// Validates and enters an ARM64 `HCR_EL2.NV2` L2 guest (`vEL1`).
    pub fn enter_l2_arm64(&mut self, state: &mut Arm64Nv2State) -> Result<(), NestedDispatchError> {
        let next = self.prepare_enter(NestedArch::Arm64Nv2)?;
        enter_l2_nv2(state).map_err(NestedDispatchError::Arm64Nv2)?;
        self.depth = next;
        self.in_l2 = true;
        Ok(())
    }

    /// Reflects an ARM64 `NV2` exit back to L1 (`vEL2`).
    pub fn exit_l2_arm64(
        &mut self,
        state: &mut Arm64Nv2State,
        elr: u64,
        spsr: u64,
    ) -> Result<(), NestedDispatchError> {
        let prev = self.prepare_exit(NestedArch::Arm64Nv2)?;
        exit_l2_nv2(state, elr, spsr).map_err(NestedDispatchError::Arm64Nv2)?;
        self.depth = prev;
        self.in_l2 = false;
        self.exit_count = self.exit_count.saturating_add(1);
        Ok(())
    }

    /// Validates and enters a RISC-V `H`-extension VS/VU L2 guest.
    pub fn enter_l2_riscv(&mut self, state: &RiscvHState) -> Result<(), NestedDispatchError> {
        let next = self.prepare_enter(NestedArch::RiscvH)?;
        validate_riscv_h_entry(state).map_err(NestedDispatchError::RiscvH)?;
        self.depth = next;
        self.in_l2 = true;
        Ok(())
    }

    /// Reflects a RISC-V `H`-extension trap back to HS-mode and returns the decoded GPA.
    pub fn exit_l2_riscv(
        &mut self,
        state: &mut RiscvHState,
        cause: u64,
        stval: u64,
        htval: u64,
        htinst: u64,
    ) -> Result<u64, NestedDispatchError> {
        let prev = self.prepare_exit(NestedArch::RiscvH)?;
        let gpa = reflect_vs_trap(state, cause, stval, htval, htinst)
            .map_err(NestedDispatchError::RiscvH)?;
        self.depth = prev;
        self.in_l2 = false;
        self.exit_count = self.exit_count.saturating_add(1);
        Ok(gpa)
    }

    /// Checks host-mediated `hv_sock` / `AF_VSOCK` CID isolation for this vCPU.
    #[inline]
    pub const fn check_hvsock_route(
        &self,
        bound_guest_cid: u32,
        src_cid: u32,
        dst_cid: u32,
        from_guest: bool,
    ) -> Result<(), NestedDispatchError> {
        match validate_hvsock_cid_isolation(bound_guest_cid, src_cid, dst_cid, from_guest) {
            Ok(()) => Ok(()),
            Err(e) => Err(NestedDispatchError::Hyperv(e)),
        }
    }
}

/// Ensures `MAX_NESTED_DEPTH` matches the three supported privilege tiers (`L0`, `L1`, `L2`).
pub const MAX_DISPATCH_DEPTH: u8 = MAX_NESTED_DEPTH;
