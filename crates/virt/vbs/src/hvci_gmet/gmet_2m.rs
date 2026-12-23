//! AMD Zen 5 GMET execute-trap and 2 MiB NPT hugepage split/coalesce HVCI
//! state machine (`DAB-282`).

/// Standard 4 KiB NPT page size.
pub const NPT_4K_SIZE: u64 = 4096;

/// Standard 2 MiB NPT hugepage size.
pub const NPT_2M_SIZE: u64 = 2 * 1024 * 1024;

/// Guest privilege mode on an instruction fetch under AMD Zen 5 GMET.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecPriv {
    /// Supervisor mode (CPL < 3, kernel text).
    Supervisor,
    /// User mode (CPL == 3).
    User,
}

/// Independent supervisor/user execute and write permissions under GMET.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GmetSubpagePerm {
    /// Readable.
    pub read: bool,
    /// Writable.
    pub write: bool,
    /// Executable in supervisor mode (`CPL < 3`).
    pub exec_supervisor: bool,
    /// Executable in user mode (`CPL == 3`).
    pub exec_user: bool,
}

impl GmetSubpagePerm {
    /// Non-executable read-write data page.
    pub const DATA_RW: Self = Self {
        read: true,
        write: true,
        exec_supervisor: false,
        exec_user: false,
    };
    /// Immutable supervisor-only kernel code page.
    pub const KERNEL_RX: Self = Self {
        read: true,
        write: false,
        exec_supervisor: true,
        exec_user: false,
    };
    /// Immutable user-only code page (supervisor execution traps under GMET).
    pub const USER_RX: Self = Self {
        read: true,
        write: false,
        exec_supervisor: false,
        exec_user: true,
    };

    /// Returns `true` iff page cannot be both writable and executable in either
    /// privilege mode.
    #[inline]
    #[must_use]
    pub const fn is_wx_safe(self) -> bool {
        !(self.write && (self.exec_supervisor || self.exec_user))
    }

    /// Returns `true` iff supervisor and user cannot both execute the same page.
    #[inline]
    #[must_use]
    pub const fn is_mode_separated(self) -> bool {
        !(self.exec_supervisor && self.exec_user)
    }
}

/// Errors reported by [`GmetHugepage2M`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GmetError {
    /// Subpage index is out of bounds.
    InvalidSubpage,
    /// Permission violates `W^X` or GMET mode separation.
    PolicyViolation,
    /// Coalesce rejected because subpage permissions are not uniform.
    HeterogeneousSubpages,
    /// Operation requires the hugepage to be split into 4 KiB entries first.
    NotSplit,
    /// Execution trapped by GMET (missing privilege-specific execute right).
    ExecTrap,
}

/// Representation state of a 2 MiB NPT hugepage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HugepageState {
    /// Mapped as a single uniform 2 MiB hugepage entry.
    Coalesced(GmetSubpagePerm),
    /// Split into individual 4 KiB subpage entries.
    Split,
}

/// Checks an instruction fetch at privilege `priv_mode` under AMD Zen 5 GMET.
#[inline]
pub const fn check_gmet_fetch(perm: GmetSubpagePerm, priv_mode: ExecPriv) -> Result<(), GmetError> {
    if !perm.is_wx_safe() || !perm.is_mode_separated() {
        return Err(GmetError::PolicyViolation);
    }
    let allowed = match priv_mode {
        ExecPriv::Supervisor => perm.exec_supervisor,
        ExecPriv::User => perm.exec_user,
    };
    if allowed {
        Ok(())
    } else {
        Err(GmetError::ExecTrap)
    }
}

/// Generic 2 MiB NPT hugepage split/coalesce tracker (`N` subpages).
#[derive(Clone, Debug)]
pub struct GmetHugepage2M<const N: usize> {
    state: HugepageState,
    subpages: [GmetSubpagePerm; N],
}

impl<const N: usize> GmetHugepage2M<N> {
    /// Constructs a coalesced 2 MiB hugepage after validating `perm`.
    pub const fn new(perm: GmetSubpagePerm) -> Result<Self, GmetError> {
        if !perm.is_wx_safe() || !perm.is_mode_separated() {
            return Err(GmetError::PolicyViolation);
        }
        Ok(Self {
            state: HugepageState::Coalesced(perm),
            subpages: [perm; N],
        })
    }

    /// Returns the current hugepage state.
    #[inline]
    #[must_use]
    pub const fn state(&self) -> HugepageState {
        self.state
    }

    /// Splits a coalesced hugepage into `N` 4 KiB subpages, preserving the
    /// uniform permission on every entry.
    pub fn split(&mut self) -> Result<(), GmetError> {
        if let HugepageState::Coalesced(p) = self.state {
            let mut i = 0;
            while i < N {
                self.subpages[i] = p;
                i += 1;
            }
            self.state = HugepageState::Split;
        }
        Ok(())
    }

    /// Updates one 4 KiB subpage permission inside a split hugepage.
    pub fn set_subpage(&mut self, index: usize, perm: GmetSubpagePerm) -> Result<(), GmetError> {
        if !perm.is_wx_safe() || !perm.is_mode_separated() {
            return Err(GmetError::PolicyViolation);
        }
        if self.state != HugepageState::Split {
            return Err(GmetError::NotSplit);
        }
        let slot = self
            .subpages
            .get_mut(index)
            .ok_or(GmetError::InvalidSubpage)?;
        *slot = perm;
        Ok(())
    }

    /// Coalesces a split hugepage back to 2 MiB iff every subpage has the
    /// exact same policy-compliant permission.
    pub fn try_coalesce(&mut self) -> Result<GmetSubpagePerm, GmetError> {
        if N == 0 {
            return Err(GmetError::InvalidSubpage);
        }
        let first = self.subpages[0];
        if !first.is_wx_safe() || !first.is_mode_separated() {
            return Err(GmetError::PolicyViolation);
        }
        let mut i = 1;
        while i < N {
            if self.subpages[i] != first {
                return Err(GmetError::HeterogeneousSubpages);
            }
            i += 1;
        }
        self.state = HugepageState::Coalesced(first);
        Ok(first)
    }

    /// Evaluates an instruction fetch on `subpage` under `priv_mode`.
    pub fn check_fetch(&self, subpage: usize, priv_mode: ExecPriv) -> Result<(), GmetError> {
        let perm = match self.state {
            HugepageState::Coalesced(p) => {
                if subpage >= N {
                    return Err(GmetError::InvalidSubpage);
                }
                p
            }
            HugepageState::Split => *self
                .subpages
                .get(subpage)
                .ok_or(GmetError::InvalidSubpage)?,
        };
        check_gmet_fetch(perm, priv_mode)
    }

    /// Returns `true` iff every subpage satisfies `W^X` and GMET mode separation.
    #[must_use]
    pub fn invariants_hold(&self) -> bool {
        if let HugepageState::Coalesced(p) = self.state
            && (!p.is_wx_safe() || !p.is_mode_separated())
        {
            return false;
        }
        let mut i = 0;
        while i < N {
            let p = self.subpages[i];
            if !p.is_wx_safe() || !p.is_mode_separated() {
                return false;
            }
            i += 1;
        }
        true
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn gmet_hugepage_split_protect_trap_and_coalesce() {
        let mut hp = GmetHugepage2M::<4>::new(GmetSubpagePerm::DATA_RW).unwrap();
        assert_eq!(
            hp.check_fetch(0, ExecPriv::Supervisor),
            Err(GmetError::ExecTrap)
        );
        assert_eq!(
            hp.set_subpage(1, GmetSubpagePerm::KERNEL_RX),
            Err(GmetError::NotSplit)
        );

        hp.split().unwrap();
        hp.set_subpage(1, GmetSubpagePerm::USER_RX).unwrap();
        assert_eq!(hp.check_fetch(1, ExecPriv::User), Ok(()));
        assert_eq!(
            hp.check_fetch(1, ExecPriv::Supervisor),
            Err(GmetError::ExecTrap)
        );
        assert_eq!(hp.try_coalesce(), Err(GmetError::HeterogeneousSubpages));

        let bad = GmetSubpagePerm {
            read: true,
            write: true,
            exec_supervisor: true,
            exec_user: false,
        };
        assert_eq!(hp.set_subpage(2, bad), Err(GmetError::PolicyViolation));

        hp.set_subpage(1, GmetSubpagePerm::DATA_RW).unwrap();
        assert_eq!(hp.try_coalesce(), Ok(GmetSubpagePerm::DATA_RW));
        assert!(hp.invariants_hold());
    }
}
