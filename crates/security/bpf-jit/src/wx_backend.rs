//! Concrete pure-safe `WxExecPageBackend` implementation for Elysia eBPF JIT slots.
//!
//! Enforces the strict two-phase `W^X` state machine (`Writable -> SealedRx -> Rejected`)
//! with generation-stamped opaque handles (immune to slot-reuse aliasing) and explicit
//! zero-scrubbing on `revoke`.

#![forbid(unsafe_code)]

use crate::policy::{JitError, WxExecPageBackend, WxPermissions, WxSealState};

/// Generation-stamped handle referencing a slot inside [`ElysiaWxExecPageBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WxSlotHandle {
    index: usize,
    generation: u64,
}

impl WxSlotHandle {
    /// Returns the slot table index.
    #[inline]
    pub const fn index(self) -> usize {
        self.index
    }

    /// Returns the monotonic generation stamp assigned at allocation time.
    #[inline]
    pub const fn generation(self) -> u64 {
        self.generation
    }
}

#[derive(Clone, Copy, Debug)]
struct BackendSlot<const SLOT_BYTES: usize> {
    occupied: bool,
    generation: u64,
    seal: WxSealState,
    code_len: usize,
    bytes: [u8; SLOT_BYTES],
}

impl<const SLOT_BYTES: usize> BackendSlot<SLOT_BYTES> {
    const fn empty() -> Self {
        Self {
            occupied: false,
            generation: 0,
            seal: WxSealState::Rejected,
            code_len: 0,
            bytes: [0u8; SLOT_BYTES],
        }
    }
}

/// Zero-`alloc`, pure-safe concrete implementation of [`WxExecPageBackend`].
///
/// Tracks `SLOTS` fixed-size `SLOT_BYTES` code pages and guarantees:
/// - No slot ever exposes simultaneous write and execute permissions (`W^X`).
/// - Handles invalidated by [`WxExecPageBackend::revoke`] never alias a future allocation.
/// - Revoked slot bytes are scrubbed to zero before release.
pub struct ElysiaWxExecPageBackend<const SLOTS: usize = 8, const SLOT_BYTES: usize = 4096> {
    slots: [BackendSlot<SLOT_BYTES>; SLOTS],
    next_gen: u64,
}

impl<const SLOTS: usize, const SLOT_BYTES: usize> Default
    for ElysiaWxExecPageBackend<SLOTS, SLOT_BYTES>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize, const SLOT_BYTES: usize> ElysiaWxExecPageBackend<SLOTS, SLOT_BYTES> {
    /// Creates an empty backend with all slots released and scrubbed.
    pub const fn new() -> Self {
        Self {
            slots: [BackendSlot::empty(); SLOTS],
            next_gen: 1,
        }
    }

    /// Returns the current [`WxPermissions`] for `handle`, or `None` if revoked/stale.
    pub fn permissions(&self, handle: WxSlotHandle) -> Option<WxPermissions> {
        let slot = self.slots.get(handle.index)?;
        if !slot.occupied || slot.generation != handle.generation {
            return None;
        }
        Some(slot.seal.permissions())
    }

    /// Returns the sealed executable byte slice for `handle` strictly when in `SealedRx`.
    pub fn sealed_code(&self, handle: WxSlotHandle) -> Option<&[u8]> {
        let slot = self.slots.get(handle.index)?;
        if !slot.occupied
            || slot.generation != handle.generation
            || slot.seal != WxSealState::SealedRx
        {
            return None;
        }
        Some(&slot.bytes[..slot.code_len])
    }

    /// Verifies that every live slot satisfies `W^X` (`!(writable && executable)`).
    pub fn invariants_hold(&self) -> bool {
        let mut i = 0;
        while i < SLOTS {
            if self.slots[i].occupied && !self.slots[i].seal.permissions().is_wx_safe() {
                return false;
            }
            i += 1;
        }
        true
    }
}

impl<const SLOTS: usize, const SLOT_BYTES: usize> WxExecPageBackend
    for ElysiaWxExecPageBackend<SLOTS, SLOT_BYTES>
{
    type Handle = WxSlotHandle;

    fn alloc_writable(&mut self, len: usize) -> Result<Self::Handle, JitError> {
        if len == 0 || len > SLOT_BYTES {
            return Err(JitError::ImageTooLarge {
                len,
                max: SLOT_BYTES,
            });
        }
        let mut i = 0;
        while i < SLOTS {
            if !self.slots[i].occupied {
                if self.next_gen == u64::MAX {
                    return Err(JitError::GenerationExhausted);
                }
                let generation = self.next_gen;
                self.next_gen += 1;
                self.slots[i] = BackendSlot {
                    occupied: true,
                    generation,
                    seal: WxSealState::Writable,
                    code_len: len,
                    bytes: [0u8; SLOT_BYTES],
                };
                return Ok(WxSlotHandle {
                    index: i,
                    generation,
                });
            }
            i += 1;
        }
        Err(JitError::ImageTooLarge {
            len,
            max: SLOT_BYTES,
        })
    }

    fn seal_rx(&mut self, handle: &Self::Handle, code: &[u8]) -> Result<(), JitError> {
        let slot = self
            .slots
            .get_mut(handle.index)
            .ok_or(JitError::InvalidSealTransition {
                from: WxSealState::Rejected,
                to: WxSealState::SealedRx,
            })?;
        if !slot.occupied || slot.generation != handle.generation {
            return Err(JitError::InvalidSealTransition {
                from: WxSealState::Rejected,
                to: WxSealState::SealedRx,
            });
        }
        let next_seal = slot.seal.transition(WxSealState::SealedRx)?;
        if code.is_empty() || code.len() > slot.code_len || code.len() > SLOT_BYTES {
            return Err(JitError::ImageTooLarge {
                len: code.len(),
                max: slot.code_len,
            });
        }
        slot.bytes[..code.len()].copy_from_slice(code);
        slot.code_len = code.len();
        slot.seal = next_seal;
        Ok(())
    }

    fn revoke(&mut self, handle: Self::Handle) {
        if let Some(slot) = self.slots.get_mut(handle.index)
            && slot.occupied
            && slot.generation == handle.generation
        {
            slot.bytes = [0u8; SLOT_BYTES];
            slot.occupied = false;
            slot.code_len = 0;
            slot.seal = WxSealState::Rejected;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elysia_wx_backend_lifecycle_and_generation_fencing() {
        let mut backend = ElysiaWxExecPageBackend::<2, 64>::new();
        let h1 = backend.alloc_writable(16).unwrap();
        assert_eq!(
            backend.permissions(h1),
            Some(WxPermissions {
                read: true,
                write: true,
                exec: false,
            })
        );
        assert_eq!(backend.sealed_code(h1), None);

        let payload = [0xF3, 0x0F, 0x1E, 0xFA, 0xC3];
        backend.seal_rx(&h1, &payload).unwrap();
        assert_eq!(
            backend.permissions(h1),
            Some(WxPermissions {
                read: true,
                write: false,
                exec: true,
            })
        );
        assert_eq!(backend.sealed_code(h1), Some(&payload[..]));
        // Re-sealing is strictly rejected.
        assert!(backend.seal_rx(&h1, &payload).is_err());
        assert!(backend.invariants_hold());

        // Revoke scrubs bytes and prevents stale-handle aliasing after reallocation.
        backend.revoke(h1);
        assert_eq!(backend.permissions(h1), None);
        assert_eq!(backend.sealed_code(h1), None);

        let h2 = backend.alloc_writable(8).unwrap();
        assert_ne!(h1.generation(), h2.generation());
        assert_eq!(backend.permissions(h1), None);
        assert_eq!(
            backend.permissions(h2),
            Some(WxPermissions {
                read: true,
                write: true,
                exec: false,
            })
        );
    }

    #[test]
    fn elysia_wx_backend_fails_closed_on_generation_exhaustion() {
        let mut backend = ElysiaWxExecPageBackend::<1, 32>::new();
        backend.next_gen = u64::MAX;
        assert_eq!(
            backend.alloc_writable(8),
            Err(JitError::GenerationExhausted)
        );
        assert!(backend.invariants_hold());
    }
}
