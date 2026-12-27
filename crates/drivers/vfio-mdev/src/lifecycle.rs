// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room VFIO Mediated Device (`mdev`) bus and UUID lifecycle state machine.

use alloc::vec::Vec;

use crate::MdevError;

/// Maximum live `mdev` instances supported on a single mediated bus.
pub const MAX_MDEV_DEVICES: usize = 64;
/// Maximum mediated device profile types per parent GPU.
pub const MAX_MDEV_TYPES: usize = 8;

/// 128-bit mediated device identifier (all-zero nil UUID is rejected).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MdevUuid(pub [u8; 16]);

impl MdevUuid {
    /// Return `true` when the UUID is non-nil (at least one non-zero byte).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        let mut i = 0;
        while i < 16 {
            if self.0[i] != 0 {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Lifecycle state of one mediated device instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MdevState {
    /// Created on the bus and unbound.
    Created,
    /// Exclusively bound to one guest VM (`vm_id > 0`).
    Attached,
    /// Permanently faulted (cannot be re-attached; must be destroyed).
    Faulted,
    /// Removed from active use.
    Destroyed,
}

/// Tracked mediated device record on the bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MdevRecord {
    /// Unique non-nil device UUID.
    pub uuid: MdevUuid,
    /// Parent physical device BDF packed as `(bus << 8) | (dev << 3) | func`.
    pub parent_bdf: u16,
    /// Owning guest VM identifier (`0` when detached).
    pub vm_id: u32,
    /// Profile type index (`0..MAX_MDEV_TYPES`).
    pub type_index: u8,
    /// Current lifecycle state.
    pub state: MdevState,
    /// Monotonic transition counter.
    pub epoch: u64,
}

/// Pure-safe VFIO `mdev` bus enforcing exclusive single-VM binding.
#[derive(Clone, Debug, Default)]
pub struct MdevBus {
    devices: Vec<MdevRecord>,
}

impl MdevBus {
    /// Create an empty mediated device bus.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            devices: Vec::new(),
        }
    }

    /// Number of currently live (non-destroyed) devices.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.devices
            .iter()
            .filter(|d| d.state != MdevState::Destroyed)
            .count()
    }

    /// Look up a device record by UUID.
    #[must_use]
    pub fn get(&self, uuid: MdevUuid) -> Option<&MdevRecord> {
        self.devices.iter().find(|d| d.uuid == uuid)
    }

    /// Create a new mediated device on the bus.
    pub fn create(
        &mut self,
        uuid: MdevUuid,
        parent_bdf: u16,
        type_index: u8,
    ) -> Result<(), MdevError> {
        if !uuid.is_valid() || usize::from(type_index) >= MAX_MDEV_TYPES {
            return Err(MdevError::InvalidUuid);
        }
        if self
            .devices
            .iter()
            .any(|d| d.uuid == uuid && d.state != MdevState::Destroyed)
        {
            return Err(MdevError::DuplicateUuid);
        }
        if self.live_count() >= MAX_MDEV_DEVICES {
            return Err(MdevError::BusFull);
        }
        if let Some(slot) = self.devices.iter_mut().find(|d| d.uuid == uuid) {
            *slot = MdevRecord {
                uuid,
                parent_bdf,
                vm_id: 0,
                type_index,
                state: MdevState::Created,
                epoch: slot.epoch.saturating_add(1),
            };
        } else {
            self.devices.push(MdevRecord {
                uuid,
                parent_bdf,
                vm_id: 0,
                type_index,
                state: MdevState::Created,
                epoch: 1,
            });
        }
        Ok(())
    }

    /// Exclusively attach a created device to `vm_id` (`> 0`).
    pub fn attach(&mut self, uuid: MdevUuid, vm_id: u32) -> Result<(), MdevError> {
        if vm_id == 0 {
            return Err(MdevError::InvalidVmId);
        }
        let rec = self
            .devices
            .iter_mut()
            .find(|d| d.uuid == uuid)
            .ok_or(MdevError::NotFound)?;
        match rec.state {
            MdevState::Created => {
                rec.vm_id = vm_id;
                rec.state = MdevState::Attached;
                rec.epoch = rec.epoch.saturating_add(1);
                Ok(())
            }
            MdevState::Attached => Err(MdevError::AlreadyAttached),
            MdevState::Faulted => Err(MdevError::DeviceFaulted),
            MdevState::Destroyed => Err(MdevError::DeviceDestroyed),
        }
    }

    /// Detach a device owned by `vm_id` (rejects dangling or wrong-owner detach).
    pub fn detach(&mut self, uuid: MdevUuid, vm_id: u32) -> Result<(), MdevError> {
        if vm_id == 0 {
            return Err(MdevError::InvalidVmId);
        }
        let rec = self
            .devices
            .iter_mut()
            .find(|d| d.uuid == uuid)
            .ok_or(MdevError::NotFound)?;
        match rec.state {
            MdevState::Attached if rec.vm_id == vm_id => {
                rec.vm_id = 0;
                rec.state = MdevState::Created;
                rec.epoch = rec.epoch.saturating_add(1);
                Ok(())
            }
            MdevState::Faulted => Err(MdevError::DeviceFaulted),
            MdevState::Destroyed => Err(MdevError::DeviceDestroyed),
            _ => Err(MdevError::NotAttachedByOwner),
        }
    }

    /// Permanently fault a device (prevents future attachment until destroyed).
    pub fn fault(&mut self, uuid: MdevUuid) -> Result<(), MdevError> {
        let rec = self
            .devices
            .iter_mut()
            .find(|d| d.uuid == uuid)
            .ok_or(MdevError::NotFound)?;
        if rec.state == MdevState::Destroyed {
            return Err(MdevError::DeviceDestroyed);
        }
        rec.vm_id = 0;
        rec.state = MdevState::Faulted;
        rec.epoch = rec.epoch.saturating_add(1);
        Ok(())
    }

    /// Destroy a detached or faulted device (rejects destroying an attached device).
    pub fn destroy(&mut self, uuid: MdevUuid) -> Result<(), MdevError> {
        let rec = self
            .devices
            .iter_mut()
            .find(|d| d.uuid == uuid)
            .ok_or(MdevError::NotFound)?;
        match rec.state {
            MdevState::Created | MdevState::Faulted => {
                rec.vm_id = 0;
                rec.state = MdevState::Destroyed;
                rec.epoch = rec.epoch.saturating_add(1);
                Ok(())
            }
            MdevState::Attached => Err(MdevError::StillAttached),
            MdevState::Destroyed => Err(MdevError::DeviceDestroyed),
        }
    }
}
