//! `hidraw` and `uinput` capability policy checks for Steam Runtime `pressure-vessel` (`DAB-256`).
//!
//! Enforces strict fail-closed access checks on raw HID descriptors/reports and
//! virtual controller creation inside sandboxed containers.

#![forbid(unsafe_code)]

use crate::UINPUT_MAX_NAME_SIZE;

/// Maximum HID report descriptor size permitted by Linux `hidraw` (`HID_MAX_DESCRIPTOR_SIZE`).
pub const HID_MAX_DESCRIPTOR_SIZE: u32 = 4096;

/// `HIDIOCGRDESCSIZE` ioctl command.
pub const HIDIOCGRDESCSIZE: usize = 0x8004_4801;
/// `HIDIOCGRDESC` ioctl command.
pub const HIDIOCGRDESC: usize = 0x9004_4802;
/// `HIDIOCGRAWINFO` ioctl command.
pub const HIDIOCGRAWINFO: usize = 0x8008_4803;

/// Allowed `EV_*` bitmask for unprivileged sandboxed `uinput` gamepads
/// (`EV_SYN | EV_KEY | EV_REL | EV_ABS | EV_FF`).
pub const UINPUT_SANDBOX_ALLOWED_EV_MASK: u32 =
    (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 21);

/// Allowed bus bit for `BUS_USB` (`0x03`).
pub const HID_BUS_BIT_USB: u32 = 1 << 3;
/// Allowed bus bit for `BUS_BLUETOOTH` (`0x05`).
pub const HID_BUS_BIT_BLUETOOTH: u32 = 1 << 5;
/// Allowed bus bit for `BUS_VIRTUAL` (`0x06`).
pub const HID_BUS_BIT_VIRTUAL: u32 = 1 << 6;

/// Kind of `hidraw` operation requested by a caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidrawAccessKind {
    /// Read descriptor/metadata (`HIDIOCGRDESCSIZE`, `HIDIOCGRDESC`, `HIDIOCGRAWINFO`).
    ReadMetadata,
    /// Read input HID report bytes.
    ReadInputReport,
    /// Write output HID report bytes (rumble, LEDs, controller handshake).
    WriteOutputReport,
    /// Write HID feature report bytes (restricted in sandboxed containers).
    WriteFeatureReport,
}

/// Metadata describing a target `hidraw` device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidrawDeviceInfo {
    /// Linux `BUS_*` constant (`0..32`).
    pub bustype: u32,
    /// USB/HID vendor ID.
    pub vendor: u16,
    /// USB/HID product ID.
    pub product: u16,
    /// Length of the device's raw HID report descriptor in bytes.
    pub report_desc_len: u32,
}

/// Container sandboxing policy for `pressure-vessel` / Steam Runtime input access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContainerInputPolicy {
    /// Allow access to `hidraw` nodes at all.
    pub allow_hidraw: bool,
    /// Allow `UI_DEV_CREATE` on `/dev/uinput`.
    pub allow_uinput: bool,
    /// Allow raw HID feature-report writes inside sandboxed containers.
    pub allow_sandbox_feature_writes: bool,
    /// Require UID match, `input` group membership, or `CAP_SYS_ADMIN`.
    pub require_owner_or_input_group: bool,
    /// Maximum allowed raw HID report descriptor size (`<= HID_MAX_DESCRIPTOR_SIZE`).
    pub max_report_desc_len: u32,
    /// Bitmask of allowed `BUS_*` values (`1 << bustype`).
    pub allowed_bus_mask: u32,
}

impl ContainerInputPolicy {
    /// Default Steam Runtime `pressure-vessel` controller policy.
    #[must_use]
    pub const fn steam_runtime_default() -> Self {
        Self {
            allow_hidraw: true,
            allow_uinput: true,
            allow_sandbox_feature_writes: false,
            require_owner_or_input_group: true,
            max_report_desc_len: HID_MAX_DESCRIPTOR_SIZE,
            allowed_bus_mask: HID_BUS_BIT_USB | HID_BUS_BIT_BLUETOOTH | HID_BUS_BIT_VIRTUAL,
        }
    }

    /// Deny-all policy.
    #[must_use]
    pub const fn deny_all() -> Self {
        Self {
            allow_hidraw: false,
            allow_uinput: false,
            allow_sandbox_feature_writes: false,
            require_owner_or_input_group: true,
            max_report_desc_len: 0,
            allowed_bus_mask: 0,
        }
    }
}

/// Caller credentials evaluated by [`check_hidraw_access`] and [`check_uinput_create`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputCallerCreds {
    /// Caller effective UID.
    pub uid: u32,
    /// Device node owner UID.
    pub owner_uid: u32,
    /// Caller belongs to the `input` group.
    pub in_input_group: bool,
    /// Caller holds `CAP_SYS_ADMIN`.
    pub cap_sys_admin: bool,
    /// Caller runs inside a `pressure-vessel` / container sandbox.
    pub sandboxed_container: bool,
}

/// Errors returned by `hidraw` and `uinput` capability checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputPolicyError {
    /// Access disabled by container policy.
    DisabledByPolicy,
    /// Caller lacks ownership, `input` group, or `CAP_SYS_ADMIN`.
    PermissionDenied,
    /// Device bus type is not permitted by policy.
    DisallowedBusType,
    /// Report descriptor length exceeds architectural or policy limit.
    InvalidDescriptorSize,
    /// Raw feature-report writes are denied inside sandboxed containers.
    FeatureWriteDenied,
    /// Virtual device name is empty, oversized, or contains control characters.
    InvalidDeviceName,
    /// Requested `EV_*` capability bitmask exceeds sandbox allowlist.
    DisallowedEvBits,
}

/// Evaluates whether `creds` may perform `access` on `dev` under `policy`.
pub const fn check_hidraw_access(
    policy: &ContainerInputPolicy,
    creds: &InputCallerCreds,
    dev: &HidrawDeviceInfo,
    access: HidrawAccessKind,
) -> Result<(), InputPolicyError> {
    if !policy.allow_hidraw {
        return Err(InputPolicyError::DisabledByPolicy);
    }
    if dev.report_desc_len > HID_MAX_DESCRIPTOR_SIZE
        || dev.report_desc_len > policy.max_report_desc_len
    {
        return Err(InputPolicyError::InvalidDescriptorSize);
    }
    if dev.bustype >= 32 || (policy.allowed_bus_mask & (1u32 << dev.bustype)) == 0 {
        return Err(InputPolicyError::DisallowedBusType);
    }
    if policy.require_owner_or_input_group
        && creds.uid != creds.owner_uid
        && !creds.in_input_group
        && !creds.cap_sys_admin
    {
        return Err(InputPolicyError::PermissionDenied);
    }
    if matches!(access, HidrawAccessKind::WriteFeatureReport)
        && creds.sandboxed_container
        && !policy.allow_sandbox_feature_writes
        && !creds.cap_sys_admin
    {
        return Err(InputPolicyError::FeatureWriteDenied);
    }
    Ok(())
}

/// Evaluates whether `creds` may create a virtual `uinput` device with `name_raw`
/// and event capability bitmask `ev_bits` under `policy`.
pub const fn check_uinput_create(
    policy: &ContainerInputPolicy,
    creds: &InputCallerCreds,
    name_raw: &[u8],
    ev_bits: u32,
) -> Result<(), InputPolicyError> {
    if !policy.allow_uinput {
        return Err(InputPolicyError::DisabledByPolicy);
    }
    if policy.require_owner_or_input_group
        && creds.uid != creds.owner_uid
        && !creds.in_input_group
        && !creds.cap_sys_admin
    {
        return Err(InputPolicyError::PermissionDenied);
    }
    if name_raw.is_empty() || name_raw.len() > UINPUT_MAX_NAME_SIZE {
        return Err(InputPolicyError::InvalidDeviceName);
    }
    let mut i = 0usize;
    while i < name_raw.len() {
        let b = name_raw[i];
        if b < 0x20 || b == 0x7F {
            return Err(InputPolicyError::InvalidDeviceName);
        }
        i += 1;
    }
    if creds.sandboxed_container
        && !creds.cap_sys_admin
        && (ev_bits & !UINPUT_SANDBOX_ALLOWED_EV_MASK) != 0
    {
        return Err(InputPolicyError::DisallowedEvBits);
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn default_creds(sandboxed: bool) -> InputCallerCreds {
        InputCallerCreds {
            uid: 1000,
            owner_uid: 0,
            in_input_group: true,
            cap_sys_admin: false,
            sandboxed_container: sandboxed,
        }
    }

    #[test]
    fn hidraw_policy_allows_steam_controller_and_denies_unsafe_requests() {
        let policy = ContainerInputPolicy::steam_runtime_default();
        let dev = HidrawDeviceInfo {
            bustype: 3, // BUS_USB
            vendor: 0x28DE,
            product: 0x1205,
            report_desc_len: 128,
        };
        let creds = default_creds(true);

        assert!(
            check_hidraw_access(&policy, &creds, &dev, HidrawAccessKind::ReadInputReport).is_ok()
        );
        assert!(
            check_hidraw_access(&policy, &creds, &dev, HidrawAccessKind::WriteOutputReport).is_ok()
        );
        assert_eq!(
            check_hidraw_access(&policy, &creds, &dev, HidrawAccessKind::WriteFeatureReport),
            Err(InputPolicyError::FeatureWriteDenied)
        );
        assert_eq!(
            check_hidraw_access(
                &ContainerInputPolicy::deny_all(),
                &creds,
                &dev,
                HidrawAccessKind::ReadMetadata
            ),
            Err(InputPolicyError::DisabledByPolicy)
        );

        let mut bad_bus = dev;
        bad_bus.bustype = 1; // BUS_PCI
        assert_eq!(
            check_hidraw_access(&policy, &creds, &bad_bus, HidrawAccessKind::ReadMetadata),
            Err(InputPolicyError::DisallowedBusType)
        );

        let mut huge_desc = dev;
        huge_desc.report_desc_len = HID_MAX_DESCRIPTOR_SIZE + 1;
        assert_eq!(
            check_hidraw_access(&policy, &creds, &huge_desc, HidrawAccessKind::ReadMetadata),
            Err(InputPolicyError::InvalidDescriptorSize)
        );
    }

    #[test]
    fn uinput_policy_validates_name_creds_and_sandbox_ev_bits() {
        let policy = ContainerInputPolicy::steam_runtime_default();
        let creds = default_creds(true);
        let pad_ev = (1 << 0) | (1 << 1) | (1 << 3); // EV_SYN | EV_KEY | EV_ABS
        assert!(check_uinput_create(&policy, &creds, b"Steam Virtual Gamepad", pad_ev).is_ok());

        // EV_PWR (bit 22) denied in sandbox without CAP_SYS_ADMIN.
        assert_eq!(
            check_uinput_create(&policy, &creds, b"Evil Pad", pad_ev | (1 << 22)),
            Err(InputPolicyError::DisallowedEvBits)
        );
        assert_eq!(
            check_uinput_create(&policy, &creds, b"", pad_ev),
            Err(InputPolicyError::InvalidDeviceName)
        );
        assert_eq!(
            check_uinput_create(&policy, &creds, b"bad\x00name", pad_ev),
            Err(InputPolicyError::InvalidDeviceName)
        );
        let no_group = InputCallerCreds {
            in_input_group: false,
            ..creds
        };
        assert_eq!(
            check_uinput_create(&policy, &no_group, b"Pad", pad_ev),
            Err(InputPolicyError::PermissionDenied)
        );
    }
}

#[cfg(kani)]
mod pressure_vessel_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_hidraw_access_fails_closed() {
        let policy = ContainerInputPolicy::steam_runtime_default();
        let dev = HidrawDeviceInfo {
            bustype: kani::any(),
            vendor: 0x28DE,
            product: 0x1205,
            report_desc_len: kani::any(),
        };
        let creds = InputCallerCreds {
            uid: kani::any(),
            owner_uid: 0,
            in_input_group: kani::any(),
            cap_sys_admin: kani::any(),
            sandboxed_container: kani::any(),
        };
        let access = match kani::any::<u8>() % 4 {
            0 => HidrawAccessKind::ReadMetadata,
            1 => HidrawAccessKind::ReadInputReport,
            2 => HidrawAccessKind::WriteOutputReport,
            _ => HidrawAccessKind::WriteFeatureReport,
        };
        let res = check_hidraw_access(&policy, &creds, &dev, access);
        if dev.report_desc_len > HID_MAX_DESCRIPTOR_SIZE
            || dev.bustype >= 32
            || (policy.allowed_bus_mask & (1u32 << dev.bustype)) == 0
        {
            assert!(res.is_err());
        } else if matches!(access, HidrawAccessKind::WriteFeatureReport)
            && creds.sandboxed_container
            && !creds.cap_sys_admin
        {
            assert!(res.is_err());
        }
    }

    #[kani::proof]
    fn kani_uinput_rejects_disallowed_ev_bits_in_sandbox() {
        let policy = ContainerInputPolicy::steam_runtime_default();
        let creds = InputCallerCreds {
            uid: 1000,
            owner_uid: 1000,
            in_input_group: true,
            cap_sys_admin: false,
            sandboxed_container: true,
        };
        let ev_bits: u32 = kani::any();
        let res = check_uinput_create(&policy, &creds, b"Pad", ev_bits);
        assert_eq!(
            res.is_ok(),
            (ev_bits & !UINPUT_SANDBOX_ALLOWED_EV_MASK) == 0
        );
    }
}
