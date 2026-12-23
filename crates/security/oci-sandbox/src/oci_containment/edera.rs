//! Permissive Rust crate adoption manifest for container isolation tooling.

use super::ContainmentError;

/// SPDX license classification for dependency gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseClass {
    /// `MIT`.
    Mit,
    /// `Apache-2.0`.
    Apache2,
    /// `MIT OR Apache-2.0`.
    MitOrApache2,
    /// `BSD-2-Clause`.
    Bsd2,
    /// `BSD-3-Clause`.
    Bsd3,
    /// `ISC`.
    Isc,
    /// Copyleft (excluded from core isolation crate graph).
    CopyleftGpl,
    /// Proprietary (excluded).
    Proprietary,
    /// Unclassified license (fails closed).
    Unknown,
}

impl LicenseClass {
    /// Returns `true` iff this license is on the permissive allowlist.
    #[must_use]
    pub const fn is_permissive_allowlisted(self) -> bool {
        matches!(
            self,
            Self::Mit | Self::Apache2 | Self::MitOrApache2 | Self::Bsd2 | Self::Bsd3 | Self::Isc
        )
    }
}

/// Single entry in the Edera permissive Rust adoption manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdoptedCrate {
    /// Crate name.
    pub name: &'static str,
    /// Pinned crate family version string.
    pub version: &'static str,
    /// Verified SPDX license class.
    pub license: LicenseClass,
    /// Intended containment role.
    pub role: &'static str,
}

/// Curated baseline manifest of permissive isolation crates tracked by `DAB-599`.
pub const DEFAULT_EDERA_MANIFEST: &[AdoptedCrate] = &[
    AdoptedCrate {
        name: "oci-spec",
        version: "0.7",
        license: LicenseClass::Apache2,
        role: "OCI runtime/image specification types",
    },
    AdoptedCrate {
        name: "landlock",
        version: "0.4",
        license: LicenseClass::MitOrApache2,
        role: "Tier 2 filesystem confinement rulesets",
    },
    AdoptedCrate {
        name: "seccompiler",
        version: "0.5",
        license: LicenseClass::Apache2,
        role: "Tier 2 BPF syscall filter compiler",
    },
    AdoptedCrate {
        name: "capsicum",
        version: "0.3",
        license: LicenseClass::Bsd2,
        role: "Capability-mode sandboxing adapter",
    },
    AdoptedCrate {
        name: "krata-oci",
        version: "0.1",
        license: LicenseClass::Apache2,
        role: "Tier 3 microVM OCI image/zone helper",
    },
];

/// Validate that every entry has a non-empty name/version/role, carries an
/// allowlisted permissive license, and contains no duplicate crate names.
pub fn validate_manifest(entries: &[AdoptedCrate]) -> Result<(), ContainmentError> {
    if entries.is_empty() {
        return Err(ContainmentError::InvalidManifest("empty manifest"));
    }
    let mut i = 0;
    while i < entries.len() {
        let e = entries[i];
        if e.name.is_empty() || e.version.is_empty() || e.role.is_empty() {
            return Err(ContainmentError::InvalidManifest("empty manifest field"));
        }
        if !e.license.is_permissive_allowlisted() {
            return Err(ContainmentError::InvalidManifest(
                "non-permissive or unknown license rejected",
            ));
        }
        let mut j = i + 1;
        while j < entries.len() {
            if entries[j].name == e.name {
                return Err(ContainmentError::InvalidManifest("duplicate crate name"));
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}
