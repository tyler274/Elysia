//! Signed BPF bytecode (`PhiLia093` / `VTL1` PKI + FIPS 204 ML-DSA envelope),
//! `BPF_TOKEN` mount delegation, and Capsicum capability-scoped BPF rights
//! authorization gate (`DAB-467`).

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, Ordering};

use crate::ebpf74::mldsa::{
    MlDsaLevel, PQ_BPF_HEADER_LEN, PqBpfEnvelopeHeader, validate_pq_envelope,
};
use crate::pcc::sha256_bytes;
use crate::uapi::{BpfCmd, BpfError};

/// Domain-separation prefix bound into every ML-DSA-65 eBPF signing digest.
pub const PQ_BPF_SIG_DOMAIN: &[u8] = b"EBPF74PQ-SIG-V1\0";

/// Total length of the canonical ML-DSA signing message buffer
/// (`domain[16] + level[1] + reserved[3] + epoch[4] + prog_len[8] + digest[32]`).
pub const PQ_BPF_SIG_MSG_LEN: usize = 64;

/// Capability bit: load a verified BPF program (`BPF_PROG_LOAD`).
pub const BPF_CAP_LOAD: u64 = 1 << 0;
/// Capability bit: create a BPF map (`BPF_MAP_CREATE`).
pub const BPF_CAP_MAP_CREATE: u64 = 1 << 1;
/// Capability bit: read from a BPF map.
pub const BPF_CAP_MAP_READ: u64 = 1 << 2;
/// Capability bit: write/update/delete a BPF map.
pub const BPF_CAP_MAP_WRITE: u64 = 1 << 3;
/// Capability bit: attach a tracing/kprobe/fentry BPF program.
pub const BPF_CAP_ATTACH_TRACE: u64 = 1 << 4;
/// Capability bit: attach a networking/XDP/TC BPF program.
pub const BPF_CAP_ATTACH_NET: u64 = 1 << 5;
/// Capability bit: attach a `sched_ext` BPF scheduler program.
pub const BPF_CAP_ATTACH_SCHED: u64 = 1 << 6;
/// Capability bit: derive a restricted child `BPF_TOKEN`.
pub const BPF_CAP_TOKEN_DELEGATE: u64 = 1 << 7;
/// Mask of all defined BPF Capsicum capability bits.
pub const BPF_CAP_ALL_MASK: u64 = (1 << 8) - 1;

/// Trust-anchor bit: `PhiLia093` `/var/lib/sbctl` PKI keyring anchor.
pub const BPF_TRUST_PHILIA093_SBCTL: u32 = 1 << 0;
/// Trust-anchor bit: `VTL1` isolated attestation keyring anchor.
pub const BPF_TRUST_VTL1_ATTESTED: u32 = 1 << 1;
/// Combined mask of recognized trusted PKI anchors.
pub const BPF_TRUST_KNOWN_MASK: u32 = BPF_TRUST_PHILIA093_SBCTL | BPF_TRUST_VTL1_ATTESTED;

/// Atomic token lifecycle: uninitialized / free slot.
pub const TOKEN_EMPTY: u8 = 0;
/// Atomic token lifecycle: active and eligible for authorization.
pub const TOKEN_ACTIVE: u8 = 1;
/// Atomic token lifecycle: permanently revoked (absorbing terminal state).
pub const TOKEN_REVOKED: u8 = 2;

/// Delegated `BPF_TOKEN` capability scope supporting strict monotonic narrowing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfTokenCapScope {
    /// Allowed `sys_bpf(2)` command bitmask (bit index = `BpfCmd as u32`).
    pub allowed_cmds: u64,
    /// Allowed BPF program type bitmask.
    pub allowed_progs: u64,
    /// Allowed BPF map type bitmask.
    pub allowed_maps: u64,
    /// Allowed Capsicum-style BPF rights bitmask (`BPF_CAP_*`).
    pub cap_rights: u64,
}

impl BpfTokenCapScope {
    /// Empty (deny-all) token scope.
    pub const NONE: Self = Self {
        allowed_cmds: 0,
        allowed_progs: 0,
        allowed_maps: 0,
        cap_rights: 0,
    };

    /// Derive a child scope strictly narrowed via bitwise intersection.
    #[must_use]
    pub const fn delegate_child(&self, requested: Self) -> Self {
        Self {
            allowed_cmds: self.allowed_cmds & requested.allowed_cmds,
            allowed_progs: self.allowed_progs & requested.allowed_progs,
            allowed_maps: self.allowed_maps & requested.allowed_maps,
            cap_rights: (self.cap_rights & requested.cap_rights) & BPF_CAP_ALL_MASK,
        }
    }

    /// Returns `true` iff every bit enabled in `self` is also enabled in `parent`.
    #[must_use]
    pub const fn is_subset_of(&self, parent: Self) -> bool {
        (self.allowed_cmds & !parent.allowed_cmds) == 0
            && (self.allowed_progs & !parent.allowed_progs) == 0
            && (self.allowed_maps & !parent.allowed_maps) == 0
            && (self.cap_rights & !parent.cap_rights) == 0
    }

    /// Returns `true` iff `cmd` is permitted by this token.
    #[must_use]
    pub const fn permits_cmd(&self, cmd: BpfCmd) -> bool {
        let bit = cmd as u32;
        bit < 64 && ((self.allowed_cmds >> bit) & 1) != 0
    }

    /// Returns `true` iff `prog_type` is permitted by this token.
    #[must_use]
    pub const fn permits_prog_type(&self, prog_type: u32) -> bool {
        prog_type < 64 && ((self.allowed_progs >> prog_type) & 1) != 0
    }
}

/// Lock-free `BPF_TOKEN` slot table with absorbing permanent revocation.
pub struct BpfAuthTokenGate<const N: usize> {
    slots: [AtomicU8; N],
}

impl<const N: usize> Default for BpfAuthTokenGate<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> BpfAuthTokenGate<N> {
    /// Construct a new gate with all slots initialized to [`TOKEN_EMPTY`].
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { AtomicU8::new(TOKEN_EMPTY) }; N],
        }
    }

    /// Construct a new gate under Loom model checking.
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| AtomicU8::new(TOKEN_EMPTY)),
        }
    }

    /// Read the raw lifecycle state of token slot `idx`.
    #[must_use]
    pub fn state(&self, idx: usize) -> Option<u8> {
        self.slots.get(idx).map(|s| s.load(Ordering::Acquire))
    }

    /// Activate an empty token slot (`TOKEN_EMPTY -> TOKEN_ACTIVE`).
    #[must_use]
    pub fn activate(&self, idx: usize) -> bool {
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        slot.compare_exchange(
            TOKEN_EMPTY,
            TOKEN_ACTIVE,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    }

    /// Permanently revoke a token slot (`TOKEN_ACTIVE -> TOKEN_REVOKED`).
    #[must_use]
    pub fn revoke(&self, idx: usize) -> bool {
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        slot.compare_exchange(
            TOKEN_ACTIVE,
            TOKEN_REVOKED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    }

    /// Returns `true` iff slot `idx` is currently `TOKEN_ACTIVE`.
    #[must_use]
    pub fn is_active(&self, idx: usize) -> bool {
        self.state(idx) == Some(TOKEN_ACTIVE)
    }
}

/// Complete authorization request for loading a signed BPF program under
/// `BPF_TOKEN` delegation and Capsicum capability mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedBpfLoadReq {
    /// Post-quantum ML-DSA signed program envelope header.
    pub envelope: PqBpfEnvelopeHeader,
    /// Observed total envelope byte size.
    pub total_envelope_bytes: usize,
    /// Minimum acceptable anti-rollback security epoch.
    pub min_security_epoch: u32,
    /// Bitmask of verified PKI trust anchors (`BPF_TRUST_*`).
    pub verified_trust_anchors: u32,
    /// Require `BPF_TRUST_VTL1_ATTESTED` in addition to `PhiLia093` PKI.
    pub require_vtl1: bool,
    /// Requested BPF program type discriminant.
    pub prog_type: u32,
    /// Token slot index in [`BpfAuthTokenGate`].
    pub token_slot: usize,
    /// Delegated token scope.
    pub token_scope: BpfTokenCapScope,
    /// True iff caller is inside Capsicum capability mode.
    pub cap_mode: bool,
    /// Descriptor capability rights attached to the caller's token/prog FD.
    pub fd_rights: u64,
    /// True iff program will attach to `sched_ext`.
    pub attach_sched: bool,
}

/// Compute effective Capsicum BPF rights as the monotone intersection of
/// descriptor rights and token scope rights.
#[must_use]
pub const fn effective_bpf_rights(fd_rights: u64, token_rights: u64) -> u64 {
    fd_rights & token_rights & BPF_CAP_ALL_MASK
}

/// Fail-closed authorization gate unifying ML-DSA envelope validation,
/// `PhiLia093`/`VTL1` PKI trust-anchor checks, active `BPF_TOKEN` delegation,
/// and Capsicum capability-scoped rights.
pub fn authorize_signed_bpf_load<const N: usize>(
    gate: &BpfAuthTokenGate<N>,
    req: &SignedBpfLoadReq,
) -> Result<u64, BpfError> {
    // 1. Verify ML-DSA PQ envelope structure, non-zero digest, and anti-rollback epoch.
    let _ = validate_pq_envelope(
        req.envelope,
        req.total_envelope_bytes,
        req.min_security_epoch,
    )
    .map_err(|_| BpfError::Perm)?;

    // 2. Verify trust anchor origin (PhiLia093 sbctl PKI and/or VTL1 attestation).
    if (req.verified_trust_anchors & !BPF_TRUST_KNOWN_MASK) != 0 {
        return Err(BpfError::InvalidArg);
    }
    if (req.verified_trust_anchors & BPF_TRUST_KNOWN_MASK) == 0 {
        return Err(BpfError::Perm);
    }
    if req.require_vtl1 && (req.verified_trust_anchors & BPF_TRUST_VTL1_ATTESTED) == 0 {
        return Err(BpfError::Perm);
    }

    // 3. Token must be active (not empty or revoked) and permit ProgLoad + prog_type.
    if !gate.is_active(req.token_slot) {
        return Err(BpfError::Perm);
    }
    if !req.token_scope.permits_cmd(BpfCmd::ProgLoad)
        || !req.token_scope.permits_prog_type(req.prog_type)
    {
        return Err(BpfError::Perm);
    }

    // 4. Capsicum capability mode requires explicit effective rights.
    let eff = effective_bpf_rights(req.fd_rights, req.token_scope.cap_rights);
    if req.cap_mode && (eff & BPF_CAP_LOAD) == 0 {
        return Err(BpfError::Perm);
    }
    if req.attach_sched && (eff & BPF_CAP_ATTACH_SCHED) == 0 {
        return Err(BpfError::Perm);
    }
    Ok(eff)
}

/// Constant-time 32-byte digest comparison (avoids early-exit timing leaks).
#[must_use]
pub const fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Pluggable cryptographic FIPS 204 ML-DSA signature verifier backend.
///
/// The zero-dependency `bpf` crate delegates lattice signature verification
/// to a host/kernel cryptographic provider implementing this trait.
pub trait MlDsaVerifier {
    /// Verify `signature` over `message` under `pubkey` for parameter set `level`.
    fn verify(&self, level: MlDsaLevel, pubkey: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

/// Fail-closed default [`MlDsaVerifier`] used when no cryptographic backend is enrolled.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllMlDsaVerifier;

impl MlDsaVerifier for DenyAllMlDsaVerifier {
    #[inline]
    fn verify(
        &self,
        _level: MlDsaLevel,
        _pubkey: &[u8],
        _message: &[u8],
        _signature: &[u8],
    ) -> bool {
        false
    }
}

/// Zero-copy parsed view of a signed `EBPF74PQ` loader envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqBpfEnvelope<'a> {
    /// Validated fixed-size envelope header.
    pub header: PqBpfEnvelopeHeader,
    /// Raw RFC 9669 eBPF bytecode payload.
    pub prog_bytes: &'a [u8],
    /// Raw FIPS 204 ML-DSA public key bytes.
    pub pubkey: &'a [u8],
    /// Raw detached FIPS 204 ML-DSA signature bytes.
    pub signature: &'a [u8],
}

/// Encode `MlDsaLevel` into its canonical wire discriminant.
#[must_use]
pub const fn mldsa_level_code(level: MlDsaLevel) -> u8 {
    match level {
        MlDsaLevel::MlDsa44 => 1,
        MlDsaLevel::MlDsa65 => 2,
        MlDsaLevel::MlDsa87 => 3,
    }
}

/// Decode canonical wire bytes (`header[52] || prog || pubkey || sig`) into a
/// zero-copy [`PqBpfEnvelope`], rejecting truncation, trailing bytes, unknown
/// ML-DSA parameter sets, non-zero reserved bytes, zero digests, or misaligned programs.
pub fn decode_pq_envelope(bytes: &[u8]) -> Result<PqBpfEnvelope<'_>, BpfError> {
    if bytes.len() < PQ_BPF_HEADER_LEN {
        return Err(BpfError::InvalidArg);
    }
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&bytes[0..8]);
    let level = match bytes[8] {
        1 => MlDsaLevel::MlDsa44,
        2 => MlDsaLevel::MlDsa65,
        3 => MlDsaLevel::MlDsa87,
        _ => return Err(BpfError::InvalidArg),
    };
    if bytes[9] != 0 || bytes[10] != 0 || bytes[11] != 0 {
        return Err(BpfError::InvalidArg);
    }
    let security_epoch = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let prog_len = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    let mut prog_sha256 = [0u8; 32];
    prog_sha256.copy_from_slice(&bytes[20..52]);

    let header = PqBpfEnvelopeHeader {
        magic,
        level,
        security_epoch,
        prog_len,
        prog_sha256,
    };
    let _ = validate_pq_envelope(header, bytes.len(), 0).map_err(|_| BpfError::InvalidArg)?;

    let prog_end = PQ_BPF_HEADER_LEN + prog_len;
    let pk_end = prog_end + level.pubkey_len();
    let sig_end = pk_end + level.sig_len();
    Ok(PqBpfEnvelope {
        header,
        prog_bytes: &bytes[PQ_BPF_HEADER_LEN..prog_end],
        pubkey: &bytes[prog_end..pk_end],
        signature: &bytes[pk_end..sig_end],
    })
}

/// Build the domain-separated SHA-256 signing digest verified by ML-DSA.
#[must_use]
pub fn build_pq_signing_digest(header: &PqBpfEnvelopeHeader) -> [u8; 32] {
    let mut msg = [0u8; PQ_BPF_SIG_MSG_LEN];
    msg[0..16].copy_from_slice(PQ_BPF_SIG_DOMAIN);
    msg[16] = mldsa_level_code(header.level);
    msg[20..24].copy_from_slice(&header.security_epoch.to_le_bytes());
    msg[24..32].copy_from_slice(&(header.prog_len as u64).to_le_bytes());
    msg[32..64].copy_from_slice(&header.prog_sha256);
    sha256_bytes(&msg)
}

/// Parse, validate, SHA-256 check `prog_bytes`, and cryptographically verify the
/// detached ML-DSA signature of `envelope_bytes` using `verifier`.
pub fn verify_pq_envelope_signature<'a, V: MlDsaVerifier>(
    envelope_bytes: &'a [u8],
    min_security_epoch: u32,
    verifier: &V,
) -> Result<PqBpfEnvelope<'a>, BpfError> {
    let env = decode_pq_envelope(envelope_bytes)?;
    let _ = validate_pq_envelope(env.header, envelope_bytes.len(), min_security_epoch)
        .map_err(|_| BpfError::Perm)?;
    let actual_digest = sha256_bytes(env.prog_bytes);
    if !ct_eq_32(&actual_digest, &env.header.prog_sha256) {
        return Err(BpfError::Perm);
    }
    let signing_digest = build_pq_signing_digest(&env.header);
    if !verifier.verify(env.header.level, env.pubkey, &signing_digest, env.signature) {
        return Err(BpfError::Perm);
    }
    Ok(env)
}

/// Full fail-closed authorization gate binding raw ML-DSA-65 envelope bytes,
/// real SHA-256 payload verification, pluggable cryptographic signature check,
/// `PhiLia093`/`VTL1` trust anchors, active `BpfAuthTokenGate`, and Capsicum rights.
pub fn authorize_signed_bpf_load_verified<const N: usize, V: MlDsaVerifier>(
    gate: &BpfAuthTokenGate<N>,
    req: &SignedBpfLoadReq,
    envelope_bytes: &[u8],
    verifier: &V,
) -> Result<u64, BpfError> {
    let env = verify_pq_envelope_signature(envelope_bytes, req.min_security_epoch, verifier)?;
    if envelope_bytes.len() != req.total_envelope_bytes || env.header != req.envelope {
        return Err(BpfError::InvalidArg);
    }
    authorize_signed_bpf_load(gate, req)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::ebpf74::mldsa::{
        MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MlDsaLevel, PQ_BPF_HEADER_LEN, PQ_BPF_MAGIC,
    };

    fn sample_req() -> SignedBpfLoadReq {
        let mut digest = [0u8; 32];
        digest[0] = 0x5a;
        let prog_len = 64;
        SignedBpfLoadReq {
            envelope: PqBpfEnvelopeHeader {
                magic: PQ_BPF_MAGIC,
                level: MlDsaLevel::MlDsa65,
                security_epoch: 7,
                prog_len,
                prog_sha256: digest,
            },
            total_envelope_bytes: PQ_BPF_HEADER_LEN + prog_len + MLDSA65_PK_LEN + MLDSA65_SIG_LEN,
            min_security_epoch: 7,
            verified_trust_anchors: BPF_TRUST_PHILIA093_SBCTL | BPF_TRUST_VTL1_ATTESTED,
            require_vtl1: true,
            prog_type: 2,
            token_slot: 0,
            token_scope: BpfTokenCapScope {
                allowed_cmds: 1 << (BpfCmd::ProgLoad as u32),
                allowed_progs: 1 << 2,
                allowed_maps: 0,
                cap_rights: BPF_CAP_LOAD | BPF_CAP_ATTACH_SCHED,
            },
            cap_mode: true,
            fd_rights: BPF_CAP_LOAD | BPF_CAP_ATTACH_SCHED | BPF_CAP_MAP_READ,
            attach_sched: true,
        }
    }

    #[test]
    fn authorize_signed_load_happy_and_fail_closed_paths() {
        let gate: BpfAuthTokenGate<2> = BpfAuthTokenGate::new();
        let req = sample_req();
        // Inactive token fails closed.
        assert_eq!(authorize_signed_bpf_load(&gate, &req), Err(BpfError::Perm));

        assert!(gate.activate(0));
        assert_eq!(
            authorize_signed_bpf_load(&gate, &req),
            Ok(BPF_CAP_LOAD | BPF_CAP_ATTACH_SCHED)
        );

        // Missing VTL1 fails when required.
        let mut no_vtl1 = req;
        no_vtl1.verified_trust_anchors = BPF_TRUST_PHILIA093_SBCTL;
        assert_eq!(
            authorize_signed_bpf_load(&gate, &no_vtl1),
            Err(BpfError::Perm)
        );

        // Epoch rollback fails.
        let mut old_epoch = req;
        old_epoch.min_security_epoch = 8;
        assert_eq!(
            authorize_signed_bpf_load(&gate, &old_epoch),
            Err(BpfError::Perm)
        );

        // Child delegation strictly narrows rights.
        let child = req.token_scope.delegate_child(BpfTokenCapScope {
            allowed_cmds: u64::MAX,
            allowed_progs: u64::MAX,
            allowed_maps: u64::MAX,
            cap_rights: BPF_CAP_LOAD,
        });
        assert!(child.is_subset_of(req.token_scope));
        let mut child_req = req;
        child_req.token_scope = child;
        assert_eq!(
            authorize_signed_bpf_load(&gate, &child_req),
            Err(BpfError::Perm)
        );

        // Revoked token stays permanently denied.
        assert!(gate.revoke(0));
        assert!(!gate.activate(0));
        assert_eq!(authorize_signed_bpf_load(&gate, &req), Err(BpfError::Perm));
    }

    struct MockPrefixVerifier {
        expected_sig_first: u8,
    }

    impl MlDsaVerifier for MockPrefixVerifier {
        fn verify(
            &self,
            level: MlDsaLevel,
            pubkey: &[u8],
            message: &[u8],
            signature: &[u8],
        ) -> bool {
            level == MlDsaLevel::MlDsa65
                && pubkey.len() == MLDSA65_PK_LEN
                && message.len() == 32
                && signature.len() == MLDSA65_SIG_LEN
                && signature[0] == self.expected_sig_first
        }
    }

    fn build_mldsa65_envelope(prog: &[u8], epoch: u32, sig_first: u8) -> alloc::vec::Vec<u8> {
        let digest = sha256_bytes(prog);
        let mut out = alloc::vec::Vec::with_capacity(
            PQ_BPF_HEADER_LEN + prog.len() + MLDSA65_PK_LEN + MLDSA65_SIG_LEN,
        );
        out.extend_from_slice(&PQ_BPF_MAGIC);
        out.push(mldsa_level_code(MlDsaLevel::MlDsa65));
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&epoch.to_le_bytes());
        out.extend_from_slice(&(prog.len() as u32).to_le_bytes());
        out.extend_from_slice(&digest);
        out.extend_from_slice(prog);
        out.resize(out.len() + MLDSA65_PK_LEN, 0x33);
        let sig_start = out.len();
        out.resize(sig_start + MLDSA65_SIG_LEN, 0x44);
        out[sig_start] = sig_first;
        out
    }

    #[test]
    fn mldsa65_envelope_verification_and_fail_closed_defaults() {
        let prog = [0x95u8; 8];
        let env_bytes = build_mldsa65_envelope(&prog, 7, 0x7E);
        let env = decode_pq_envelope(&env_bytes).unwrap();
        assert_eq!(env.prog_bytes, &prog);
        assert_eq!(env.pubkey.len(), MLDSA65_PK_LEN);
        assert_eq!(env.signature.len(), MLDSA65_SIG_LEN);

        // Fail-closed default verifier rejects even a structurally valid envelope.
        assert_eq!(
            verify_pq_envelope_signature(&env_bytes, 7, &DenyAllMlDsaVerifier),
            Err(BpfError::Perm)
        );

        let gate: BpfAuthTokenGate<2> = BpfAuthTokenGate::new();
        assert!(gate.activate(0));
        let mut req = sample_req();
        req.envelope = env.header;
        req.total_envelope_bytes = env_bytes.len();
        req.min_security_epoch = 7;

        let ok_verifier = MockPrefixVerifier {
            expected_sig_first: 0x7E,
        };
        assert!(authorize_signed_bpf_load_verified(&gate, &req, &env_bytes, &ok_verifier).is_ok());

        // Bad signature rejected.
        let bad_verifier = MockPrefixVerifier {
            expected_sig_first: 0x99,
        };
        assert_eq!(
            authorize_signed_bpf_load_verified(&gate, &req, &env_bytes, &bad_verifier),
            Err(BpfError::Perm)
        );

        // Tampered bytecode byte fails real SHA-256 check even with accepting verifier.
        let mut tampered = env_bytes.clone();
        tampered[PQ_BPF_HEADER_LEN] ^= 0x01;
        assert_eq!(
            authorize_signed_bpf_load_verified(&gate, &req, &tampered, &ok_verifier),
            Err(BpfError::Perm)
        );

        // Trailing byte rejected by decode_pq_envelope.
        let mut trailing = env_bytes.clone();
        trailing.push(0);
        assert_eq!(decode_pq_envelope(&trailing), Err(BpfError::InvalidArg));

        // Non-zero reserved byte rejected.
        let mut bad_res = env_bytes;
        bad_res[9] = 1;
        assert_eq!(decode_pq_envelope(&bad_res), Err(BpfError::InvalidArg));
    }
}

#[cfg(all(test, loom))]
mod token_cap_loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::*;

    #[test]
    fn loom_token_revoke_is_absorbing_and_blocks_reactivation() {
        loom::model(|| {
            let gate = Arc::new(BpfAuthTokenGate::<1>::new());
            assert!(gate.activate(0));
            let g1 = Arc::clone(&gate);
            let g2 = Arc::clone(&gate);

            let t_rev = thread::spawn(move || g1.revoke(0));
            let t_chk = thread::spawn(move || g2.is_active(0));

            let revoked = t_rev.join().unwrap();
            let _seen = t_chk.join().unwrap();
            assert!(revoked);
            assert!(!gate.is_active(0));
            assert!(!gate.activate(0));
            assert!(!gate.revoke(0));
            assert_eq!(gate.state(0), Some(TOKEN_REVOKED));
        });
    }
}

#[cfg(kani)]
mod token_cap_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_token_delegate_child_strictly_subset() {
        let parent = BpfTokenCapScope {
            allowed_cmds: kani::any(),
            allowed_progs: kani::any(),
            allowed_maps: kani::any(),
            cap_rights: kani::any(),
        };
        let requested = BpfTokenCapScope {
            allowed_cmds: kani::any(),
            allowed_progs: kani::any(),
            allowed_maps: kani::any(),
            cap_rights: kani::any(),
        };
        let child = parent.delegate_child(requested);
        assert!(child.is_subset_of(parent));
        assert_eq!(child.cap_rights & !BPF_CAP_ALL_MASK, 0);
    }

    #[kani::proof]
    fn kani_effective_bpf_rights_monotone() {
        let fd_r: u64 = kani::any();
        let tok_r: u64 = kani::any();
        let eff = effective_bpf_rights(fd_r, tok_r);
        assert_eq!(eff & !fd_r, 0);
        assert_eq!(eff & !tok_r, 0);
        assert_eq!(eff & !BPF_CAP_ALL_MASK, 0);
    }

    #[kani::proof]
    fn kani_ct_eq_32_exact_match() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let idx: usize = kani::any::<usize>() % 32;
        let va: u8 = kani::any();
        let vb: u8 = kani::any();
        a[idx] = va;
        b[idx] = vb;
        assert_eq!(ct_eq_32(&a, &b), va == vb);
    }
}
