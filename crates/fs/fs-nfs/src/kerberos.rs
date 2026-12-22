//! RFC 4120 Kerberos 5 principal/authenticator checks and RFC 2203 `RPCSEC_GSS`
//! credentials, sliding-window replay cache, and integrity/privacy tag framing.
//!
//! Note: [`compute_mic`] provides a deterministic pure-safe protocol MAC model
//! (zero external dependencies) suitable for unit testing and formal proofs;
//! production deployments should bind a hardware-accelerated Kerberos AEAD
//! provider (e.g., AES256-CTS-HMAC-SHA384-192).

use alloc::string::String;
use alloc::vec::Vec;

use crate::NfsError;
use crate::rpc::{OpaqueAuth, RPCSEC_GSS};
use crate::xdr::{XdrDecoder, XdrEncoder};

/// RFC 2203 `RPCSEC_GSS` protocol version (`1`).
pub const RPCSEC_GSS_VERSION: u32 = 1;
/// RFC 2203 `RPCSEC_GSS_DATA` procedure.
pub const RPCSEC_GSS_DATA: u32 = 0;
/// RFC 2203 `RPCSEC_GSS_INIT` procedure.
pub const RPCSEC_GSS_INIT: u32 = 1;
/// RFC 2203 `RPCSEC_GSS_CONTINUE_INIT` procedure.
pub const RPCSEC_GSS_CONTINUE_INIT: u32 = 2;
/// RFC 2203 `RPCSEC_GSS_DESTROY` procedure.
pub const RPCSEC_GSS_DESTROY: u32 = 3;

/// Maximum Kerberos clock skew permitted by default (RFC 4120: 5 minutes = 300 s).
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 300;
/// Maximum permitted `RPCSEC_GSS` sequence number (`MAXSEQ`, RFC 2203 section 5.2).
pub const RPCSEC_GSS_MAXSEQ: u32 = 0x8000_0000;
/// Length of the deterministic protocol MIC tag (bytes).
pub const MIC_TAG_LEN: usize = 16;

/// RFC 2203 `rpc_gss_svc_t` security service level (`krb5` / `krb5i` / `krb5p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum GssService {
    /// Authentication only (`krb5` / `rpc_gss_svc_none`).
    None = 1,
    /// Per-message integrity MIC (`krb5i` / `rpc_gss_svc_integrity`).
    Integrity = 2,
    /// Per-message confidentiality + integrity wrap (`krb5p` / `rpc_gss_svc_privacy`).
    Privacy = 3,
}

impl GssService {
    /// Decodes a raw RFC 2203 service discriminant.
    pub const fn from_u32(value: u32) -> Result<Self, NfsError> {
        match value {
            1 => Ok(Self::None),
            2 => Ok(Self::Integrity),
            3 => Ok(Self::Privacy),
            _ => Err(NfsError::InvalidGssCred),
        }
    }

    /// Returns `true` when this level meets or exceeds `required`.
    #[inline]
    pub const fn satisfies(self, required: Self) -> bool {
        (self as u32) >= (required as u32)
    }
}

/// Parsed and validated Kerberos 5 principal (`name[/instance]@REALM`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Krb5Principal {
    /// Primary component (e.g., `alice` or `nfs`).
    pub primary: String,
    /// Optional instance component (e.g., `fileserver.example.org`).
    pub instance: Option<String>,
    /// Uppercase Kerberos realm (e.g., `EXAMPLE.ORG`).
    pub realm: String,
}

impl Krb5Principal {
    /// Parses and validates `raw` as `primary[/instance]@REALM`.
    pub fn parse(raw: &str) -> Result<Self, NfsError> {
        if raw.is_empty() || raw.len() > 256 || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(NfsError::InvalidPrincipal);
        }
        let (lhs, realm) = raw.split_once('@').ok_or(NfsError::InvalidPrincipal)?;
        if lhs.is_empty() || realm.is_empty() || realm.contains('@') || realm.contains('/') {
            return Err(NfsError::InvalidPrincipal);
        }
        if !realm.bytes().all(|b| {
            b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        }) {
            return Err(NfsError::InvalidPrincipal);
        }
        let (primary, instance) = match lhs.split_once('/') {
            Some((p, inst)) => {
                if p.is_empty() || inst.is_empty() || inst.contains('/') {
                    return Err(NfsError::InvalidPrincipal);
                }
                (p, Some(String::from(inst)))
            }
            None => (lhs, None),
        };
        Ok(Self {
            primary: String::from(primary),
            instance,
            realm: String::from(realm),
        })
    }
}

/// Validated RFC 4120 Kerberos authenticator metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Krb5Authenticator {
    /// Authenticated client principal.
    pub client: Krb5Principal,
    /// Target service principal (e.g., `nfs/host.example.org@EXAMPLE.ORG`).
    pub service: Krb5Principal,
    /// Unix epoch timestamp (seconds) claimed by the client.
    pub ctime_secs: u64,
    /// Sub-second microseconds (`0..1_000_000`).
    pub cusec: u32,
    /// Negotiated `RPCSEC_GSS` security level.
    pub service_level: GssService,
}

impl Krb5Authenticator {
    /// Validates realm match, microsecond bounds, and clock skew against `now_secs`.
    pub fn validate(
        &self,
        expected_realm: &str,
        now_secs: u64,
        max_skew_secs: u64,
    ) -> Result<(), NfsError> {
        if self.cusec >= 1_000_000 {
            return Err(NfsError::InvalidGssCred);
        }
        if self.client.realm != expected_realm || self.service.realm != expected_realm {
            return Err(NfsError::RealmMismatch);
        }
        if self.service.primary != "nfs" {
            return Err(NfsError::InvalidPrincipal);
        }
        let delta = now_secs.abs_diff(self.ctime_secs);
        if delta > max_skew_secs {
            return Err(NfsError::ClockSkew);
        }
        Ok(())
    }
}

/// RFC 2203 `rpc_gss_cred_vers_1_t` credential header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcGssCred {
    /// `RPCSEC_GSS` procedure (`DATA`, `INIT`, `CONTINUE_INIT`, `DESTROY`).
    pub gss_proc: u32,
    /// Strictly increasing per-message sequence number (`1..=MAXSEQ`).
    pub seq_num: u32,
    /// Requested security service (`krb5`, `krb5i`, `krb5p`).
    pub service: GssService,
    /// Opaque established security context handle.
    pub handle: Vec<u8>,
}

impl RpcGssCred {
    /// Encodes this credential into an [`OpaqueAuth`] pair with flavor `RPCSEC_GSS`.
    pub fn to_opaque_auth(&self) -> Result<OpaqueAuth, NfsError> {
        if self.seq_num == 0 || self.seq_num > RPCSEC_GSS_MAXSEQ {
            return Err(NfsError::InvalidSequence);
        }
        let mut enc = XdrEncoder::new();
        enc.write_u32(RPCSEC_GSS_VERSION);
        enc.write_u32(self.gss_proc);
        enc.write_u32(self.seq_num);
        enc.write_u32(self.service as u32);
        enc.write_opaque(&self.handle)?;
        Ok(OpaqueAuth {
            flavor: RPCSEC_GSS,
            body: enc.into_bytes(),
        })
    }

    /// Decodes an `RPCSEC_GSS` credential from an [`OpaqueAuth`] pair.
    pub fn decode(auth: &OpaqueAuth) -> Result<Self, NfsError> {
        if auth.flavor != RPCSEC_GSS {
            return Err(NfsError::InvalidGssCred);
        }
        let mut dec = XdrDecoder::new(&auth.body);
        if dec.read_u32()? != RPCSEC_GSS_VERSION {
            return Err(NfsError::UnsupportedVersion);
        }
        let gss_proc = dec.read_u32()?;
        let seq_num = dec.read_u32()?;
        if seq_num == 0 || seq_num > RPCSEC_GSS_MAXSEQ {
            return Err(NfsError::InvalidSequence);
        }
        let service = GssService::from_u32(dec.read_u32()?)?;
        let handle = dec.read_opaque()?.to_vec();
        dec.expect_finished()?;
        Ok(Self {
            gss_proc,
            seq_num,
            service,
            handle,
        })
    }
}

/// Fixed-capacity zero-alloc sliding-window replay cache (RFC 2203 section 5.3.3.1).
///
/// Tracks the highest accepted sequence number and a boolean bitmap for the
/// trailing `W` slots (`seq_num` in `highest - W + 1 ..= highest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayCache<const W: usize = 64> {
    highest: u32,
    seen: [bool; W],
    initialized: bool,
}

impl<const W: usize> Default for ReplayCache<W> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const W: usize> ReplayCache<W> {
    /// Creates an empty replay cache with window size `W`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            highest: 0,
            seen: [false; W],
            initialized: false,
        }
    }

    /// Returns the highest sequence number accepted so far (`0` when empty).
    #[inline]
    pub const fn highest(&self) -> u32 {
        self.highest
    }

    /// Checks and records `seq_num`, rejecting `0`, `> MAXSEQ`, duplicates, and
    /// values strictly older than the trailing window `W`.
    pub fn check_and_record(&mut self, seq_num: u32) -> Result<(), NfsError> {
        if W == 0 || seq_num == 0 || seq_num > RPCSEC_GSS_MAXSEQ {
            return Err(NfsError::InvalidSequence);
        }
        if !self.initialized {
            self.highest = seq_num;
            self.seen[0] = true;
            self.initialized = true;
            return Ok(());
        }
        if seq_num > self.highest {
            let diff = (seq_num - self.highest) as usize;
            if diff >= W {
                self.seen = [false; W];
            } else {
                // Shift bitmap right by `diff` so slot 0 represents the new `highest`.
                let mut i = W;
                while i > diff {
                    i -= 1;
                    self.seen[i] = self.seen[i - diff];
                }
                let mut j = 0;
                while j < diff {
                    self.seen[j] = false;
                    j += 1;
                }
            }
            self.highest = seq_num;
            self.seen[0] = true;
            return Ok(());
        }
        let age = (self.highest - seq_num) as usize;
        if age >= W {
            return Err(NfsError::ReplayDetected);
        }
        if self.seen[age] {
            return Err(NfsError::ReplayDetected);
        }
        self.seen[age] = true;
        Ok(())
    }
}

/// Pure-safe deterministic keyed 128-bit protocol MAC model for `RPCSEC_GSS`
/// verifiers and `krb5i`/`krb5p` frame tags.
pub fn compute_mic(session_key: &[u8; 32], seq_num: u32, payload: &[u8]) -> [u8; MIC_TAG_LEN] {
    let mut s0: u64 = 0x736f_6d65_7073_6575;
    let mut s1: u64 = 0x646f_7261_6e64_6f6d;
    let mut s2: u64 = 0x6c79_6765_6e65_7261;
    let mut s3: u64 = 0x7465_6462_7974_6573;

    let mut k = [0u64; 4];
    let mut idx = 0;
    while idx < 4 {
        let base = idx * 8;
        k[idx] = u64::from_le_bytes([
            session_key[base],
            session_key[base + 1],
            session_key[base + 2],
            session_key[base + 3],
            session_key[base + 4],
            session_key[base + 5],
            session_key[base + 6],
            session_key[base + 7],
        ]);
        idx += 1;
    }
    s0 ^= k[0];
    s1 ^= k[1];
    s2 ^= k[2] ^ u64::from(seq_num);
    s3 ^= k[3] ^ (payload.len() as u64);

    for chunk in payload.chunks(8) {
        let mut word_bytes = [0u8; 8];
        word_bytes[..chunk.len()].copy_from_slice(chunk);
        let w = u64::from_le_bytes(word_bytes);
        s3 ^= w;
        s0 = s0.wrapping_add(s1);
        s1 = s1.rotate_left(13) ^ s0;
        s0 = s0.rotate_left(32);
        s2 = s2.wrapping_add(s3);
        s3 = s3.rotate_left(16) ^ s2;
        s0 ^= w;
    }

    // Finalization mix.
    s2 ^= 0xff;
    let mut r = 0;
    while r < 4 {
        s0 = s0.wrapping_add(s1);
        s1 = s1.rotate_left(13) ^ s0;
        s0 = s0.rotate_left(32);
        s2 = s2.wrapping_add(s3);
        s3 = s3.rotate_left(16) ^ s2;
        s0 = s0.wrapping_add(s3);
        s3 = s3.rotate_left(21) ^ s0;
        s2 = s2.wrapping_add(s1);
        s1 = s1.rotate_left(17) ^ s2;
        s2 = s2.rotate_left(32);
        r += 1;
    }

    let mut out = [0u8; MIC_TAG_LEN];
    out[0..8].copy_from_slice(&(s0 ^ s2).to_le_bytes());
    out[8..16].copy_from_slice(&(s1 ^ s3).to_le_bytes());
    out
}

/// Constant-time 16-byte tag comparison.
#[inline]
pub fn ct_eq_mic(a: &[u8], b: &[u8; MIC_TAG_LEN]) -> bool {
    if a.len() != MIC_TAG_LEN {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < MIC_TAG_LEN {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Verifies an `RPCSEC_GSS` verifier MIC over `header_bytes`.
pub fn verify_mic(
    session_key: &[u8; 32],
    seq_num: u32,
    header_bytes: &[u8],
    verf: &OpaqueAuth,
) -> Result<(), NfsError> {
    if verf.flavor != RPCSEC_GSS {
        return Err(NfsError::InvalidGssCred);
    }
    let expected = compute_mic(session_key, seq_num, header_bytes);
    if ct_eq_mic(&verf.body, &expected) {
        Ok(())
    } else {
        Err(NfsError::BadIntegrityTag)
    }
}

/// Deterministic keystream mask for the pure-safe `krb5p` privacy framing model.
pub fn xor_privacy_stream(session_key: &[u8; 32], seq_num: u32, data: &mut [u8]) {
    for (block_idx, chunk) in (0_u64..).zip(data.chunks_mut(MIC_TAG_LEN)) {
        let block = compute_mic(session_key, seq_num, &block_idx.to_le_bytes());
        for (dst, &mask) in chunk.iter_mut().zip(block.iter()) {
            *dst ^= mask;
        }
    }
}
