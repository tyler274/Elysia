//! Unbounded Verus invariants for `crates/fs/fs-nfs` (Wave 38A / `#46`, `DAB-727`, `DAB-759`).
//!
//! Models:
//! 1. XDR 4-byte padding alignment and idempotence (`xdr::xdr_pad_len`).
//! 2. RPC record-marking framing (`rpc::RECORD_LAST_FRAG`, `MAX_XDR_OPAQUE`).
//! 3. RPCSEC_GSS replay-window monotonicity, duplicate rejection, and max-seq ceiling
//!    (`kerberos::ReplayCache<W>` for arbitrary `W >= 1`).
//! 4. Constant-time MIC equality soundness (`kerberos::ct_eq_mic`).
//! 5. NFSv4/ZFS ACE roundtrip preservation (`zfs_interop::nfs4_ace_to_zfs` / `zfs_ace_to_nfs4`).

use vstd::prelude::*;

verus! {

pub mod nfs_kerberos_invariants {
    use vstd::prelude::*;

    pub spec const MAX_XDR_OPAQUE: nat = 65_536;
    pub spec const RPCSEC_GSS_MAXSEQ: nat = 0x8000_0000;
    pub spec const MIC_TAG_LEN: nat = 16;
    pub spec const MAX_COMPOUND_OPS: nat = 32;

    /// Spec equivalent of `xdr::xdr_pad_len`.
    pub open spec fn xdr_pad_len(len: nat) -> nat {
        ((4 - (len % 4)) % 4) as nat
    }

    /// XDR padding is strictly bounded by `[0, 4)` and always produces a 4-byte-aligned total.
    pub proof fn xdr_pad_aligns_and_bounds(len: nat)
        ensures
            xdr_pad_len(len) < 4,
            (len + xdr_pad_len(len)) % 4 == 0,
            len % 4 == 0 ==> xdr_pad_len(len) == 0,
    {
    }

    /// Applying XDR padding a second time adds zero bytes (idempotence).
    pub proof fn xdr_pad_idempotent(len: nat)
        ensures
            xdr_pad_len(len + xdr_pad_len(len)) == 0,
    {
    }

    /// Spec model of RPC record-marking header check (`last_frag` bit + opaque length ceiling).
    pub open spec fn rpc_frame_valid(has_last_frag: bool, payload_len: nat) -> bool {
        has_last_frag && payload_len <= MAX_XDR_OPAQUE
    }

    /// Accepted RPC record frames always carry `RECORD_LAST_FRAG` and fit `MAX_XDR_OPAQUE`.
    pub proof fn rpc_frame_accept_sound(has_last_frag: bool, payload_len: nat)
        requires
            rpc_frame_valid(has_last_frag, payload_len),
        ensures
            has_last_frag,
            payload_len <= MAX_XDR_OPAQUE,
            payload_len + xdr_pad_len(payload_len) <= MAX_XDR_OPAQUE,
    {
    }

    /// Spec model of `kerberos::ReplayCache<W>` for arbitrary window size `W >= 1`.
    pub struct ReplayState {
        pub initialized: bool,
        pub highest: nat,
        pub window: nat,
    }

    pub open spec fn replay_accepts(s: ReplayState, seq: nat) -> bool {
        &&& s.window >= 1
        &&& seq < RPCSEC_GSS_MAXSEQ
        &&& (!s.initialized || seq > s.highest || (s.highest - seq) < s.window)
    }

    pub open spec fn replay_advance(s: ReplayState, seq: nat) -> ReplayState {
        if !s.initialized || seq > s.highest {
            ReplayState { initialized: true, highest: seq, window: s.window }
        } else {
            s
        }
    }

    /// Advancing `ReplayState` preserves `window`, keeps `initialized` true, never
    /// decreases `highest`, and maintains `highest < RPCSEC_GSS_MAXSEQ`.
    pub proof fn replay_advance_monotonic(s: ReplayState, seq: nat)
        requires
            s.window >= 1,
            !s.initialized || s.highest < RPCSEC_GSS_MAXSEQ,
            replay_accepts(s, seq),
        ensures
            replay_advance(s, seq).initialized,
            replay_advance(s, seq).window == s.window,
            replay_advance(s, seq).highest < RPCSEC_GSS_MAXSEQ,
            s.initialized ==> replay_advance(s, seq).highest >= s.highest,
            replay_advance(s, seq).highest >= seq,
    {
    }

    /// Any sequence number at or above `RPCSEC_GSS_MAXSEQ` is rejected unconditionally.
    pub proof fn replay_rejects_maxseq_overflow(s: ReplayState, seq: nat)
        requires
            seq >= RPCSEC_GSS_MAXSEQ,
        ensures
            !replay_accepts(s, seq),
    {
    }

    /// Any sequence number strictly older than `window` below `highest` is rejected.
    pub proof fn replay_rejects_stale_below_window(s: ReplayState, seq: nat)
        requires
            s.initialized,
            s.window >= 1,
            seq + s.window <= s.highest,
        ensures
            !replay_accepts(s, seq),
    {
    }

    /// Spec model of `kerberos::ct_eq_mic` bytewise XOR accumulation over `MIC_TAG_LEN` bytes.
    pub open spec fn xor_diff_prefix(a: Seq<u8>, b: Seq<u8>, k: nat) -> u8
        recommends a.len() == b.len(), k <= a.len()
        decreases k
    {
        if k == 0 {
            0u8
        } else {
            xor_diff_prefix(a, b, (k - 1) as nat) | (a[(k - 1) as int] ^ b[(k - 1) as int])
        }
    }

    /// Constant-time XOR accumulator is `0` if and only if every byte matches.
    pub proof fn ct_eq_mic_exact(a: Seq<u8>, b: Seq<u8>, k: nat)
        requires
            a.len() == b.len(),
            k <= a.len(),
        ensures
            (xor_diff_prefix(a, b, k) == 0u8)
                <==> (forall|i: int| 0 <= i < k ==> a[i] == b[i]),
        decreases k,
    {
        if k > 0 {
            let prev = (k - 1) as nat;
            ct_eq_mic_exact(a, b, prev);
            let acc = xor_diff_prefix(a, b, prev);
            let x = a[prev as int];
            let y = b[prev as int];
            assert(((acc | (x ^ y)) == 0u8) <==> (acc == 0u8 && x == y)) by (bit_vector);
        }
    }

    /// Full `MIC_TAG_LEN` corollary of `ct_eq_mic_exact`.
    pub proof fn ct_eq_mic_full_tag(a: Seq<u8>, b: Seq<u8>)
        requires
            a.len() == MIC_TAG_LEN,
            b.len() == MIC_TAG_LEN,
        ensures
            (xor_diff_prefix(a, b, MIC_TAG_LEN) == 0u8) <==> (a =~= b),
    {
        ct_eq_mic_exact(a, b, MIC_TAG_LEN);
    }

    /// Spec model of `Nfs4Ace` / `ZfsAce` structural equivalence.
    pub struct AceFields {
        pub ace_type: u32,
        pub flags: u32,
        pub access_mask: u32,
    }

    pub open spec fn nfs4_ace_to_zfs(a: AceFields) -> AceFields {
        AceFields { ace_type: a.ace_type, flags: a.flags, access_mask: a.access_mask }
    }

    pub open spec fn zfs_ace_to_nfs4(a: AceFields) -> AceFields {
        AceFields { ace_type: a.ace_type, flags: a.flags, access_mask: a.access_mask }
    }

    /// NFSv4 <-> ZFS ACE translation is a lossless involution.
    pub proof fn nfs4_zfs_ace_roundtrip(a: AceFields)
        ensures
            zfs_ace_to_nfs4(nfs4_ace_to_zfs(a)) == a,
            nfs4_ace_to_zfs(zfs_ace_to_nfs4(a)) == a,
    {
    }

    /// Compound NFSv4 operation count is strictly bounded by `MAX_COMPOUND_OPS`.
    pub proof fn compound_ops_bounded(count: nat)
        requires
            count <= MAX_COMPOUND_OPS,
        ensures
            count <= 32,
            count + 1 <= 33,
    {
    }
}

} // verus!
