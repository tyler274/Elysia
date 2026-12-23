//! Unified Assurance Gate ratchet evaluator and zero-alloc MCP JSON-RPC 2.0
//! schema validator (`DAB-537`, `DAB-409`).

/// Maximum accepted MCP JSON-RPC 2.0 frame size in bytes (`64 KiB`).
pub const MAX_MCP_FRAME_BYTES: usize = 65_536;

/// Maximum accepted MCP method name length in bytes.
pub const MAX_MCP_METHOD_LEN: usize = 128;

/// Snapshot of formal verification and TCB coverage metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssuranceMetrics {
    /// Count of verified Verus `proof fn` items.
    pub verus_proof_fns: u32,
    /// Count of Verus proof escapes (must never increase).
    pub verus_escapes: u32,
    /// Count of Kani `#[kani::proof]` harnesses.
    pub kani_harnesses: u32,
    /// Count of `kani::assume` calls (must never increase).
    pub kani_assumes: u32,
    /// Count of Loom DPOR `loom::model` tests.
    pub loom_tests: u32,
    /// Count of Miri-verified tests.
    pub miri_tests: u32,
    /// Count of Lean 4 checked theorems.
    pub lean_theorems: u32,
    /// `#![forbid(unsafe_code)]` LOC share in permille (`0..=1000`).
    pub forbid_loc_permille: u16,
}

/// Specific regression reported by [`evaluate_assurance_ratchet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RatchetViolation {
    /// Verus proof function count decreased.
    VerusDropped,
    /// Verus escape count increased.
    VerusEscapeAdded,
    /// Kani harness count decreased.
    KaniDropped,
    /// `kani::assume` count increased.
    KaniAssumeAdded,
    /// Loom DPOR test count decreased.
    LoomDropped,
    /// Miri test count decreased.
    MiriDropped,
    /// Lean 4 theorem count decreased.
    LeanDropped,
    /// `#![forbid(unsafe_code)]` LOC share decreased.
    ForbidShareDropped,
}

/// Fail-closed monotonic check across all assurance dimensions.
pub const fn evaluate_assurance_ratchet(
    baseline: &AssuranceMetrics,
    current: &AssuranceMetrics,
) -> Result<(), RatchetViolation> {
    if current.verus_proof_fns < baseline.verus_proof_fns {
        return Err(RatchetViolation::VerusDropped);
    }
    if current.verus_escapes > baseline.verus_escapes {
        return Err(RatchetViolation::VerusEscapeAdded);
    }
    if current.kani_harnesses < baseline.kani_harnesses {
        return Err(RatchetViolation::KaniDropped);
    }
    if current.kani_assumes > baseline.kani_assumes {
        return Err(RatchetViolation::KaniAssumeAdded);
    }
    if current.loom_tests < baseline.loom_tests {
        return Err(RatchetViolation::LoomDropped);
    }
    if current.miri_tests < baseline.miri_tests {
        return Err(RatchetViolation::MiriDropped);
    }
    if current.lean_theorems < baseline.lean_theorems {
        return Err(RatchetViolation::LeanDropped);
    }
    if current.forbid_loc_permille < baseline.forbid_loc_permille {
        return Err(RatchetViolation::ForbidShareDropped);
    }
    Ok(())
}

/// Errors returned by [`validate_mcp_jsonrpc_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum McpError {
    /// Frame is empty or exceeds [`MAX_MCP_FRAME_BYTES`].
    BadSize,
    /// Frame is not enclosed in a JSON object `{ ... }`.
    NotObject,
    /// Frame contains raw ASCII control bytes outside whitespace.
    ForbiddenControlChar,
    /// Frame lacks `"jsonrpc":"2.0"`.
    MissingJsonRpc2,
    /// Frame lacks a valid non-empty `"method"` string.
    BadMethod,
    /// `"method"` exceeds [`MAX_MCP_METHOD_LEN`].
    MethodTooLong,
}

const fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

const fn is_safe_method_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-')
}

/// Searches for `needle` starting at each index in `haystack`, returning the
/// index immediately after `needle` when found.
const fn find_after(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let limit = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= limit {
        let mut j = 0usize;
        let mut matched = true;
        while j < needle.len() {
            if haystack[i + j] != needle[j] {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return Some(i + needle.len());
        }
        i += 1;
    }
    None
}

/// Validates a bounded MCP JSON-RPC 2.0 request frame without allocation.
pub const fn validate_mcp_jsonrpc_frame(bytes: &[u8]) -> Result<(), McpError> {
    if bytes.is_empty() || bytes.len() > MAX_MCP_FRAME_BYTES {
        return Err(McpError::BadSize);
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 && !is_ws(b) {
            return Err(McpError::ForbiddenControlChar);
        }
        i += 1;
    }

    let mut start = 0usize;
    while start < bytes.len() && is_ws(bytes[start]) {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start && is_ws(bytes[end - 1]) {
        end -= 1;
    }
    if end - start < 2 || bytes[start] != b'{' || bytes[end - 1] != b'}' {
        return Err(McpError::NotObject);
    }

    let inner = bytes;
    let Some(mut p) = find_after(inner, b"\"jsonrpc\"") else {
        return Err(McpError::MissingJsonRpc2);
    };
    while p < inner.len() && is_ws(inner[p]) {
        p += 1;
    }
    if p >= inner.len() || inner[p] != b':' {
        return Err(McpError::MissingJsonRpc2);
    }
    p += 1;
    while p < inner.len() && is_ws(inner[p]) {
        p += 1;
    }
    if p + 5 > inner.len()
        || inner[p] != b'"'
        || inner[p + 1] != b'2'
        || inner[p + 2] != b'.'
        || inner[p + 3] != b'0'
        || inner[p + 4] != b'"'
    {
        return Err(McpError::MissingJsonRpc2);
    }

    let Some(mut m) = find_after(inner, b"\"method\"") else {
        return Err(McpError::BadMethod);
    };
    while m < inner.len() && is_ws(inner[m]) {
        m += 1;
    }
    if m >= inner.len() || inner[m] != b':' {
        return Err(McpError::BadMethod);
    }
    m += 1;
    while m < inner.len() && is_ws(inner[m]) {
        m += 1;
    }
    if m >= inner.len() || inner[m] != b'"' {
        return Err(McpError::BadMethod);
    }
    m += 1;
    let mut mlen = 0usize;
    while m < inner.len() && inner[m] != b'"' {
        if !is_safe_method_byte(inner[m]) {
            return Err(McpError::BadMethod);
        }
        mlen += 1;
        if mlen > MAX_MCP_METHOD_LEN {
            return Err(McpError::MethodTooLong);
        }
        m += 1;
    }
    if m >= inner.len() || mlen == 0 {
        return Err(McpError::BadMethod);
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn ratchet_and_mcp_validation() {
        let base = AssuranceMetrics {
            verus_proof_fns: 400,
            verus_escapes: 0,
            kani_harnesses: 700,
            kani_assumes: 0,
            loom_tests: 50,
            miri_tests: 1500,
            lean_theorems: 60,
            forbid_loc_permille: 720,
        };
        let better = AssuranceMetrics {
            verus_proof_fns: 420,
            kani_harnesses: 750,
            loom_tests: 60,
            miri_tests: 1550,
            lean_theorems: 62,
            forbid_loc_permille: 730,
            ..base
        };
        assert_eq!(evaluate_assurance_ratchet(&base, &better), Ok(()));
        assert_eq!(
            evaluate_assurance_ratchet(
                &base,
                &AssuranceMetrics {
                    verus_escapes: 1,
                    ..base
                }
            ),
            Err(RatchetViolation::VerusEscapeAdded)
        );
        assert_eq!(
            evaluate_assurance_ratchet(
                &base,
                &AssuranceMetrics {
                    kani_assumes: 1,
                    ..base
                }
            ),
            Err(RatchetViolation::KaniAssumeAdded)
        );

        let ok = br#"{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}}"#;
        assert_eq!(validate_mcp_jsonrpc_frame(ok), Ok(()));
        assert_eq!(
            validate_mcp_jsonrpc_frame(br#"{"jsonrpc":"1.0","method":"ping"}"#),
            Err(McpError::MissingJsonRpc2)
        );
        assert_eq!(
            validate_mcp_jsonrpc_frame(b"{\"jsonrpc\":\"2.0\",\"method\":\"a\x00b\"}"),
            Err(McpError::ForbiddenControlChar)
        );
        assert_eq!(
            validate_mcp_jsonrpc_frame(br#"{"jsonrpc":"2.0","method":"bad method"}"#),
            Err(McpError::BadMethod)
        );
    }
}
