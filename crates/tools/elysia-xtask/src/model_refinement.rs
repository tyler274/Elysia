//! Pure-Rust replacement for `scripts/check-model-refinement.py`.
//!
//! Verifies cross-file integer constant parity between Verus specification
//! files and production Rust constants or enum discriminants (`DAB-216`).

use std::fs;
use std::path::{Path, PathBuf};

use crate::lexer::{is_ident_byte, parse_int_literal, strip_rust_comments};

/// Single Verus-to-Rust constant parity binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParityBinding {
    /// Repository-relative path to the Verus specification file.
    pub verus_file: &'static str,
    /// Constant name inside the Verus specification file.
    pub verus_const: &'static str,
    /// Repository-relative path to the production Rust source file.
    pub rust_file: &'static str,
    /// Constant or enum variant name inside the production Rust file.
    pub rust_const: &'static str,
}

/// Default parity bindings matching `scripts/check-model-refinement.py`.
pub const PARITY_BINDINGS: &[ParityBinding] = &[
    // zswap
    ParityBinding {
        verus_file: "crates/core/zswap/proofs/verus/zswap_mglru_invariants.rs",
        verus_const: "PAGE_SIZE_BYTES",
        rust_file: "crates/core/zswap/src/lib.rs",
        rust_const: "PAGE_SIZE",
    },
    // bpf
    ParityBinding {
        verus_file: "crates/security/bpf/proofs/verus/bpf_verifier_invariants.rs",
        verus_const: "DEFAULT_MAX_PRIVATE_STACK_SIZE",
        rust_file: "crates/security/bpf/src/verifier.rs",
        rust_const: "DEFAULT_MAX_STACK_SIZE",
    },
    ParityBinding {
        verus_file: "crates/security/bpf/proofs/verus/bpf_verifier_invariants.rs",
        verus_const: "DEFAULT_ARENA_SIZE",
        rust_file: "crates/security/bpf/src/verifier.rs",
        rust_const: "DEFAULT_ARENA_SIZE",
    },
    // vbs
    ParityBinding {
        verus_file: "crates/virt/vbs/proofs/verus/vbs_compat_profile_invariants.rs",
        verus_const: "PAGE_SIZE",
        rust_file: "crates/virt/vbs/src/npt.rs",
        rust_const: "PAGE_SIZE",
    },
    // rdma
    ParityBinding {
        verus_file: "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        verus_const: "PINNED",
        rust_file: "crates/net/rdma/src/pin.rs",
        rust_const: "Pinned",
    },
    ParityBinding {
        verus_file: "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        verus_const: "MAPPED",
        rust_file: "crates/net/rdma/src/pin.rs",
        rust_const: "Mapped",
    },
    ParityBinding {
        verus_file: "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        verus_const: "REVOKING",
        rust_file: "crates/net/rdma/src/pin.rs",
        rust_const: "Revoking",
    },
    ParityBinding {
        verus_file: "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        verus_const: "UNMAPPED",
        rust_file: "crates/net/rdma/src/pin.rs",
        rust_const: "Unmapped",
    },
    ParityBinding {
        verus_file: "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        verus_const: "QUIESCED",
        rust_file: "crates/net/rdma/src/pin.rs",
        rust_const: "Quiesced",
    },
    ParityBinding {
        verus_file: "crates/net/rdma/proofs/verus/rdma_dma_pin_invariants.rs",
        verus_const: "RELEASED",
        rust_file: "crates/net/rdma/src/pin.rs",
        rust_const: "Released",
    },
    // model-refinement framework
    ParityBinding {
        verus_file: "crates/verification/model-refinement/proofs/verus/model_refinement_invariants.rs",
        verus_const: "MAX_TRACE_STEPS",
        rust_file: "crates/verification/model-refinement/src/lib.rs",
        rust_const: "MAX_TRACE_STEPS",
    },
    // elysia-zfs
    ParityBinding {
        verus_file: "crates/zfs/elysia-zfs/proofs/verus/zfs_raidz_invariants.rs",
        verus_const: "MAX_RAIDZ_DATA_COLS",
        rust_file: "crates/zfs/elysia-zfs/src/raidz.rs",
        rust_const: "MAX_RAIDZ_DATA_COLS",
    },
];

#[derive(Clone, Debug)]
enum Tok {
    Num(i128),
    Op(u8),
    Shl,
    Shr,
    LParen,
    RParen,
}

fn strip_verus_suffix(raw: &str) -> &str {
    for suf in ["nat", "int"] {
        if let Some(stem) = raw.strip_suffix(suf)
            && !stem.is_empty()
            && stem
                .bytes()
                .next_back()
                .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return stem.trim_end_matches('_');
        }
    }
    raw
}

fn tokenize_expr(expr: &str) -> Option<Vec<Tok>> {
    let bytes = expr.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let b = bytes[i];
        match b {
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'+' | b'-' | b'*' | b'|' | b'&' => {
                out.push(Tok::Op(b));
                i += 1;
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                out.push(Tok::Shl);
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                out.push(Tok::Shr);
                i += 2;
            }
            b if b.is_ascii_digit() => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let cleaned = strip_verus_suffix(&expr[start..i]);
                let num = parse_int_literal(cleaned)?;
                out.push(Tok::Num(num));
            }
            _ => return None,
        }
    }
    Some(out)
}

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse_bitor(&mut self) -> Option<i128> {
        let mut lhs = self.parse_bitand()?;
        while let Some(Tok::Op(b'|')) = self.toks.get(self.pos) {
            self.pos += 1;
            lhs |= self.parse_bitand()?;
        }
        Some(lhs)
    }

    fn parse_bitand(&mut self) -> Option<i128> {
        let mut lhs = self.parse_shift()?;
        while let Some(Tok::Op(b'&')) = self.toks.get(self.pos) {
            self.pos += 1;
            lhs &= self.parse_shift()?;
        }
        Some(lhs)
    }

    fn parse_shift(&mut self) -> Option<i128> {
        let mut lhs = self.parse_add()?;
        loop {
            match self.toks.get(self.pos) {
                Some(Tok::Shl) => {
                    self.pos += 1;
                    let rhs = self.parse_add()?;
                    if !(0..=127).contains(&rhs) {
                        return None;
                    }
                    lhs = lhs.checked_shl(rhs as u32)?;
                }
                Some(Tok::Shr) => {
                    self.pos += 1;
                    let rhs = self.parse_add()?;
                    if !(0..=127).contains(&rhs) {
                        return None;
                    }
                    lhs = lhs.checked_shr(rhs as u32)?;
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_add(&mut self) -> Option<i128> {
        let mut lhs = self.parse_mul()?;
        loop {
            match self.toks.get(self.pos) {
                Some(Tok::Op(b'+')) => {
                    self.pos += 1;
                    lhs = lhs.checked_add(self.parse_mul()?)?;
                }
                Some(Tok::Op(b'-')) => {
                    self.pos += 1;
                    lhs = lhs.checked_sub(self.parse_mul()?)?;
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_mul(&mut self) -> Option<i128> {
        let mut lhs = self.parse_atom()?;
        while let Some(Tok::Op(b'*')) = self.toks.get(self.pos) {
            self.pos += 1;
            lhs = lhs.checked_mul(self.parse_atom()?)?;
        }
        Some(lhs)
    }

    fn parse_atom(&mut self) -> Option<i128> {
        match self.toks.get(self.pos)? {
            Tok::Num(n) => {
                self.pos += 1;
                Some(*n)
            }
            Tok::Op(b'+') => {
                self.pos += 1;
                self.parse_atom()
            }
            Tok::Op(b'-') => {
                self.pos += 1;
                self.parse_atom()?.checked_neg()
            }
            Tok::LParen => {
                self.pos += 1;
                let v = self.parse_bitor()?;
                match self.toks.get(self.pos)? {
                    Tok::RParen => {
                        self.pos += 1;
                        Some(v)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// Evaluates a pure integer constant expression supporting Rust and Verus suffixes.
pub fn eval_refinement_int(expr: &str) -> Option<i128> {
    let trimmed = expr.trim();
    let trimmed = trimmed.split(" as ").next().unwrap_or(trimmed).trim();
    let toks = tokenize_expr(trimmed)?;
    if toks.is_empty() {
        return None;
    }
    let mut p = Parser {
        toks: &toks,
        pos: 0,
    };
    let v = p.parse_bitor()?;
    if p.pos == toks.len() { Some(v) } else { None }
}

fn is_valid_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_') && bytes.all(is_ident_byte)
}

/// Extracts a `const` declaration or enum discriminant named `symbol` from Rust/Verus source.
pub fn extract_symbol_value_from_text(text: &str, symbol: &str) -> Option<i128> {
    let cleaned = strip_rust_comments(text);
    for stmt in cleaned.split(';') {
        let mut cursor = stmt;
        while let Some(pos) = cursor.find("const ") {
            let left_ok = pos == 0 || !is_ident_byte(cursor.as_bytes()[pos - 1]);
            let rest = &cursor[pos + 6..];
            cursor = rest;
            if !left_ok {
                continue;
            }
            let Some((name_ty, rhs)) = rest.split_once('=') else {
                continue;
            };
            let Some((name_raw, ty_raw)) = name_ty.split_once(':') else {
                continue;
            };
            if name_raw.trim() != symbol || !is_valid_ident(ty_raw.trim()) {
                continue;
            }
            if let Some(val) = eval_refinement_int(rhs) {
                return Some(val);
            }
        }
    }
    // Fall back to explicit enum discriminants (`Variant = 5,`).
    for part in cleaned.split(',') {
        let trimmed = part.trim();
        let Some((lhs, rhs)) = trimmed.rsplit_once('=') else {
            continue;
        };
        if rhs.trim().is_empty() || rhs.contains('=') {
            continue;
        }
        let name = lhs
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .rfind(|tok| !tok.is_empty())
            .unwrap_or("");
        if name == symbol
            && name.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
            && rhs.trim().bytes().all(|b| b.is_ascii_digit() || b == b'_')
            && let Some(val) = eval_refinement_int(rhs)
        {
            return Some(val);
        }
    }
    None
}

/// Extracts a `const` declaration or enum discriminant value from `path`.
pub fn extract_symbol_value(path: &Path, symbol: &str) -> Option<i128> {
    let text = fs::read_to_string(path).ok()?;
    extract_symbol_value_from_text(&text, symbol)
}

/// Checks every binding in `bindings` against `repo_root`.
///
/// Returns `(errors, checked_count)`.
pub fn check_parity(repo_root: &Path, bindings: &[ParityBinding]) -> (Vec<String>, usize) {
    let mut errors = Vec::new();
    let mut checked = 0usize;
    for b in bindings {
        let v_val = extract_symbol_value(&repo_root.join(b.verus_file), b.verus_const);
        let r_val = extract_symbol_value(&repo_root.join(b.rust_file), b.rust_const);
        let Some(vv) = v_val else {
            errors.push(format!(
                "missing or non-integer Verus constant {} in {}",
                b.verus_const, b.verus_file
            ));
            continue;
        };
        let Some(rv) = r_val else {
            errors.push(format!(
                "missing or non-integer Rust constant {} in {}",
                b.rust_const, b.rust_file
            ));
            continue;
        };
        checked += 1;
        if vv != rv {
            errors.push(format!(
                "drift detected: {}::{}={} != {}::{}={}",
                b.verus_file, b.verus_const, vv, b.rust_file, b.rust_const, rv
            ));
        }
    }
    (errors, checked)
}

fn run_self_test() -> Result<(), String> {
    let tmp = std::env::temp_dir().join(format!("elysia_xtask_mr_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;

    let verus_ok = "pub spec const PAGE_BYTES: nat = 4096;\n\
                    pub spec const PHASE_DONE: nat = 5;\n\
                    pub spec const LIMIT: nat = 4 * 1024;\n";
    let rust_ok = "pub const PAGE_SIZE: usize = 4_096;\n\
                   pub const LIMIT: usize = 1 << 12;\n\
                   pub enum Phase { Done = 5, }\n";
    fs::write(tmp.join("v.rs"), verus_ok).map_err(|e| e.to_string())?;
    fs::write(tmp.join("r.rs"), rust_ok).map_err(|e| e.to_string())?;
    let ok_bindings = [
        ParityBinding {
            verus_file: "v.rs",
            verus_const: "PAGE_BYTES",
            rust_file: "r.rs",
            rust_const: "PAGE_SIZE",
        },
        ParityBinding {
            verus_file: "v.rs",
            verus_const: "PHASE_DONE",
            rust_file: "r.rs",
            rust_const: "Done",
        },
        ParityBinding {
            verus_file: "v.rs",
            verus_const: "LIMIT",
            rust_file: "r.rs",
            rust_const: "LIMIT",
        },
    ];
    let (errs, checked) = check_parity(&tmp, &ok_bindings);
    if !errs.is_empty() || checked != 3 {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!(
            "self-test FAIL (matching): checked={checked} errs={errs:?}"
        ));
    }

    fs::write(tmp.join("v.rs"), "pub spec const X: nat = 64;\n").map_err(|e| e.to_string())?;
    fs::write(tmp.join("r.rs"), "pub const X: usize = 128;\n").map_err(|e| e.to_string())?;
    let drift_bindings = [ParityBinding {
        verus_file: "v.rs",
        verus_const: "X",
        rust_file: "r.rs",
        rust_const: "X",
    }];
    let (errs, checked) = check_parity(&tmp, &drift_bindings);
    if checked != 1 || errs.len() != 1 || !errs[0].contains("drift detected") {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!(
            "self-test FAIL (drift): checked={checked} errs={errs:?}"
        ));
    }

    let miss_bindings = [ParityBinding {
        verus_file: "v.rs",
        verus_const: "X",
        rust_file: "r.rs",
        rust_const: "MISSING",
    }];
    let (errs, checked) = check_parity(&tmp, &miss_bindings);
    let _ = fs::remove_dir_all(&tmp);
    if checked != 0 || errs.len() != 1 || !errs[0].contains("missing") {
        return Err(format!(
            "self-test FAIL (missing): checked={checked} errs={errs:?}"
        ));
    }

    println!("model-refinement --self-test: PASS");
    Ok(())
}

/// Executes the `model-refinement [--repo-root PATH] [--self-test]` subcommand.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut root = PathBuf::from(repo_root);
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--self-test" => return run_self_test(),
            "--repo-root" => {
                i += 1;
                root = PathBuf::from(args.get(i).ok_or("missing path after --repo-root")?);
            }
            other => return Err(format!("unknown arg: {other}")),
        }
        i += 1;
    }
    let (errors, checked) = check_parity(&root, PARITY_BINDINGS);
    if !errors.is_empty() {
        for err in &errors {
            eprintln!("ERROR: {err}");
        }
        return Err(format!(
            "model-refinement-parity: FAILED ({} error(s))",
            errors.len()
        ));
    }
    println!(
        "model-refinement-parity: OK (bindings={checked}/{})",
        PARITY_BINDINGS.len()
    );
    Ok(())
}
