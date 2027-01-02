//! Pure-Rust replacement for `scripts/check-traceability.sh`.
//!
//! Enforces Linear traceability, canonical 6-section PR format, unfilled
//! placeholder rejection outside HTML comments, and AI attribution hygiene on
//! PR bodies and commit messages.

use std::fs;
use std::path::Path;

const REQUIRED_HEADINGS: &[&str] = &[
    "Traceability",
    "Summary",
    "Verification",
    "Unverified",
    "Impact",
    "Safety",
];

const AI_SUBSTRINGS: &[&str] = &[
    "claude",
    "anthropic",
    "cursor",
    "copilot",
    "chatgpt",
    "openai",
    "gpt",
    "codex",
    "grok",
    "x.ai",
    "gemini",
    "codeium",
    "windsurf",
    "tabnine",
    "codewhisperer",
    "devin-ai",
    "devin.ai",
    "[bot]",
];

const AI_WHOLE_WORDS: &[&str] = &["bot", "agent", "assistant", "llm", "aider"];

/// Strips single-line and multi-line HTML comments (`<!-- ... -->`).
#[must_use]
pub fn strip_html_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_comment = false;
    for raw_line in input.lines() {
        let mut line = raw_line;
        while !line.is_empty() {
            if in_comment {
                if let Some(end_idx) = line.find("-->") {
                    line = &line[end_idx + 3..];
                    in_comment = false;
                } else {
                    line = "";
                }
            } else if let Some(start_idx) = line.find("<!--") {
                out.push_str(&line[..start_idx]);
                line = &line[start_idx + 4..];
                in_comment = true;
            } else {
                out.push_str(line);
                line = "";
            }
        }
        out.push('\n');
    }
    out
}

fn is_alnum_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn left_boundary_ok(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !is_alnum_byte(bytes[idx - 1])
}

fn right_boundary_ok(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || !is_alnum_byte(bytes[end])
}

fn match_ticket_keyword_and_prefix(lower: &[u8], start: usize) -> Option<usize> {
    if !left_boundary_ok(lower, start) {
        return None;
    }
    let rest = &lower[start..];
    let after_kw = if let Some(r) = rest.strip_prefix(b"refs") {
        r
    } else if let Some(r) = rest.strip_prefix(b"closes") {
        r
    } else {
        return None;
    };
    let ws_len = after_kw
        .iter()
        .take_while(|b| b.is_ascii_whitespace())
        .count();
    if ws_len == 0 {
        return None;
    }
    let after_ws = &after_kw[ws_len..];
    let after_prefix = if let Some(r) = after_ws.strip_prefix(b"dab-") {
        r
    } else if let Some(r) = after_ws.strip_prefix(b"tyl-") {
        r
    } else {
        return None;
    };
    let digit_len = after_prefix
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digit_len == 0 {
        return None;
    }
    let consumed = lower.len() - start - (after_prefix.len() - digit_len);
    right_boundary_ok(lower, start + consumed).then_some(start + consumed)
}

fn contains_ticket_ref(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    (0..bytes.len()).any(|i| match_ticket_keyword_and_prefix(bytes, i).is_some())
}

fn contains_unfilled_placeholder(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let needles: &[&[u8]] = &[b"dab-nnn", b"tyl-nnn"];
    for i in 0..bytes.len() {
        if !left_boundary_ok(bytes, i) {
            continue;
        }
        for needle in needles {
            if bytes[i..].starts_with(needle) && right_boundary_ok(bytes, i + needle.len()) {
                return true;
            }
        }
    }
    false
}

fn has_heading(text: &str, heading: &str) -> bool {
    let target = heading.to_ascii_lowercase();
    let target_bytes = target.as_bytes();
    for line in text.lines() {
        let Some(after_hashes) = line.strip_prefix("##") else {
            continue;
        };
        let ws_len = after_hashes
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        if ws_len == 0 {
            continue;
        }
        let rest_lower = after_hashes[ws_len..].to_ascii_lowercase();
        let rb = rest_lower.as_bytes();
        if rb.starts_with(target_bytes) && right_boundary_ok(rb, target_bytes.len()) {
            return true;
        }
    }
    false
}

fn contains_whole_word(lower: &str, word: &str) -> bool {
    let lb = lower.as_bytes();
    let wb = word.as_bytes();
    if lb.len() < wb.len() {
        return false;
    }
    for i in 0..=lb.len() - wb.len() {
        if left_boundary_ok(lb, i)
            && &lb[i..i + wb.len()] == wb
            && right_boundary_ok(lb, i + wb.len())
        {
            return true;
        }
    }
    false
}

fn coauthor_value_is_ai(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    AI_SUBSTRINGS.iter().any(|s| lower.contains(s))
        || AI_WHOLE_WORDS
            .iter()
            .any(|w| contains_whole_word(&lower, w))
}

fn parse_coauthor_value(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    let prefix = "co-authored-by";
    if !lower.starts_with(prefix) {
        return None;
    }
    let after_prefix = &trimmed[prefix.len()..];
    let after_ws = after_prefix.trim_start_matches([' ', '\t']);
    after_ws.strip_prefix(':')
}

fn is_generated_with_line(line: &str) -> bool {
    let stripped: String = line
        .chars()
        .skip_while(|c| !c.is_ascii_alphanumeric())
        .collect();
    let lower = stripped.to_ascii_lowercase();
    let Some(after_gen) = lower.strip_prefix("generated") else {
        return false;
    };
    let ws_len = after_gen
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    if ws_len == 0 {
        return false;
    }
    let after_ws = &after_gen[ws_len..];
    let Some(after_with) = after_ws.strip_prefix("with") else {
        return false;
    };
    right_boundary_ok(after_with.as_bytes(), 0)
}

fn find_ai_attribution(label: &str, text: &str, out: &mut Vec<String>) {
    for line in text.lines() {
        if let Some(value) = parse_coauthor_value(line) {
            if coauthor_value_is_ai(value) {
                out.push(format!("{label}: AI co-author trailer: {line}"));
            }
        } else if is_generated_with_line(line) {
            out.push(format!("{label}: generated-by line: {line}"));
        }
    }
}

/// Validates a PR body and commit-message text bundle, returning all violations.
pub fn check_texts(body: &str, commits: &str) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let stripped = strip_html_comments(body);

    if !contains_ticket_ref(&stripped) {
        errors.push(
            "PR body has no 'Refs DAB-<n>' / 'Closes DAB-<n>' (or legacy 'TYL-<n>') reference"
                .to_string(),
        );
    }
    if contains_unfilled_placeholder(&stripped) {
        errors.push(
            "PR body contains unfilled 'DAB-NNN' or 'TYL-NNN' placeholder outside HTML comments"
                .to_string(),
        );
    }
    for heading in REQUIRED_HEADINGS {
        if !has_heading(&stripped, heading) {
            errors.push(format!(
                "PR body is missing required '## {heading}...' section heading"
            ));
        }
    }

    find_ai_attribution("PR body", body, &mut errors);
    find_ai_attribution("commits", commits, &mut errors);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validates a PR body file and commit-messages file on disk.
pub fn check_files(body_path: &Path, commits_path: &Path) -> Result<(), String> {
    let body = fs::read_to_string(body_path)
        .map_err(|e| format!("cannot read {}: {e}", body_path.display()))?;
    let commits = fs::read_to_string(commits_path)
        .map_err(|e| format!("cannot read {}: {e}", commits_path.display()))?;
    match check_texts(&body, &commits) {
        Ok(()) => {
            println!("traceability: ok");
            Ok(())
        }
        Err(errors) => {
            for err in &errors {
                eprintln!("error: {err}");
            }
            Err(format!(
                "traceability check failed ({} error(s))",
                errors.len()
            ))
        }
    }
}

/// Runs built-in parity self-tests matching `scripts/check-traceability.sh`.
pub fn self_test() -> Result<(), String> {
    let body_ok = concat!(
        "## Traceability\n",
        "- **Linear**: Closes TYL-411 (Refs TYL-359) <!-- Use Closes TYL-NNN only when done -->\n",
        "- **Project / Milestone**: P-TYL-15 -- M9.5\n\n",
        "## Summary & Design Rationale\n",
        "The table below is generated with awk, which is fine.\n\n",
        "## Verification & Evidence (Executed on PR HEAD)\n",
        "- [x] Tier 0: self-test passed\n\n",
        "## Unverified Scope & Known Gaps\n",
        "- None.\n\n",
        "## Impact Matrix (Security, Performance, TCB & Formal Proofs)\n",
        "- **TCB**: N/A -- docs/CI only.\n\n",
        "## Safety & Hygiene Checklist\n",
        "- [x] Zero AI attribution.\n",
    );
    let body_refs = concat!(
        "## Traceability\nRefs TYL-7\n\n",
        "## Summary\nIncremental slice.\n\n",
        "## Verification\nHost unit tests.\n\n",
        "## Unverified\nLive VM pending.\n\n",
        "## Impact\nNo TCB delta.\n\n",
        "## Safety\nClean.\n",
    );
    let body_dab_closes = concat!(
        "## Traceability\n",
        "- **Linear**: Closes DAB-206 <!-- Use Closes DAB-NNN only when done -->\n\n",
        "## Summary\nAdd config.\n\n",
        "## Verification\nHost tests.\n\n",
        "## Unverified\nNone.\n\n",
        "## Impact\nNo TCB delta.\n\n",
        "## Safety\nClean.\n",
    );
    let body_dab_refs = body_refs.replace("TYL-7", "DAB-139");
    let body_no_ticket = body_refs.replace("Refs TYL-7", "see TYL-359");
    let body_tyl_placeholder = body_refs.replace("Refs TYL-7", "Refs TYL-NNN");
    let body_dab_placeholder = body_refs.replace("Refs TYL-7", "Refs DAB-NNN");
    let body_ai = format!(
        "{body_refs}{} {} Code\n",
        ["Gener", "ated"].concat(),
        "with",
    );
    let commits_ok = concat!(
        "commit 1111111\nchore: update check script\n\n",
        "Co-Authored-By: Jane Abbot <jane@example.com>\n",
        "Co-Authored-By: Ai Haider <ai@example.com>\n",
    );
    let commits_ai = format!(
        "commit 2222222\nfeat: add thing\n\n{}: {} <noreply@{}>\n",
        ["Co-Authored", "-By"].concat(),
        ["Clau", "de"].concat(),
        ["anthro", "pic.com"].concat(),
    );

    if check_texts(body_ok, commits_ok).is_err() {
        return Err("expected valid full 6-section body to pass".to_string());
    }
    if check_texts(body_refs, commits_ok).is_err() {
        return Err("expected minimal Refs body to pass".to_string());
    }
    if check_texts(body_dab_closes, commits_ok).is_err() {
        return Err("expected DAB Closes body to pass".to_string());
    }
    if check_texts(&body_dab_refs, commits_ok).is_err() {
        return Err("expected DAB Refs body to pass".to_string());
    }
    for (name, body, commits) in [
        (
            "unfilled DAB-NNN placeholder",
            body_dab_placeholder.as_str(),
            commits_ok,
        ),
        (
            "missing Refs/Closes keyword",
            body_no_ticket.as_str(),
            commits_ok,
        ),
        (
            "unfilled TYL-NNN placeholder",
            body_tyl_placeholder.as_str(),
            commits_ok,
        ),
        (
            "AI generated-with line in body",
            body_ai.as_str(),
            commits_ok,
        ),
        (
            "AI co-author trailer in commits",
            body_ok,
            commits_ai.as_str(),
        ),
    ] {
        if check_texts(body, commits).is_ok() {
            return Err(format!("expected failure for: {name}"));
        }
    }
    for heading in REQUIRED_HEADINGS {
        let filtered: String = body_refs
            .lines()
            .filter(|ln| !ln.starts_with(&format!("## {heading}")))
            .collect::<Vec<_>>()
            .join("\n");
        if check_texts(&filtered, commits_ok).is_ok() {
            return Err(format!("expected failure for missing ## {heading} heading"));
        }
    }
    println!("self-test: ok");
    Ok(())
}

/// Executes `traceability` CLI modes:
/// - `check <pr-body-file> <commit-messages-file>`
/// - `self-test`
pub fn run(_repo_root: &Path, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("check") if args.len() == 3 => {
            check_files(Path::new(&args[1]), Path::new(&args[2]))
        }
        Some("self-test") if args.len() == 1 => self_test(),
        _ => Err("usage: elysia-xtask traceability {check <pr-body-file> <commit-messages-file>|self-test}".to_string()),
    }
}
