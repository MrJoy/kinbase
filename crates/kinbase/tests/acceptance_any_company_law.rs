use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    crate_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(crate_dir)
        .to_path_buf()
}

fn synthetic_forbidden_tokens() -> Vec<(String, &'static str)> {
    let sponsor = format!("{}{}", "wan", "der");
    let surname = format!("{}{}", "mcen", "tire");
    let handle = format!("{}{}{}", "jandrew", "mc", "entire");
    let local_path = format!("/{}/", "users");
    let local_repo_dir = format!("{}{}", sponsor, "repos");
    vec![
        (sponsor, "deployment identity"),
        (surname, "named individual"),
        (handle, "personal account"),
        (local_path, "developer-local path"),
        (local_repo_dir, "developer-local path"),
    ]
}

fn scan_markdown_files(root: &Path, files: &[&str]) -> Vec<String> {
    let tokens = synthetic_forbidden_tokens();
    let mut hits = Vec::new();
    for rel in files {
        let text = fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
            .to_lowercase();
        for (idx, line) in text.lines().enumerate() {
            for (token, why) in &tokens {
                if line.contains(token.as_str()) {
                    hits.push(format!("{rel}:{} — {why}", idx + 1));
                }
            }
        }
    }
    hits
}

fn extract_law_section(markdown: &str) -> &str {
    let heading = "## Law: any company can use this";
    let start = markdown
        .find(heading)
        .expect("missing '## Law: any company can use this' heading");
    let rest = &markdown[start..];
    match rest[heading.len()..].find("\n## ") {
        Some(offset) => rest[..heading.len() + offset].trim_end(),
        None => rest.trim_end(),
    }
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "kinbase-acceptance-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// 1. The failure the ticket describes:
///    - Made-up instruction files naming the sponsor at AGENTS.md:7, CLAUDE.md:7, REVIEW.md:5
///      must be flagged at those exact locations.
///    - The real files in the commit under test must have zero forbidden tokens, must use
///      the neutral wording "including the project sponsor" on those lines, and must preserve
///      configuration and role requirements.
#[test]
fn failure_case_sponsor_name_is_flagged_and_current_commit_is_clean() {
    let sponsor_cap = format!("{}{}", "Wan", "der");
    let temp = unique_temp_dir("failure");

    let bad_worker = format!(
        "# Example: rules for agents\n\
         \n\
         Read `REVIEW.md` for checks.\n\
         \n\
         ## Law: any company can use this\n\
         \n\
         Nothing specific to one company ({sponsor_cap} included) may be hard-coded.\n"
    );
    let bad_review = format!(
        "# Review Checklist — example\n\
         \n\
         ## Law: any company can use this\n\
         \n\
         Nothing specific to one company ({sponsor_cap} included) may be hard-coded.\n"
    );
    fs::write(temp.join("AGENTS.md"), &bad_worker).expect("write AGENTS.md");
    fs::write(temp.join("CLAUDE.md"), &bad_worker).expect("write CLAUDE.md");
    fs::write(temp.join("REVIEW.md"), &bad_review).expect("write REVIEW.md");

    let synthetic_hits = scan_markdown_files(&temp, &["AGENTS.md", "CLAUDE.md", "REVIEW.md"]);
    fs::remove_dir_all(&temp).ok();

    assert_eq!(
        synthetic_hits,
        vec![
            "AGENTS.md:7 — deployment identity".to_string(),
            "CLAUDE.md:7 — deployment identity".to_string(),
            "REVIEW.md:5 — deployment identity".to_string(),
        ],
        "expected all three planted sponsor mentions to be flagged"
    );

    // Now verify the real workspace files under test.
    let root = workspace_root();
    let real_hits = scan_markdown_files(&root, &["AGENTS.md", "CLAUDE.md", "REVIEW.md"]);
    assert!(
        real_hits.is_empty(),
        "real instruction files still contain forbidden tokens: {real_hits:?}"
    );

    let agents = fs::read_to_string(root.join("AGENTS.md")).expect("read AGENTS.md");
    let claude = fs::read_to_string(root.join("CLAUDE.md")).expect("read CLAUDE.md");
    let review = fs::read_to_string(root.join("REVIEW.md")).expect("read REVIEW.md");

    assert!(
        agents
            .lines()
            .nth(6)
            .is_some_and(|l| l.contains("including the project sponsor")),
        "AGENTS.md:7 missing neutral wording"
    );
    assert!(
        claude
            .lines()
            .nth(6)
            .is_some_and(|l| l.contains("including the project sponsor")),
        "CLAUDE.md:7 missing neutral wording"
    );
    assert!(
        review
            .lines()
            .nth(4)
            .is_some_and(|l| l.contains("including the project sponsor")),
        "REVIEW.md:5 missing neutral wording"
    );

    for (name, content) in [
        ("AGENTS.md", &agents),
        ("CLAUDE.md", &claude),
        ("REVIEW.md", &review),
    ] {
        let law = extract_law_section(content);
        assert!(
            law.contains("belong in configuration, with neutral defaults"),
            "{name} lost the configuration requirement"
        );
        assert!(
            law.contains("**Workers**"),
            "{name} lost worker responsibility"
        );
        assert!(
            law.contains("**Reviewers**"),
            "{name} lost reviewer responsibility"
        );
        assert!(
            law.contains("behind a config setting"),
            "{name} lost config setting requirement for workers"
        );
        assert!(
            law.contains("block a change that hard-codes such a value"),
            "{name} lost reviewer blocking requirement"
        );
    }
}

/// 2. The opposite case:
///    - Made-up neutral instruction files with "including the project sponsor" pass with zero hits.
///    - The two worker copies (AGENTS.md and CLAUDE.md) in this commit agree byte-for-byte,
///      and REVIEW.md's law section matches them byte-for-byte.
#[test]
fn opposite_case_neutral_wording_passes_and_copies_agree() {
    let temp = unique_temp_dir("opposite");
    let neutral_worker = "# Example: rules for agents\n\
         \n\
         Read `REVIEW.md` for checks.\n\
         \n\
         ## Law: any company can use this\n\
         \n\
         Nothing specific to one company (including the project sponsor) may be hard-coded.\n";
    let neutral_review = "# Review Checklist — example\n\
         \n\
         ## Law: any company can use this\n\
         \n\
         Nothing specific to one company (including the project sponsor) may be hard-coded.\n";
    fs::write(temp.join("AGENTS.md"), neutral_worker).expect("write AGENTS.md");
    fs::write(temp.join("CLAUDE.md"), neutral_worker).expect("write CLAUDE.md");
    fs::write(temp.join("REVIEW.md"), neutral_review).expect("write REVIEW.md");

    let hits = scan_markdown_files(&temp, &["AGENTS.md", "CLAUDE.md", "REVIEW.md"]);
    fs::remove_dir_all(&temp).ok();
    assert!(
        hits.is_empty(),
        "neutral wording must produce zero hits: {hits:?}"
    );

    let root = workspace_root();
    let agents_bytes = fs::read(root.join("AGENTS.md")).expect("read AGENTS.md bytes");
    let claude_bytes = fs::read(root.join("CLAUDE.md")).expect("read CLAUDE.md bytes");
    assert_eq!(
        agents_bytes, claude_bytes,
        "AGENTS.md and CLAUDE.md must agree byte-for-byte"
    );

    let agents = String::from_utf8(agents_bytes).expect("utf-8 AGENTS.md");
    let review = fs::read_to_string(root.join("REVIEW.md")).expect("read REVIEW.md");
    assert_eq!(
        extract_law_section(&agents),
        extract_law_section(&review),
        "REVIEW.md law section must match AGENTS.md/CLAUDE.md"
    );
}

/// 3. Unlisted boundary / edge inputs:
///    - Mixed-case and Markdown-formatted forbidden tokens (bold/backticks/uppercase) and
///      developer-local path tokens in a made-up AGENTS.md are still caught.
///    - Subtle line-ending drift (CRLF vs LF) between made-up AGENTS.md and CLAUDE.md is detected,
///      and the real files use uniform LF with no trailing whitespace or BOM.
#[test]
fn unlisted_inputs_mixed_case_markdown_formatting_and_line_ending_drift() {
    let sponsor_upper = format!("{}{}", "WAN", "DER");
    let sponsor_mixed = format!("{}{}", "Wa", "NdEr");
    let dev_path = format!("/{}/alice/project", "Us".to_string() + "ers");

    let temp = unique_temp_dir("unlisted");
    let tricky_md = format!(
        "# Rules\n\
         Line 2: **`{sponsor_upper}`** in bold code\n\
         Line 3: ({sponsor_mixed}-hosted)\n\
         Line 4: local path {dev_path}\n"
    );
    fs::write(temp.join("AGENTS.md"), &tricky_md).expect("write AGENTS.md");

    let hits = scan_markdown_files(&temp, &["AGENTS.md"]);
    assert_eq!(
        hits,
        vec![
            "AGENTS.md:2 — deployment identity".to_string(),
            "AGENTS.md:3 — deployment identity".to_string(),
            "AGENTS.md:4 — developer-local path".to_string(),
        ],
        "mixed-case, formatted, and developer-local-path variants must all be flagged"
    );

    // Subtle CRLF vs LF drift between worker copies must be detected by byte comparison.
    fs::write(temp.join("AGENTS.md"), "line1\nline2\n").expect("write LF copy");
    fs::write(temp.join("CLAUDE.md"), "line1\r\nline2\r\n").expect("write CRLF copy");
    assert_ne!(
        fs::read(temp.join("AGENTS.md")).unwrap(),
        fs::read(temp.join("CLAUDE.md")).unwrap(),
        "CRLF vs LF drift between worker copies must not be treated as equal"
    );
    fs::remove_dir_all(&temp).ok();

    // Verify the real files have no UTF-8 BOM, no CRLF, and no trailing spaces.
    let root = workspace_root();
    for rel in ["AGENTS.md", "CLAUDE.md", "REVIEW.md"] {
        let bytes = fs::read(root.join(rel)).expect("read real file");
        assert!(
            !bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
            "{rel} should not start with a UTF-8 BOM"
        );
        assert!(
            !bytes.contains(&b'\r'),
            "{rel} should use LF line endings, not CRLF"
        );
        let text = String::from_utf8(bytes).expect("valid utf-8");
        for (idx, line) in text.lines().enumerate() {
            assert!(
                !line.ends_with(' ') && !line.ends_with('\t'),
                "{rel}:{} has trailing whitespace",
                idx + 1
            );
        }
    }
}

/// 4. Direct before/after verification against commit 019c11d vs current working tree:
///    commit 019c11d must trigger the exact three Markdown disclosures cited in the ticket,
///    while commit 70e92cf clears all three without altering the rest of the portability law.
#[test]
fn before_commit_019c11d_fails_and_current_commit_passes() {
    let root = workspace_root();
    let temp = unique_temp_dir("before-019c11d");
    for rel in ["AGENTS.md", "CLAUDE.md", "REVIEW.md"] {
        let output = Command::new("git")
            .args(["show", &format!("019c11d:{rel}")])
            .current_dir(&root)
            .output()
            .expect("run git show 019c11d");
        assert!(
            output.status.success(),
            "git show 019c11d:{rel} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::write(temp.join(rel), &output.stdout).expect("write 019c11d snapshot");
    }

    let before_hits = scan_markdown_files(&temp, &["AGENTS.md", "CLAUDE.md", "REVIEW.md"]);
    fs::remove_dir_all(&temp).ok();
    assert_eq!(
        before_hits,
        vec![
            "AGENTS.md:7 — deployment identity".to_string(),
            "CLAUDE.md:7 — deployment identity".to_string(),
            "REVIEW.md:5 — deployment identity".to_string(),
        ],
        "expected commit 019c11d to fail on AGENTS.md:7, CLAUDE.md:7, REVIEW.md:5"
    );

    let after_hits = scan_markdown_files(&root, &["AGENTS.md", "CLAUDE.md", "REVIEW.md"]);
    assert!(
        after_hits.is_empty(),
        "expected commit 70e92cf to clear all three disclosures, got: {after_hits:?}"
    );
}
