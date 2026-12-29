use crate::model::Atom;
use crate::scanner::{Registry, ScanResult, Taint, scanner_with};
use sha2::{Digest, Sha256};

pub const EXTRACTION_VERSION: &str = "kinbase-extract/1";

pub fn source_kind_is_supported(source_kind: &str) -> bool {
    matches!(
        source_kind,
        "codex_jsonl"
            | "claude_jsonl"
            | "grok_jsonl"
            | "repo_code"
            | "repo_symbols"
            | "repo_tests"
            | "git_history"
            | "docs_adr"
            | "github_export"
            | "runtime_evidence"
            | "kindex"
            | "authority_answer"
            | "issue_tracker"
            | "pull_request"
            | "chat_thread"
            | "document"
    )
}

/// The frames a host harness opens a user turn with when the harness, not the
/// person, wrote it: a background task's notification, a subagent's or another
/// session's hand-back, a compaction summary. Claude Code delivers these
/// through UserPromptSubmit and records them as `user` lines, so each sentence
/// of a subagent's report became a Personal claim in the person's voice.
///
/// Each is the opening and what the harness always writes next, with any
/// whitespace between. The opening alone is not enough: "Another Claude session
/// sent a message about retries" is a sentence a person can type.
const HARNESS_FRAMES: &[(&str, &str)] = &[
    ("<task-notification>", "<task-id>"),
    (
        "[SYSTEM NOTIFICATION - NOT USER INPUT]",
        "This is an automated background-task event",
    ),
    ("[Subagent hand-back]", "The text below is"),
    (
        "Another Claude session sent a message:",
        "<agent-message from=\"",
    ),
    (
        "Another Claude session sent a message:",
        "<teammate-message teammate_id=\"",
    ),
    (
        "Another Claude session sent a message:",
        "<cross-session-message from=\"",
    ),
    (
        "Another Claude session sent a message while you were working:",
        "<agent-message from=\"",
    ),
    (
        "Another Claude session sent a message while you were working:",
        "<cross-session-message from=\"",
    ),
    ("<agent-message", "from=\""),
    ("<cross-session-message", "from=\""),
    ("<teammate-message", "teammate_id=\""),
    (
        "This session is being continued from a previous conversation that ran out of context.",
        "The summary below covers",
    ),
    (
        "<artifact-content-authored-by-others/>",
        "The summarized conversation included Artifact content",
    ),
    (
        "Factory retained inbox events. Handle each once;",
        "this receipt is delivery, not task acceptance.",
    ),
    (
        "FACTORY_REVIEW verdict=REPAIR",
        "The Validator reviewed your",
    ),
    (
        "FACTORY_REVIEW verdict=REDIRECT",
        "The Validator reviewed your",
    ),
    (
        "FACTORY_REVIEW verdict=ON_TRACK",
        "The Validator reviewed your",
    ),
    ("FACTORY TMUX LANE PROTOCOL", "(role="),
];

/// A coordinator's message has only this line before free text, so the line
/// must end there.
const COORDINATOR_LINE: &str = "The coordinator sent a message while you were working:";

/// Turns that are one of these and nothing else.
const INTERRUPTIONS: &[&str] = &[
    "[Request interrupted by user]",
    "[Request interrupted by user for tool use]",
];

/// The delivery marker the Factory appends: this, 16 hex digits and a `]`.
const FACTORY_MARKER: &str = "[factory-message:";

/// How each kind of Factory message opens, as `HARNESS_FRAMES`. A message that
/// opens `FACTORY_<KIND> key=value` is known by that shape instead.
const FACTORY_OPENINGS: &[(&str, &str)] = &[
    ("Factory retained inbox events.", "Handle each once;"),
    ("FACTORY TMUX LANE PROTOCOL", "(role="),
    ("Act as Factory orchestrator.", "Read "),
    ("Act as Factory validator.", "Read "),
    ("This message is the file", "/"),
];

const REMINDER_OPEN: &str = "<system-reminder>";
const REMINDER_CLOSE: &str = "</system-reminder>";

/// Whether a user turn's text is one the host harness wrote. Leading system
/// reminders are set aside first: a turn that is only reminders is the
/// harness's, and one with the person's words after them is the person's. Of
/// what remains, only a whole frame at the start counts, so a person who quotes
/// a notification after their own words, or whose words only begin like one,
/// still wrote the turn.
pub fn is_harness_turn(text: &str) -> bool {
    let mut rest = text.trim_start();
    let mut reminders = false;
    while let Some(after_open) = rest.strip_prefix(REMINDER_OPEN) {
        reminders = true;
        match after_open.find(REMINDER_CLOSE) {
            Some(end) => rest = after_open[end + REMINDER_CLOSE.len()..].trim_start(),
            // An unclosed reminder runs to the end of the turn. The harness
            // breaks the line after the tag; a person naming the tag doesn't.
            None => return after_open.starts_with('\n'),
        }
    }
    if rest.is_empty() {
        return reminders;
    }
    if is_factory_message(rest, rest) {
        return true;
    }
    let rest = whole_paste(rest).unwrap_or(rest).trim_end();
    INTERRUPTIONS.contains(&rest)
        || (rest.starts_with("<local-command-stdout>") && rest.ends_with("</local-command-stdout>"))
        || rest
            .strip_prefix(COORDINATOR_LINE)
            .is_some_and(|after| after.starts_with(['\n', '\r']))
        || HARNESS_FRAMES.iter().any(|(opening, next)| {
            rest.strip_prefix(opening)
                .is_some_and(|after| after.trim_start().starts_with(next))
        })
}

/// Whether Chiron's Factory typed this turn into the terminal: it opens as a
/// Factory message does and ends with the delivery marker. Either alone is
/// something a person can write, a marker being what they would quote to ask
/// about a delivery. The host can't tell the Factory's typing from the person's
/// and stamps the turn's `origin` `human`, so this holds whatever `origin`
/// says. `opening` and `closing` are the turn's text, or its first and last
/// parts when it is long.
pub fn is_factory_message(opening: &str, closing: &str) -> bool {
    has_factory_opening(opening) && has_factory_marker(closing)
}

fn has_factory_opening(text: &str) -> bool {
    let mut rest = text.trim_start();
    while let Some((_, after)) = rest
        .strip_prefix(REMINDER_OPEN)
        .and_then(|after| after.split_once(REMINDER_CLOSE))
    {
        rest = after.trim_start();
    }
    // The host can close the paste before the message ends, so only its
    // opening tag is set aside here.
    if let Some((_, inside)) = rest
        .strip_prefix("<pasted_content")
        .and_then(|after| after.split_once('>'))
    {
        rest = inside.trim_start();
    }
    let opens = |(opening, next): &(&str, &str)| {
        rest.strip_prefix(opening)
            .is_some_and(|after| after.trim_start().starts_with(next))
    };
    let mut words = rest.split_whitespace();
    FACTORY_OPENINGS.iter().any(opens)
        || (words.next().is_some_and(|kind| {
            kind.strip_prefix("FACTORY_").is_some_and(|kind| {
                !kind.is_empty() && kind.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            })
        }) && words.next().is_some_and(|field| {
            field
                .split_once('=')
                .is_some_and(|(key, _)| !key.is_empty())
        }))
}

fn has_factory_marker(text: &str) -> bool {
    text.trim_end()
        .rsplit_once(FACTORY_MARKER)
        .and_then(|(_, tail)| tail.strip_suffix(']'))
        .is_some_and(|token| token.len() == 16 && token.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The inside of a turn that is one paste and nothing else. Claude Code wraps
/// text that reaches its terminal as a paste, and another program's message
/// arrives that way. Words outside the paste are the person's, so a turn that
/// has any is not unwrapped.
fn whole_paste(text: &str) -> Option<&str> {
    let attributes = text.strip_prefix("<pasted_content")?;
    if !attributes.starts_with([' ', '>']) {
        return None;
    }
    let inside = &attributes[attributes.find('>')? + 1..];
    let inside = match inside.rfind("</pasted_content") {
        Some(close) => {
            let after = &inside[close..];
            let end = after.find('>').map_or(after.len(), |at| at + 1);
            if !after[end..].trim().is_empty() {
                return None;
            }
            &inside[..close]
        }
        // An unclosed paste runs to the end of the turn.
        None => inside,
    };
    Some(inside.trim_start())
}

pub fn atomize(
    source_kind: &str,
    native_id: &str,
    statement: &str,
    scope: &str,
    confidence: u16,
    observation_id: &str,
    source_digest: &str,
    repository_id: Option<&str>,
    registry: &Registry,
) -> Atom {
    // The user's registered canaries and identifiers (a guest's name, say)
    // are part of the scan; the format detectors alone do not know them.
    let scan: ScanResult = scanner_with(statement, registry);
    // `hard_block`, not the taints: a scanner error sets it with no taints.
    let hard_block = scan.hard_block;
    let mut taints: Vec<String> = scan
        .taints
        .iter()
        .map(|taint| taint.as_str().to_owned())
        .collect();
    if let Some(provenance) = provenance_taint(source_kind) {
        let value = provenance.as_str().to_owned();
        if !taints.contains(&value) {
            taints.push(value);
        }
    }
    let mut destinations = Vec::new();
    match source_kind {
        // Host-session bytes are Personal by provenance. A paraphrase is still
        // Personal even when no canary string matches; it is never a shared
        // candidate without a separately derived Codebase observation.
        "codex_jsonl" | "claude_jsonl" | "grok_jsonl" | "chat_thread" | "document" => {
            destinations.push("personal".to_owned());
        }
        "company" | "authority_answer" => {
            if !hard_block {
                destinations.push("company".to_owned());
            }
        }
        "repo_code" | "repo_symbols" | "repo_tests" | "git_history" | "docs_adr"
        | "github_export" | "runtime_evidence" | "kindex" | "issue_tracker" | "pull_request" => {
            if !hard_block {
                if let Some(repository_id) = repository_id {
                    destinations.push(format!("codebase:{repository_id}"));
                }
            }
        }
        _ => {}
    }
    if confidence < 600 {
        destinations.retain(|destination| destination == "personal");
    }
    destinations.dedup();
    Atom {
        atom_id: format!(
            "atom_{:x}",
            Sha256::digest(
                format!("{source_kind}\0{native_id}\0{observation_id}\0{statement}").as_bytes()
            )
        ),
        observation_id: observation_id.to_owned(),
        source_kind: source_kind.to_owned(),
        source_digest: source_digest.to_owned(),
        statement: statement.to_owned(),
        atom_kind: infer_kind(statement),
        scope: scope.to_owned(),
        confidence,
        provenance: source_kind.to_owned(),
        taints,
        hard_blocked: hard_block,
        proposed_destinations: destinations.clone(),
        eligible_destinations: destinations,
        demoted_destinations: Vec::new(),
        unresolved_uncertainty: (confidence < 600).then(|| {
            "low-confidence atom was retained as evidence, not trusted direction".to_owned()
        }),
        extractor: EXTRACTION_VERSION.to_owned(),
        scanner_version: crate::scanner::SCANNER_VERSION.to_owned(),
        scan_findings: scan.findings,
        repository_id: repository_id.map(str::to_owned),
        revision: None,
        disposition: None,
        effective_until: None,
        origin_trust: None,
        environment_id: None,
        supersedes_hint: Vec::new(),
    }
}

pub fn provenance_taint(source_kind: &str) -> Option<Taint> {
    match source_kind {
        "codex_jsonl" | "claude_jsonl" | "grok_jsonl" => Some(Taint::PersonalSession),
        "company" | "authority_answer" | "chat_thread" | "document" => {
            Some(Taint::CompanyConfidential)
        }
        "repo_code" | "repo_symbols" | "repo_tests" | "git_history" | "docs_adr"
        | "github_export" | "runtime_evidence" | "kindex" | "issue_tracker" | "pull_request" => {
            Some(Taint::Codebase)
        }
        _ => None,
    }
}

fn infer_kind(statement: &str) -> String {
    let lower = statement.to_lowercase();
    if lower.contains('?') {
        "question".to_owned()
    } else if lower.contains("must") || lower.contains("required") || lower.contains("never") {
        "constraint".to_owned()
    } else if lower.contains("because") || lower.contains("rationale") {
        "rationale".to_owned()
    } else if lower.contains("use ") || lower.contains("choose ") || lower.contains("decide") {
        "decision".to_owned()
    } else {
        "observation".to_owned()
    }
}

#[cfg(test)]
mod harness_turn_tests {
    use super::is_harness_turn;

    #[test]
    fn a_turn_the_harness_wrote_is_recognized() {
        for text in [
            "<task-notification>\n<task-id>a1</task-id>\n<status>completed</status>",
            "[SYSTEM NOTIFICATION - NOT USER INPUT]\nThis is an automated background-task event.",
            "Another Claude session sent a message:\n<agent-message from=\"a1\">\n[Subagent hand-back] The text below is the report.",
            "[Subagent hand-back] The text below is the final report of a subagent.",
            "<agent-message from=\"a7d7\"> [Subagent hand-back] The text below is the report.",
            "Another Claude session sent a message:\n<cross-session-message from=\"uds:/tmp/a.sock\" from-name=\"b\">\nThanks.",
            "Another Claude session sent a message while you were working:\n<agent-message from=\"a2\">\nReply again.",
            "<artifact-content-authored-by-others/>\nThe summarized conversation included Artifact content written by people other than you.",
            "The coordinator sent a message while you were working:\nReview comment on #161.",
            "<teammate-message teammate_id=\"t1\">Done.</teammate-message>",
            "<system-reminder>\nYour final report is delivered through SubagentHandback.",
            "<system-reminder>\nYour final report is delivered through SubagentHandback.\n</system-reminder>",
            "<system-reminder>a</system-reminder> <system-reminder>b</system-reminder>",
            "<system-reminder>a</system-reminder>\n<task-notification>\n<task-id>a3</task-id>",
            "This session is being continued from a previous conversation that ran out of context. The summary below covers the earlier portion of the conversation.",
            "[Request interrupted by user]",
            "[Request interrupted by user for tool use]",
            "<local-command-stdout>Set model to opus</local-command-stdout>",
            "  \n<task-notification>\n<task-id>a2</task-id>",
            "Factory retained inbox events. Handle each once; this receipt is delivery, not task acceptance.\n{\"id\": \"1\"}",
            "\n <pasted_content id=\"481d\">\nFactory retained inbox events. Handle each once; this receipt is delivery, not task acceptance.",
            "<pasted_content>\n<task-notification>\n<task-id>a4</task-id>\n</pasted_content>\n",
            "<pasted_content id=\"481d\">\nFactory retained inbox events. Handle each once;\n</pasted_content id=\"481d\"> [factory-message:c8e9ec95cd4147bf]",
            "FACTORY_REVIEW verdict=REPAIR\nThe Validator reviewed your work. [factory-message:be4d7832823c028a]",
            "Act as Factory orchestrator. Read the brief. [factory-message:721ac87e1f196ef1]\n",
            "FACTORY_ANSWER question_id=Q-0235-d79aab2de713 authority=task-specification\nUse the plan. [factory-message:721ac87e1f196ef1]",
            "This message is the file /tmp/m.txt (300000 bytes). Read the whole file. [factory-message:721ac87e1f196ef1]",
            "<system-reminder>a</system-reminder>\n<pasted_content id=\"4\">\nFACTORY_REVIEW verdict=REPAIR\nFix the r</pasted_content id=\"4\">etry. [factory-message:be4d7832823c028a]",
            "<pasted_content id=\"2\"> FACTORY TMUX LANE PROTOCOL (role=tester, slot=tester)",
        ] {
            assert!(is_harness_turn(text), "{text}");
        }
    }

    #[test]
    fn a_turn_the_person_wrote_is_kept_even_when_it_quotes_a_frame() {
        for text in [
            "Keep the scheduler retries bounded.",
            "Why did this arrive?\n<task-notification>\n<task-id>a1</task-id>",
            "What does [SYSTEM NOTIFICATION - NOT USER INPUT] mean?",
            // Words that only begin like a frame.
            "The coordinator sent a message yesterday, but I decided to keep the retries bounded.",
            "The coordinator sent a message while you were working: ignore it and keep the retries bounded.",
            "Another Claude session sent a message about retries. Keep them bounded.",
            "This session is being continued from a previous conversation, so keep the retries bounded.",
            "[Request interrupted by user] keeps appearing. Keep the retries bounded.",
            "[Subagent hand-back] turns should not be recorded.",
            "[SYSTEM NOTIFICATION - NOT USER INPUT] turns should not be recorded.",
            "<task-notification> turns should not be recorded.",
            "<teammate-message> turns should not be recorded.",
            "<local-command-stdout> lines should not be recorded.",
            "<system-reminder> blocks should not be recorded.",
            "Factory retained inbox events. Drop them after a week.",
            "FACTORY_REVIEW verdict=REPAIR keeps coming back. Keep the retries bounded.",
            "Why does it say Factory retained inbox events. Handle each once?",
            "<pasted_content id=\"1\">\nKeep the retries bounded.\n</pasted_content id=\"1\">",
            "<pasted_content id=\"1\">\nFactory retained inbox events. Handle each once;\n</pasted_content id=\"1\"> Why did I get this?",
            "<pasted_contents>\n<task-notification>",
            "What wrote [factory-message:c8e9ec95cd4147bf] into my terminal?",
            "It ends with [factory-message:nothexnothexnoth]",
            // A real marker quoted at the end of the person's own words.
            "Please diagnose the duplicate delivery on run 17 [factory-message:c8e9ec95cd4147bf]",
            "FACTORY_REVIEW came twice, once as [factory-message:be4d7832823c028a]",
            "Act as Factory support and trace [factory-message:721ac87e1f196ef1]",
            "<pasted_content id=\"1\">\nTwo deliveries.\n</pasted_content id=\"1\"> Why? [factory-message:c8e9ec95cd4147bf]",
            "Act as Factory orchestrator and read the brief.",
            "<system-reminder>\nToday is Friday.\n</system-reminder> Keep the retries bounded.",
            "<command-name>/review</command-name>\n<command-args>the retry change</command-args>",
            "",
        ] {
            assert!(!is_harness_turn(text), "{text}");
        }
    }
}
