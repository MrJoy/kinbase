//! Adapters read what they are given, say what they could not read, and a
//! source keeps one identity however its path is typed.

use kinbase::crypto::PrivateKey;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

/// Process creation is serialized in this binary: a pipe opened by one
/// test is not close-on-exec until just after it exists, and a kinbase child
/// started in that instant inherits it and refuses to run.
static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn spawn(command: &mut Command) -> std::process::Child {
    let _guard = SPAWN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn")
}

fn private_write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("open private file");
    file.write_all(bytes).expect("write private file");
}

fn quoted(path: &Path) -> String {
    format!("\"{}\"", path.display())
}

/// One machine: a user config, a Company root, a Personal ledger, and any
/// number of certified repositories sharing them.
struct Machine {
    root: TempDir,
    home: PathBuf,
    config_home: PathBuf,
    state_home: PathBuf,
    personal: PathBuf,
    root_key: PrivateKey,
}

impl Machine {
    fn new() -> Self {
        let root = TempDir::new().expect("temporary root");
        let home = root.path().join("home");
        let config_home = root.path().join("config-home");
        let state_home = root.path().join("state-home");
        let personal = root.path().join("personal");
        let config = config_home.join("kinbase");
        for directory in [&home, &config, &personal, &state_home] {
            fs::create_dir_all(directory).expect("create directory");
        }
        let root_key = PrivateKey::generate();
        private_write(
            &config.join("root-public.key"),
            format!("{}\n", root_key.public().to_hex()).as_bytes(),
        );
        private_write(&config.join("facts.token"), b"facts-token\n");
        private_write(
            &config.join("config.toml"),
            format!(
                "schema_version = \"1\"\n\n[personal]\ndata_root = {}\n\n[company]\nurl = \"http://127.0.0.1:1\"\nfacts_token_file = {}\nroot_public_key_file = {}\ncache_root = {}\nmaintainer_key_file = {}\n",
                quoted(&personal),
                quoted(&config.join("facts.token")),
                quoted(&config.join("root-public.key")),
                quoted(&root.path().join("company-cache")),
                quoted(&config.join("maintainer.key")),
            )
            .as_bytes(),
        );
        let snapshot = json!({
            "schema": "kinbase-snapshot/1",
            "company_id": "company-test",
            "cursor": "1000",
            "authority_cursor": "1000",
            "revocation_cursor": "1000",
            "client_nonce": "ingest-adapters-offline-cache",
            "issued_at": "2026-09-08T12:00:00.000Z",
            "revocation_valid_until": "2030-01-01T00:00:00.000Z",
            "fact_valid_until": "2030-01-01T00:00:00.000Z",
            "registry": [{
                "authority_id": "company-steward",
                "scope": "company:root",
                "public_key": root_key.public().to_hex(),
                "status": "active"
            }],
            "revocations": [], "facts": [], "unknowns": [], "relaxations": [],
            "certificates": [], "fact_versions": {}
        });
        kinbase::company::cache::Cache::open(&root.path().join("company-cache"))
            .expect("open authority cache")
            .store_snapshot(
                &root_key
                    .sign_document("receipt", &snapshot)
                    .expect("sign snapshot"),
                &root_key.public(),
                "2026-09-08T12:00:00.000Z",
            )
            .expect("store fresh authority snapshot");
        Machine {
            root,
            home,
            config_home,
            state_home,
            personal,
            root_key,
        }
    }

    fn repository(&self, name: &str, uuid: &str) -> PathBuf {
        let repo = self.root.path().join(name);
        let git = spawn(
            Command::new("git")
                .args(["init", "--initial-branch=main"])
                .arg(&repo)
                .stdin(std::process::Stdio::null()),
        )
        .wait_with_output()
        .expect("git init");
        assert!(git.status.success());
        let certificate = self.root.path().join(format!("{name}-certificate.json"));
        let unsigned = json!({
            "schema": "kinbase-repo-certificate/1",
            "repository_uuid": uuid,
            "issued_at": "2026-09-07T12:00:00.000Z",
            "company_id": "company-test"
        });
        private_write(
            &certificate,
            kinbase::json::canonical_text(
                &self
                    .root_key
                    .sign_document("repo-certificate", &unsigned)
                    .expect("sign certificate"),
            )
            .as_bytes(),
        );
        let init = self.kinbase(
            &repo,
            &[
                "repo",
                "init",
                "--repo",
                &repo.display().to_string(),
                "--certificate",
                &certificate.display().to_string(),
                "--json",
            ],
        );
        assert!(
            init.status.success(),
            "repo init: {}",
            String::from_utf8_lossy(&init.stderr)
        );
        repo
    }

    fn kinbase(&self, cwd: &Path, args: &[&str]) -> std::process::Output {
        spawn(
            Command::new(env!("CARGO_BIN_EXE_kinbase"))
                .current_dir(cwd)
                .args(args)
                .env("HOME", &self.home)
                .env("XDG_CONFIG_HOME", &self.config_home)
                .env("XDG_STATE_HOME", &self.state_home)
                .env_remove("KINBASE_COMPANY_URL")
                .stdin(std::process::Stdio::null()),
        )
        .wait_with_output()
        .expect("run kinbase")
    }

    fn ingest(&self, repo: &Path, kind: &str, source: &str) -> Value {
        let output = self.kinbase(
            repo,
            &[
                "ingest",
                kind,
                source,
                "--repo",
                &repo.display().to_string(),
                "--json",
            ],
        );
        assert!(
            output.status.success(),
            "ingest {kind} {source}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("ingest receipt is JSON")
    }

    fn ledger(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.personal.join("kinbase-personal.sqlite3"))
            .expect("open ledger")
    }
}

fn tickets(repo: &Path, lines: &[Value]) {
    let exports = repo.join("exports");
    fs::create_dir_all(&exports).expect("exports");
    let body: String = lines.iter().map(|line| format!("{line}\n")).collect();
    fs::write(exports.join("tickets.jsonl"), body).expect("tickets");
}

fn lifecycles(machine: &Machine, identity: &str) -> Vec<(String, String)> {
    let ledger = machine.ledger();
    let mut statement = ledger
        .prepare(
            "SELECT native_id, lifecycle FROM observations WHERE source_identity=?1 ORDER BY native_id, lifecycle",
        )
        .expect("prepare");
    statement
        .query_map([identity], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("query")
        .map(|row| row.expect("row"))
        .collect()
}

const REPO_A: &str = "01234567-89ab-cdef-0123-456789abcdef";
const REPO_B: &str = "fedcba98-7654-3210-fedc-ba9876543210";

fn ticket(id: &str) -> Value {
    json!({"id": id, "title": format!("Ticket {id}"), "body": "Body text.", "state": "completed"})
}

#[test]
fn a_source_keeps_one_identity_however_its_path_is_typed() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    tickets(&repo, &[ticket("ENG-1"), ticket("ENG-2")]);
    let first = machine.ingest(&repo, "issue_tracker", "exports");
    assert_eq!(first["observation_count"], 2);
    for spelling in [
        "./exports".to_owned(),
        "exports/".to_owned(),
        repo.join("exports").display().to_string(),
    ] {
        let again = machine.ingest(&repo, "issue_tracker", &spelling);
        assert_eq!(
            again["source_identity"], first["source_identity"],
            "{spelling}"
        );
        assert_eq!(again["observation_count"], 0, "{spelling}");
        assert_eq!(again["idempotent_count"], 2, "{spelling}");
    }
}

#[test]
fn rows_under_the_typed_spelling_move_to_the_source_identity() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    tickets(&repo, &[ticket("ENG-1"), ticket("ENG-2")]);
    let first = machine.ingest(&repo, "issue_tracker", "./exports");
    let identity = first["source_identity"]
        .as_str()
        .expect("identity")
        .to_owned();
    // What an earlier kinbase recorded: the typed spelling, hashed.
    let legacy = {
        use sha2::{Digest, Sha256};
        format!("source:issue_tracker:{:x}", Sha256::digest(b"./exports"))
    };
    machine
        .ledger()
        .execute(
            "UPDATE observations SET source_identity=?1 WHERE source_identity=?2",
            [&legacy, &identity],
        )
        .expect("rewind to the legacy identity");
    let again = machine.ingest(&repo, "issue_tracker", "./exports");
    assert_eq!(again["source_identity_adopted"]["adopted"], 2, "{again}");
    assert_eq!(again["observation_count"], 0, "no second copy: {again}");
    assert_eq!(again["idempotent_count"], 2);
    assert!(lifecycles(&machine, &legacy).is_empty());
}

#[test]
fn unstamped_rows_under_a_relative_spelling_move_only_when_this_scan_holds_them() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    tickets(&repo, &[ticket("ENG-1"), ticket("ENG-2")]);
    let first = machine.ingest(&repo, "issue_tracker", "exports");
    let identity = first["source_identity"]
        .as_str()
        .expect("identity")
        .to_owned();
    // An earlier kinbase hashed the relative spelling, which another
    // repository could share, and stamped no repository on the rows.
    let legacy = {
        use sha2::{Digest, Sha256};
        format!("source:issue_tracker:{:x}", Sha256::digest(b"exports"))
    };
    machine
        .ledger()
        .execute(
            "UPDATE observations SET source_identity=?1, record=json_remove(record, '$.repository_id') WHERE source_identity=?2",
            [&legacy, &identity],
        )
        .expect("rewind to an unstamped legacy identity");
    // ENG-2 changed since: its old row is not provably this repository's.
    let mut changed = ticket("ENG-2");
    changed["body"] = json!("Edited body text.");
    tickets(&repo, &[ticket("ENG-1"), changed]);
    let again = machine.ingest(&repo, "issue_tracker", "exports");
    let adoption = &again["source_identity_adopted"];
    assert_eq!(adoption["adopted"], 1, "{again}");
    assert_eq!(adoption["left_with_another_repository"], 1, "{again}");
    assert_eq!(
        lifecycles(&machine, &legacy),
        vec![("issue_tracker:ENG-2".to_owned(), "observed".to_owned())]
    );
    let current = lifecycles(&machine, &identity);
    assert_eq!(
        current
            .iter()
            .filter(|(native, lifecycle)| native == "issue_tracker:ENG-1" && lifecycle == "observed")
            .count(),
        1,
        "one current ENG-1, not a second copy: {current:?}"
    );
    assert!(
        current.contains(&("issue_tracker:ENG-2".to_owned(), "observed".to_owned())),
        "{current:?}"
    );
}

#[test]
fn one_repository_never_retires_another_repositorys_records() {
    let machine = Machine::new();
    let a = machine.repository("repo-a", REPO_A);
    let b = machine.repository("repo-b", REPO_B);
    tickets(&a, &[ticket("ENG-1"), ticket("ENG-2")]);
    tickets(&b, &[ticket("ENG-1"), ticket("ENG-2")]);
    let in_b = machine.ingest(&b, "issue_tracker", "exports");
    machine.ingest(&a, "issue_tracker", "exports");
    tickets(&a, &[ticket("ENG-1")]);
    let a_again = machine.ingest(&a, "issue_tracker", "exports");
    assert_eq!(
        a_again["changed_dispositions"]
            .as_array()
            .expect("changes")
            .len(),
        1
    );
    let b_identity = in_b["source_identity"].as_str().expect("identity");
    assert!(
        lifecycles(&machine, b_identity)
            .iter()
            .all(|(_, lifecycle)| lifecycle == "observed"),
        "{:?}",
        lifecycles(&machine, b_identity)
    );
}

#[test]
fn a_record_that_left_its_export_is_retracted_not_absent() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    tickets(&repo, &[ticket("ENG-1"), ticket("ENG-2")]);
    let first = machine.ingest(&repo, "issue_tracker", "exports");
    tickets(&repo, &[ticket("ENG-1")]);
    machine.ingest(&repo, "issue_tracker", "exports");
    let rows = lifecycles(&machine, first["source_identity"].as_str().unwrap());
    assert!(
        rows.contains(&("issue_tracker:ENG-2".to_owned(), "retracted".to_owned())),
        "{rows:?}"
    );
}

#[test]
fn a_wrong_format_export_is_refused_and_retires_nothing() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    tickets(&repo, &[ticket("ENG-1")]);
    let first = machine.ingest(&repo, "issue_tracker", "exports");
    // A pretty-printed array: every line fails to parse.
    fs::write(
        repo.join("exports").join("tickets.jsonl"),
        serde_json::to_string_pretty(&json!([ticket("ENG-1")])).unwrap(),
    )
    .unwrap();
    let refused = machine.kinbase(
        &repo,
        &[
            "ingest",
            "issue_tracker",
            "exports",
            "--repo",
            &repo.display().to_string(),
            "--json",
        ],
    );
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stdout).contains("none is a record"));
    let rows = lifecycles(&machine, first["source_identity"].as_str().unwrap());
    assert_eq!(
        rows,
        vec![("issue_tracker:ENG-1".to_owned(), "observed".to_owned())]
    );
}

#[test]
fn skipped_lines_are_counted_and_a_byte_order_mark_is_not_a_line() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let exports = repo.join("exports");
    fs::create_dir_all(&exports).unwrap();
    fs::write(
        exports.join("tickets.jsonl"),
        format!(
            "\u{feff}{}\nnot json\n{}\n{}\n",
            ticket("ENG-1"),
            json!({"title": "no id"}),
            ticket("ENG-2")
        ),
    )
    .unwrap();
    let receipt = machine.ingest(&repo, "issue_tracker", "exports");
    assert_eq!(receipt["observation_count"], 2, "{receipt}");
    assert_eq!(
        receipt["skipped_source_records"],
        json!({"issue_tracker: line has no string id": 1, "issue_tracker: line is not JSON": 1})
    );
}

#[test]
fn a_record_outside_the_canonical_model_is_set_aside_not_fatal() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    tickets(
        &repo,
        &[ticket("ENG-1"), ticket("ENG-\u{85}2"), ticket("ENG-3")],
    );
    let receipt = machine.ingest(&repo, "issue_tracker", "exports");
    assert_eq!(receipt["observation_count"], 2, "{receipt}");
    assert_eq!(receipt["noncanonical_count"], 1);
}

#[test]
fn a_bidi_mark_in_a_thread_is_folded_not_fatal() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let threads = repo.join("threads");
    fs::create_dir_all(&threads).unwrap();
    let thread = json!({
        "id": "T-1",
        "channel": "general",
        "messages": [{"author": "a", "author_kind": "human", "text": "مرحبا\u{61c} the deploy is frozen"}]
    });
    fs::write(threads.join("slack.jsonl"), format!("{thread}\n")).unwrap();
    let receipt = machine.ingest(&repo, "chat_thread", "threads");
    assert_eq!(receipt["observation_count"], 1, "{receipt}");
}

#[test]
fn two_result_files_with_one_name_are_two_runs() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let runs = repo.join("runs");
    let write = |directory: &str, exit: i64| {
        fs::create_dir_all(runs.join(directory)).unwrap();
        fs::write(
            runs.join(directory).join("result.json"),
            json!({"schema": "kinbase-command-result/1", "command": ["cargo", "test", directory], "exit_code": exit, "stdout": "done"}).to_string(),
        )
        .unwrap();
    };
    write("run1", 0);
    let first = machine.ingest(&repo, "repo_tests", "runs");
    assert_eq!(first["observation_count"], 1, "{first}");
    // A second run with the same file name arrives later.
    write("run0", 1);
    let second = machine.ingest(&repo, "repo_tests", "runs");
    assert_eq!(second["observation_count"], 1, "{second}");
    machine.ingest(&repo, "repo_tests", "runs");
    let rows = lifecycles(&machine, first["source_identity"].as_str().unwrap());
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows.iter().all(|(_, lifecycle)| lifecycle == "observed"),
        "{rows:?}"
    );
}

#[test]
fn a_typed_claude_prompt_is_read_and_a_torn_line_is_skipped() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let transcripts = repo.join("transcripts");
    fs::create_dir_all(&transcripts).unwrap();
    let prompt = json!({"type": "user", "uuid": "u1", "timestamp": "2026-09-08T12:00:00.000Z",
        "message": {"role": "user", "content": "Keep the scheduler retries bounded."}});
    fs::write(
        transcripts.join("session.jsonl"),
        format!("{prompt}\n{{\"type\":\"assistant\",\"mess"),
    )
    .unwrap();
    // One oversized transcript does not stop the others.
    fs::write(transcripts.join("huge.jsonl"), vec![b' '; 1024 * 1024 + 1]).unwrap();
    let receipt = machine.ingest(&repo, "claude_jsonl", "transcripts");
    assert_eq!(receipt["observation_count"], 1, "{receipt}");
    assert_eq!(
        receipt["skipped_source_records"]["claude_jsonl: line is not JSON"],
        1
    );
    let role: String = machine
        .ledger()
        .query_row(
            "SELECT json_extract(record, '$.attributes.role') FROM observations WHERE source_kind='claude_jsonl'",
            [],
            |row| row.get(0),
        )
        .expect("role");
    assert_eq!(role, "user");
}

#[test]
fn a_claude_turn_the_harness_wrote_is_not_read_as_the_persons() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let transcripts = repo.join("transcripts");
    fs::create_dir_all(&transcripts).unwrap();
    let typed = json!({"type": "user", "uuid": "u1", "timestamp": "2026-09-08T12:00:00.000Z",
        "origin": {"kind": "human"},
        "message": {"role": "user", "content": "Keep the scheduler retries bounded."}});
    let notification = json!({"type": "user", "uuid": "u2", "timestamp": "2026-09-08T12:01:00.000Z",
        "origin": {"kind": "task-notification"},
        "message": {"role": "user", "content": "A background task finished. Nothing is merged."}});
    let meta = json!({"type": "user", "uuid": "u3", "timestamp": "2026-09-08T12:02:00.000Z",
        "isMeta": true,
        "message": {"role": "user", "content": "Base directory for this skill: /tmp/skill"}});
    // An older transcript line, with no `origin`, still opens with the frame.
    let framed = json!({"type": "user", "uuid": "u4", "timestamp": "2026-09-08T12:03:00.000Z",
        "message": {"role": "user", "content": "[Subagent hand-back] The text below is the final report."}});
    // A compaction summary is flagged, whatever its text opens with.
    let summary = json!({"type": "user", "uuid": "u5", "timestamp": "2026-09-08T12:04:00.000Z",
        "isCompactSummary": true,
        "message": {"role": "user", "content": "<artifact-content-authored-by-others/>\nThe summary."}});
    // A typed prompt whose content opens with a reminder block is the
    // person's, with an `origin` and without one.
    let reminded = |uuid: &str, origin: Option<Value>| {
        let mut line = json!({"type": "user", "uuid": uuid, "timestamp": "2026-09-08T12:05:00.000Z",
        "message": {"role": "user", "content": [
            {"type": "text", "text": "<system-reminder>\nToday is Tuesday.\n</system-reminder>"},
            {"type": "text", "text": format!("Keep the queue depth at ten ({uuid}).")}
        ]}});
        if let Some(origin) = origin {
            line["origin"] = origin;
        }
        line
    };
    let reminded_human = reminded("u6", Some(json!({"kind": "human"})));
    let reminded_legacy = reminded("u7", None);
    // A line of nothing but reminder blocks is the harness's.
    let bare_reminders = json!({"type": "user", "uuid": "u8", "timestamp": "2026-09-08T12:06:00.000Z",
    "message": {"role": "user", "content": [
        {"type": "text", "text": "<system-reminder>\nToday is Tuesday.\n</system-reminder>"}
    ]}});
    // Factory mail is typed into the terminal, so Claude Code stamps it `human`.
    let factory_mail = json!({"type": "user", "uuid": "u9", "timestamp": "2026-09-08T12:07:00.000Z",
        "origin": {"kind": "human"},
        "message": {"role": "user", "content":
            "<pasted_content id=\"481d\">\nFactory retained inbox events. Handle each once;\n{}\n</pasted_content id=\"481d\"> [factory-message:c8e9ec95cd4147bf]"}});
    // Words that only begin like a frame are the person's, origin or not.
    let prose = json!({"type": "user", "uuid": "u10", "timestamp": "2026-09-08T12:08:00.000Z",
        "message": {"role": "user", "content":
            "The coordinator sent a message yesterday, but I decided to keep the retries bounded."}});
    let prose_human = json!({"type": "user", "uuid": "u11", "timestamp": "2026-09-08T12:09:00.000Z",
        "origin": {"kind": "human"},
        "message": {"role": "user", "content":
            "Factory retained inbox events. Drop them after a week."}});
    // So are words that end by quoting a delivery marker.
    let quoted = json!({"type": "user", "uuid": "u15", "timestamp": "2026-09-08T12:13:00.000Z",
        "origin": {"kind": "human"},
        "message": {"role": "user", "content":
            "Please diagnose the duplicate delivery on run 17 [factory-message:c8e9ec95cd4147bf]"}});
    // A headless `claude -p` run's prompt came from the program that ran it;
    // a desktop session is an SDK's too, and its `origin` says who typed.
    let headless = json!({"type": "user", "uuid": "u12", "timestamp": "2026-09-08T12:10:00.000Z",
        "entrypoint": "sdk-cli", "promptSource": "sdk",
        "message": {"role": "user", "content": "System instructions: You must never write code."}});
    let desktop = json!({"type": "user", "uuid": "u13", "timestamp": "2026-09-08T12:11:00.000Z",
        "entrypoint": "claude-desktop", "promptSource": "sdk", "origin": {"kind": "human"},
        "message": {"role": "user", "content": "Keep the desktop retries bounded."}});
    // An `origin` decides even in a headless run.
    let headless_human = json!({"type": "user", "uuid": "u14", "timestamp": "2026-09-08T12:12:00.000Z",
        "entrypoint": "sdk-cli", "promptSource": "sdk", "origin": {"kind": "human"},
        "message": {"role": "user", "content": "Keep the headless retries bounded."}});
    fs::write(
        transcripts.join("session.jsonl"),
        format!(
            "{typed}\n{notification}\n{meta}\n{framed}\n{summary}\n{reminded_human}\n{reminded_legacy}\n{bare_reminders}\n{factory_mail}\n{prose}\n{prose_human}\n{headless}\n{desktop}\n{headless_human}\n{quoted}\n"
        ),
    )
    .unwrap();
    let receipt = machine.ingest(&repo, "claude_jsonl", "transcripts");
    let kept: BTreeSet<&str> = receipt["observations"]
        .as_array()
        .expect("observations")
        .iter()
        .filter_map(|observation| observation["native_id"].as_str())
        .collect();
    assert_eq!(
        kept,
        BTreeSet::from([
            "session/u1",
            "session/u6",
            "session/u7",
            "session/u10",
            "session/u11",
            "session/u13",
            "session/u14",
            "session/u15",
        ]),
        "{receipt}"
    );
    assert_eq!(
        receipt["skipped_source_records"]["claude_jsonl: harness-written turn"], 7,
        "{receipt}"
    );
}

/// `kin export --audience team --format jsonl` from Kindex 0.55.0. An agent
/// replaced a person's "Retry failed webhooks once" (a1) with a3; a4
/// contradicts a3; a6 was linked as replacing a5, which Kindex stores both
/// ways; a7 is for the whole organization.
const KINDEX_EXPORT: &str = include_str!("fixtures/kindex/export.jsonl");

/// The tables Kindex 0.55.0 keeps its notes in, with an agent's note (its
/// `prov_source` is the note it replaced).
fn kindex_database(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE nodes (id TEXT PRIMARY KEY, type TEXT, title TEXT, content TEXT,
                 prov_who TEXT, prov_activity TEXT, prov_source TEXT, status TEXT, audience TEXT,
                 created_at TEXT, extra TEXT);
             CREATE TABLE edges (from_id TEXT, to_id TEXT, type TEXT, weight REAL, provenance TEXT);
             INSERT INTO nodes VALUES ('0000000000a3', 'decision', 'Retries',
                 'Retry failed webhooks three times.', '[]', 'supersede', '0000000000a1', 'active',
                 'team', '2026-12-29T18:57:08', '{}');",
        )
        .unwrap();
}

fn kindex_rows(machine: &Machine) -> std::collections::BTreeMap<String, Value> {
    kinbase::private::PrivateStore::open_personal(&machine.personal)
        .unwrap()
        .all_observations()
        .unwrap()
        .into_iter()
        .filter(|row| row.source_kind == "kindex" && row.lifecycle == "observed")
        .map(|row| (row.native_id.clone(), serde_json::to_value(&row).unwrap()))
        .collect()
}

#[test]
fn a_kindex_export_reaches_the_ledger_with_no_author_and_its_links() {
    let array = Value::Array(
        KINDEX_EXPORT
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect(),
    );
    for (name, body) in [
        ("export.jsonl", KINDEX_EXPORT.to_owned()),
        ("export.json", format!("{array:#}\n")),
    ] {
        let machine = Machine::new();
        let repo = machine.repository("repo-a", REPO_A);
        fs::write(repo.join(name), body).unwrap();
        let receipt = machine.ingest(&repo, "kindex", name);
        assert_eq!(receipt["observation_count"], 4, "{receipt}");
        assert_eq!(
            receipt["skipped_source_records"],
            json!({
                "kindex: node is not active": 1,
                "kindex: audience is not team or public": 1,
                "kindex: supersedes link runs both ways": 1
            })
        );
        let rows = kindex_rows(&machine);
        // Every note says who saved it or where it came from, and none says
        // that a person wrote it.
        for (id, row) in &rows {
            assert_eq!(row["provenance"], "unknown", "{id}: {row}");
        }
        let retry = &rows["0000000000a3"];
        assert_eq!(retry["parents"], json!(["0000000000a1"]), "{retry}");
        assert_eq!(retry["effective_until"], "2029-07-01T00:00:00.000Z");
        assert_eq!(retry["asserted_at"], Value::Null, "{retry}");
        assert_eq!(retry["attributes"]["contradicts"], json!(["0000000000a4"]));
        assert_eq!(
            rows["0000000000a4"]["attributes"]["contradicts"],
            json!(["0000000000a3"])
        );
        for id in ["0000000000a5", "0000000000a6"] {
            assert_eq!(rows[id]["attributes"]["superseded_by"], Value::Null, "{id}");
        }
        let again = machine.ingest(&repo, "kindex", name);
        assert_eq!(again["idempotent_count"], 4, "{again}");
    }
}

#[test]
fn a_kindex_export_larger_than_one_source_file_is_read() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let export = format!("{KINDEX_EXPORT}{}", "\n".repeat(1024 * 1024));
    fs::write(repo.join("export.jsonl"), export).unwrap();
    let receipt = machine.ingest(&repo, "kindex", "export.jsonl");
    assert_eq!(receipt["observation_count"], 4, "{receipt}");
}

#[test]
fn a_note_over_the_source_bound_is_left_out_of_a_large_kindex_export() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let mut note: Value = serde_json::from_str(KINDEX_EXPORT.lines().next().unwrap()).unwrap();
    note["id"] = json!("oversized");
    note["status"] = json!("active");
    note["audience"] = json!("team");
    note["content"] = json!("x".repeat(1024 * 1024));
    let export = format!("{}\n{note}\n", KINDEX_EXPORT.trim_end());
    fs::write(repo.join("export.jsonl"), export).unwrap();
    let receipt = machine.ingest(&repo, "kindex", "export.jsonl");
    assert_eq!(receipt["observation_count"], 4, "{receipt}");
    assert!(
        receipt.to_string().contains("over the 1 MiB source bound"),
        "{receipt}"
    );
}

#[test]
fn a_kindex_export_over_its_own_bound_names_that_bound() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let path = repo.join("export.jsonl");
    fs::write(&path, KINDEX_EXPORT).unwrap();
    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(128 * 1024 * 1024 + 1).unwrap();
    let error = refusal(&machine, &repo, "export.jsonl");
    assert!(error.contains("LIMIT_EXCEEDED"), "{error}");
    assert!(error.contains("134217728-byte"), "{error}");
    assert!(error.contains("kin export"), "{error}");
}

#[test]
fn a_kindex_database_is_refused_not_read() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    kindex_database(&repo.join("graph/kindex.db"));
    for source in ["graph", "graph/kindex.db"] {
        let error = refusal(&machine, &repo, source);
        assert!(error.contains("not a Kindex export"), "{error}");
        assert!(error.contains("kin export"), "{error}");
    }
    assert!(kindex_rows(&machine).is_empty());
}

#[test]
fn a_kindex_sqlite_export_still_reaches_the_ledger() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    rusqlite::Connection::open(repo.join("export.sqlite3"))
        .unwrap()
        .execute_batch(
            r#"CREATE TABLE nodes (id TEXT PRIMARY KEY, node_type TEXT, title TEXT, content TEXT,
                 payload BLOB, created_at TEXT);
             CREATE TABLE edges (src TEXT, dst TEXT, relationship TEXT, reason TEXT);
             INSERT INTO nodes VALUES
                 ('n1', 'decision', 'Old', 'Retry once.', CAST('{"disposition":"accepted"}' AS BLOB), '2026-09-01T00:00:00.000Z'),
                 ('n2', 'decision', 'New', 'Retry twice.', CAST('{"effective_until":"2029-01-01T00:00:00.000Z"}' AS BLOB), '2026-09-02T00:00:00.000Z');
             INSERT INTO edges VALUES ('n2', 'n1', 'supersedes', 'changed');"#,
        )
        .unwrap();
    machine.ingest(&repo, "kindex", "export.sqlite3");
    let rows = kindex_rows(&machine);
    assert_eq!(rows["n1"]["attributes"]["superseded_by"], "n2");
    assert_eq!(rows["n2"]["parents"], json!(["n1"]));
    assert_eq!(rows["n2"]["asserted_at"], "2026-09-02T00:00:00.000Z");
    assert_eq!(rows["n2"]["effective_until"], "2029-01-01T00:00:00.000Z");
}

/// The file Kindex 0.54.3 wrote for `kin kinbase submit --type decision` with
/// "Retry failed webhooks three times."
const KINDEX_SUBMISSION: &[u8] = include_bytes!("fixtures/kindex/submission.sqlite");

#[test]
fn an_observation_submitted_through_kindex_reaches_the_ledger() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    // Where Kindex puts it: beside its own database, which stays unread.
    let submissions = ".kin/local/kindex/kinbase-submissions";
    fs::create_dir_all(repo.join(submissions)).unwrap();
    let source = format!("{submissions}/observation.sqlite");
    fs::write(repo.join(&source), KINDEX_SUBMISSION).unwrap();
    let receipt = machine.ingest(&repo, "kindex", &source);
    assert_eq!(receipt["observation_count"], 1, "{receipt}");
    let rows = kindex_rows(&machine);
    let row = rows.values().next().expect("the observation");
    assert_eq!(row["provenance"], "unknown", "{row}");
    assert_eq!(row["attributes"]["node_type"], "decision", "{row}");
    let again = machine.ingest(&repo, "kindex", &source);
    assert_eq!(again["idempotent_count"], 1, "{again}");
}

#[test]
fn a_file_that_only_resembles_a_submitted_observation_is_refused() {
    for (change, reason) in [
        (
            "UPDATE nodes SET prov_source = 'a person';",
            "not a Kindex export",
        ),
        (
            "INSERT INTO nodes SELECT 'another', type, title, content, extra, created_at,
                 prov_source, status, audience FROM nodes;",
            "not a Kindex export",
        ),
        (
            "CREATE TABLE edges (from_id TEXT, to_id TEXT);",
            "not a Kindex export",
        ),
        (
            "ALTER TABLE nodes ADD COLUMN prov_who TEXT;",
            "not a Kindex export",
        ),
        (
            "ALTER TABLE nodes ADD COLUMN note TEXT AS (title);",
            "not a Kindex export",
        ),
        (
            "ALTER TABLE nodes RENAME TO kept; CREATE VIEW nodes AS SELECT * FROM kept;
             PRAGMA writable_schema = ON;
             DELETE FROM sqlite_schema WHERE type = 'table';",
            "not a Kindex export",
        ),
        (
            "UPDATE nodes SET extra = CAST('{\"status\": \"retired\"}' AS BLOB);",
            "not a Kindex export",
        ),
        (
            "UPDATE nodes SET extra = CAST('not JSON' AS BLOB);",
            "not a Kindex export",
        ),
        (
            "UPDATE nodes SET audience = 'private';",
            "contains no nodes this repository can take",
        ),
    ] {
        let machine = Machine::new();
        let repo = machine.repository("repo-a", REPO_A);
        let path = repo.join("observation.sqlite");
        fs::write(&path, KINDEX_SUBMISSION).unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(change)
            .unwrap();
        let error = refusal(&machine, &repo, "observation.sqlite");
        assert!(error.contains(reason), "{change}: {error}");
        assert!(kindex_rows(&machine).is_empty(), "{change}");
    }
}

#[test]
fn a_partial_kindex_export_is_refused_and_retires_nothing() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    fs::create_dir_all(repo.join("notes")).unwrap();
    fs::write(repo.join("notes/export.jsonl"), KINDEX_EXPORT).unwrap();
    machine.ingest(&repo, "kindex", "notes");
    fs::write(
        repo.join("notes/export.jsonl"),
        &KINDEX_EXPORT[..KINDEX_EXPORT.len() - 40],
    )
    .unwrap();
    let error = refusal(&machine, &repo, "notes");
    assert!(error.contains("cannot be read"), "{error}");
    // Nor can two exports say which of them is current.
    fs::write(repo.join("notes/export.jsonl"), KINDEX_EXPORT).unwrap();
    fs::write(repo.join("notes/older.jsonl"), KINDEX_EXPORT).unwrap();
    let error = refusal(&machine, &repo, "notes");
    assert!(error.contains("2 Kindex exports"), "{error}");
    assert_eq!(kindex_rows(&machine).len(), 4);
}

#[test]
fn an_author_an_earlier_kinbase_guessed_is_not_read_back() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    fs::write(repo.join("export.jsonl"), KINDEX_EXPORT).unwrap();
    machine.ingest(&repo, "kindex", "export.jsonl");
    machine
        .ledger()
        .execute(
            "UPDATE observations SET record=json_set(record, '$.provenance', 'human')",
            [],
        )
        .unwrap();
    for (id, row) in kindex_rows(&machine) {
        assert_eq!(row["provenance"], "unknown", "{id}: {row}");
    }
}

/// Kindex's fixture export with only the records `keep` allows, their links to
/// the others dropped, as Kindex writes a narrower export.
fn kindex_export_of(keep: impl Fn(&Value) -> bool) -> String {
    let mut records: Vec<Value> = KINDEX_EXPORT
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(keep)
        .collect();
    let ids: Vec<Value> = records.iter().map(|record| record["id"].clone()).collect();
    for record in &mut records {
        record["edges"]
            .as_array_mut()
            .unwrap()
            .retain(|edge| ids.contains(&edge["to"]));
    }
    records.iter().map(|record| format!("{record}\n")).collect()
}

#[test]
fn a_note_a_narrower_kindex_export_leaves_out_still_stands() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let export = repo.join("export.jsonl");
    // The public export of a graph whose team export went first, and a team
    // export cut off between two records: valid documents that say nothing
    // about the notes they leave out.
    let whole = KINDEX_EXPORT.replacen(
        r#""content": "Never retry a failed webhook.", "intent": "", "status": "active", "audience": "team""#,
        r#""content": "Never retry a failed webhook.", "intent": "", "status": "active", "audience": "public""#,
        1,
    );
    assert_ne!(whole, KINDEX_EXPORT);
    let public = kindex_export_of(|record| record["id"] == "0000000000a4").replacen(
        r#""audience":"team""#,
        r#""audience":"public""#,
        1,
    );
    assert!(public.contains(r#""edges":[]"#), "{public}");
    let cut: String = whole
        .lines()
        .take(2)
        .map(|line| format!("{line}\n"))
        .collect();
    for narrower in [public, cut] {
        fs::write(&export, &whole).unwrap();
        machine.ingest(&repo, "kindex", "export.jsonl");
        let before = kindex_rows(&machine);
        assert_eq!(before.len(), 4);
        fs::write(&export, narrower).unwrap();
        let receipt = machine.ingest(&repo, "kindex", "export.jsonl");
        let after = kindex_rows(&machine);
        for (id, row) in &before {
            for link in ["parents", "contradicts"] {
                let of = |row: &Value| (row[link].clone(), row["attributes"][link].clone());
                assert_eq!(of(&after[id]), of(row), "{id}: {receipt}");
            }
        }
    }
}

#[test]
fn a_note_kindex_says_is_withdrawn_is_retired() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let export = repo.join("export.jsonl");
    fs::write(&export, KINDEX_EXPORT).unwrap();
    machine.ingest(&repo, "kindex", "export.jsonl");
    // a4 was archived and a5 is now for the organization; nothing else is
    // said, and there is nothing left to take.
    let mut withdrawn = kindex_export_of(|record| record["id"] == "0000000000a4").replacen(
        r#""status":"active""#,
        r#""status":"archived""#,
        1,
    );
    withdrawn += &kindex_export_of(|record| record["id"] == "0000000000a5").replacen(
        r#""audience":"team""#,
        r#""audience":"org""#,
        1,
    );
    fs::write(&export, withdrawn).unwrap();
    let receipt = machine.ingest(&repo, "kindex", "export.jsonl");
    let standing: Vec<String> = kindex_rows(&machine).into_keys().collect();
    assert_eq!(standing, ["0000000000a3", "0000000000a6"], "{receipt}");
}

#[test]
fn a_directory_with_two_kindex_exports_is_refused_whatever_their_formats() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let notes = repo.join("notes");
    fs::create_dir_all(&notes).unwrap();
    fs::write(notes.join("export.jsonl"), KINDEX_EXPORT).unwrap();
    machine.ingest(&repo, "kindex", "notes");
    let before = kindex_rows(&machine);
    let sqlite_export = |name: &str, statement: &str| {
        rusqlite::Connection::open(notes.join(name))
            .unwrap()
            .execute_batch(&format!(
                "CREATE TABLE nodes (id TEXT PRIMARY KEY, node_type TEXT, title TEXT,
                     content TEXT, payload BLOB, created_at TEXT);
                 CREATE TABLE edges (src TEXT, dst TEXT, relationship TEXT, reason TEXT);
                 INSERT INTO nodes VALUES ('0000000000a4', 'decision', 'Retries', '{statement}',
                     CAST('{{}}' AS BLOB), '2026-09-01T00:00:00.000Z');"
            ))
            .unwrap();
    };
    sqlite_export("a.sqlite3", "Retry failed webhooks twice.");
    let error = refusal(&machine, &repo, "notes");
    assert!(error.contains("2 Kindex exports"), "{error}");
    assert_eq!(kindex_rows(&machine), before);
    // Alone, the SQLite export leaves the other notes out. That is no more a
    // withdrawal than it is in the format Kindex writes today.
    fs::remove_file(notes.join("export.jsonl")).unwrap();
    machine.ingest(&repo, "kindex", "notes");
    let after = kindex_rows(&machine);
    assert_eq!(after.len(), before.len());
    assert!(after["0000000000a4"]["statement"]
        .as_str()
        .unwrap()
        .contains("twice"));
    // A copy that says the same is the same export. One that differs is not.
    sqlite_export("b.sqlite3", "Retry failed webhooks twice.");
    machine.ingest(&repo, "kindex", "notes");
    sqlite_export("c.sqlite3", "Retry failed webhooks never.");
    let error = refusal(&machine, &repo, "notes");
    assert!(error.contains("2 Kindex exports"), "{error}");
    assert_eq!(kindex_rows(&machine), after);
}

#[test]
fn a_kindex_note_that_does_not_say_where_it_stands_is_never_withdrawn() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let export = repo.join("export.jsonl");
    fs::write(&export, KINDEX_EXPORT).unwrap();
    machine.ingest(&repo, "kindex", "export.jsonl");
    let before = kindex_rows(&machine);
    // One field of a4 at a time: gone, empty, or not a value Kindex writes.
    for (from, to) in [
        (r#""status":"active","#, ""),
        (r#""status":"active""#, r#""status":"""#),
        (r#""status":"active""#, r#""status":null"#),
        (r#""audience":"team","#, ""),
        (r#""audience":"team""#, r#""audience":"everyone""#),
    ] {
        let whole = kindex_export_of(|record| record["id"] != "0000000000a4");
        let a4 = kindex_export_of(|record| record["id"] == "0000000000a4");
        assert!(a4.contains(from), "{a4}");
        let damaged = whole + &a4.replacen(from, to, 1);
        fs::write(&export, damaged).unwrap();
        let text = refusal(&machine, &repo, "export.jsonl");
        assert!(text.contains("has a record that cannot be read"), "{text}");
        assert_eq!(kindex_rows(&machine), before, "{to}");
    }
    // A status from a later Kindex is not a withdrawal either, nor a new note.
    let mut later = kindex_export_of(|record| record["id"] == "0000000000a4").replacen(
        r#""status":"active""#,
        r#""status":"paused""#,
        1,
    );
    later += &kindex_export_of(|record| record["id"] == "0000000000a5");
    fs::write(&export, later).unwrap();
    machine.ingest(&repo, "kindex", "export.jsonl");
    assert_eq!(kindex_rows(&machine), before);
}

fn refusal(machine: &Machine, repo: &Path, source: &str) -> String {
    let output = machine.kinbase(
        repo,
        &[
            "ingest",
            "kindex",
            source,
            "--repo",
            &repo.display().to_string(),
            "--json",
        ],
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{source}: {text}");
    text
}

fn git(repo: &Path, args: &[&str]) -> String {
    let output = spawn(
        Command::new("git")
            .current_dir(repo)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .stdin(std::process::Stdio::null()),
    )
    .wait_with_output()
    .expect("run git");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn commit_file(repo: &Path, path: &str, text: &str, message: &str) -> String {
    let file = repo.join(path);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, text).unwrap();
    git(repo, &["add", "--", path]);
    git(repo, &["commit", "-q", "-m", message]);
    git(repo, &["rev-parse", "HEAD"])
}

fn dispositions(machine: &Machine) -> std::collections::BTreeMap<String, String> {
    let ledger = machine.ledger();
    let mut statement = ledger
        .prepare(
            "SELECT native_id, json_extract(record, '$.disposition'), lifecycle FROM observations WHERE source_kind='git_history'",
        )
        .expect("prepare");
    statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                format!("{}/{}", row.get::<_, String>(1)?, row.get::<_, String>(2)?),
            ))
        })
        .expect("query")
        .map(|row| row.expect("row"))
        .collect()
}

fn merge_feature(repo: &Path, file: &str) -> String {
    commit_file(repo, "base.txt", "base\n", "base");
    git(repo, &["checkout", "-q", "-b", "feat"]);
    commit_file(repo, file, "feature\n", "feature");
    git(repo, &["checkout", "-q", "main"]);
    git(
        repo,
        &[
            "merge",
            "-q",
            "--no-ff",
            "feat",
            "-m",
            "Merge pull request #1 from feat",
        ],
    );
    git(repo, &["rev-parse", "HEAD"])
}

#[test]
fn an_unmerged_revert_branch_withdraws_nothing_on_main() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let merge = merge_feature(&repo, "feature.txt");
    git(&repo, &["checkout", "-q", "-b", "revert-1-feat"]);
    git(&repo, &["revert", "--no-edit", "-m", "1", "HEAD"]);
    git(&repo, &["checkout", "-q", "main"]);
    // A stash and a notes commit are not branch history either.
    fs::write(repo.join("base.txt"), "stashed\n").unwrap();
    git(&repo, &["stash", "-q"]);
    git(&repo, &["notes", "add", "-m", "a note", "HEAD"]);
    machine.ingest(&repo, "git_history", ".");
    let rows = dispositions(&machine);
    assert_eq!(
        rows.get(&format!("commit:{merge}")).map(String::as_str),
        Some("merged/observed"),
        "{rows:?}"
    );
    let stash = git(&repo, &["rev-parse", "refs/stash"]);
    assert!(
        !rows.contains_key(&format!("commit:{stash}")),
        "stash walked: {rows:?}"
    );
}

#[test]
fn a_merge_of_a_non_ascii_path_is_not_reverted_by_the_next_commit() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let merge = merge_feature(&repo, "café.txt");
    commit_file(&repo, "a.txt", "fix typo\n", "fix typo in a");
    machine.ingest(&repo, "git_history", ".");
    let rows = dispositions(&machine);
    assert_eq!(
        rows.get(&format!("commit:{merge}")).map(String::as_str),
        Some("merged/observed"),
        "{rows:?}"
    );
}

#[test]
fn a_real_revert_on_main_is_still_detected() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let merge = merge_feature(&repo, "café.txt");
    git(&repo, &["revert", "--no-edit", "-m", "1", "HEAD"]);
    machine.ingest(&repo, "git_history", ".");
    let rows = dispositions(&machine);
    assert_eq!(
        rows.get(&format!("commit:{merge}")).map(String::as_str),
        Some("reverted/observed"),
        "{rows:?}"
    );
}

#[test]
fn commits_outside_the_history_window_are_not_retired() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    import_history(&machine, &repo, 6010);
    let first = machine.ingest(&repo, "git_history", ".");
    assert_eq!(
        first["next_checkpoint"], "skip:6000",
        "{}",
        first["next_checkpoint"]
    );
    let second = machine.kinbase(
        &repo,
        &[
            "ingest",
            "git_history",
            ".",
            "--repo",
            &repo.display().to_string(),
            "--checkpoint",
            "skip:6000",
            "--json",
        ],
    );
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let second: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert!(second["next_checkpoint"].is_null());
    let absent = second["changed_dispositions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|change| change["to_disposition"] == "absent_source_recorded")
        .count();
    assert_eq!(absent, 0, "page 1 was retired by page 2");
    let rows = dispositions(&machine);
    assert!(rows.values().all(|row| row.ends_with("/observed")));
}

fn github(repo: &Path, name: &str, document: &Value) {
    let directory = repo.join("sources").join("github");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join(name), document.to_string()).unwrap();
}

fn issue(number: i64, updated: &str) -> Value {
    json!({"number": number, "title": format!("Issue {number}"), "body": "Body.", "state": "open", "updatedAt": updated})
}

fn set_mtime(path: &Path, seconds: i64) {
    let output = spawn(
        Command::new("touch")
            .args(["-t", &chrono_stamp(seconds)])
            .arg(path)
            .stdin(std::process::Stdio::null()),
    )
    .wait_with_output()
    .unwrap();
    assert!(output.status.success());
}

fn chrono_stamp(seconds: i64) -> String {
    // touch -t [[CC]YY]MMDDhhmm[.SS], UTC-agnostic enough for ordering.
    let base = 202601010000i64; // 2026-01-01 00:00
    format!("{}", base + seconds)
}

#[test]
fn a_partial_newest_github_export_is_refused_and_retires_nothing() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    github(
        &repo,
        "a.json",
        &json!({"issues": [issue(1, "2026-09-01T00:00:00Z"), issue(2, "2026-09-01T00:00:00Z")]}),
    );
    let first = machine.ingest(&repo, "github_export", "sources/github");
    let identity = first["source_identity"].as_str().unwrap().to_owned();
    let partial = repo.join("sources").join("github").join("b.json");
    fs::write(&partial, "{\"issues\": [").unwrap();
    set_mtime(&repo.join("sources/github/a.json"), 1);
    set_mtime(&partial, 2);
    let refused = machine.kinbase(
        &repo,
        &[
            "ingest",
            "github_export",
            "sources/github",
            "--repo",
            &repo.display().to_string(),
            "--json",
        ],
    );
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stdout).contains("partial export"));
    assert!(
        lifecycles(&machine, &identity)
            .iter()
            .all(|(_, lifecycle)| lifecycle == "observed")
    );

    // An unrelated JSON document beside the export is not a snapshot.
    fs::write(&partial, json!({"generated_by": "tool"}).to_string()).unwrap();
    set_mtime(&partial, 3);
    let again = machine.ingest(&repo, "github_export", "sources/github");
    assert_eq!(
        again["skipped_source_records"]["github_export: JSON document is not an export"],
        1
    );
    assert!(
        lifecycles(&machine, &identity)
            .iter()
            .all(|(_, lifecycle)| lifecycle == "observed")
    );
}

#[test]
fn the_newest_github_export_is_chosen_by_its_own_time() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    // snapshot-10 is newer by content but sorts before snapshot-9 by name, and
    // a checkout gives both the same modification time.
    github(
        &repo,
        "snapshot-9.json",
        &json!({"issues": [issue(1, "2026-09-01T00:00:00Z"), issue(2, "2026-09-01T00:00:00Z")]}),
    );
    github(
        &repo,
        "snapshot-10.json",
        &json!({"exported_at": "2026-09-10T00:00:00Z", "issues": [issue(1, "2026-09-09T00:00:00Z")]}),
    );
    for name in ["snapshot-9.json", "snapshot-10.json"] {
        set_mtime(&repo.join("sources/github").join(name), 5);
    }
    let receipt = machine.ingest(&repo, "github_export", "sources/github");
    let identity = receipt["source_identity"].as_str().unwrap().to_owned();
    let unit_of = |native: &str| {
        receipt["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|observation| observation["native_id"] == native)
            .map(|observation| observation["unit"].clone())
    };
    assert_eq!(
        unit_of("issue:1"),
        Some(json!("sources/github/snapshot-10.json"))
    );
    // issue:2 exists only in the older snapshot: the newest export says it is gone.
    let rows = lifecycles(&machine, &identity);
    assert!(
        rows.contains(&("issue:1".to_owned(), "observed".to_owned())),
        "{rows:?}"
    );
    assert!(
        rows.contains(&("issue:2".to_owned(), "absent".to_owned())),
        "{rows:?}"
    );
}

/// `count` commits on main through fast-import: more than one window.
fn import_history(machine: &Machine, repo: &Path, count: usize) {
    let mut stream = String::new();
    for n in 1..=count {
        let body = format!("{n}\n");
        stream.push_str(&format!(
            "commit refs/heads/main\ncommitter Test <test@example.invalid> {} +0000\ndata {}\nc{n}\n",
            1_700_000_000 + n,
            format!("c{n}\n").len()
        ));
        stream.push_str(&format!(
            "M 100644 inline counter.txt\ndata {}\n{body}\n",
            body.len()
        ));
    }
    let stream_path = machine.root.path().join("history.fast-import");
    fs::write(&stream_path, stream).unwrap();
    let import = spawn(
        Command::new("git")
            .current_dir(repo)
            .args(["fast-import", "--quiet", "--force"])
            .stdin(fs::File::open(&stream_path).unwrap()),
    )
    .wait_with_output()
    .unwrap();
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );
    git(repo, &["checkout", "-q", "-f", "main"]);
}

#[test]
fn a_commit_main_no_longer_reaches_loses_its_main_record() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    import_history(&machine, &repo, 6010);
    let oldest = git(&repo, &["rev-list", "--max-parents=0", "main"]);
    let paged = machine.kinbase(
        &repo,
        &[
            "ingest",
            "git_history",
            ".",
            "--repo",
            &repo.display().to_string(),
            "--checkpoint",
            "skip:6000",
            "--json",
        ],
    );
    assert!(paged.status.success());
    // main is rewritten; only an archive branch keeps the old history.
    git(&repo, &["branch", "archive", "main"]);
    git(&repo, &["checkout", "-q", "--orphan", "fresh"]);
    git(
        &repo,
        &["commit", "-q", "--allow-empty", "-m", "fresh start"],
    );
    git(&repo, &["branch", "-f", "main", "fresh"]);
    git(&repo, &["checkout", "-q", "main"]);
    git(&repo, &["branch", "-D", "fresh"]);
    let receipt = machine.ingest(&repo, "git_history", ".");
    let retired: Vec<_> = receipt["changed_dispositions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|change| change["to_disposition"] == "absent_source_recorded")
        .collect();
    assert!(!retired.is_empty(), "{receipt}");
    let rows = dispositions(&machine);
    assert!(
        rows.get(&format!("commit:{oldest}"))
            .is_some_and(|row| row.ends_with("/absent")),
        "{:?}",
        rows.get(&format!("commit:{oldest}"))
    );
}

#[test]
fn an_empty_headerless_newest_export_is_the_newest() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    github(
        &repo,
        "a.json",
        &json!({"exported_at": "2026-09-01T00:00:00Z", "issues": [issue(1, "2026-09-01T00:00:00Z")]}),
    );
    set_mtime(&repo.join("sources/github/a.json"), 1);
    let first = machine.ingest(&repo, "github_export", "sources/github");
    let identity = first["source_identity"].as_str().unwrap().to_owned();
    github(&repo, "b.json", &json!({"issues": []}));
    machine.ingest(&repo, "github_export", "sources/github");
    let rows = lifecycles(&machine, &identity);
    assert!(
        rows.contains(&("issue:1".to_owned(), "absent".to_owned())),
        "{rows:?}"
    );
}

#[test]
fn an_item_without_a_number_does_not_date_its_export() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    github(
        &repo,
        "a.json",
        &json!({"issues": [issue(1, "2026-09-01T00:00:00Z"),
                            {"title": "no number", "updatedAt": "2030-01-01T00:00:00Z"}]}),
    );
    github(
        &repo,
        "b.json",
        &json!({"issues": [issue(1, "2026-09-10T00:00:00Z"), issue(2, "2026-09-10T00:00:00Z")]}),
    );
    let receipt = machine.ingest(&repo, "github_export", "sources/github");
    let identity = receipt["source_identity"].as_str().unwrap().to_owned();
    let rows = lifecycles(&machine, &identity);
    assert!(
        rows.contains(&("issue:2".to_owned(), "observed".to_owned())),
        "{rows:?}"
    );
}

#[test]
fn a_newest_json_array_is_skipped_not_refused() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    github(
        &repo,
        "a.json",
        &json!({"issues": [issue(1, "2026-09-01T00:00:00Z")]}),
    );
    set_mtime(&repo.join("sources/github/a.json"), 1);
    github(&repo, "b.json", &json!([]));
    let receipt = machine.ingest(&repo, "github_export", "sources/github");
    assert_eq!(
        receipt["skipped_source_records"]["github_export: JSON document is not an export"],
        1
    );
}

/// A shared note as Kindex writes one into `.kin/knowledge.json`.
fn kin_note(id: &str, title: &str, content: &str) -> Value {
    json!({
        "id": id, "type": "decision", "title": title, "content": content,
        "audience": "team", "status": "active", "connections": [], "domains": ["ops"],
        "provenance": {"how": "manual"}, "updated_at": "2026-09-01T00:00:00",
        "verification": {"invalid_at": null, "status": "unverified"}
    })
}

fn kin_shared(repo: &Path, notes: &[Value]) {
    let records: serde_json::Map<String, Value> = notes
        .iter()
        .enumerate()
        .map(|(index, note)| (format!("digest-{index}"), note.clone()))
        .collect();
    fs::create_dir_all(repo.join(".kin")).unwrap();
    fs::write(
        repo.join(".kin/knowledge.json"),
        json!({"schema": "kindex-evidence/1", "records": records}).to_string(),
    )
    .unwrap();
}

/// What each `.kin/` note is now, without the ones withdrawn.
fn kin_rows(machine: &Machine) -> std::collections::BTreeMap<String, Value> {
    let ledger = machine.ledger();
    let mut statement = ledger
        .prepare("SELECT native_id, record FROM observations WHERE lifecycle='observed'")
        .unwrap();
    statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .map(|row| {
            let (id, record) = row.unwrap();
            (id, serde_json::from_str(&record).unwrap())
        })
        .collect()
}

#[test]
fn a_kin_directory_is_indexed_and_kept_without_guessing_an_author() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let mut replaced = kin_note("n2", "Retries", "Retry twice.");
    replaced["connections"] = json!([{"target": "n1", "type": "supersedes"}]);
    let mut ended = kin_note("n3", "Freeze", "Do not deploy on Friday.");
    ended["verification"]["invalid_at"] = json!("2029-01-01T00:00:00+00:00");
    let mut personal = kin_note("n4", "Mine", "PERSONAL-MARKER");
    personal["audience"] = json!("private");
    let mut archived = kin_note("n5", "Gone", "Old news.");
    archived["status"] = json!("archived");
    kin_shared(
        &repo,
        &[
            kin_note("n1", "Retries", "Retry once."),
            replaced,
            ended,
            personal,
            archived,
        ],
    );
    let kin = repo.join(".kin");
    // By hand, so with no ID, and beside a file of another kind.
    fs::write(
        kin.join("rules.jsonl"),
        "{\"title\":\"Wide logs\",\"content\":\"One log line a request.\",\"audience\":\"team\",\"type\":\"constraint\",\"tags\":\"a,b\"}\n",
    )
    .unwrap();
    fs::write(kin.join("config"), "name: repo-a\naudience: team # ours\n").unwrap();
    fs::write(kin.join("README.md"), "# How we work\n\nAsk first.\n").unwrap();
    fs::write(
        kin.join("index.json"),
        json!({"nodes": [{"id": "a"}, {"id": "b"}]}).to_string(),
    )
    .unwrap();
    fs::write(kin.join("picture.png"), "png").unwrap();
    fs::create_dir_all(kin.join("local")).unwrap();
    fs::write(kin.join("local/kindex.db"), "LOCAL-MARKER").unwrap();
    git(&repo, &["add", "-A"]);
    fs::write(kin.join("scratch.md"), "UNTRACKED-MARKER").unwrap();
    let before = fs::read(kin.join("knowledge.json")).unwrap();

    let first = machine.ingest(&repo, "kindex", ".kin");
    assert_eq!(first["observation_count"], 6, "{first}");
    let rows = kin_rows(&machine);
    for (id, row) in &rows {
        assert_eq!(row["provenance"], "unknown", "{id}: {row}");
    }
    assert_eq!(rows["n1"]["attributes"]["superseded_by"], "n2");
    assert_eq!(rows["n2"]["parents"], json!(["n1"]));
    assert_eq!(rows["n3"]["effective_until"], "2029-01-01T00:00:00.000Z");
    assert!(rows.contains_key(".kin/rules.jsonl#Wide logs"), "{rows:?}");
    assert!(rows.contains_key(".kin/README.md"));
    assert!(rows.contains_key(".kin/index.json"));
    let skipped = &first["skipped_source_records"];
    assert_eq!(skipped["kindex: audience is not team or public"], 1);
    assert_eq!(skipped["kindex: node is not active"], 1);
    assert_eq!(skipped["kindex: file is not one this adapter reads"], 1);
    assert_eq!(skipped["kindex: file is not in Git"], 1);
    let kept = format!("{rows:?}{first}");
    for marker in ["PERSONAL-MARKER", "LOCAL-MARKER", "UNTRACKED-MARKER"] {
        assert!(!kept.contains(marker), "{marker}");
    }
    assert_eq!(fs::read(kin.join("knowledge.json")).unwrap(), before);

    // Again finds nothing new, and a note taken out of the file is withdrawn.
    let again = machine.ingest(&repo, "kindex", "./.kin/");
    assert_eq!(again["observation_count"], 0, "{again}");
    kin_shared(&repo, &[kin_note("n1", "Retries", "Retry once.")]);
    machine.ingest(&repo, "kindex", ".kin");
    let rows = kin_rows(&machine);
    assert!(
        rows.contains_key("n1") && !rows.contains_key("n2"),
        "{rows:?}"
    );
}

/// Git's empty blob, listed under the name of a file too large to read.
const EMPTY_LARGE: &str = "100644,e69de29bb2d1d6434b8b29ae775ad8c2e48c5391,.kin/ large.jsonl";

#[test]
fn a_kin_file_that_cannot_be_read_withdraws_nothing() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    kin_shared(&repo, &[kin_note("n1", "Retries", "Retry once.")]);
    fs::write(repo.join(".kin/README.md"), "# How we work\n").unwrap();
    git(&repo, &["add", "-A"]);
    machine.ingest(&repo, "kindex", ".kin");
    // A merge left its markers in the shared file.
    fs::write(repo.join(".kin/knowledge.json"), "<<<<<<< ours\n{").unwrap();
    let broken = machine.ingest(&repo, "kindex", ".kin");
    assert_eq!(
        broken["skipped_source_records"]["kindex: .kin/knowledge.json cannot be read"],
        1
    );
    assert!(kin_rows(&machine).contains_key("n1"));
    let error = refusal(&machine, &repo, ".kin/README.md");
    assert!(error.contains("Ingest the `.kin` directory"), "{error}");
    // A file past the size bound does not stop the ones beside it.
    kin_shared(&repo, &[kin_note("n2", "Logs", "Wide.")]);
    let large = fs::File::create(repo.join(".kin/ large.jsonl")).unwrap();
    large.set_len(1 << 40).unwrap();
    git(
        &repo,
        &["update-index", "--add", "--cacheinfo", EMPTY_LARGE],
    );
    let beside = machine.ingest(&repo, "kindex", ".kin");
    assert_eq!(
        beside["skipped_source_records"]["kindex: .kin/ large.jsonl cannot be read"], 1,
        "{beside}"
    );
    let rows = kin_rows(&machine);
    assert!(
        rows.contains_key("n1") && rows.contains_key("n2"),
        "{rows:?}"
    );
}

#[test]
fn a_tracked_kin_file_out_of_reach_withdraws_nothing_until_git_drops_it() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let kin = repo.join(".kin");
    kin_shared(&repo, &[kin_note("n1", "Retries", "Retry once.")]);
    let rule = "{\"id\":\"n2\",\"title\":\"Logs\",\"content\":\"Wide.\",\"audience\":\"team\"}\n";
    fs::write(kin.join("rules.jsonl"), rule).unwrap();
    git(&repo, &["add", "-A"]);
    machine.ingest(&repo, "kindex", ".kin");

    let unread = "kindex: .kin/rules.jsonl cannot be read";
    fs::remove_file(kin.join("rules.jsonl")).unwrap();
    let missing = machine.ingest(&repo, "kindex", ".kin");
    assert_eq!(missing["skipped_source_records"][unread], 1, "{missing}");
    assert!(kin_rows(&machine).contains_key("n2"));
    std::os::unix::fs::symlink("nowhere", kin.join("rules.jsonl")).unwrap();
    let linked = machine.ingest(&repo, "kindex", ".kin");
    assert_eq!(linked["skipped_source_records"][unread], 1, "{linked}");
    assert!(kin_rows(&machine).contains_key("n2"));

    git(&repo, &["rm", "-qf", "--cached", ".kin/rules.jsonl"]);
    machine.ingest(&repo, "kindex", ".kin");
    let rows = kin_rows(&machine);
    assert!(
        rows.contains_key("n1") && !rows.contains_key("n2"),
        "{rows:?}"
    );
}

#[test]
fn a_kin_page_is_taken_only_when_a_tracked_config_shares_the_directory() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let kin = repo.join(".kin");
    let page = ".kin/README.md";
    kin_shared(&repo, &[kin_note("n1", "Retries", "Retry once.")]);
    fs::write(kin.join("README.md"), "# How we work\n").unwrap();
    git(&repo, &["add", "-A"]);
    fs::write(kin.join("config"), "audience: team\n").unwrap();
    // The settings are not in Git, so they share nothing.
    machine.ingest(&repo, "kindex", ".kin");
    assert!(!kin_rows(&machine).contains_key(page));
    fs::write(kin.join("config"), "name: repo-a\n").unwrap();
    git(&repo, &["add", "-A"]);
    machine.ingest(&repo, "kindex", ".kin");
    assert!(!kin_rows(&machine).contains_key(page));

    fs::write(kin.join("config"), "audience: public\n").unwrap();
    machine.ingest(&repo, "kindex", ".kin");
    assert!(kin_rows(&machine).contains_key(page));
    // Settings behind a link say nothing, so the page is neither read nor withdrawn.
    fs::rename(kin.join("config"), repo.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink("../elsewhere", kin.join("config")).unwrap();
    let linked = machine.ingest(&repo, "kindex", ".kin");
    let unread = "kindex: .kin/config cannot be read";
    assert_eq!(linked["skipped_source_records"][unread], 1, "{linked}");
    assert!(kin_rows(&machine).contains_key(page));

    fs::remove_file(kin.join("config")).unwrap();
    fs::write(kin.join("config"), "audience: private\n").unwrap();
    machine.ingest(&repo, "kindex", ".kin");
    assert!(!kin_rows(&machine).contains_key(page));
}

#[test]
fn versions_of_a_kin_note_that_cannot_be_ordered_are_both_kept() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let mut early = kin_note("n1", "Retries", "Retry once.");
    early["updated_at"] = json!("2026-08-01T00:00:00");
    kin_shared(
        &repo,
        &[
            early,
            kin_note("n1", "Retries", "Retry twice."),
            kin_note("n1", "Retries", "Never retry."),
        ],
    );
    git(&repo, &["add", "-A"]);
    let receipt = machine.ingest(&repo, "kindex", ".kin");
    assert_eq!(receipt["observation_count"], 2, "{receipt}");
    assert_eq!(
        receipt["skipped_source_records"]["kindex: an earlier version of a note"],
        1
    );
    let rows = format!("{:?}", kin_rows(&machine));
    assert!(rows.contains("Retry twice.") && rows.contains("Never retry."));
    assert!(!rows.contains("Retry once."), "{rows}");
}

#[test]
fn only_the_latest_version_of_a_kin_note_speaks() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let at = |id: &str, content: &str, time: &str| {
        let mut note = kin_note(id, id, content);
        note["updated_at"] = json!(time);
        note
    };
    let mut archived = at("n1", "Closed.", "2026-09-02T00:00:00");
    archived["status"] = json!("archived");
    // Later on the clock, and earlier in fact.
    let mut early = at("n2", "Early.", "2026-09-01T09:00:00+09:00");
    early["connections"] = json!([{"target": "n3", "type": "supersedes"}]);
    let mut undated = kin_note("n4", "n4", "Undated.");
    undated.as_object_mut().unwrap().remove("updated_at");
    kin_shared(
        &repo,
        &[
            at("n1", "Open.", "2026-09-01T00:00:00"),
            archived,
            early,
            at("n2", "Late.", "2026-09-01T03:00:00+00:00"),
            at("n3", "Stands.", "2026-09-01T00:00:00"),
            at("n4", "Dated.", "2026-09-01T00:00:00"),
            undated,
        ],
    );
    git(&repo, &["add", "-A"]);
    machine.ingest(&repo, "kindex", ".kin");
    let rows = kin_rows(&machine);
    assert!(!rows.contains_key("n1"), "{rows:?}");
    assert_eq!(rows["n2"]["statement"], "Late.");
    assert!(
        rows["n3"]["attributes"]["superseded_by"].is_null(),
        "{rows:?}"
    );
    assert_eq!(
        rows.keys().filter(|id| id.starts_with("n4")).count(),
        2,
        "{rows:?}"
    );
}

#[test]
fn a_note_put_back_as_it_was_stands_again() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let once = kin_note("n1", "Retries", "Retry once.");
    let twice = kin_note("n1", "Retries", "Retry twice.");
    for note in [&once, &twice, &once, &twice] {
        kin_shared(&repo, &[note.clone()]);
        git(&repo, &["add", "-A"]);
        let receipt = machine.ingest(&repo, "kindex", ".kin");
        let ledger = machine.ledger();
        let standing: Vec<String> = ledger
            .prepare("SELECT record FROM observations WHERE lifecycle='observed'")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(standing.len(), 1, "{standing:?}");
        let expected = note["content"].as_str().unwrap();
        assert!(standing[0].contains(expected), "{standing:?}");
        assert_eq!(receipt["state_changed"], true, "{receipt}");
    }
}

/// Two files can hold the same text, and that says nothing about which version
/// of either one stands.
#[test]
fn a_file_put_back_stands_alone_beside_one_that_matches_its_edit() {
    let machine = Machine::new();
    let repo = machine.repository("repo-a", REPO_A);
    let adr = |body: &str| format!("---\nadr: 1\ntitle: Retries\nstatus: accepted\n---\n{body}\n");
    let (once, twice) = (adr("Retry once."), adr("Retry twice."));
    fs::create_dir_all(repo.join("adr")).unwrap();
    fs::write(repo.join("adr/0002-b.md"), &twice).unwrap();
    for text in [&once, &twice, &once] {
        fs::write(repo.join("adr/0001-a.md"), text).unwrap();
        git(&repo, &["add", "-A"]);
        machine.ingest(&repo, "docs_adr", "adr");
    }
    let ledger = machine.ledger();
    let standing: Vec<(String, String)> = ledger
        .prepare("SELECT native_id, record FROM observations WHERE lifecycle='observed'")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .filter(|(id, _): &(String, String)| id.contains("0001-a"))
        .collect();
    assert_eq!(standing.len(), 1, "{standing:?}");
    assert!(standing[0].1.contains("Retry once."), "{standing:?}");
}
