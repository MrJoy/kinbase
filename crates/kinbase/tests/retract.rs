//! `kinbase retract` withdraws what a harness-written prompt became and
//! leaves the person's own prompts alone.

mod support;

use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use support::SpawnAlone;
use tempfile::TempDir;

struct World {
    home: PathBuf,
    personal: PathBuf,
    repo: PathBuf,
}

fn world(temp: &TempDir) -> World {
    let home = temp.path().join("home");
    let personal = temp.path().join("personal");
    fs::create_dir_all(&personal).expect("personal");
    fs::set_permissions(&personal, fs::Permissions::from_mode(0o700)).expect("chmod");
    let config = home.join(".config").join("kinbase").join("config.toml");
    fs::create_dir_all(config.parent().expect("parent")).expect("config dir");
    fs::write(
        &config,
        format!(
            "schema_version = \"1\"\n\n[personal]\ndata_root = \"{}\"\n",
            personal.display()
        ),
    )
    .expect("config");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).expect("chmod config");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo");
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status_alone()
            .expect("git")
            .success()
    );
    World {
        home,
        personal,
        repo,
    }
}

fn kinbase(world: &World, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&world.repo)
        .args(args)
        .env("HOME", &world.home)
        .env("XDG_CONFIG_HOME", world.home.join(".config"))
        .env("XDG_STATE_HOME", world.home.join(".state"))
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .env_remove("KINBASE_COMPANY_URL")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output_alone()
        .expect("run kinbase")
}

fn ok(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("json")
}

fn lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .map(|text| text.lines().map(str::to_owned).collect())
        .unwrap_or_default()
}

fn event_files(root: &Path) -> usize {
    fn walk(path: &Path) -> usize {
        fs::read_dir(path)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|entry| {
                        let path = entry.path();
                        if path.is_dir() { walk(&path) } else { 1 }
                    })
                    .sum()
            })
            .unwrap_or(0)
    }
    walk(&root.join("events"))
}

const TYPED: &str = "We decided to keep the retry budget at three attempts.";
const NOTIFICATION: &str = "<task-notification> <task-id>a1</task-id> <status>completed</status> \
    <result>Nothing is merged. The revoked-identity test then failed.</result> </task-notification>";

/// Observe one typed prompt and one task notification in session `s1`.
fn observe_both(world: &World, temp: &TempDir) {
    let now = chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();
    let record = |id: &str, text: &str| {
        json!({"id": id, "role": "user", "text": text, "observed_at": now,
               "source_kind": "claude_jsonl"})
        .to_string()
    };
    let events = temp.path().join("events.jsonl");
    fs::write(
        &events,
        format!(
            "{}\n{}\n",
            record("typed-1", TYPED),
            record("notification-1", NOTIFICATION)
        ),
    )
    .expect("events");
    ok(&kinbase(
        world,
        &[
            "session",
            "observe",
            "s1",
            "--event",
            events.to_str().unwrap(),
            "--json",
        ],
    ));
}

#[test]
fn a_harness_turn_is_retracted_and_a_typed_prompt_stays() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    observe_both(&world, &temp);
    let ledgers = [
        "observations.jsonl",
        "session-events.jsonl",
        "atoms.jsonl",
        "candidates.jsonl",
        "proposal-decisions.jsonl",
    ];
    let before: Vec<Vec<String>> = ledgers
        .iter()
        .map(|name| lines(&world.personal.join(name)))
        .collect();
    assert_eq!(before[0].len(), 2, "both prompts were observed");
    assert!(
        before[3]
            .iter()
            .any(|line| line.contains("revoked-identity")),
        "the notification minted candidates: {:?}",
        before[3]
    );
    let events_before = event_files(&world.personal);
    assert!(events_before > 0, "candidates were admitted as events");

    // A dry run reports and writes nothing.
    let planned = ok(&kinbase(&world, &["retract", "--harness-turns", "--json"]));
    assert_eq!(planned["observation_count"], 1, "{planned}");
    assert_eq!(planned["applied"], false);
    let personal_events = planned["admitted_events"]["personal"].as_u64().unwrap_or(0);
    assert!(personal_events > 0, "{planned}");
    for (name, lines_before) in ledgers.iter().zip(&before) {
        assert_eq!(&lines(&world.personal.join(name)), lines_before, "{name}");
    }
    assert_eq!(event_files(&world.personal), events_before);
    assert!(!world.personal.join("retractions.jsonl").exists());

    let applied = ok(&kinbase(
        &world,
        &[
            "retract",
            "--harness-turns",
            "--reason",
            "harness turn",
            "--apply",
            "--json",
        ],
    ));
    assert_eq!(applied["retractions_recorded"], 1, "{applied}");
    assert_eq!(
        applied["personal_events_deleted"], personal_events,
        "{applied}"
    );
    assert_eq!(
        event_files(&world.personal) as u64,
        events_before as u64 - personal_events
    );
    for name in ledgers {
        let after = lines(&world.personal.join(name));
        assert!(
            after
                .iter()
                .all(|line| !line.contains("revoked-identity") && !line.contains("notification-1")),
            "{name} still holds the notification: {after:?}"
        );
    }
    let observations = lines(&world.personal.join("observations.jsonl"));
    assert_eq!(observations.len(), 1, "the typed prompt stays");
    assert!(observations[0].contains("typed-1"));
    let typed_atoms = |ledger: &[String]| {
        ledger
            .iter()
            .filter(|line| line.contains("retry budget"))
            .cloned()
            .collect::<Vec<_>>()
    };
    assert!(
        !typed_atoms(&before[2]).is_empty(),
        "the typed prompt became atoms"
    );
    assert_eq!(
        typed_atoms(&lines(&world.personal.join("atoms.jsonl"))),
        typed_atoms(&before[2]),
        "the typed prompt's atoms stay"
    );
    let retractions = lines(&world.personal.join("retractions.jsonl"));
    assert_eq!(retractions.len(), 1);
    let record: Value = serde_json::from_str(&retractions[0]).expect("record");
    assert_eq!(record["message_id"], "notification-1");
    assert_eq!(record["session_id"], "s1");
    assert_eq!(record["selector"], "harness-turn");
    assert_eq!(record["reason"], "harness turn");

    // Applying again finds nothing left to retract.
    let again = ok(&kinbase(
        &world,
        &["retract", "--harness-turns", "--apply", "--json"],
    ));
    assert_eq!(again["observation_count"], 0, "{again}");
    assert_eq!(again["retractions_recorded"], 0);
    assert_eq!(lines(&world.personal.join("retractions.jsonl")).len(), 1);
}

#[test]
fn a_prompt_is_retracted_by_its_message_id() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    observe_both(&world, &temp);
    let applied = ok(&kinbase(
        &world,
        &["retract", "--message", "typed-1", "--apply", "--json"],
    ));
    assert_eq!(applied["observation_count"], 1, "{applied}");
    assert_eq!(applied["selectors"]["message"], 1);
    let observations = lines(&world.personal.join("observations.jsonl"));
    assert_eq!(observations.len(), 1);
    assert!(observations[0].contains("notification-1"));
}

#[test]
fn retract_without_a_selector_is_refused() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let output = kinbase(&world, &["retract", "--apply"]);
    assert!(!output.status.success());
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(said.contains("retract needs a selector"), "{said}");
}
