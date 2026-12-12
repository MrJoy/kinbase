//! A statement the Personal store already holds is not signed again.
//!
//! Each prompt that repeated a statement used to add one signed event: one
//! store held 61,216 events for 19,260 facts.

mod support;

use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use support::SpawnAlone;
use tempfile::TempDir;

struct World {
    temp: TempDir,
    home: PathBuf,
    personal: PathBuf,
    repo: PathBuf,
}

fn world() -> World {
    let temp = TempDir::new().expect("tempdir");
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
        temp,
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

fn observe(world: &World, session: &str, text: &str) -> Value {
    let now = chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();
    let event = world.temp.path().join(format!("{session}.jsonl"));
    fs::write(
        &event,
        format!(
            "{}\n",
            json!({"id": "m1", "role": "user", "text": text, "observed_at": now,
                   "source_kind": "claude_jsonl"})
        ),
    )
    .expect("event");
    ok(&kinbase(
        world,
        &[
            "session",
            "observe",
            session,
            "--event",
            event.to_str().expect("utf-8"),
            "--json",
        ],
    ))
}

/// The one Personal receipt an observation produced.
fn personal_receipt(observed: &Value) -> Value {
    let receipts: Vec<&Value> = observed["admissions"]
        .as_array()
        .expect("admissions")
        .iter()
        .filter(|receipt| receipt["destination"] == "personal")
        .collect();
    assert_eq!(receipts.len(), 1, "{observed}");
    receipts[0].clone()
}

fn event_count(root: &Path) -> usize {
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

const STATEMENT: &str = "The revoked-identity test then failed.";

#[test]
fn a_statement_the_personal_store_holds_is_not_signed_again() {
    let world = world();
    let first = personal_receipt(&observe(&world, "session-a", STATEMENT));
    let second = personal_receipt(&observe(&world, "session-b", STATEMENT));
    assert_eq!(first["state"], "committed", "{first}");
    assert_eq!(second["state"], "committed", "{second}");
    assert_ne!(first["candidate_id"], second["candidate_id"]);
    assert_ne!(first["receipt_id"], second["receipt_id"]);
    assert!(first.get("reused").is_none(), "{first}");
    assert_eq!(second["reused"], true, "{second}");
    assert_eq!(second["event_id"], first["event_id"]);
    assert_eq!(second["event_digest"], first["event_digest"]);
    assert_eq!(second["fact_id"], first["fact_id"]);
    assert_eq!(event_count(&world.personal), 1);

    // Each session's Stop finds its receipt settled and signs nothing.
    for session in ["session-a", "session-b"] {
        ok(&kinbase(
            &world,
            &["session", "checkpoint", session, "--json"],
        ));
    }
    assert_eq!(event_count(&world.personal), 1);
}

#[test]
fn a_different_statement_is_signed_on_its_own() {
    let world = world();
    let first = personal_receipt(&observe(&world, "session-a", STATEMENT));
    let other = "The expired-token test then failed.";
    let second = personal_receipt(&observe(&world, "session-b", other));
    assert!(second.get("reused").is_none(), "{second}");
    assert_ne!(second["event_id"], first["event_id"]);
    assert_eq!(event_count(&world.personal), 2);
}

#[test]
fn an_event_that_is_gone_is_not_held() {
    let world = world();
    observe(&world, "session-a", STATEMENT);
    fs::remove_dir_all(world.personal.join("events")).expect("remove events");
    let second = personal_receipt(&observe(&world, "session-b", STATEMENT));
    assert!(second.get("reused").is_none(), "{second}");
    assert_eq!(event_count(&world.personal), 1);
}

#[test]
fn two_stops_admitting_one_candidate_sign_it_once() {
    let world = world();
    observe(&world, "session-a", STATEMENT);
    // Leave the candidate unadmitted, as a prompt whose worker had not yet
    // admitted it when the Stop came.
    fs::remove_dir_all(world.personal.join("events")).expect("remove events");
    fs::remove_file(world.personal.join("proposal-decisions.jsonl")).expect("remove receipts");
    let stops: Vec<_> = (0..4)
        .map(|_| {
            Command::new(env!("CARGO_BIN_EXE_kinbase"))
                .current_dir(&world.repo)
                .args(["session", "checkpoint", "session-a", "--json"])
                .env("HOME", &world.home)
                .env("XDG_CONFIG_HOME", world.home.join(".config"))
                .env("XDG_STATE_HOME", world.home.join(".state"))
                .env_remove("CLAUDE_CONFIG_DIR")
                .env_remove("CODEX_HOME")
                .env_remove("KINBASE_COMPANY_URL")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn_alone()
                .expect("spawn checkpoint")
        })
        .collect();
    for stop in stops {
        ok(&stop.wait_with_output().expect("checkpoint"));
    }
    assert_eq!(event_count(&world.personal), 1);
    let receipts =
        fs::read_to_string(world.personal.join("proposal-decisions.jsonl")).expect("receipts");
    let committed: Vec<Value> = receipts
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("receipt"))
        .filter(|receipt| receipt["state"] == "committed")
        .collect();
    assert_eq!(committed.len(), 1, "{receipts}");
}

fn receipts(world: &World) -> Vec<Value> {
    fs::read_to_string(world.personal.join("proposal-decisions.jsonl"))
        .expect("receipts")
        .lines()
        .map(|line| serde_json::from_str(line).expect("receipt"))
        .collect()
}

#[test]
fn compaction_collapses_repeats_an_older_store_holds() {
    let world = world();
    let first = personal_receipt(&observe(&world, "session-a", STATEMENT));
    // As an older store holds it: receipts without the event digest, so the
    // next admission of the statement signs it again.
    let decisions = world.personal.join("proposal-decisions.jsonl");
    let stripped: String = receipts(&world)
        .into_iter()
        .map(|mut receipt| {
            receipt
                .as_object_mut()
                .expect("object")
                .remove("event_digest");
            format!("{}\n", kinbase::json::canonical_text(&receipt))
        })
        .collect();
    fs::write(&decisions, stripped).expect("strip digests");
    let second = personal_receipt(&observe(&world, "session-b", STATEMENT));
    assert_ne!(second["event_id"], first["event_id"]);
    assert_eq!(event_count(&world.personal), 2);

    let planned = ok(&kinbase(&world, &["compact-facts", "--json"]));
    assert_eq!(planned["status"], "planned", "{planned}");
    assert_eq!(planned["personal"]["events_to_delete"], 1, "{planned}");
    assert_eq!(planned["receipts_to_amend"], 2, "{planned}");
    assert_eq!(event_count(&world.personal), 2);

    let applied = ok(&kinbase(&world, &["compact-facts", "--apply", "--json"]));
    assert_eq!(applied["personal"]["events_deleted"], 1, "{applied}");
    assert_eq!(event_count(&world.personal), 1);
    let committed: Vec<Value> = receipts(&world)
        .into_iter()
        .filter(|receipt| receipt["state"] == "committed")
        .collect();
    assert_eq!(committed.len(), 2);
    for receipt in &committed {
        assert_eq!(receipt["event_id"], first["event_id"], "{receipt}");
        assert_eq!(receipt["event_digest"], first["event_digest"], "{receipt}");
    }
    let moved = committed
        .iter()
        .find(|receipt| receipt["candidate_id"] == second["candidate_id"])
        .expect("second receipt");
    assert_eq!(moved["reused"], true);

    // The digest it learned lets the next admission hold the event.
    let third = personal_receipt(&observe(&world, "session-c", STATEMENT));
    assert_eq!(third["reused"], true, "{third}");
    assert_eq!(third["event_id"], first["event_id"]);
    assert_eq!(event_count(&world.personal), 1);

    let again = ok(&kinbase(&world, &["compact-facts", "--json"]));
    assert_eq!(again["personal"]["events_to_delete"], 0, "{again}");
    assert_eq!(again["receipts_to_amend"], 0, "{again}");
}
