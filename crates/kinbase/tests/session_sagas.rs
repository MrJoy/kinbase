//! Session admissions and fan-out sagas as a user runs them.
//!
//! - A message holding hard-blocking material yields no candidate at all.
//! - Outside a certified repository a Codebase-routed atom is not an error.
//! - `status` closes only its own repository's overdue apologies, writes the
//!   terminal event at the repository root, and the orphaned claim is
//!   withdrawn by the reducer.
//! - A statement the repository already holds is not committed again.
//! - `session abandon-fanout` settles only the named Company destination's
//!   unfinished fan-outs as refused, and only with `--apply`.

mod support;

use kinbase::crypto::PrivateKey;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use support::SpawnAlone;
use tempfile::TempDir;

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

fn jsonl(values: &[Value]) -> Vec<u8> {
    values
        .iter()
        .map(|value| format!("{}\n", kinbase::json::canonical_text(value)))
        .collect::<String>()
        .into_bytes()
}

fn now() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

fn observe(temp: &Path, text: &str) -> Value {
    observe_with(temp, text, None)
}

/// `session observe` of one message, optionally under a user config whose
/// scanner registry lists `canary`.
fn observe_with(temp: &Path, text: &str, canary: Option<&str>) -> Value {
    let home = temp.join("home");
    let state = temp.join("state");
    let workdir = temp.join("work");
    for directory in [&home, &state, &workdir] {
        fs::create_dir_all(directory).expect("dir");
    }
    if let Some(canary) = canary {
        let config = home.join(".config/kinbase");
        let personal = temp.join("personal");
        fs::create_dir_all(&personal).expect("personal");
        private_write(
            &config.join("canaries.txt"),
            format!("{canary}\n").as_bytes(),
        );
        private_write(
            &config.join("config.toml"),
            format!(
                "schema_version = \"1\"\n\n[personal]\ndata_root = \"{}\"\n\n[scanner]\ncanary_file = \"{}\"\n",
                personal.display(),
                config.join("canaries.txt").display()
            )
            .as_bytes(),
        );
    }
    let event = temp.join("event.jsonl");
    fs::write(
        &event,
        jsonl(&[json!({"id": "m1", "role": "user", "text": text,
                       "observed_at": now(), "source_kind": "codex_jsonl"})]),
    )
    .expect("event");
    let output = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&workdir)
        .args(["session", "observe", "session-1", "--json", "--event"])
        .arg(&event)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_STATE_HOME", &state)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run kinbase");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    serde_json::from_slice(&output.stdout).expect("observe JSON")
}

#[test]
fn a_message_with_a_secret_yields_no_candidate_at_all() {
    let clean = TempDir::new().expect("tempdir");
    let observed = observe(
        clean.path(),
        "The retry scheduler must cap backoff at 30 seconds.",
    );
    assert_eq!(observed["status"], "observed");
    assert!(
        observed["candidate_count"].as_u64().unwrap_or(0) >= 1,
        "{observed}"
    );

    let tainted = TempDir::new().expect("tempdir");
    let observed = observe(
        tainted.path(),
        "The retry scheduler must cap backoff at 30 seconds. My password: hunter2hunter2",
    );
    assert_eq!(observed["candidate_count"], 0, "{observed}");
    assert_eq!(observed["admissions"], json!([]));
    let atoms = fs::read_to_string(
        tainted
            .path()
            .join("state/kinbase/codebase-personal/atoms.jsonl"),
    )
    .expect("atoms ledger");
    for line in atoms.lines() {
        let atom: Value = serde_json::from_str(line).expect("atom");
        assert_eq!(atom["hard_blocked"], true, "{atom}");
        assert_eq!(atom["eligible_destinations"], json!([]), "{atom}");
    }
}

#[test]
fn a_registered_canary_blocks_the_whole_message() {
    let temp = TempDir::new().expect("tempdir");
    let observed = observe_with(
        temp.path(),
        "The retry scheduler must cap backoff at 30 seconds. Project kxbluefalcon41 ships Friday.",
        Some("kxbluefalcon41"),
    );
    assert_eq!(observed["candidate_count"], 0, "{observed}");
}

struct Certified {
    _temp: TempDir,
    home: PathBuf,
    config_home: PathBuf,
    personal: PathBuf,
    repo: PathBuf,
    maintainer: PrivateKey,
    root_key: PrivateKey,
}

const REPOSITORY: &str = "01234567-89ab-cdef-0123-456789abcdef";
const OTHER_REPOSITORY: &str = "fedcba98-7654-3210-fedc-ba9876543210";

fn certified() -> Certified {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path();
    let home = root.join("home");
    let config_home = root.join("config-home");
    let config = config_home.join("kinbase");
    let personal = root.join("personal");
    let repo = root.join("repository");
    for directory in [&home, &config, &personal] {
        fs::create_dir_all(directory).expect("dir");
    }
    let root_key = PrivateKey::generate();
    let maintainer = PrivateKey::generate();
    private_write(
        &config.join("root-public.key"),
        format!("{}\n", root_key.public().to_hex()).as_bytes(),
    );
    private_write(&config.join("facts.token"), b"facts-token\n");
    private_write(
        &config.join("maintainer.key"),
        format!("{}\n", maintainer.to_seed_text()).as_bytes(),
    );
    let quoted = |path: &Path| format!("\"{}\"", path.display());
    private_write(
        &config.join("config.toml"),
        format!(
            "schema_version = \"1\"\n\n[personal]\ndata_root = {}\n\n[company]\nurl = \"http://127.0.0.1:1\"\nfacts_token_file = {}\nroot_public_key_file = {}\ncache_root = {}\nmaintainer_key_file = {}\n",
            quoted(&personal),
            quoted(&config.join("facts.token")),
            quoted(&config.join("root-public.key")),
            quoted(&root.join("company-cache")),
            quoted(&config.join("maintainer.key")),
        )
        .as_bytes(),
    );
    let git = Command::new("git")
        .args(["init", "--initial-branch=main"])
        .arg(&repo)
        .output_alone()
        .expect("git init");
    assert!(git.status.success());
    fs::create_dir_all(repo.join("src")).expect("subdirectory");
    let certificate = root_key
        .sign_document(
            "repo-certificate",
            &json!({
                "schema": "kinbase-repo-certificate/1",
                "repository_uuid": REPOSITORY,
                "issued_at": "2026-09-07T12:00:00.000Z",
                "company_id": "company-test"
            }),
        )
        .expect("certificate");
    let certificate_file = root.join("certificate.json");
    private_write(
        &certificate_file,
        kinbase::json::canonical_text(&certificate).as_bytes(),
    );
    let init = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args(["repo", "init", "--json", "--repo"])
        .arg(&repo)
        .arg("--certificate")
        .arg(&certificate_file)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("repo init");
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    Certified {
        _temp: temp,
        home,
        config_home,
        personal,
        repo,
        maintainer,
        root_key,
    }
}

fn status_from(world: &Certified, directory: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(directory)
        .args(["status", "--json", "--repo"])
        .arg(directory)
        .env("HOME", &world.home)
        .env("XDG_CONFIG_HOME", &world.config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run kinbase status")
}

/// A maintainer-signed Codebase claim, as a committed fan-out sibling
/// leaves it.
fn plant_orphan(world: &Certified) -> (String, String) {
    let statement = "The retry scheduler caps backoff at 30 seconds.";
    let fact_id = kinbase::model::fact_id("codebase", "host-session", statement);
    let logical_key = kinbase::model::logical_key("codebase", "host-session", &fact_id);
    let asserted_at = "2026-09-10T00:00:00.000Z";
    let event_id = kinbase::model::event_id(
        &fact_id,
        &kinbase::model::semantic_digest(statement),
        asserted_at,
        &world.maintainer.public().to_hex(),
    );
    let document = json!({
        "schema": kinbase::model::EVENT_SCHEMA,
        "event_id": event_id,
        "store_kind": "codebase",
        "authority_id": "repository-maintainer",
        "authority_scope": "host-session",
        "repository_id": REPOSITORY,
        "fact_id": fact_id,
        "logical_key": logical_key,
        "atom_kind": "constraint",
        "scope": "host-session",
        "statement": statement,
        "evidence_refs": ["cand_orphan"],
        "asserted_at": asserted_at,
        "effective_from": asserted_at,
        "disposition": "current",
        "distortion": {"trigger": "dependent decision", "loss_if_absent": 8000, "rationale": "test"},
        "parents": [], "supersedes": [], "redundancy_with": [], "complements": [],
        "company_refs": [], "authority_snapshot_cursor": "0", "confidence": 8000,
        "standing": "present", "provenance": "human"
    });
    let signed = world
        .maintainer
        .sign_document("fact-event", &document)
        .expect("sign");
    let event = kinbase::model::FactEvent::from_value(&signed).expect("event");
    kinbase::store::write_content_addressed_event(&world.repo.join(".kin"), &event)
        .expect("write event");
    (event_id, logical_key)
}

fn apology(id: &str, repository: &str, orphan: &str, logical_key: &str) -> Value {
    json!({
        "apology_id": id,
        "candidate_id": format!("cand_{id}"),
        "state": "awaiting_reconcile_or_abandon",
        "committed_destination": format!("codebase:{repository}"),
        "repository_uuid": repository,
        "response_due_at": "2026-09-11T00:00:00.000Z",
        "closing_authority": format!("maintainer-of-{id}"),
        "closing_authority_role": "repository-maintainer",
        "orphaned_event_id": orphan,
        "orphaned_logical_key": logical_key,
        "unknown_id": format!("unknown_{id}")
    })
}

fn events_under(root: &Path) -> Vec<Value> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(root) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(events_under(&path));
        } else if path
            .extension()
            .is_some_and(|extension| extension == "json")
            && let Ok(value) = serde_json::from_slice(&fs::read(&path).expect("read"))
        {
            found.push(value);
        }
    }
    found
}

#[test]
fn status_closes_only_its_own_overdue_apologies_at_the_repository_root() {
    let world = certified();
    let (orphan, logical_key) = plant_orphan(&world);
    private_write(
        &world.personal.join("apologies.jsonl"),
        &jsonl(&[
            apology("apology_here", REPOSITORY, &orphan, &logical_key),
            apology(
                "apology_elsewhere",
                OTHER_REPOSITORY,
                "event_x",
                "logical_x",
            ),
        ]),
    );

    // Company is deliberately unreachable: the report is still printed, with
    // the degraded-safe exit.
    let subdirectory = world.repo.join("src");
    let output = status_from(&world, &subdirectory);
    assert_eq!(
        output.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("orphan-abandonment-failed"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !subdirectory.join(".kin").exists(),
        "a stray .kin tree was written in the subdirectory"
    );

    let terminal: Vec<Value> = events_under(&world.repo.join(".kin/events"))
        .into_iter()
        .filter(|event| event["disposition"] == "orphan_abandoned")
        .collect();
    assert_eq!(terminal.len(), 1, "{terminal:?}");
    assert_eq!(terminal[0]["repository_id"], REPOSITORY);
    assert_eq!(terminal[0]["apology_id"], "apology_here");
    assert_eq!(terminal[0]["parents"], json!([orphan]));

    let apologies = fs::read_to_string(world.personal.join("apologies.jsonl")).expect("apologies");
    let abandoned: Vec<String> = apologies
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("apology"))
        .filter(|record| record["state"] == "abandoned")
        .map(|record| record["apology_id"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(abandoned, ["apology_here"]);

    // The reducer withdraws the orphaned claim, and the report says so.
    let report: Value = serde_json::from_slice(&output.stdout).expect("status JSON");
    let row = report["events"]
        .as_array()
        .expect("events")
        .iter()
        .find(|event| event["disposition"] == "orphan_abandoned")
        .expect("terminal event row")
        .clone();
    assert_eq!(
        row["unresponsive_closing_authority"],
        "maintainer-of-apology_here"
    );
    assert_eq!(row["fact_state"], "withdrawn", "{row}");
    // The saga ledger, not the event, says the saga was abandoned.
    assert_eq!(row["saga_state"], "abandoned", "{row}");
    assert_eq!(row["apology_id"], "apology_here", "{row}");
    assert!(
        report["facts"]
            .as_array()
            .expect("facts")
            .iter()
            .all(|fact| fact["event_id"] != json!(orphan) || fact["state"] != "current"),
        "the orphaned claim is still current"
    );
    // The other repository's apology is not this repository's to count.
    assert_eq!(report["pending_orphans"], 0);

    // A second report closes nothing twice.
    let again = status_from(&world, &world.repo);
    assert_eq!(again.status.code(), Some(3));
    let terminal = events_under(&world.repo.join(".kin/events"))
        .into_iter()
        .filter(|event| event["disposition"] == "orphan_abandoned")
        .count();
    assert_eq!(terminal, 1);
}

/// `session observe` of one message in `session`, from `directory`, in the
/// certified world.
fn observe_in(
    world: &Certified,
    directory: &Path,
    session: &str,
    id: &str,
    text: &str,
    source_kind: &str,
) -> Value {
    let event = world._temp.path().join(format!("{session}-{id}.jsonl"));
    fs::write(
        &event,
        jsonl(&[json!({"id": id, "role": "user", "text": text,
                       "observed_at": now(), "source_kind": source_kind})]),
    )
    .expect("event");
    let output = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(directory)
        .args(["session", "observe", session, "--json", "--event"])
        .arg(&event)
        .env("HOME", &world.home)
        .env("XDG_CONFIG_HOME", &world.config_home)
        .env("XDG_STATE_HOME", world._temp.path().join("state"))
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run kinbase");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("observe JSON")
}

fn admissions_to<'a>(observed: &'a Value, destination: &str) -> Vec<&'a Value> {
    observed["admissions"]
        .as_array()
        .expect("admissions")
        .iter()
        .filter(|receipt| {
            receipt["destination"]
                .as_str()
                .is_some_and(|name| name.starts_with(destination))
        })
        .collect()
}

#[test]
fn a_statement_the_repository_holds_is_not_committed_again() {
    let world = certified();
    let statement = "The retry scheduler caps backoff at 30 seconds.";
    let first = observe_in(
        &world,
        &world.repo,
        "session-a",
        "m1",
        statement,
        "repo_code",
    );
    let second = observe_in(
        &world,
        &world.repo,
        "session-b",
        "m1",
        statement,
        "repo_code",
    );
    let first = admissions_to(&first, "codebase:");
    let second = admissions_to(&second, "codebase:");
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(second.len(), 1, "{second:?}");
    assert_eq!(first[0]["state"], "committed", "{first:?}");
    assert_eq!(second[0]["state"], "committed", "{second:?}");
    assert_ne!(first[0]["receipt_id"], second[0]["receipt_id"]);
    assert_eq!(second[0]["event_id"], first[0]["event_id"], "{second:?}");
    assert_eq!(second[0]["reused"], true);
    let events = events_under(&world.repo.join(".kin").join("events"));
    assert_eq!(events.len(), 1, "{events:?}");
}

#[test]
fn a_clone_without_local_receipts_still_reports_the_reuse() {
    let world = certified();
    let statement = "The retry scheduler caps backoff at 30 seconds.";
    observe_in(
        &world,
        &world.repo,
        "session-a",
        "m1",
        statement,
        "repo_code",
    );
    // A clone has the committed events and none of `.kin/local`.
    fs::remove_dir_all(world.repo.join(".kin").join("local").join("receipts")).expect("receipts");
    let second = observe_in(
        &world,
        &world.repo,
        "session-b",
        "m1",
        statement,
        "repo_code",
    );
    let second = admissions_to(&second, "codebase:");
    assert_eq!(second.len(), 1, "{second:?}");
    assert_eq!(second[0]["reused"], true, "{second:?}");
    let events = events_under(&world.repo.join(".kin").join("events"));
    assert_eq!(events.len(), 1, "{events:?}");
}

#[test]
fn sessions_admitting_one_statement_at_once_commit_one_event() {
    use std::os::fd::AsRawFd as _;
    let world = certified();
    // Hold the repository's admission lock while the sessions arrive, so they
    // all wait for it and then take it in turn.
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(
            world
                .repo
                .join(".git")
                .join(format!("kinbase-{REPOSITORY}.lock")),
        )
        .expect("lock file");
    // SAFETY: flock on a descriptor this test owns.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    let statement = "The retry scheduler caps backoff at 30 seconds.";
    let observers: Vec<_> = (0..6)
        .map(|session| {
            let event = world._temp.path().join(format!("race-{session}.jsonl"));
            fs::write(
                &event,
                jsonl(&[json!({"id": "m1", "role": "user", "text": statement,
                               "observed_at": now(), "source_kind": "repo_code"})]),
            )
            .expect("event");
            Command::new(env!("CARGO_BIN_EXE_kinbase"))
                .current_dir(&world.repo)
                .args([
                    "session",
                    "observe",
                    &format!("race-{session}"),
                    "--json",
                    "--event",
                ])
                .arg(&event)
                .env("HOME", &world.home)
                .env("XDG_CONFIG_HOME", &world.config_home)
                .env("XDG_STATE_HOME", world._temp.path().join("state"))
                .env_remove("KINBASE_COMPANY_URL")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn_alone()
                .expect("spawn observe")
        })
        .collect();
    std::thread::sleep(std::time::Duration::from_secs(3));
    // SAFETY: releasing the lock taken above.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
    for observer in observers {
        let output = observer.wait_with_output().expect("observe");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let events = events_under(&world.repo.join(".kin").join("events"));
    assert_eq!(events.len(), 1, "{} events", events.len());
}

/// The Company admission of a message that also made a Codebase claim.
fn company_receipt(observed: &Value) -> Value {
    let receipts = admissions_to(observed, "company");
    assert_eq!(receipts.len(), 1, "{observed}");
    receipts[0].clone()
}

#[test]
fn a_company_failure_owes_no_apology_for_an_event_another_candidate_signed() {
    let claims = "The retry scheduler caps backoff at 30 seconds. The company-wide policy \
                  requires every team to review retry limits.";
    // Control: the Codebase event is this message's own, so Company's failure
    // owes it an apology.
    let own = certified();
    let observed = observe_in(&own, &own.repo, "session-a", "m1", claims, "repo_code");
    let apologies = company_receipt(&observed)["apology_ids"].clone();
    assert_eq!(apologies.as_array().map(Vec::len), Some(1), "{observed}");

    // The Codebase event was signed for an earlier prompt. Withdrawing it
    // with an abandoned apology would take that prompt's support away.
    let world = certified();
    observe_in(
        &world,
        &world.repo,
        "session-a",
        "m1",
        "The retry scheduler caps backoff at 30 seconds.",
        "repo_code",
    );
    let observed = observe_in(&world, &world.repo, "session-b", "m1", claims, "repo_code");
    let codebase = admissions_to(&observed, "codebase:");
    assert_eq!(codebase[0]["reused"], true, "{observed}");
    let apologies = company_receipt(&observed)["apology_ids"].clone();
    assert_eq!(apologies.as_array().map(Vec::len), Some(0), "{observed}");
    assert!(!world.personal.join("apologies.jsonl").exists());
}

fn compact(world: &Certified, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&world.repo)
        .arg("compact-facts")
        .args(args)
        .args(["--json", "--repo"])
        .arg(&world.repo)
        .env("HOME", &world.home)
        .env("XDG_CONFIG_HOME", &world.config_home)
        .env("XDG_STATE_HOME", world._temp.path().join("state"))
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run kinbase")
}

/// Two Codebase events of one assertion, as admissions before held facts
/// left them: the first is moved aside while the second is admitted.
fn repeated_in_repository(world: &Certified) -> PathBuf {
    fn restore(from: &Path, to: &Path) {
        for entry in fs::read_dir(from).expect("aside").flatten() {
            let target = to.join(entry.file_name());
            if entry.path().is_dir() {
                fs::create_dir_all(&target).expect("shard");
                restore(&entry.path(), &target);
            } else {
                fs::rename(entry.path(), target).expect("restore");
            }
        }
    }
    let statement = "The retry scheduler caps backoff at 30 seconds.";
    observe_in(
        world,
        &world.repo,
        "session-a",
        "m1",
        statement,
        "repo_code",
    );
    let events = world.repo.join(".kin").join("events");
    let aside = world._temp.path().join("aside");
    fs::rename(&events, &aside).expect("aside");
    observe_in(
        world,
        &world.repo,
        "session-b",
        "m1",
        statement,
        "repo_code",
    );
    restore(&aside, &events);
    assert_eq!(events_under(&events).len(), 2);
    events
}

fn compacted(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("compact JSON")
}

#[test]
fn compaction_of_a_repository_keeps_one_event_and_repoints_its_receipts() {
    let world = certified();
    let events = repeated_in_repository(&world);

    // One repository named twice is refused, not left waiting on its lock.
    let twice = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&world.repo)
        .args(["compact-facts", "--json", "--repo"])
        .arg(&world.repo)
        .arg("--repo")
        .arg(world.repo.join("src"))
        .env("HOME", &world.home)
        .env("XDG_CONFIG_HOME", &world.config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run kinbase");
    assert!(!twice.status.success());
    assert!(
        String::from_utf8_lossy(&twice.stderr).contains("are one repository"),
        "{}",
        String::from_utf8_lossy(&twice.stderr)
    );

    // An unfinished fan-out binds its event: the group is left whole.
    let sagas: Vec<PathBuf> = fs::read_dir(world.repo.join(".kin/local/journal/fanout"))
        .expect("journal")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    assert_eq!(sagas.len(), 2);
    let finished = fs::read(sagas[1].join("done.json")).expect("done");
    fs::remove_file(sagas[1].join("done.json")).expect("unfinish");
    let bound = compacted(&compact(&world, &[]));
    assert_eq!(bound["codebases"][0]["events_to_delete"], 0, "{bound}");
    assert_eq!(
        bound["codebases"][0]["left_whole"]["bound_by_unfinished_fanout"], 1,
        "{bound}"
    );
    fs::write(sagas[1].join("done.json"), finished).expect("finish");

    let planned = compacted(&compact(&world, &[]));
    assert_eq!(planned["status"], "planned");
    assert_eq!(planned["codebases"][0]["events_to_delete"], 1, "{planned}");
    assert_eq!(events_under(&events).len(), 2);

    let applied = compacted(&compact(&world, &["--apply"]));
    assert_eq!(applied["codebases"][0]["events_deleted"], 1, "{applied}");
    let remaining = events_under(&events);
    assert_eq!(remaining.len(), 1);
    let kept = remaining[0]["event_id"].as_str().expect("event id");

    let decisions =
        fs::read_to_string(world.personal.join("proposal-decisions.jsonl")).expect("receipts");
    let receipts: Vec<Value> = decisions
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|receipt| {
            receipt["destination"] == format!("codebase:{REPOSITORY}")
                && receipt["state"] == "committed"
        })
        .collect();
    assert_eq!(receipts.len(), 2, "{decisions}");
    for receipt in &receipts {
        assert_eq!(receipt["event_id"], kept, "{receipt}");
        let path = receipt["event_path"].as_str().expect("event path");
        assert!(world.repo.join(path).is_file(), "{receipt}");
    }
    assert_eq!(
        receipts
            .iter()
            .filter(|receipt| receipt["reused"] == true)
            .count(),
        1
    );

    // The index cache and fsck agree with what is left.
    let status = status_from(&world, &world.repo);
    let status: Value = serde_json::from_slice(&status.stdout).expect("status JSON");
    assert_eq!(status["event_count"], 1, "{status}");
    let fsck = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&world.repo)
        .args(["fsck", "--json", "--repo"])
        .arg(&world.repo)
        .env("HOME", &world.home)
        .env("XDG_CONFIG_HOME", &world.config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run fsck");
    let fsck: Value = serde_json::from_slice(&fsck.stdout).expect("fsck JSON");
    assert_eq!(fsck["status"], "ok", "{fsck}");

    let again = compacted(&compact(&world, &[]));
    assert_eq!(again["codebases"][0]["events_to_delete"], 0, "{again}");
    assert_eq!(again["receipts_to_amend"], 0, "{again}");
}

fn abandon_fanout_command(
    world: &Certified,
    destination: &str,
    apply: bool,
    candidates: &[&str],
) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kinbase"));
    command
        .current_dir(&world.repo)
        .args(["session", "abandon-fanout", "--json", "--repo"])
        .arg(&world.repo)
        .args(["--destination", destination])
        .env("HOME", &world.home)
        .env("XDG_CONFIG_HOME", &world.config_home)
        .env_remove("KINBASE_COMPANY_URL");
    for candidate in candidates {
        command.args(["--candidate", candidate]);
    }
    if apply {
        command.arg("--apply");
    }
    command
}

fn abandon_fanout(world: &Certified, destination: &str, apply: bool) -> Output {
    abandon_fanout_command(world, destination, apply, &[])
        .output_alone()
        .expect("run kinbase session abandon-fanout")
}

/// The JSON report of a run that must succeed.
fn abandon_report(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("abandon-fanout JSON")
}

fn read_marker(path: PathBuf) -> Value {
    serde_json::from_slice(&fs::read(path).expect("marker")).expect("marker JSON")
}

/// One journal marker, as `FanoutJournal::write` leaves it.
fn plant_marker(
    world: &Certified,
    candidate: &str,
    destination: &str,
    transition: &str,
    state: &str,
    extra: Value,
) {
    let dir = world.repo.join(".kin/local/journal/fanout").join(candidate);
    let mut marker = json!({
        "schema": "kinbase-fanout-journal/1",
        "candidate_id": candidate,
        "destination": destination,
        "transition": transition,
        "journal_state": state,
        "updated_at": "2026-10-17T03:52:55.000Z"
    });
    if let (Value::Object(target), Value::Object(source)) = (&mut marker, extra) {
        target.extend(source);
    }
    private_write(
        &dir.join(format!("{transition}.json")),
        kinbase::json::canonical_text(&marker).as_bytes(),
    );
}

/// The nonce reservation an admission binds before it sends to Company.
fn plant_reservation(world: &Certified, candidate: &str, destination: &str) {
    plant_marker(
        world,
        candidate,
        destination,
        "nonce_reservation",
        "nonce_reserved",
        json!({
            "receipt_id": format!("receipt_{candidate}"),
            "payload_digest": format!("digest_{candidate}"),
            "event_canonical": "{}"
        }),
    );
}

/// A fan-out journal as a Company retry that came back pending leaves it.
fn plant_fanout(world: &Certified, candidate: &str, destination: &str, done: bool) {
    plant_reservation(world, candidate, destination);
    plant_marker(
        world,
        candidate,
        destination,
        "receipt",
        "receipt_written",
        json!({"state": "pending", "receipt_id": format!("receipt_{candidate}"), "apology_ids": ["apology_kept"]}),
    );
    if done {
        plant_marker(world, candidate, destination, "done", "done", json!({}));
    }
}

/// Register candidates in the personal candidate journal.
fn plant_candidates(world: &Certified, candidates: &[(&str, &str)]) {
    let records: Vec<Value> = candidates
        .iter()
        .map(|(id, destination)| json!({"candidate_id": id, "destination": destination}))
        .collect();
    private_write(&world.personal.join("candidates.jsonl"), &jsonl(&records));
}

fn decisions(world: &Certified) -> Vec<Value> {
    fs::read_to_string(world.personal.join("proposal-decisions.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).expect("decision"))
        .collect()
}

#[test]
fn abandon_fanout_settles_only_the_named_company_destination() {
    let world = certified();
    let stuck = "company:company-test";
    private_write(
        &world.personal.join("candidates.jsonl"),
        &jsonl(&[
            json!({"candidate_id": "cand_stuck", "destination": stuck}),
            json!({"candidate_id": "cand_other", "destination": "company:elsewhere"}),
            json!({"candidate_id": "cand_finished", "destination": stuck}),
        ]),
    );
    plant_fanout(&world, "cand_stuck", stuck, false);
    plant_fanout(&world, "cand_other", "company:elsewhere", false);
    plant_fanout(&world, "cand_finished", stuck, true);
    let journal = world.repo.join(".kin/local/journal/fanout");

    // A dry run reports and writes nothing.
    let dry = abandon_fanout(&world, stuck, false);
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let report: Value = serde_json::from_slice(&dry.stdout).expect("dry-run JSON");
    assert_eq!(report["status"], "dry-run");
    assert_eq!(
        report["fanouts"],
        json!([{"candidate_id": "cand_stuck", "receipt_id": "receipt_cand_stuck", "prior_state": "pending"}])
    );
    assert!(!journal.join("cand_stuck/done.json").exists());
    assert!(decisions(&world).is_empty());

    let applied = abandon_fanout(&world, stuck, true);
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let report: Value = serde_json::from_slice(&applied.stdout).expect("apply JSON");
    assert_eq!(report["status"], "abandoned");
    assert_eq!(report["fanouts"].as_array().map(Vec::len), Some(1));

    let read = |path: PathBuf| -> Value {
        serde_json::from_slice(&fs::read(path).expect("marker")).expect("marker JSON")
    };
    assert_eq!(
        read(journal.join("cand_stuck/done.json"))["journal_state"],
        "done"
    );
    let receipt = read(journal.join("cand_stuck/receipt.json"));
    assert_eq!(receipt["state"], "refused");
    assert_eq!(receipt["attempt"]["error_code"], "FANOUT_ABANDONED");
    assert_eq!(receipt["attempt"]["company_outcome"], "unknown");
    assert_eq!(receipt["apology_ids"], json!(["apology_kept"]));
    // The other destination's fan-out is untouched.
    assert!(!journal.join("cand_other/done.json").exists());
    assert_eq!(
        read(journal.join("cand_other/receipt.json"))["state"],
        "pending"
    );

    let settled = decisions(&world);
    assert_eq!(settled.len(), 1, "{settled:?}");
    assert_eq!(settled[0]["candidate_id"], "cand_stuck");
    assert_eq!(settled[0]["receipt_id"], "receipt_cand_stuck");
    assert_eq!(settled[0]["digest"], "digest_cand_stuck");
    assert_eq!(settled[0]["state"], "refused");
    assert_eq!(settled[0]["error_code"], "FANOUT_ABANDONED");
    assert_eq!(settled[0]["company_outcome"], "unknown");
    // Nothing was recovered: the ledger says it was abandoned.
    assert_eq!(settled[0]["abandoned"], true);
    assert!(settled[0].get("recovered").is_none(), "{:?}", settled[0]);

    // A second run finds nothing left to settle.
    let again = abandon_fanout(&world, stuck, true);
    assert!(
        again.status.success(),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    let report: Value = serde_json::from_slice(&again.stdout).expect("rerun JSON");
    assert_eq!(report["fanouts"], json!([]));
    assert_eq!(decisions(&world).len(), 1);
}

#[test]
fn abandon_fanout_refuses_a_non_company_destination() {
    let world = certified();
    // `companyfoo` shares the prefix but names no Company scope.
    for destination in [format!("codebase:{REPOSITORY}"), "companyfoo".to_owned()] {
        let output = abandon_fanout(&world, &destination, true);
        assert!(!output.status.success(), "{destination} was accepted");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("only a Company fan-out"),
            "{destination}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // The bare label is still the Company store (`destination_store`).
    let report = abandon_report(&abandon_fanout(&world, "company", false));
    assert_eq!(report["fanouts"], json!([]));
}

#[test]
fn abandon_fanout_settles_only_the_named_candidates_and_reports_the_rest() {
    let world = certified();
    let stuck = "company:company-test";
    plant_candidates(
        &world,
        &[
            ("cand_named", stuck),
            ("cand_unnamed", stuck),
            ("cand_finished", stuck),
        ],
    );
    plant_fanout(&world, "cand_named", stuck, false);
    plant_fanout(&world, "cand_unnamed", stuck, false);
    plant_fanout(&world, "cand_finished", stuck, true);
    let journal = world.repo.join(".kin/local/journal/fanout");

    // A finished fan-out and an id with no journal match nothing unfinished.
    let report = abandon_report(
        &abandon_fanout_command(
            &world,
            stuck,
            true,
            &["cand_named", "cand_finished", "cand_typo"],
        )
        .output_alone()
        .expect("run kinbase session abandon-fanout"),
    );
    assert_eq!(
        report["fanouts"],
        json!([{"candidate_id": "cand_named", "receipt_id": "receipt_cand_named", "prior_state": "pending"}])
    );
    assert_eq!(report["unmatched"], json!(["cand_finished", "cand_typo"]));
    assert_eq!(
        read_marker(journal.join("cand_named/receipt.json"))["state"],
        "refused"
    );
    assert!(!journal.join("cand_unnamed/done.json").exists());
    assert_eq!(
        read_marker(journal.join("cand_unnamed/receipt.json"))["state"],
        "pending"
    );
    let settled = decisions(&world);
    assert_eq!(settled.len(), 1, "{settled:?}");
    assert_eq!(settled[0]["candidate_id"], "cand_named");

    // Text output names them too.
    let text = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&world.repo)
        .args(["session", "abandon-fanout", "--repo"])
        .arg(&world.repo)
        .args(["--destination", stuck, "--candidate", "cand_typo"])
        .env("HOME", &world.home)
        .env("XDG_CONFIG_HOME", &world.config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run kinbase session abandon-fanout");
    assert!(text.status.success());
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(
        stdout.contains("no unfinished fan-out") && stdout.contains("cand_typo"),
        "{stdout}"
    );
}

#[test]
fn abandon_fanout_skips_a_fanout_with_no_bound_event() {
    let world = certified();
    let stuck = "company:company-test";
    plant_candidates(
        &world,
        &[
            ("cand_stuck", stuck),
            ("cand_unreserved", stuck),
            ("cand_unbound", stuck),
        ],
    );
    plant_fanout(&world, "cand_stuck", stuck, false);
    // No reservation: the journal was opened and nothing was sent.
    plant_marker(
        &world,
        "cand_unreserved",
        stuck,
        "receipt",
        "receipt",
        json!({}),
    );
    // A reservation with no event bytes bound, which recovery never sends.
    plant_marker(
        &world,
        "cand_unbound",
        stuck,
        "nonce_reservation",
        "nonce_reservation",
        json!({"receipt_id": "receipt_cand_unbound"}),
    );
    let journal = world.repo.join(".kin/local/journal/fanout");

    let report = abandon_report(&abandon_fanout(&world, stuck, true));
    assert_eq!(
        report["fanouts"],
        json!([{"candidate_id": "cand_stuck", "receipt_id": "receipt_cand_stuck", "prior_state": "pending"}])
    );
    let skipped: Vec<&str> = report["skipped"]
        .as_array()
        .expect("skipped")
        .iter()
        .filter_map(|row| row["candidate_id"].as_str())
        .collect();
    assert_eq!(skipped, ["cand_unbound", "cand_unreserved"], "{report}");
    for candidate in ["cand_unreserved", "cand_unbound"] {
        assert!(!journal.join(candidate).join("done.json").exists());
    }
    let settled = decisions(&world);
    assert_eq!(settled.len(), 1, "{settled:?}");
    assert_eq!(settled[0]["candidate_id"], "cand_stuck");

    // Named, a skipped fan-out is reported as skipped, not unmatched.
    let report = abandon_report(
        &abandon_fanout_command(&world, stuck, false, &["cand_unreserved"])
            .output_alone()
            .expect("run kinbase session abandon-fanout"),
    );
    assert_eq!(report["unmatched"], json!([]));
    assert_eq!(report["skipped"][0]["candidate_id"], "cand_unreserved");
}

/// The receipt marker a Company commit leaves before the saga's `done`.
fn plant_committed_receipt(world: &Certified, candidate: &str, destination: &str) {
    plant_marker(
        world,
        candidate,
        destination,
        "receipt",
        "receipt_written",
        json!({"state": "committed", "receipt_id": format!("receipt_{candidate}"), "apology_ids": []}),
    );
}

#[test]
fn abandon_fanout_keeps_a_receipt_company_already_settled() {
    let world = certified();
    let stuck = "company:company-test";
    plant_candidates(&world, &[("cand_committed", stuck)]);
    // Company committed it; the process stopped before writing `done`.
    plant_reservation(&world, "cand_committed", stuck);
    plant_committed_receipt(&world, "cand_committed", stuck);
    let journal = world.repo.join(".kin/local/journal/fanout");

    let report = abandon_report(&abandon_fanout(&world, stuck, true));
    assert_eq!(report["fanouts"], json!([]), "{report}");
    assert_eq!(report["skipped"][0]["candidate_id"], "cand_committed");
    assert_eq!(
        read_marker(journal.join("cand_committed/receipt.json"))["state"],
        "committed"
    );
    assert!(decisions(&world).is_empty());
}

/// Wait until `child` queues on the admission lock the test holds. A waiter
/// holds the lock's turnstile until it gets the lock, so a turnstile this
/// test cannot take means the child is waiting. False if the child exited
/// first.
fn queued_on_admission_lock(world: &Certified, child: &mut std::process::Child) -> bool {
    use std::os::fd::AsRawFd as _;
    let turnstile = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(
            world
                .repo
                .join(format!(".git/kinbase-{REPOSITORY}.turnstile.lock")),
        )
        .expect("open admission lock turnstile");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        // SAFETY: flock on a descriptor this test owns.
        if unsafe { libc::flock(turnstile.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return true;
        }
        unsafe {
            libc::flock(turnstile.as_raw_fd(), libc::LOCK_UN);
        }
        if child.try_wait().expect("poll abandon-fanout").is_some() {
            return false;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "abandon-fanout neither queued on the admission lock nor exited"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

#[test]
fn abandon_fanout_rechecks_the_journal_under_the_admission_lock() {
    use std::os::fd::AsRawFd as _;
    let world = certified();
    let stuck = "company:company-test";
    plant_candidates(&world, &[("cand_racing", stuck)]);
    plant_fanout(&world, "cand_racing", stuck, false);
    let journal = world.repo.join(".kin/local/journal/fanout");

    // Hold the admission lock, as a recovery committing this saga does.
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(world.repo.join(format!(".git/kinbase-{REPOSITORY}.lock")))
        .expect("open admission lock");
    // SAFETY: flock on a descriptor this test owns.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    let mut child = abandon_fanout_command(&world, stuck, true, &[])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn_alone()
        .expect("spawn kinbase session abandon-fanout");
    // It has read the pending journal and queued on the lock.
    assert!(
        queued_on_admission_lock(&world, &mut child),
        "abandon --apply settled the saga without waiting for the admission lock"
    );
    // The recovery commits and finishes, then releases the lock.
    plant_committed_receipt(&world, "cand_racing", stuck);
    plant_marker(&world, "cand_racing", stuck, "done", "done", json!({}));
    drop(lock);
    let output = child.wait_with_output().expect("wait for abandon-fanout");

    let report = abandon_report(&output);
    assert_eq!(report["fanouts"], json!([]), "{report}");
    assert_eq!(
        read_marker(journal.join("cand_racing/receipt.json"))["state"],
        "committed"
    );
    assert!(decisions(&world).is_empty());
}

/// `session checkpoint` of `session` as the host's Stop runs it.
fn checkpoint_command(world: &Certified, session: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kinbase"));
    command
        .current_dir(&world.repo)
        .args(["session", "checkpoint", "--json", session])
        .env("HOME", &world.home)
        .env("XDG_CONFIG_HOME", &world.config_home)
        .env_remove("KINBASE_COMPANY_URL");
    command
}

/// A Company `/facts` endpoint that reports each POST on `posted` and
/// answers it with `status` and `body` only once `release` says so. Any other
/// route is a 404.
fn held_company(
    status: u16,
    body: Value,
    posted: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fake Company");
    let port = listener.local_addr().expect("fake Company address").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let Ok(request) = kinbase::http::read_request(&stream, 1 << 20) else {
                continue;
            };
            if request.method == "POST" && request.route == "/facts" {
                let _ = posted.send(());
                let _ = release.recv();
                let _ = kinbase::http::respond(&mut stream, status, &body);
            } else {
                let _ = kinbase::http::respond(&mut stream, 404, &json!({}));
            }
        }
    });
    port
}

/// Abandon a fan-out while its POST to Company is in flight, then let Company
/// answer with `status` and `body`. Checks that the fan-out stays abandoned,
/// and returns its receipt marker and its rows in the decision ledger.
fn abandon_mid_post(status: u16, body: Value) -> (Value, Vec<Value>) {
    let world = certified();
    let destination = "company:root";
    let canonical = kinbase::json::canonical_text(
        &json!({"scope": "company", "statement": "Releases are signed."}),
    );
    private_write(
        &world.personal.join("candidates.jsonl"),
        &jsonl(&[json!({
            "candidate_id": "cand_live",
            "session_id": "sess_live",
            "admission_mode": "automatic",
            "destination": destination,
            "canonical": canonical,
            "payload_digest": kinbase::hash::sha256_text(&canonical)
        })]),
    );
    // Company is unreachable, so the fan-out is left pending: stuck.
    let first = checkpoint_command(&world, "sess_live")
        .output_alone()
        .expect("run kinbase session checkpoint");
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let journal = world.repo.join(".kin/local/journal/fanout/cand_live");
    assert_eq!(
        read_marker(journal.join("receipt.json"))["state"],
        "pending"
    );

    // The next checkpoint reaches a Company that holds its answer.
    let (posted_tx, posted) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    let port = held_company(status, body, posted_tx, release_rx);
    let config = world.config_home.join("kinbase/config.toml");
    let text = fs::read_to_string(&config).expect("read config");
    private_write(
        &config,
        text.replace(
            "http://127.0.0.1:1\"",
            &format!("http://127.0.0.1:{port}\""),
        )
        .as_bytes(),
    );
    let retry = checkpoint_command(&world, "sess_live")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn_alone()
        .expect("spawn kinbase session checkpoint");
    posted
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the retry posts the event to Company");

    // Mid-POST, the principal abandons the fan-out.
    let report = abandon_report(&abandon_fanout(&world, destination, true));
    assert_eq!(
        report["fanouts"][0]["candidate_id"], "cand_live",
        "{report}"
    );
    assert_eq!(
        read_marker(journal.join("receipt.json"))["attempt"]["company_outcome"],
        "unknown"
    );

    // Company's answer lands after the saga was settled.
    release.send(()).expect("release the Company answer");
    let retried = retry.wait_with_output().expect("wait for checkpoint");
    assert!(
        retried.status.success(),
        "{}",
        String::from_utf8_lossy(&retried.stderr)
    );
    let receipt = read_marker(journal.join("receipt.json"));
    assert_eq!(receipt["state"], "refused", "{receipt}");
    assert_eq!(receipt["attempt"]["error_code"], "FANOUT_ABANDONED");
    assert_eq!(
        read_marker(journal.join("done.json"))["journal_state"],
        "done"
    );
    let rows: Vec<Value> = decisions(&world)
        .into_iter()
        .filter(|row| row["candidate_id"] == "cand_live")
        .collect();
    let last = rows.last().expect("a decision for cand_live");
    assert_eq!(last["state"], "refused", "{last}");
    assert_eq!(last["abandoned"], true, "{last}");
    (receipt, rows)
}

#[test]
fn a_company_answer_that_lands_after_abandon_leaves_the_fanout_refused() {
    let (receipt, rows) = abandon_mid_post(202, json!({"status": "pending-steward-review"}));
    // Company has not decided, so nothing more is known of it.
    assert_eq!(
        receipt["attempt"]["company_outcome"], "unknown",
        "{receipt}"
    );
    assert_eq!(rows.last().expect("row")["company_outcome"], "unknown");
}

#[test]
fn a_company_commit_that_lands_after_abandon_is_recorded_on_the_refused_receipt() {
    let answer = json!({"status": "committed", "receipt_id": "company_receipt_1"});
    let (receipt, rows) = abandon_mid_post(201, answer.clone());
    // The fan-out is settled here, but Company holds the event.
    assert_eq!(
        receipt["attempt"]["company_outcome"], "committed",
        "{receipt}"
    );
    assert_eq!(receipt["attempt"]["company_receipt"], answer);
    let outcomes: Vec<&Value> = rows
        .iter()
        .filter(|row| row["abandoned"] == true)
        .map(|row| &row["company_outcome"])
        .collect();
    assert_eq!(outcomes, ["unknown", "committed"], "{rows:?}");
}

/// One directory holds both, and Kindex's own database sits beside them.
#[test]
fn signed_events_and_kindex_notes_in_one_kin_directory_are_both_taken() {
    let world = certified();
    plant_orphan(&world);
    let issued = "2026-09-11T12:00:00.000Z";
    let snapshot = json!({
        "schema": "kinbase-snapshot/1", "company_id": "company-test",
        "cursor": "1000", "authority_cursor": "1000", "revocation_cursor": "1000",
        "client_nonce": "session-sagas-offline-cache", "issued_at": issued,
        "revocation_valid_until": "2030-01-01T00:00:00.000Z",
        "fact_valid_until": "2030-01-01T00:00:00.000Z",
        "registry": [{
            "authority_id": "repository-maintainer",
            "scope": format!("codebase:{REPOSITORY}"),
            "public_key": world.maintainer.public().to_hex(),
            "status": "active"
        }],
        "revocations": [], "facts": [], "unknowns": [], "relaxations": [],
        "certificates": [], "fact_versions": {}
    });
    let root = &world.root_key;
    kinbase::company::cache::Cache::open(&world._temp.path().join("company-cache"))
        .expect("open authority cache")
        .store_snapshot(
            &root.sign_document("receipt", &snapshot).expect("sign"),
            &root.public(),
            issued,
        )
        .expect("store authority snapshot");
    let kin = world.repo.join(".kin");
    fs::write(
        kin.join("notes.jsonl"),
        "{\"id\":\"n1\",\"title\":\"Wide logs\",\"content\":\"One log line a request.\",\"audience\":\"team\"}\n",
    )
    .expect("notes");
    fs::create_dir_all(kin.join("local")).expect("local");
    fs::write(kin.join("local/kindex.db"), "not read").expect("database");
    for args in [
        &["add", "-A"][..],
        &[
            "-c",
            "user.name=A",
            "-c",
            "user.email=a@example.com",
            "commit",
            "--no-verify",
            "-qm",
            "Share notes",
        ],
    ] {
        let done = Command::new("git")
            .current_dir(&world.repo)
            .args(args)
            .output_alone()
            .expect("git");
        assert!(done.status.success(), "{args:?}: {done:?}");
    }
    let ingest = || {
        let output = Command::new(env!("CARGO_BIN_EXE_kinbase"))
            .current_dir(&world.repo)
            .args(["ingest", "kindex", ".kin", "--json", "--repo"])
            .arg(&world.repo)
            .env("HOME", &world.home)
            .env("XDG_CONFIG_HOME", &world.config_home)
            .env_remove("KINBASE_COMPANY_URL")
            .output_alone()
            .expect("run kinbase ingest");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).expect("receipt")
    };
    let receipt = ingest();
    assert_eq!(receipt["observation_count"], 2, "{receipt}");
    assert_eq!(receipt["quarantined_count"], 0, "{receipt}");
    assert!(receipt["manifest_publication"].is_object(), "{receipt}");
    // The receipt binds the signed event's fact beside the note's.
    let facts = receipt["derived_facts"].as_array().expect("facts");
    assert_eq!(facts.len(), 2, "{receipt}");
    assert_eq!(
        facts
            .iter()
            .filter(|fact| fact["reducer_owned"] == true)
            .count(),
        1,
        "{receipt}"
    );
    // A change to a note alone publishes no new manifest of the signed events.
    let mut notes = fs::read(kin.join("notes.jsonl")).expect("notes");
    notes.extend_from_slice(b"{\"id\":\"n2\",\"title\":\"Retries\",\"audience\":\"team\"}\n");
    fs::write(kin.join("notes.jsonl"), notes).expect("notes");
    let receipt = ingest();
    assert_eq!(receipt["observation_count"], 1, "{receipt}");
    assert!(receipt["manifest_publication"].is_null(), "{receipt}");
}
