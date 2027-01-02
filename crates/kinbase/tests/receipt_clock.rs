mod support;

use kinbase::time::{proof_clock, receipt_clock_skew};
use kinbase::{
    StoreKind, codebase, ingest::ingest, launcher::Launcher, private::PrivateStore, store,
};
use serde_json::json;
use std::{env, fs, process::Command, thread};
use support::SpawnAlone;

const NOON: &str = "2026-01-01T12:00:00.000Z";

// The offset is process-wide. Give each case its own clock, even when the
// caller already has an offset set, without changing any sibling's clock.
fn with_receiver_offset(seconds: &str, check: impl FnOnce(&str)) {
    let test = thread::current();
    let name = test.name().expect("test name");
    if env::var("KINBASE_RECEIPT_CLOCK_CHILD").as_deref() == Ok(name) {
        check(&proof_clock().as_of);
        return;
    }

    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", name])
        .env_clear()
        // The ingest test needs Git, which a sandbox may supply only on PATH.
        .envs(env::var_os("PATH").map(|path| ("PATH", path)))
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_STATE_HOME", home.path().join("state"))
        .env("KINBASE_RECEIPT_CLOCK_CHILD", name)
        .env("KINBASE_PROOF_CLOCK", NOON)
        .env("KINBASE_PROOF_CLOCK_OFFSET_SECONDS", seconds)
        .output_alone()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(name),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_receipt_may_lead_by_exactly_five_minutes() {
    with_receiver_offset("0", |clock| {
        assert_eq!(clock, NOON);
        let skew = |claim| receipt_clock_skew(claim, clock);
        assert_eq!(skew("2026-01-01T12:04:59.999Z"), None);
        assert_eq!(skew("2026-01-01T12:05:00.000Z"), None);
        assert_eq!(skew("2026-01-01T12:05:00.001Z"), Some(("ahead", 300)));
    });
}

#[test]
fn a_receipt_may_trail_by_exactly_five_minutes() {
    with_receiver_offset("0", |clock| {
        assert_eq!(clock, NOON);
        let skew = |claim| receipt_clock_skew(claim, clock);
        assert_eq!(skew("2026-01-01T11:55:00.001Z"), None);
        assert_eq!(skew("2026-01-01T11:55:00.000Z"), None);
        assert_eq!(skew("2026-01-01T11:54:59.999Z"), Some(("behind", -300)));
    });
}

#[test]
fn advancing_the_receiver_only_extends_the_behind_bound() {
    with_receiver_offset("60", |clock| {
        assert_eq!(clock, "2026-01-01T12:01:00.000Z");
        let skew = |claim| receipt_clock_skew(claim, clock);
        assert_eq!(skew("2026-01-01T11:55:00.000Z"), None);
        assert_eq!(skew("2026-01-01T11:54:59.999Z"), Some(("behind", -360)));
        assert_eq!(skew("2026-01-01T12:06:00.001Z"), Some(("ahead", 300)));
    });
}

#[test]
fn moving_the_receiver_back_only_extends_the_ahead_bound() {
    with_receiver_offset("-60", |clock| {
        assert_eq!(clock, "2026-01-01T11:59:00.000Z");
        let skew = |claim| receipt_clock_skew(claim, clock);
        assert_eq!(skew("2026-01-01T12:05:00.000Z"), None);
        assert_eq!(skew("2026-01-01T12:05:00.001Z"), Some(("ahead", 360)));
        assert_eq!(skew("2026-01-01T11:54:00.000Z"), None);
        assert_eq!(skew("2026-01-01T11:53:59.999Z"), Some(("behind", -300)));
    });
}

#[test]
fn ingest_quarantines_a_skewed_receipt_until_its_timestamp_is_corrected() {
    with_receiver_offset("0", |clock| {
        assert_eq!(clock, NOON);
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path();
        codebase::git(repo, &["init", "-q"]).unwrap();
        fs::create_dir_all(repo.join(".kin/local")).unwrap();
        fs::write(repo.join(".kin/local/proof-clock"), clock).unwrap();
        fs::write(
            repo.join(".kin/kinbase.toml"),
            r#"schema_version = "kinbase-repo/1"
repository_uuid_hint = "01234567-89ab-cdef-0123-456789abcdef"
safe_name = "receipt-test"
domains = []
"#,
        )
        .unwrap();

        // Exercise ingest in Codebase-only mode. A CLI startup check here would
        // see pipes opened concurrently by unrelated tests in the library harness.
        let shared = kinbase::config::codebase_only_shared();
        let launcher = Launcher {
            mode: shared.mode,
            user: None,
            shared,
            fd_attestation: serde_json::Value::Null,
            company_env_present: false,
            selection: kinbase::selection::Outcome::Single,
        };
        let personal = store::store_root(StoreKind::Personal, repo);
        assert!(personal.starts_with(kinbase::paths::home_dir().join("state")));
        let ledger = PrivateStore::open_personal(&personal).unwrap();
        let journal = || {
            store::read_records_complete(StoreKind::Personal, repo, "observations.jsonl").unwrap()
        };
        let source = repo.join("result.json");
        let ingest_at = |observed_at: &str| {
            let receipt = json!({
                "schema": "kinbase-command-result/1",
                "command": ["cargo", "test"],
                "exit_code": 0,
                "stdout": "ok",
                "observed_at": observed_at
            });
            fs::write(&source, receipt.to_string()).unwrap();
            ingest(&launcher, repo, "repo_tests", &source, None, None, true).unwrap();
        };

        ingest_at("2026-01-01T12:05:00.001Z");
        assert_eq!(ledger.quarantine_count("CLOCK_SKEW").unwrap(), 1);
        assert_eq!(ledger.observation_count().unwrap(), 0);
        assert!(journal().is_empty());

        let corrected = "2026-01-01T12:05:00.000Z";
        ingest_at(corrected);
        let observations = ledger.all_observations().unwrap();
        assert_eq!(observations.len(), 1);
        let admitted = &observations[0];
        assert_eq!(admitted.native_id, "result.json");
        assert_eq!(admitted.receipt_observed_at.as_deref(), Some(corrected));
        assert_eq!(admitted.lifecycle, "observed");
        let entries = journal();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["observation_id"], admitted.observation_id);
    });
}
