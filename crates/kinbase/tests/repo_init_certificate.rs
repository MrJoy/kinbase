mod support;

use kinbase::crypto::PrivateKey;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::SystemTime;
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

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("stat path").permissions().mode() & 0o777
}

fn modified(path: &Path) -> SystemTime {
    fs::metadata(path)
        .expect("stat path")
        .modified()
        .expect("modification time")
}

fn quoted(path: &Path) -> String {
    format!("\"{}\"", path.display())
}

fn run_init(
    home: &Path,
    config_home: &Path,
    repo: &Path,
    certificate: &Path,
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(repo)
        .args([
            "repo",
            "init",
            "--repo",
            &repo.display().to_string(),
            "--certificate",
            &certificate.display().to_string(),
            "--json",
        ])
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run kinbase repo init")
}

fn run_status(home: &Path, config_home: &Path, repo: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(repo)
        .args(["status", "--repo", &repo.display().to_string(), "--json"])
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run kinbase status")
}

fn signed_certificate(root: &PrivateKey, repository_uuid: &str, issued_at: &str) -> Vec<u8> {
    let unsigned = json!({
        "schema": "kinbase-repo-certificate/1",
        "repository_uuid": repository_uuid,
        "issued_at": issued_at,
        "company_id": "company-test"
    });
    let signed = root
        .sign_document("repo-certificate", &unsigned)
        .expect("sign certificate");
    kinbase::json::canonical_text(&signed).into_bytes()
}

fn expected_worktree_paths() -> Vec<String> {
    vec![
        ".gitattributes".to_owned(),
        ".kin/events/".to_owned(),
        ".kin/kinbase.toml".to_owned(),
        ".kin/local/".to_owned(),
        ".kin/manifests/".to_owned(),
    ]
}

fn visible_worktree_paths(repo: &Path) -> Vec<String> {
    fn walk(root: &Path, current: &Path, output: &mut Vec<String>) {
        for entry in fs::read_dir(current).expect("read worktree") {
            let entry = entry.expect("worktree entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".git" {
                continue;
            }
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap().display().to_string();
            if path.is_dir() {
                output.push(format!("{relative}/"));
                walk(root, &path, output);
            } else {
                output.push(relative);
            }
        }
    }
    let mut output = Vec::new();
    walk(repo, repo, &mut output);
    output.sort();
    output
}

#[test]
fn repo_init_caches_certificate_outside_worktree() {
    let root = TempDir::new().expect("temporary root");
    let home = root.path().join("home");
    let config_home = root.path().join("config-home");
    let kinbase_config = config_home.join("kinbase");
    let cache_root = root.path().join("company-cache");
    let personal_root = root.path().join("personal");
    let repo = root.path().join("repository");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(&kinbase_config).expect("create config directory");
    fs::create_dir_all(&personal_root).expect("create personal root");

    let root_key = PrivateKey::generate();
    let root_public_key_file = kinbase_config.join("root-public.key");
    let facts_token_file = kinbase_config.join("facts.token");
    private_write(
        &root_public_key_file,
        format!("{}\n", root_key.public().to_hex()).as_bytes(),
    );
    private_write(&facts_token_file, b"facts-token\n");
    let user_config = kinbase_config.join("config.toml");
    private_write(
        &user_config,
        format!(
            "schema_version = \"1\"\n\n[personal]\ndata_root = {}\n\n[company]\nurl = \"http://127.0.0.1:1\"\nfacts_token_file = {}\nroot_public_key_file = {}\ncache_root = {}\n",
            quoted(&personal_root),
            quoted(&facts_token_file),
            quoted(&root_public_key_file),
            quoted(&cache_root)
        )
        .as_bytes(),
    );

    let git = Command::new("git")
        .arg("init")
        .arg("--initial-branch=main")
        .arg(&repo)
        .output_alone()
        .expect("run git init");
    assert!(
        git.status.success(),
        "git init failed: {}",
        String::from_utf8_lossy(&git.stderr)
    );

    let repository_uuid = "01234567-89ab-cdef-0123-456789abcdef";
    let certificate_file = root.path().join("certificate.json");
    let certificate_bytes =
        signed_certificate(&root_key, repository_uuid, "2026-09-07T12:00:00.000Z");
    private_write(&certificate_file, &certificate_bytes);

    let first = run_init(&home, &config_home, &repo, &certificate_file);
    assert!(
        first.status.success(),
        "first repo init failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let receipt: Value = serde_json::from_slice(&first.stdout).expect("first receipt is JSON");
    assert_eq!(receipt["status"], "repo-initialized");
    assert_eq!(receipt["repository_uuid"], repository_uuid);
    assert_eq!(
        receipt["certificate_cached_path"],
        "repositories/01234567-89ab-cdef-0123-456789abcdef/certificate.json"
    );
    assert_eq!(
        receipt["worktree_paths_written"]
            .as_array()
            .expect("worktree path list")
            .iter()
            .map(|value| value.as_str().expect("worktree path").to_owned())
            .collect::<Vec<_>>(),
        expected_worktree_paths()
    );
    assert_eq!(
        receipt["gitattributes_lines_added"],
        json!([
            ".kin/events/** -text -diff -merge",
            ".kin/manifests/** -text -diff -merge"
        ])
    );

    let cached_certificate = cache_root
        .join("repositories")
        .join(repository_uuid)
        .join("certificate.json");
    assert_eq!(
        fs::read(&cached_certificate).expect("read cached certificate"),
        certificate_bytes
    );
    assert_eq!(mode(&cache_root), 0o700);
    assert_eq!(mode(&cache_root.join("repositories")), 0o700);
    assert_eq!(mode(cached_certificate.parent().unwrap()), 0o700);
    assert_eq!(mode(&cached_certificate), 0o600);
    assert_eq!(
        visible_worktree_paths(&repo),
        vec![
            ".gitattributes".to_owned(),
            ".kin/".to_owned(),
            ".kin/events/".to_owned(),
            ".kin/kinbase.toml".to_owned(),
            ".kin/local/".to_owned(),
            ".kin/manifests/".to_owned()
        ]
    );
    assert!(!repo.join(".kin/certificate.json").exists());
    let exclude = fs::read_to_string(repo.join(".git/info/exclude")).expect("read git exclude");
    assert!(exclude.lines().any(|line| line.trim() == ".kin/local/"));

    let cache = kinbase::company::cache::Cache::open(&cache_root).expect("open cache");
    let (resolved, digest) = cache
        .certificate(repository_uuid)
        .expect("resolve cached certificate")
        .expect("cached certificate exists");
    assert_eq!(resolved["repository_uuid"], repository_uuid);
    assert_eq!(
        digest,
        kinbase::json::digest(&serde_json::from_slice::<Value>(&certificate_bytes).unwrap())
    );

    let certificate_before = modified(&cached_certificate);
    let config_before = modified(&repo.join(".kin/kinbase.toml"));
    let attributes_before = modified(&repo.join(".gitattributes"));
    let second = run_init(&home, &config_home, &repo, &certificate_file);
    assert!(
        second.status.success(),
        "idempotent repo init failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let second_receipt: Value =
        serde_json::from_slice(&second.stdout).expect("second receipt is JSON");
    assert_eq!(second_receipt["worktree_paths_written"], json!([]));
    assert_eq!(second_receipt["gitattributes_lines_added"], json!([]));
    assert_eq!(modified(&cached_certificate), certificate_before);
    assert_eq!(modified(&repo.join(".kin/kinbase.toml")), config_before);
    assert_eq!(modified(&repo.join(".gitattributes")), attributes_before);

    fs::remove_file(&cached_certificate).expect("remove cached certificate");
    let uncertified = run_status(&home, &config_home, &repo);
    assert_eq!(uncertified.status.code(), Some(2));
    let uncertified_lines = String::from_utf8_lossy(&uncertified.stdout).lines().count();
    assert_eq!(uncertified_lines, 1, "status stdout must be one JSON line");
    let uncertified_status: Value =
        serde_json::from_slice(&uncertified.stdout).expect("uncertified status is JSON");
    assert_eq!(uncertified_status["trusted_fact_count"], 0);
    assert_eq!(uncertified_status["error"]["code"], "REPO_UNCERTIFIED");
    assert!(
        uncertified_status["error"]["remediation"]
            .as_str()
            .expect("status remediation")
            .contains("repo init --repo")
    );
    assert_eq!(
        uncertified_status["unknowns"]
            .as_array()
            .expect("status unknowns")
            .iter()
            .filter(|unknown| unknown["kind"] == "certificate")
            .count(),
        1
    );
    private_write(&cached_certificate, &certificate_bytes);

    let replacement_file = root.path().join("certificate-replacement.json");
    let replacement_bytes =
        signed_certificate(&root_key, repository_uuid, "2026-09-07T12:00:01.000Z");
    private_write(&replacement_file, &replacement_bytes);
    let replacement = run_init(&home, &config_home, &repo, &replacement_file);
    assert_eq!(replacement.status.code(), Some(4));
    let replacement_error: Value =
        serde_json::from_slice(&replacement.stderr).expect("replacement error is JSON");
    assert_eq!(replacement_error["error"]["code"], "FOREIGN_REPO_EVENTS");
    assert_eq!(fs::read(&cached_certificate).unwrap(), certificate_bytes);
    let identity_status_output = run_status(&home, &config_home, &repo);
    // This fixture deliberately points Company at an unreachable endpoint. Status
    // still publishes the degraded certified document and the identity Unknown.
    assert!(
        !identity_status_output.status.success(),
        "offline status unexpectedly succeeded without a Company refresh"
    );
    let identity_status: Value = serde_json::from_slice(&identity_status_output.stdout)
        .expect("identity-conflict status is JSON");
    let identity_unknown = identity_status["unknowns"]
        .as_array()
        .expect("status unknowns")
        .iter()
        .find(|unknown| unknown["kind"] == "identity")
        .expect("identity Unknown remains open after refused repin");
    assert_eq!(identity_unknown["owner_role"], "company-steward");
    assert_eq!(identity_unknown["repository_uuid"], repository_uuid);
    assert_eq!(identity_unknown["repin_blocked"], true);

    let foreign_uuid = "fedcba98-7654-3210-fedc-ba9876543210";
    let foreign_file = root.path().join("certificate-foreign.json");
    private_write(
        &foreign_file,
        &signed_certificate(&root_key, foreign_uuid, "2026-09-07T12:00:02.000Z"),
    );
    let foreign = run_init(&home, &config_home, &repo, &foreign_file);
    assert_eq!(foreign.status.code(), Some(4));
    let foreign_error: Value =
        serde_json::from_slice(&foreign.stderr).expect("foreign error is JSON");
    assert_eq!(foreign_error["error"]["code"], "FOREIGN_REPO_EVENTS");
    assert_eq!(fs::read(&cached_certificate).unwrap(), certificate_bytes);

    let config_text =
        fs::read_to_string(repo.join(".kin/kinbase.toml")).expect("read .kin/kinbase.toml");
    let config =
        kinbase::codebase::RepoConfig::parse(&config_text).expect("parse .kin/kinbase.toml");
    assert_eq!(config.repository_uuid_hint, repository_uuid);
    assert_eq!(config.schema_version, "kinbase-repo/1");
}

#[test]
fn packet11_hooks_dispatch_returns_identical_canonical_facts_for_both_hosts() {
    let root = TempDir::new().expect("temporary root");
    let home = root.path().join("home");
    let config_home = root.path().join("config-home");
    let kinbase_config = config_home.join("kinbase");
    let cache_root = root.path().join("company-cache");
    let personal_root = root.path().join("personal");
    let repo = root.path().join("repository");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(&kinbase_config).expect("create config directory");
    fs::create_dir_all(&personal_root).expect("create personal root");

    let root_key = PrivateKey::generate();
    let root_public_key_file = kinbase_config.join("root-public.key");
    let facts_token_file = kinbase_config.join("facts.token");
    private_write(
        &root_public_key_file,
        format!("{}\n", root_key.public().to_hex()).as_bytes(),
    );
    private_write(&facts_token_file, b"facts-token\n");
    private_write(
        &kinbase_config.join("config.toml"),
        format!(
            "schema_version = \"1\"\n\n[personal]\ndata_root = {}\n\n[company]\nurl = \"http://127.0.0.1:1\"\nfacts_token_file = {}\nroot_public_key_file = {}\ncache_root = {}\n",
            quoted(&personal_root),
            quoted(&facts_token_file),
            quoted(&root_public_key_file),
            quoted(&cache_root)
        )
        .as_bytes(),
    );

    let git = Command::new("git")
        .arg("init")
        .arg("--initial-branch=main")
        .arg(&repo)
        .output_alone()
        .expect("run git init");
    assert!(
        git.status.success(),
        "git init failed: {}",
        String::from_utf8_lossy(&git.stderr)
    );

    let repository_uuid = "01234567-89ab-cdef-0123-456789abcdef";
    let certificate_file = root.path().join("certificate.json");
    private_write(
        &certificate_file,
        &signed_certificate(&root_key, repository_uuid, "2026-09-08T12:00:00.000Z"),
    );
    let init = run_init(&home, &config_home, &repo, &certificate_file);
    assert!(
        init.status.success(),
        "repo init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let mut event = kinbase::model::FactEvent {
        schema: "kinbase-event/1".to_owned(),
        event_id: "event_packet11_hook".to_owned(),
        store_kind: "codebase".to_owned(),
        authority_id: "root-steward".to_owned(),
        authority_scope: format!("codebase:{repository_uuid}"),
        repository_id: Some(repository_uuid.to_owned()),
        fact_id: "fact_packet11_hook".to_owned(),
        logical_key: "logical_packet11_hook".to_owned(),
        atom_kind: "constraint".to_owned(),
        scope: "packet 11 hook dispatch".to_owned(),
        statement: "The packet 11 hook corpus carries one certified canonical fact.".to_owned(),
        evidence_refs: Vec::new(),
        asserted_at: "2026-09-08T12:00:00.000Z".to_owned(),
        effective_from: "2026-09-08T12:00:00.000Z".to_owned(),
        effective_until: None,
        disposition: "approved".to_owned(),
        distortion: kinbase::model::Distortion {
            trigger: "dispatch SessionStart with a certified corpus".to_owned(),
            loss_if_absent: 9000,
            rationale: "packet 11 host parity check".to_owned(),
        },
        parents: Vec::new(),
        supersedes: Vec::new(),
        redundancy_with: Vec::new(),
        complements: Vec::new(),
        company_refs: Vec::new(),
        authority_snapshot_cursor: "0".to_owned(),
        confidence: kinbase::model::Bp(9000),
        standing: kinbase::model::default_standing_pub(),
        provenance: kinbase::model::default_provenance_pub(),
        governs_paths: Vec::new(),
        anchors: Vec::new(),
        unresolved_uncertainty: None,
        signer: String::new(),
        signature: String::new(),
        raw: None,
    };
    event.sign(&root_key).expect("sign packet 11 fact");
    let event_bytes = kinbase::json::canonical_bytes(&event.document());
    let digest = kinbase::hash::sha256_bytes(&event_bytes);
    let relative = format!("{}/{}/{}.json", &digest[..2], &digest[2..4], &digest[4..]);
    let event_path = repo.join(".kin/events").join(&relative);
    private_write(&event_path, &event_bytes);

    let git = Command::new("git")
        .current_dir(&repo)
        .args([
            "add",
            ".gitattributes",
            ".kin/kinbase.toml",
            &format!(".kin/events/{relative}"),
        ])
        .output_alone()
        .expect("stage packet 11 corpus");
    assert!(
        git.status.success(),
        "git add failed: {}",
        String::from_utf8_lossy(&git.stderr)
    );
    let git = Command::new("git")
        .current_dir(&repo)
        .env("GIT_AUTHOR_NAME", "packet11")
        .env("GIT_AUTHOR_EMAIL", "packet11@example.invalid")
        .env("GIT_COMMITTER_NAME", "packet11")
        .env("GIT_COMMITTER_EMAIL", "packet11@example.invalid")
        .args(["commit", "-m", "packet11 certified corpus"])
        .output_alone()
        .expect("commit packet 11 corpus");
    assert!(
        git.status.success(),
        "git commit failed: {}",
        String::from_utf8_lossy(&git.stderr)
    );

    let status = run_status(&home, &config_home, &repo);
    assert!(!status.stdout.is_empty(), "status emitted no receipt");
    let status: Value = serde_json::from_slice(&status.stdout).expect("status receipt is JSON");
    assert_eq!(status["status"], "certified");
    assert_eq!(status["trusted_fact_count"], 1);

    let dispatch = |host: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_kinbase"))
            .current_dir(&repo)
            .args(["hooks", "dispatch", host, "SessionStart", "--json"])
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config_home)
            .env_remove("KINBASE_COMPANY_URL")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn_alone()
            .expect("spawn hooks dispatch");
        child
            .stdin
            .take()
            .expect("hooks dispatch stdin")
            .write_all(format!("{{\"cwd\":{}}}", quoted(&repo)).as_bytes())
            .expect("write hooks dispatch stdin");
        child.wait_with_output().expect("run hooks dispatch")
    };

    let codex = dispatch("codex");
    assert!(
        codex.status.success(),
        "codex dispatch failed: {}",
        String::from_utf8_lossy(&codex.stderr)
    );
    let codex: Value =
        serde_json::from_slice(&codex.stdout).expect("codex dispatch receipt is JSON");
    let claude = dispatch("claude");
    assert!(
        claude.status.success(),
        "claude dispatch failed: {}",
        String::from_utf8_lossy(&claude.stderr)
    );
    let claude: Value =
        serde_json::from_slice(&claude.stdout).expect("claude dispatch receipt is JSON");

    assert_eq!(codex["status"], "verified");
    assert_eq!(claude["status"], "verified");
    assert!(
        !codex["canonical_facts"]
            .as_array()
            .expect("codex facts")
            .is_empty()
    );
    assert_eq!(codex["canonical_facts"], claude["canonical_facts"]);
    assert_eq!(
        kinbase::json::canonical_text(&codex["canonical_facts"]),
        kinbase::json::canonical_text(&claude["canonical_facts"])
    );

    // Grok Build drops what a SessionStart hook prints, so the same facts come
    // once, with the session's first tool call. It also runs Claude Code's hooks,
    // and names the session it runs in their environment.
    let in_grok = |host: &str, event: &str, session: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_kinbase"))
            .current_dir(&repo)
            .args(["hooks", "dispatch", host, event])
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config_home)
            .env("GROK_SESSION_ID", session)
            .env_remove("KINBASE_COMPANY_URL")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn_alone()
            .expect("spawn hooks dispatch");
        let envelope = json!({
            "hookEventName": "named_its_own_way",
            "hook_event_name": event,
            "session_id": session,
            "cwd": repo.to_str().expect("repository path is UTF-8")
        });
        child
            .stdin
            .take()
            .expect("hooks dispatch stdin")
            .write_all(envelope.to_string().as_bytes())
            .expect("write hooks dispatch stdin");
        let output = child.wait_with_output().expect("run hooks dispatch");
        assert!(
            output.status.success(),
            "{host} {event} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("hook output is UTF-8")
    };
    let kept = personal_root.join("start-context");
    let owed = kept.join(kinbase::hash::sha256_text("grok-1"));
    for (starts, calls) in [("grok", "grok"), ("claude", "claude"), ("grok", "claude")] {
        assert_eq!(in_grok(starts, "SessionStart", "grok-1"), "");
        let note = fs::metadata(&owed).expect("start context");
        assert_eq!(note.permissions().mode() & 0o777, 0o600);
        assert_eq!(note.len(), 0, "no fact is kept");
        assert_eq!(
            in_grok(calls, "PreToolUse", "grok-2"),
            "",
            "another session"
        );
        let given: Value = serde_json::from_str(&in_grok(calls, "PreToolUse", "grok-1"))
            .expect("first tool call gets one JSON object");
        assert_eq!(given["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert!(
            given["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .expect("context is text")
                .contains("logical_packet11_hook"),
            "{given}"
        );
        assert_eq!(in_grok(calls, "PreToolUse", "grok-1"), "", "given once");
        // The other copy of the hook may end its start only now.
        in_grok("claude", "SessionStart", "grok-1");
        assert_eq!(in_grok(calls, "PreToolUse", "grok-1"), "", "given once");
        in_grok(calls, "SessionEnd", "grok-1");
    }
    // What is given is what holds at the tool call, not at the start.
    let certificate = cache_root
        .join("repositories")
        .join(repository_uuid)
        .join("certificate.json");
    in_grok("grok", "SessionStart", "grok-1");
    let signed = fs::read(&certificate).expect("cached certificate");
    fs::remove_file(&certificate).expect("certificate withdrawn");
    let given = in_grok("grok", "PreToolUse", "grok-1");
    assert!(!given.contains("logical_packet11_hook"), "{given}");
    private_write(&certificate, &signed);
    in_grok("grok", "SessionEnd", "grok-1");
    in_grok("grok", "SessionStart", "grok-1");
    assert!(owed.exists());
    in_grok("grok", "SessionEnd", "grok-1");
    assert_eq!(
        in_grok("grok", "PreToolUse", "grok-1"),
        "",
        "the session is over"
    );
    let left: Vec<_> = fs::read_dir(&kept)
        .expect("start context directory")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(left, [".lock"]);
}
#[allow(clippy::too_many_arguments)]
fn packet11_project_fact(
    repository_uuid: &str,
    event_id: &str,
    fact_id: &str,
    logical_key: &str,
    atom_kind: &str,
    statement: &str,
    trigger: &str,
    loss_if_absent: u16,
    effective_until: Option<&str>,
) -> kinbase::model::FactEvent {
    kinbase::model::FactEvent {
        schema: "kinbase-event/1".to_owned(),
        event_id: event_id.to_owned(),
        store_kind: "codebase".to_owned(),
        authority_id: "root-steward".to_owned(),
        authority_scope: format!("codebase:{repository_uuid}"),
        repository_id: Some(repository_uuid.to_owned()),
        fact_id: fact_id.to_owned(),
        logical_key: logical_key.to_owned(),
        atom_kind: atom_kind.to_owned(),
        scope: "packet 11 projector corpus".to_owned(),
        statement: statement.to_owned(),
        evidence_refs: Vec::new(),
        asserted_at: "2026-09-08T12:00:00.000Z".to_owned(),
        effective_from: "2026-09-08T12:00:00.000Z".to_owned(),
        effective_until: effective_until.map(str::to_owned),
        disposition: "approved".to_owned(),
        distortion: kinbase::model::Distortion {
            trigger: trigger.to_owned(),
            loss_if_absent,
            rationale: "packet 11 projector proof".to_owned(),
        },
        parents: Vec::new(),
        supersedes: Vec::new(),
        redundancy_with: Vec::new(),
        complements: Vec::new(),
        company_refs: Vec::new(),
        authority_snapshot_cursor: "0".to_owned(),
        confidence: kinbase::model::Bp(9000),
        standing: kinbase::model::default_standing_pub(),
        provenance: kinbase::model::default_provenance_pub(),
        governs_paths: Vec::new(),
        anchors: Vec::new(),
        unresolved_uncertainty: None,
        signer: String::new(),
        signature: String::new(),
        raw: None,
    }
}

#[test]
fn packet11_project_exposes_candidates_gain_and_query_selected_ids() {
    let root = TempDir::new().expect("temporary root");
    let home = root.path().join("home");
    let config_home = root.path().join("config-home");
    let kinbase_config = config_home.join("kinbase");
    let cache_root = root.path().join("company-cache");
    let personal_root = root.path().join("personal");
    let repo = root.path().join("repository");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(&kinbase_config).expect("create config directory");
    fs::create_dir_all(&personal_root).expect("create personal root");

    let root_key = PrivateKey::generate();
    let maintainer_key = PrivateKey::generate();
    private_write(
        &kinbase_config.join("root-public.key"),
        format!("{}\n", root_key.public().to_hex()).as_bytes(),
    );
    private_write(&kinbase_config.join("facts.token"), b"facts-token\n");
    private_write(
        &kinbase_config.join("config.toml"),
        format!(
            "schema_version = \"1\"\n\n[personal]\ndata_root = {}\n\n[company]\nurl = \"http://127.0.0.1:1\"\nfacts_token_file = {}\nroot_public_key_file = {}\ncache_root = {}\n",
            quoted(&personal_root),
            quoted(&kinbase_config.join("facts.token")),
            quoted(&kinbase_config.join("root-public.key")),
            quoted(&cache_root)
        )
        .as_bytes(),
    );

    let git = Command::new("git")
        .args(["init", "--initial-branch=main", &repo.display().to_string()])
        .output_alone()
        .expect("run git init");
    assert!(
        git.status.success(),
        "git init failed: {}",
        String::from_utf8_lossy(&git.stderr)
    );

    let repository_uuid = "01234567-89ab-cdef-0123-456789abcdef";
    let certificate_file = root.path().join("certificate.json");
    private_write(
        &certificate_file,
        &signed_certificate(&root_key, repository_uuid, "2026-09-08T12:00:00.000Z"),
    );
    let init = run_init(&home, &config_home, &repo, &certificate_file);
    assert!(
        init.status.success(),
        "repo init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Packet 12: projection is reducer-invoking, so it requires a fresh
    // authority snapshot. Seed the offline cache with the same steward root
    // used for this test's certificate and codebase facts.
    let unsigned_snapshot = json!({
        "schema": "kinbase-snapshot/1",
        "company_id": "company-test",
        "cursor": "1000",
        "authority_cursor": "1000",
        "revocation_cursor": "1000",
        "client_nonce": "packet12-offline-cache",
        "issued_at": "2026-09-08T12:00:00.000Z",
        "revocation_valid_until": "2030-01-01T00:00:00.000Z",
        "fact_valid_until": "2030-01-01T00:00:00.000Z",
        "registry": [
            {
                "authority_id": "company-steward",
                "scope": "company:root",
                "public_key": root_key.public().to_hex(),
                "status": "active"
            },
            {
                "authority_id": "repository-maintainer",
                "scope": format!("codebase:{repository_uuid}"),
                "public_key": maintainer_key.public().to_hex(),
                "status": "active"
            },
            {
                "authority_id": "chief-architect",
                "scope": "architecture:scheduler",
                "public_key": root_key.public().to_hex(),
                "status": "active",
                "question_kind": "architecture"
            }
        ],
        "revocations": [],
        "facts": [],
        "unknowns": [],
        "relaxations": [],
        "certificates": [],
        "fact_versions": {}
    });
    let signed_snapshot = root_key
        .sign_document("receipt", &unsigned_snapshot)
        .expect("sign authority snapshot");
    let mut cache =
        kinbase::company::cache::Cache::open(&cache_root).expect("open authority cache");
    cache
        .store_snapshot(
            &signed_snapshot,
            &root_key.public(),
            "2026-09-08T12:00:00.000Z",
        )
        .expect("store fresh authority snapshot");

    let mut facts = vec![
        packet11_project_fact(
            repository_uuid,
            "event_packet11_invariant",
            "fact_packet11_invariant",
            "logical_packet11_invariant",
            "constraint",
            "Session observe must terminate when the classifier process emits more than one pipe buffer.",
            "classifier process emits more than one pipe buffer",
            9000,
            None,
        ),
        packet11_project_fact(
            repository_uuid,
            "event_packet11_paraphrase",
            "fact_packet11_paraphrase",
            "logical_packet11_paraphrase",
            "constraint",
            "Session observe must terminate when the classifier process emits more than one pipe buffer.",
            "classifier process emits more than one pipe buffer",
            4000,
            None,
        ),
        packet11_project_fact(
            repository_uuid,
            "event_packet11_test",
            "fact_packet11_test",
            "logical_packet11_test",
            "test",
            "The packet 11 test runs a two-hundred-observation classifier corpus.",
            "classifier deadlock is unobserved",
            8000,
            None,
        ),
        packet11_project_fact(
            repository_uuid,
            "event_packet11_rationale",
            "fact_packet11_rationale",
            "logical_packet11_rationale",
            "rationale",
            "The packet 11 test and rationale pair prove concurrent child output handling.",
            "classifier proof is incomplete",
            7500,
            None,
        ),
        packet11_project_fact(
            repository_uuid,
            "event_packet11_stale",
            "fact_packet11_stale",
            "logical_packet11_stale",
            "constraint",
            "This packet 11 fact expired before the projection clock.",
            "stale fact is projected",
            5000,
            Some("2026-09-07T12:00:00.000Z"),
        ),
        packet11_project_fact(
            repository_uuid,
            "event_packet11_conflict_a",
            "fact_packet11_conflict_a",
            "logical_packet11_conflict",
            "decision",
            "Conflict fact A uses the packet 11 shared logical key.",
            "conflicting fact is hidden",
            6000,
            None,
        ),
        packet11_project_fact(
            repository_uuid,
            "event_packet11_conflict_b",
            "fact_packet11_conflict_b",
            "logical_packet11_conflict",
            "decision",
            "Conflict fact B uses the packet 11 shared logical key.",
            "conflicting fact is hidden",
            6100,
            None,
        ),
    ];
    let mut unknown = kinbase::model::UnknownEvent::new(
        "codebase",
        Some(repository_uuid),
        "chief-architect",
        "architecture:scheduler/diagnosis",
        "architecture_scheduler_diagnosis",
        "architecture:scheduler/diagnosis",
        "which compatibility invariant constrains the change",
        "chief-architect",
        "chief-architect",
        "Which compatibility invariant constrains extending the scheduler diagnosis path?",
        9000,
        "2026-09-08T12:00:00.000Z",
        "2026-09-09T12:00:00.000Z",
        "24h",
        "0",
    );
    unknown.sign(&root_key).expect("sign packet 11 unknown");

    let mut relative_paths = Vec::new();
    for fact in &mut facts {
        let signing_key = if fact.fact_id == "fact_packet11_invariant" {
            &maintainer_key
        } else {
            &root_key
        };
        fact.sign(signing_key).expect("sign packet 11 fact");
        let bytes = kinbase::json::canonical_bytes(&fact.document());
        let digest = kinbase::hash::sha256_bytes(&bytes);
        let relative = format!("{}/{}/{}.json", &digest[..2], &digest[2..4], &digest[4..]);
        private_write(&repo.join(".kin/events").join(&relative), &bytes);
        relative_paths.push(format!(".kin/events/{relative}"));
    }
    let unknown_bytes = kinbase::json::canonical_bytes(&unknown.document());
    let digest = kinbase::hash::sha256_bytes(&unknown_bytes);
    let relative = format!("{}/{}/{}.json", &digest[..2], &digest[2..4], &digest[4..]);
    private_write(&repo.join(".kin/events").join(&relative), &unknown_bytes);
    relative_paths.push(format!(".kin/events/{relative}"));

    let git = Command::new("git")
        .current_dir(&repo)
        .arg("add")
        .arg(".gitattributes")
        .arg(".kin/kinbase.toml")
        .args(&relative_paths)
        .output_alone()
        .expect("stage packet 11 projector corpus");
    assert!(
        git.status.success(),
        "git add failed: {}",
        String::from_utf8_lossy(&git.stderr)
    );
    let git = Command::new("git")
        .current_dir(&repo)
        .env("GIT_AUTHOR_NAME", "packet11")
        .env("GIT_AUTHOR_EMAIL", "packet11@example.invalid")
        .env("GIT_COMMITTER_NAME", "packet11")
        .env("GIT_COMMITTER_EMAIL", "packet11@example.invalid")
        .args(["commit", "-m", "packet 11 projector corpus"])
        .output_alone()
        .expect("commit packet 11 projector corpus");
    assert!(
        git.status.success(),
        "git commit failed: {}",
        String::from_utf8_lossy(&git.stderr)
    );

    let project = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "project",
            "--repo",
            &repo.display().to_string(),
            "--task",
            "extend the scheduler diagnosis path",
            "--decision",
            "which compatibility invariant constrains the change",
            "--as-of",
            "2026-09-08T12:00:00.000Z",
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run kinbase project");
    assert!(
        project.status.success(),
        "project failed: {}",
        String::from_utf8_lossy(&project.stderr)
    );
    let result: Value = serde_json::from_slice(&project.stdout).expect("project receipt is JSON");

    // V-6: tier exhaustion raises a targeted architect question before the
    // blocked decision can be credited, and a signed answer closes the loop.
    let questions_output = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args(["questions", "list", "--json"])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run kinbase questions list");
    assert!(
        questions_output.status.success(),
        "questions list failed: {}",
        String::from_utf8_lossy(&questions_output.stderr)
    );
    let questions: Value =
        serde_json::from_slice(&questions_output.stdout).expect("questions list is JSON");
    // The corpus also yields questions nobody is registered to answer (the
    // expired stale evidence); this proof is about the architecture one.
    let question = questions["questions"]
        .as_array()
        .expect("questions array")
        .iter()
        .find(|question| question["question_kind"] == "architecture")
        .expect("scheduler architect question")
        .clone();
    let question_id = question["question_id"].as_str().expect("question ID");
    assert_eq!(question["status"], "open", "{question:#}");
    assert_eq!(
        question["decision"],
        "which compatibility invariant constrains the change"
    );
    assert_eq!(
        question["blocked_decision"],
        "which compatibility invariant constrains the change"
    );
    assert_eq!(question["authority_id"], "chief-architect");
    assert_eq!(question["architect_identity"], "chief-architect");
    assert_eq!(question["owner_identity"], "chief-architect");
    assert_eq!(question["owner_role"], "chief-architect");
    assert!(
        question["closure_evidence"]
            .as_array()
            .is_some_and(|evidence| !evidence.is_empty())
    );

    let answer_text = "The scheduler diagnosis path must preserve the single-writer lookahead-owner compatibility invariant.";
    let unsigned_answer = json!({
        "answer": answer_text,
        "answered_at": "2026-09-08T12:00:01.000Z",
        "authority_id": "chief-architect",
        "authority_scope": "architecture:scheduler/diagnosis"
    });
    let signed_answer = root_key
        .sign_document("answer", &unsigned_answer)
        .expect("sign architect answer");
    let answer_file = root.path().join("architect-answer.json");
    private_write(
        &answer_file,
        &kinbase::json::canonical_bytes(&signed_answer),
    );
    let answer_key_file = root.path().join("architect-answer.key");
    private_write(
        &answer_key_file,
        format!(
            "{}
",
            root_key.public().to_hex()
        )
        .as_bytes(),
    );
    let answered = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "questions",
            "answer",
            question_id,
            "--answer-file",
            &answer_file.display().to_string(),
            "--key-file",
            &answer_key_file.display().to_string(),
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run kinbase questions answer");
    assert!(
        answered.status.success(),
        "questions answer failed: {}",
        String::from_utf8_lossy(&answered.stderr)
    );
    let answered: Value =
        serde_json::from_slice(&answered.stdout).expect("questions answer receipt is JSON");
    assert_eq!(answered["status"], "closed");
    assert!(answered["closure_event_id"].is_string());

    let resolved = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "project",
            "--repo",
            &repo.display().to_string(),
            "--task",
            "extend the scheduler diagnosis path",
            "--decision",
            "which compatibility invariant constrains the change",
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run resolved kinbase project");
    assert!(
        resolved.status.success(),
        "resolved project failed: {}",
        String::from_utf8_lossy(&resolved.stderr)
    );
    let resolved: Value =
        serde_json::from_slice(&resolved.stdout).expect("resolved project receipt is JSON");
    assert_eq!(resolved["trusted_recommendation"], answer_text);

    let selected_ids: Vec<&str> = result["selected"]
        .as_array()
        .expect("selected array")
        .iter()
        .filter_map(|fact| fact["fact_id"].as_str())
        .collect();
    assert_eq!(selected_ids.first(), Some(&"fact_packet11_invariant"));
    assert!(!selected_ids.contains(&"fact_packet11_paraphrase"));
    assert!(
        result["selection_trace"]
            .as_array()
            .expect("selection trace")
            .iter()
            .any(|entry| entry["marginal_terms"]["complementarity_gain"]
                .as_i64()
                .unwrap_or_default()
                > 0),
        "test and rationale pair must have positive complementarity"
    );

    let candidates = result["candidates"].as_array().expect("candidate array");
    assert!(
        candidates.len() >= 8,
        "projector omitted ingested candidates: {candidates:?}"
    );
    let roles: std::collections::BTreeSet<_> = candidates
        .iter()
        .filter_map(|candidate| candidate["role"].as_str())
        .collect();
    for expected in ["current", "stale", "conflict", "unknown"] {
        assert!(
            roles.contains(expected),
            "missing candidate role {expected}: {candidates:?}"
        );
    }
    assert!(
        candidates
            .iter()
            .all(|candidate| candidate["reason"].is_string()),
        "every candidate needs a reason: {candidates:?}"
    );

    let status = run_status(&home, &config_home, &repo);
    assert!(!status.stdout.is_empty(), "status emitted no receipt");
    let status: Value = serde_json::from_slice(&status.stdout).expect("status receipt is JSON");
    let query_log = status["query_log"].as_array().expect("query log array");
    let selected_query = query_log
        .iter()
        .find(|row| {
            row["declared_use"].as_str()
                == Some("which compatibility invariant constrains the change")
        })
        .expect("project query log row");
    let logged_selected_ids: Vec<&str> = selected_query["selected_ids"]
        .as_array()
        .expect("query log selected_ids")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        logged_selected_ids, selected_ids,
        "query log selected_ids must match the projection"
    );
}

#[test]
fn packet19_fresh_clone_resolves_cached_company_reference() {
    let root = TempDir::new().expect("temporary root");
    let home = root.path().join("home");
    let config_home = root.path().join("config-home");
    let kinbase_config = config_home.join("kinbase");
    let cache_root = root.path().join("company-cache");
    let personal_root = root.path().join("personal");
    let repo = root.path().join("repository");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(&kinbase_config).expect("create config directory");
    fs::create_dir_all(&personal_root).expect("create personal root");

    let root_key = PrivateKey::generate();
    private_write(
        &kinbase_config.join("root-public.key"),
        format!("{}\n", root_key.public().to_hex()).as_bytes(),
    );
    private_write(&kinbase_config.join("facts.token"), b"facts-token\n");
    private_write(
        &kinbase_config.join("config.toml"),
        format!(
            "schema_version = \"1\"\n\n[personal]\ndata_root = {}\n\n[company]\nurl = \"http://127.0.0.1:1\"\nfacts_token_file = {}\nroot_public_key_file = {}\ncache_root = {}\n",
            quoted(&personal_root),
            quoted(&kinbase_config.join("facts.token")),
            quoted(&kinbase_config.join("root-public.key")),
            quoted(&cache_root)
        )
        .as_bytes(),
    );

    let git = Command::new("git")
        .args(["init", "--initial-branch=main", &repo.display().to_string()])
        .output_alone()
        .expect("run git init");
    assert!(git.status.success(), "git init failed");

    let repository_uuid = "32323232-89ab-cdef-0123-456789abcdef";
    let certificate_file = root.path().join("certificate.json");
    private_write(
        &certificate_file,
        &signed_certificate(&root_key, repository_uuid, "2026-09-08T12:00:00.000Z"),
    );
    let init = run_init(&home, &config_home, &repo, &certificate_file);
    assert!(init.status.success(), "repo init failed");

    let company_statement = "The live Company authorizes the packet 19 classifier policy.";
    let mut company_fact = packet11_project_fact(
        repository_uuid,
        "event_company_packet19",
        "fact_company_packet19",
        "fact_company_packet19",
        "decision",
        company_statement,
        "the packet 19 policy is unavailable",
        3000,
        None,
    );
    company_fact.store_kind = "company".to_owned();
    company_fact.authority_id = "company-steward".to_owned();
    company_fact.authority_scope = "company:root".to_owned();
    company_fact.scope = "company:root".to_owned();
    company_fact.repository_id = None;
    company_fact
        .sign(&root_key)
        .expect("sign packet 19 Company fact");
    let company_fact = company_fact.document();
    let unsigned_snapshot = json!({
        "schema": "kinbase-snapshot/1",
        "company_id": "company-test",
        "cursor": "1000",
        "authority_cursor": "1000",
        "revocation_cursor": "1000",
        "client_nonce": "packet19-offline-cache",
        "issued_at": "2026-09-08T12:00:00.000Z",
        "revocation_valid_until": "2030-01-01T00:00:00.000Z",
        "fact_valid_until": "2030-01-01T00:00:00.000Z",
        "registry": [
            {"authority_id": "company-steward", "scope": "company:root", "public_key": root_key.public().to_hex(), "status": "active"},
            {"authority_id": "repository-maintainer", "scope": format!("codebase:{repository_uuid}"), "public_key": root_key.public().to_hex(), "status": "active"}
        ],
        "revocations": [],
        "facts": [company_fact],
        "unknowns": [],
        "relaxations": [],
        "certificates": [],
        "fact_versions": {}
    });
    let signed_snapshot = root_key
        .sign_document("receipt", &unsigned_snapshot)
        .expect("sign authority snapshot");
    let mut cache =
        kinbase::company::cache::Cache::open(&cache_root).expect("open authority cache");
    cache
        .store_snapshot(
            &signed_snapshot,
            &root_key.public(),
            "2026-09-08T12:00:00.000Z",
        )
        .expect("store fresh authority snapshot");

    let mut fact = packet11_project_fact(
        repository_uuid,
        "event_packet19_company_reference",
        "fact_packet19_company_reference",
        "logical_packet19_company_reference",
        "constraint",
        "The packet 19 clone policy depends on the Company fact.",
        "the Company fact is unavailable",
        7000,
        None,
    );
    fact.company_refs = vec![kinbase::model::CompanyReference {
        company_id: "company-test".to_owned(),
        fact_id: "fact_company_packet19".to_owned(),
        semantic_digest: kinbase::model::semantic_digest(company_statement),
        digest_alg_version: kinbase::model::DIGEST_ALG_VERSION.to_owned(),
        authority: "company-steward".to_owned(),
        valid_from: "2026-09-08T12:00:00.000Z".to_owned(),
        valid_until: None,
        company_criticality: "advisory".to_owned(),
        relation: "applies".to_owned(),
        fact_version: Some("current".to_owned()),
    }];
    fact.sign(&root_key).expect("sign packet 19 fact");
    let bytes = kinbase::json::canonical_bytes(&fact.document());
    let digest = kinbase::hash::sha256_bytes(&bytes);
    let relative = format!("{}/{}/{}.json", &digest[..2], &digest[2..4], &digest[4..]);
    private_write(&repo.join(".kin/events").join(&relative), &bytes);

    let event_git_path = format!(".kin/events/{relative}");
    let git = Command::new("git")
        .current_dir(&repo)
        .args([
            "add",
            ".gitattributes",
            ".kin/kinbase.toml",
            event_git_path.as_str(),
        ])
        .output_alone()
        .expect("stage packet 19 corpus");
    assert!(git.status.success(), "git add failed");
    let git = Command::new("git")
        .current_dir(&repo)
        .env("GIT_AUTHOR_NAME", "packet19")
        .env("GIT_AUTHOR_EMAIL", "packet19@example.invalid")
        .env("GIT_COMMITTER_NAME", "packet19")
        .env("GIT_COMMITTER_EMAIL", "packet19@example.invalid")
        .args(["commit", "-m", "packet 19 company reference"])
        .output_alone()
        .expect("commit packet 19 corpus");
    assert!(git.status.success(), "git commit failed");

    let rebuild = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "corpus",
            "rebuild",
            "--store",
            "company",
            "--repo",
            &repo.display().to_string(),
            "--as-of",
            "2026-09-08T12:00:00.000Z",
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run packet 19 corpus rebuild");
    assert!(
        rebuild.status.success(),
        "corpus rebuild failed: {}{}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );
    let rebuild_result: Value =
        serde_json::from_slice(&rebuild.stdout).expect("corpus rebuild receipt is JSON");
    // Architecture section 6: `corpus rebuild` recomputes a disposable derived
    // view and publishes nothing. Publishing the default-branch manifest is
    // `repo publish-manifest` (and the admission path), which owns that fact.
    assert!(rebuild_result["manifest_publication"].is_null());

    let publish = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "repo",
            "publish-manifest",
            "--repo",
            &repo.display().to_string(),
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run packet 19 manifest publication");
    assert!(
        publish.status.success(),
        "repo publish-manifest failed: {}{}",
        String::from_utf8_lossy(&publish.stdout),
        String::from_utf8_lossy(&publish.stderr)
    );

    let fsck = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "fsck",
            "--repo",
            &repo.display().to_string(),
            "--full",
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run packet 19 fsck");
    assert!(
        fsck.status.success(),
        "fsck failed: {}{}",
        String::from_utf8_lossy(&fsck.stdout),
        String::from_utf8_lossy(&fsck.stderr)
    );
    let fsck_result: Value = serde_json::from_slice(&fsck.stdout).expect("fsck receipt is JSON");
    assert_eq!(fsck_result["status"], "ok");
    assert!(
        fsck_result["manifest_problems"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fsck_result["manifest_comparison"]["classification"],
        "complete"
    );

    // An event file at its own content address that cannot be admitted is
    // named by fsck, an oversized one included (it used to be counted and
    // dropped from the list).
    let events_root = repo.join(".kin").join("events");
    let mut planted = Vec::new();
    for bytes in [
        b"{\"not\":\"an event\"}".to_vec(),
        vec![b' '; kinbase::model::MAX_EVENT_BYTES + 1],
    ] {
        let digest = kinbase::hash::sha256_bytes(&bytes);
        let relative = kinbase::paths::sharded_relative(&digest).expect("sharded");
        let path = events_root.join(&relative);
        fs::create_dir_all(path.parent().unwrap()).expect("shard directory");
        fs::write(&path, &bytes).expect("plant event");
        planted.push((path, format!(".kin/events/{}", relative.display())));
    }
    let named = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "fsck",
            "--repo",
            &repo.display().to_string(),
            "--full",
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run fsck with planted events");
    let named: Value = serde_json::from_slice(&named.stdout).expect("fsck receipt is JSON");
    let malformed: Vec<(String, String)> = named["malformed_paths"]
        .as_array()
        .expect("malformed paths")
        .iter()
        .map(|row| {
            (
                row["path"].as_str().unwrap_or_default().to_owned(),
                row["reason"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    assert_eq!(malformed.len(), 2, "{named}");
    assert!(
        malformed.contains(&(
            planted[1].1.clone(),
            "event exceeds the size bound".to_owned()
        )),
        "{named}"
    );
    assert!(
        malformed.iter().any(|(path, _)| path == &planted[0].1),
        "{named}"
    );
    assert_eq!(named["counts"]["oversized"], 1, "{named}");
    for (path, _) in &planted {
        fs::remove_file(path).expect("remove planted event");
    }

    let first_unpinned = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "corpus",
            "rebuild",
            "--store",
            "company",
            "--repo",
            &repo.display().to_string(),
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run first recorded-clock rebuild");
    assert!(
        first_unpinned.status.success(),
        "recorded-clock rebuild failed: {}{}",
        String::from_utf8_lossy(&first_unpinned.stdout),
        String::from_utf8_lossy(&first_unpinned.stderr)
    );
    let first_unpinned: Value = serde_json::from_slice(&first_unpinned.stdout)
        .expect("first recorded-clock receipt is JSON");
    assert_eq!(first_unpinned["as_of_source"], "recorded-proof-clock");
    let second_unpinned = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "corpus",
            "rebuild",
            "--store",
            "company",
            "--repo",
            &repo.display().to_string(),
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run second recorded-clock rebuild");
    assert!(
        second_unpinned.status.success(),
        "second recorded-clock rebuild failed: {}{}",
        String::from_utf8_lossy(&second_unpinned.stdout),
        String::from_utf8_lossy(&second_unpinned.stderr)
    );
    let second_unpinned: Value = serde_json::from_slice(&second_unpinned.stdout)
        .expect("second recorded-clock receipt is JSON");
    assert_eq!(second_unpinned["as_of_source"], "recorded-proof-clock");
    assert_eq!(second_unpinned["as_of"], first_unpinned["as_of"]);
    assert_eq!(
        second_unpinned["current_view_digest"],
        first_unpinned["current_view_digest"]
    );

    // A recorded clock older than the signed snapshot stays the default, and
    // `--as-of snapshot` reads as of the snapshot instead.
    let clock = repo.join(".kin/local/proof-clock");
    fs::write(&clock, "2026-09-08T11:00:00.000Z").expect("write an older recorded clock");
    let explain = |as_of: &[&str]| -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_kinbase"))
            .current_dir(&repo)
            .args(["explain", "policy/missing", "--decision", "clock", "--json"])
            .args(as_of)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config_home)
            .env_remove("KINBASE_COMPANY_URL")
            .output_alone()
            .expect("run explain");
        serde_json::from_slice(&output.stdout).expect("explain receipt is JSON")
    };
    let recorded = explain(&[]);
    assert_eq!(recorded["as_of"], "2026-09-08T11:00:00.000Z", "{recorded}");
    assert_eq!(recorded["as_of_source"], "recorded-proof-clock");
    let snapshot = explain(&["--as-of", "snapshot"]);
    assert_eq!(snapshot["as_of"], "2026-09-08T12:00:00.000Z", "{snapshot}");
    assert_eq!(snapshot["as_of_source"], "authority-snapshot:issued_at");
    // The snapshot never moves a later recorded clock back.
    fs::write(&clock, "2026-09-08T13:00:00.000Z").expect("write a later recorded clock");
    let later = explain(&["--as-of", "snapshot"]);
    assert_eq!(later["as_of"], "2026-09-08T13:00:00.000Z", "{later}");
    fs::remove_file(&clock).expect("remove the recorded clock");

    let clone = root.path().join("clone");
    let git = Command::new("git")
        .current_dir(root.path())
        .args([
            "clone",
            "--no-local",
            &repo.display().to_string(),
            &clone.display().to_string(),
        ])
        .output_alone()
        .expect("clone packet 19 repository");
    assert!(git.status.success(), "git clone failed");

    let project = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&clone)
        .args([
            "project",
            "--repo",
            &clone.display().to_string(),
            "--task",
            "prove cloned Company reference resolution",
            "--decision",
            "packet 19 clone release",
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run cloned kinbase project");
    assert!(
        project.status.success(),
        "cloned project failed: {}",
        String::from_utf8_lossy(&project.stderr)
    );
    let result: Value = serde_json::from_slice(&project.stdout).expect("project receipt is JSON");
    assert_eq!(result["as_of_source"], "recorded-proof-clock");
    assert_eq!(result["company_reference_resolved"], true);
    assert_eq!(result["company_statement"], company_statement);
}

#[test]
fn a_hint_pinned_to_another_repository_blocks_certification() {
    let root = TempDir::new().expect("temporary root");
    let home = root.path().join("home");
    let config_home = root.path().join("config-home");
    let kinbase_config = config_home.join("kinbase");
    let cache_root = root.path().join("company-cache");
    let personal_root = root.path().join("personal");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(&kinbase_config).expect("create config directory");
    fs::create_dir_all(&personal_root).expect("create personal root");
    let root_key = PrivateKey::generate();
    let root_public_key_file = kinbase_config.join("root-public.key");
    let facts_token_file = kinbase_config.join("facts.token");
    private_write(
        &root_public_key_file,
        format!("{}\n", root_key.public().to_hex()).as_bytes(),
    );
    private_write(&facts_token_file, b"facts-token\n");
    private_write(
        &kinbase_config.join("config.toml"),
        format!(
            "schema_version = \"1\"\n\n[personal]\ndata_root = {}\n\n[company]\nurl = \"http://127.0.0.1:1\"\nfacts_token_file = {}\nroot_public_key_file = {}\ncache_root = {}\n",
            quoted(&personal_root),
            quoted(&facts_token_file),
            quoted(&root_public_key_file),
            quoted(&cache_root)
        )
        .as_bytes(),
    );

    // Two worktrees name one upstream (a fork re-certified, a moved clone)
    // under different repository UUIDs.
    let certify = |name: &str, uuid: &str| {
        let repo = root.path().join(name);
        for args in [
            vec!["init", "--initial-branch=main", repo.to_str().unwrap()],
            vec![
                "-C",
                repo.to_str().unwrap(),
                "remote",
                "add",
                "origin",
                "https://git.example.com/acme/service.git",
            ],
        ] {
            let git = Command::new("git").args(&args).output_alone().expect("git");
            assert!(
                git.status.success(),
                "{}",
                String::from_utf8_lossy(&git.stderr)
            );
        }
        let certificate = root.path().join(format!("{name}-certificate.json"));
        private_write(
            &certificate,
            &signed_certificate(&root_key, uuid, "2026-09-07T12:00:00.000Z"),
        );
        let init = run_init(&home, &config_home, &repo, &certificate);
        assert!(
            init.status.success(),
            "{}",
            String::from_utf8_lossy(&init.stderr)
        );
        repo
    };
    let status_certificate = |repo: &Path| -> Value {
        let output = run_status(&home, &config_home, repo);
        let document: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "status JSON: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
        document["certificate"].clone()
    };

    let first = certify("first", "11111111-1111-4111-8111-111111111111");
    let pinned = status_certificate(&first);
    assert_eq!(pinned["valid"], true, "{pinned}");
    assert_eq!(pinned["pin_state"], "pinned", "{pinned}");

    let second = certify("second", "22222222-2222-4222-8222-222222222222");
    let blocked = status_certificate(&second);
    assert_eq!(blocked["valid"], false, "{blocked}");
    assert_eq!(blocked["pin_state"], "conflict", "{blocked}");
    let reason = blocked["reason"].as_str().expect("reason");
    assert!(
        reason.contains("pinned to repository UUID 11111111-1111-4111-8111-111111111111"),
        "{reason}"
    );

    // The pin is not rewritten by the conflicting read.
    assert_eq!(status_certificate(&first)["pin_state"], "stable");
}

#[test]
fn a_republished_manifest_does_not_retire_an_older_one_listing_a_deleted_event() {
    let root = TempDir::new().expect("temporary root");
    let home = root.path().join("home");
    let config_home = root.path().join("config-home");
    let kinbase_config = config_home.join("kinbase");
    let cache_root = root.path().join("company-cache");
    let personal_root = root.path().join("personal");
    let repo = root.path().join("repository");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(&kinbase_config).expect("create config directory");
    fs::create_dir_all(&personal_root).expect("create personal root");

    let root_key = PrivateKey::generate();
    private_write(
        &kinbase_config.join("root-public.key"),
        format!("{}\n", root_key.public().to_hex()).as_bytes(),
    );
    private_write(&kinbase_config.join("facts.token"), b"facts-token\n");
    private_write(
        &kinbase_config.join("config.toml"),
        format!(
            "schema_version = \"1\"\n\n[personal]\ndata_root = {}\n\n[company]\nurl = \"http://127.0.0.1:1\"\nfacts_token_file = {}\nroot_public_key_file = {}\ncache_root = {}\n",
            quoted(&personal_root),
            quoted(&kinbase_config.join("facts.token")),
            quoted(&kinbase_config.join("root-public.key")),
            quoted(&cache_root)
        )
        .as_bytes(),
    );

    let git = Command::new("git")
        .args(["init", "--initial-branch=main", &repo.display().to_string()])
        .output_alone()
        .expect("run git init");
    assert!(git.status.success(), "git init failed");

    let repository_uuid = "32323232-89ab-cdef-0123-456789abcdef";
    let certificate_file = root.path().join("certificate.json");
    private_write(
        &certificate_file,
        &signed_certificate(&root_key, repository_uuid, "2026-09-08T12:00:00.000Z"),
    );
    let init = run_init(&home, &config_home, &repo, &certificate_file);
    assert!(init.status.success(), "repo init failed");

    let company_statement = "The live Company authorizes the packet 19 classifier policy.";
    let mut company_fact = packet11_project_fact(
        repository_uuid,
        "event_company_packet19",
        "fact_company_packet19",
        "fact_company_packet19",
        "decision",
        company_statement,
        "the packet 19 policy is unavailable",
        3000,
        None,
    );
    company_fact.store_kind = "company".to_owned();
    company_fact.authority_id = "company-steward".to_owned();
    company_fact.authority_scope = "company:root".to_owned();
    company_fact.scope = "company:root".to_owned();
    company_fact.repository_id = None;
    company_fact
        .sign(&root_key)
        .expect("sign packet 19 Company fact");
    let company_fact = company_fact.document();
    let unsigned_snapshot = json!({
        "schema": "kinbase-snapshot/1",
        "company_id": "company-test",
        "cursor": "1000",
        "authority_cursor": "1000",
        "revocation_cursor": "1000",
        "client_nonce": "packet19-offline-cache",
        "issued_at": "2026-09-08T12:00:00.000Z",
        "revocation_valid_until": "2030-01-01T00:00:00.000Z",
        "fact_valid_until": "2030-01-01T00:00:00.000Z",
        "registry": [
            {"authority_id": "company-steward", "scope": "company:root", "public_key": root_key.public().to_hex(), "status": "active"},
            {"authority_id": "repository-maintainer", "scope": format!("codebase:{repository_uuid}"), "public_key": root_key.public().to_hex(), "status": "active"}
        ],
        "revocations": [],
        "facts": [company_fact],
        "unknowns": [],
        "relaxations": [],
        "certificates": [],
        "fact_versions": {}
    });
    let signed_snapshot = root_key
        .sign_document("receipt", &unsigned_snapshot)
        .expect("sign authority snapshot");
    let mut cache =
        kinbase::company::cache::Cache::open(&cache_root).expect("open authority cache");
    cache
        .store_snapshot(
            &signed_snapshot,
            &root_key.public(),
            "2026-09-08T12:00:00.000Z",
        )
        .expect("store fresh authority snapshot");

    let mut fact = packet11_project_fact(
        repository_uuid,
        "event_packet19_company_reference",
        "fact_packet19_company_reference",
        "logical_packet19_company_reference",
        "constraint",
        "The packet 19 clone policy depends on the Company fact.",
        "the Company fact is unavailable",
        7000,
        None,
    );
    fact.company_refs = vec![kinbase::model::CompanyReference {
        company_id: "company-test".to_owned(),
        fact_id: "fact_company_packet19".to_owned(),
        semantic_digest: kinbase::model::semantic_digest(company_statement),
        digest_alg_version: kinbase::model::DIGEST_ALG_VERSION.to_owned(),
        authority: "company-steward".to_owned(),
        valid_from: "2026-09-08T12:00:00.000Z".to_owned(),
        valid_until: None,
        company_criticality: "advisory".to_owned(),
        relation: "applies".to_owned(),
        fact_version: Some("current".to_owned()),
    }];
    fact.sign(&root_key).expect("sign packet 19 fact");
    let bytes = kinbase::json::canonical_bytes(&fact.document());
    let digest = kinbase::hash::sha256_bytes(&bytes);
    let relative = format!("{}/{}/{}.json", &digest[..2], &digest[2..4], &digest[4..]);
    private_write(&repo.join(".kin/events").join(&relative), &bytes);

    let event_git_path = format!(".kin/events/{relative}");
    let git = Command::new("git")
        .current_dir(&repo)
        .args([
            "add",
            ".gitattributes",
            ".kin/kinbase.toml",
            event_git_path.as_str(),
        ])
        .output_alone()
        .expect("stage packet 19 corpus");
    assert!(git.status.success(), "git add failed");
    let git = Command::new("git")
        .current_dir(&repo)
        .env("GIT_AUTHOR_NAME", "packet19")
        .env("GIT_AUTHOR_EMAIL", "packet19@example.invalid")
        .env("GIT_COMMITTER_NAME", "packet19")
        .env("GIT_COMMITTER_EMAIL", "packet19@example.invalid")
        .args(["commit", "-m", "packet 19 company reference"])
        .output_alone()
        .expect("commit packet 19 corpus");
    assert!(git.status.success(), "git commit failed");

    let rebuild = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "corpus",
            "rebuild",
            "--store",
            "company",
            "--repo",
            &repo.display().to_string(),
            "--as-of",
            "2026-09-08T12:00:00.000Z",
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run packet 19 corpus rebuild");
    assert!(
        rebuild.status.success(),
        "corpus rebuild failed: {}{}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );
    let rebuild_result: Value =
        serde_json::from_slice(&rebuild.stdout).expect("corpus rebuild receipt is JSON");
    // Architecture section 6: `corpus rebuild` recomputes a disposable derived
    // view and publishes nothing. Publishing the default-branch manifest is
    // `repo publish-manifest` (and the admission path), which owns that fact.
    assert!(rebuild_result["manifest_publication"].is_null());

    let publish = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "repo",
            "publish-manifest",
            "--repo",
            &repo.display().to_string(),
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run packet 19 manifest publication");
    assert!(
        publish.status.success(),
        "repo publish-manifest failed: {}{}",
        String::from_utf8_lossy(&publish.stdout),
        String::from_utf8_lossy(&publish.stderr)
    );

    let fsck = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args([
            "fsck",
            "--repo",
            &repo.display().to_string(),
            "--full",
            "--json",
        ])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("run packet 19 fsck");
    assert!(
        fsck.status.success(),
        "fsck failed: {}{}",
        String::from_utf8_lossy(&fsck.stdout),
        String::from_utf8_lossy(&fsck.stderr)
    );
    let fsck_result: Value = serde_json::from_slice(&fsck.stdout).expect("fsck receipt is JSON");
    assert_eq!(fsck_result["status"], "ok");
    assert!(
        fsck_result["manifest_problems"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fsck_result["manifest_comparison"]["classification"],
        "complete"
    );

    // Delete the event as `retract --repo --apply` does and commit the
    // deletion, so the committed tree holds no event. The published manifest
    // stays in `.kin/manifests` and still lists it.
    fs::remove_file(repo.join(".kin/events").join(&relative)).expect("delete event");
    let git = Command::new("git")
        .current_dir(&repo)
        .env("GIT_AUTHOR_NAME", "retract")
        .env("GIT_AUTHOR_EMAIL", "retract@example.invalid")
        .env("GIT_COMMITTER_NAME", "retract")
        .env("GIT_COMMITTER_EMAIL", "retract@example.invalid")
        .args(["commit", "-a", "-m", "retract an event"])
        .output_alone()
        .expect("commit deletion");
    assert!(git.status.success(), "git commit failed");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_kinbase"))
            .current_dir(&repo)
            .args(args)
            .args(["--repo", &repo.display().to_string(), "--json"])
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config_home)
            .env_remove("KINBASE_COMPANY_URL")
            .output_alone()
            .expect("run kinbase")
    };
    let classification = |output: &std::process::Output| -> (Option<i32>, Value, Value) {
        let result: Value = serde_json::from_slice(&output.stdout).expect("fsck receipt is JSON");
        (
            output.status.code(),
            result["manifest_comparison"]["classification"].clone(),
            result["manifest_count"].clone(),
        )
    };
    let before = classification(&run(&["fsck", "--full"]));
    assert_eq!(before, (Some(5), json!("INCOMPLETE"), json!(1)));
    // Publishing again is refused: the committed tree holds fewer events than
    // the published observation, and only a signed rollback exception explains
    // that. Nothing retires the first manifest.
    let republished = run(&["repo", "publish-manifest"]);
    let republished: Value = serde_json::from_slice(&republished.stdout).expect("publish JSON");
    assert_eq!(
        republished["error"]["code"], "MANIFEST_HEAD_REGRESSION",
        "{republished}"
    );
    let after = classification(&run(&["fsck", "--full"]));
    assert_eq!(after, (Some(5), json!("INCOMPLETE"), json!(1)));
}

/// Every file under `root` with its bytes.
fn tree(root: &Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.insert(path.clone(), fs::read(&path).expect("read file"));
            }
        }
    }
    files
}

#[test]
fn retract_refuses_to_delete_an_event_a_published_manifest_lists() {
    let root = TempDir::new().expect("temporary root");
    let home = root.path().join("home");
    let config_home = root.path().join("config-home");
    let kinbase_config = config_home.join("kinbase");
    let cache_root = root.path().join("company-cache");
    let personal_root = root.path().join("personal");
    let repo = root.path().join("repository");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(&kinbase_config).expect("create config directory");
    fs::create_dir_all(&personal_root).expect("create personal root");
    let root_key = PrivateKey::generate();
    private_write(
        &kinbase_config.join("root-public.key"),
        format!("{}\n", root_key.public().to_hex()).as_bytes(),
    );
    private_write(&kinbase_config.join("facts.token"), b"facts-token\n");
    private_write(
        &kinbase_config.join("config.toml"),
        format!(
            "schema_version = \"1\"\n\n[personal]\ndata_root = {}\n\n[company]\nurl = \"http://127.0.0.1:1\"\nfacts_token_file = {}\nroot_public_key_file = {}\ncache_root = {}\n",
            quoted(&personal_root),
            quoted(&kinbase_config.join("facts.token")),
            quoted(&kinbase_config.join("root-public.key")),
            quoted(&cache_root)
        )
        .as_bytes(),
    );
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "retract")
            .env("GIT_AUTHOR_EMAIL", "retract@example.invalid")
            .env("GIT_COMMITTER_NAME", "retract")
            .env("GIT_COMMITTER_EMAIL", "retract@example.invalid")
            .output_alone()
            .expect("run git");
        assert!(output.status.success(), "git {args:?} failed");
    };
    fs::create_dir_all(&repo).expect("create repository");
    git(&["init", "-q", "--initial-branch=main"]);
    let repository_uuid = "43434343-89ab-cdef-0123-456789abcdef";
    let certificate_file = root.path().join("certificate.json");
    private_write(
        &certificate_file,
        &signed_certificate(&root_key, repository_uuid, "2026-09-08T12:00:00.000Z"),
    );
    assert!(
        run_init(&home, &config_home, &repo, &certificate_file)
            .status
            .success(),
        "repo init failed"
    );
    let snapshot = root_key
        .sign_document(
            "receipt",
            &json!({
                "schema": "kinbase-snapshot/1",
                "company_id": "company-test",
                "cursor": "1000",
                "authority_cursor": "1000",
                "revocation_cursor": "1000",
                "client_nonce": "retract-offline-cache",
                "issued_at": "2026-09-08T12:00:00.000Z",
                "revocation_valid_until": "2030-01-01T00:00:00.000Z",
                "fact_valid_until": "2030-01-01T00:00:00.000Z",
                "registry": [
                    {"authority_id": "repository-maintainer", "scope": format!("codebase:{repository_uuid}"), "public_key": root_key.public().to_hex(), "status": "active"}
                ],
                "revocations": [], "facts": [], "unknowns": [], "relaxations": [],
                "certificates": [], "fact_versions": {}
            }),
        )
        .expect("sign snapshot");
    kinbase::company::cache::Cache::open(&cache_root)
        .expect("open authority cache")
        .store_snapshot(&snapshot, &root_key.public(), "2026-09-08T12:00:00.000Z")
        .expect("store snapshot");

    let mut fact = packet11_project_fact(
        repository_uuid,
        "event_retract_listed",
        "fact_retract_listed",
        "logical_retract_listed",
        "constraint",
        "A background task finished.",
        "the task is unknown",
        7000,
        None,
    );
    fact.sign(&root_key).expect("sign fact");
    let bytes = kinbase::json::canonical_bytes(&fact.document());
    let digest = kinbase::hash::sha256_bytes(&bytes);
    let relative = format!("{}/{}/{}.json", &digest[..2], &digest[2..4], &digest[4..]);
    private_write(&repo.join(".kin/events").join(&relative), &bytes);
    private_write(
        &repo
            .join(".kin/local/receipts")
            .join(repository_uuid)
            .join(format!("{digest}.json")),
        b"{}",
    );
    git(&["add", ".gitattributes", ".kin/kinbase.toml", ".kin/events"]);
    git(&["commit", "-q", "-m", "one event"]);

    // The ledgers trace that event to a task notification.
    for (ledger, record) in [
        (
            "observations.jsonl",
            json!({"observation_id": "obs_1", "native_id": "m1", "source_identity": "session:s1"}),
        ),
        (
            "atoms.jsonl",
            json!({"observation_id": "obs_1", "atom_id": "atom_1",
                   "statement": "<task-notification> <task-id>a1</task-id> <result>A background task finished.</result>"}),
        ),
        (
            "candidates.jsonl",
            json!({"candidate_id": "cand_1", "session_id": "s1", "message_id": "m1"}),
        ),
        (
            "proposal-decisions.jsonl",
            json!({"candidate_id": "cand_1", "destination": format!("codebase:{repository_uuid}"),
                   "event_id": "event_retract_listed"}),
        ),
    ] {
        private_write(
            &personal_root.join(ledger),
            format!("{record}\n").as_bytes(),
        );
    }

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_kinbase"))
            .current_dir(&repo)
            .args(args)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config_home)
            .env("XDG_STATE_HOME", home.join(".state"))
            .env_remove("KINBASE_COMPANY_URL")
            .output_alone()
            .expect("run kinbase")
    };
    let read = |output: &std::process::Output| -> Value {
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("JSON")
    };
    let path = repo.display().to_string();
    read(&run(&[
        "repo",
        "publish-manifest",
        "--repo",
        &path,
        "--json",
    ]));
    let fsck = || {
        let result = read(&run(&["fsck", "--repo", &path, "--full", "--json"]));
        assert_eq!(result["status"], "ok", "{result}");
        assert_eq!(result["manifest_problems"], json!([]), "{result}");
        assert_eq!(
            result["manifest_comparison"]["classification"], "complete",
            "{result}"
        );
    };
    fsck();

    // A dry run says an apply would be refused, and by which manifest.
    let retract = ["retract", "--harness-turns", "--repo", &path, "--json"];
    let planned = read(&run(&retract));
    let codebase = &planned["codebases"][0];
    assert_eq!(codebase["events_present"], 1, "{planned}");
    assert_eq!(codebase["apply_refused"], true, "{planned}");
    let listing = codebase["manifests_listing_retracted_events"]
        .as_array()
        .expect("listing");
    assert_eq!(listing.len(), 1, "{planned}");

    let shared = tree(&repo.join(".kin"));
    let personal = tree(&personal_root);
    let mut apply = retract.to_vec();
    apply.push("--apply");
    let refused = run(&apply);
    assert_eq!(refused.status.code(), Some(4), "the apply was not refused");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(said.contains("MANIFEST_HEAD_REGRESSION"), "{said}");
    assert!(said.contains(listing[0].as_str().expect("path")), "{said}");
    // Events, receipts, manifests and ledgers are byte for byte what they were.
    assert_eq!(tree(&repo.join(".kin")), shared);
    assert_eq!(tree(&personal_root), personal);
    fsck();

    // Without the repository the Personal side is withdrawn; its event stays,
    // and naming the repository later is still refused.
    let applied = read(&run(&["retract", "--harness-turns", "--apply", "--json"]));
    assert_eq!(applied["retractions_recorded"], 1, "{applied}");
    assert_eq!(tree(&repo.join(".kin")), shared);
    assert!(
        !run(&apply).status.success(),
        "an earlier retraction's event was deleted"
    );
    assert_eq!(tree(&repo.join(".kin")), shared);
    fsck();
}
