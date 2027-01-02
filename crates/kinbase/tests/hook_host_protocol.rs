//! A hook installs where the host reads it, answers in the host's shape, and
//! hands prompts to the session they belong to.
//!
//! - install/plan/doctor wrote `$HOME/.claude` even when `CLAUDE_CONFIG_DIR`
//!   named the directory the host reads, and refused a settings file with a
//!   float or a multi-line command as "not strict JSON";
//! - a re-fired Stop (`stop_hook_active`) checkpointed again;
//! - a prompt was recorded as `hook:UserPromptSubmit`, which Stop never
//!   counts and nothing classifies.
//!
//! Roles collapsed: the lane that wrote the fix wrote these probes.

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
    bin: PathBuf,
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
    let bin = temp.path().join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let claude = bin.join("claude");
    fs::write(&claude, "#!/bin/sh\necho '2.1.272'\n").expect("fake claude");
    fs::set_permissions(&claude, fs::Permissions::from_mode(0o755)).expect("chmod claude");
    World {
        home,
        personal,
        repo,
        bin,
    }
}

fn kinbase(world: &World, args: &[&str], envs: &[(&str, &Path)], stdin: &[u8]) -> Output {
    kinbase_inheriting(world, args, envs, stdin, None)
}

/// [`kinbase`], with `inherit` open as descriptor 9 in the child, the way a
/// host leaks one into its hook.
fn kinbase_inheriting(
    world: &World,
    args: &[&str],
    envs: &[(&str, &Path)],
    stdin: &[u8],
    inherit: Option<&Path>,
) -> Output {
    use std::io::Write as _;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let path = format!(
        "{}:{}",
        world.bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_kinbase"));
    command
        .current_dir(&world.repo)
        .args(args)
        .env("HOME", &world.home)
        .env("XDG_CONFIG_HOME", world.home.join(".config"))
        .env("XDG_STATE_HOME", world.home.join(".state"))
        .env("PATH", path)
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CLAUDE_CODE_ENTRYPOINT")
        .env_remove("CODEX_HOME")
        .env_remove("KINBASE_COMPANY_URL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in envs {
        command.env(key, value);
    }
    let leaked = inherit.map(|path| fs::File::open(path).expect("open leaked descriptor"));
    if let Some(source) = leaked.as_ref().map(AsRawFd::as_raw_fd) {
        // SAFETY: dup2 and fcntl are async-signal-safe. Descriptor 9 ends up
        // without close-on-exec, so the child inherits it; when the file
        // already is 9, dup2 is a no-op and the flag is cleared directly.
        unsafe {
            command.pre_exec(move || {
                let result = if source == 9 {
                    libc::fcntl(9, libc::F_SETFD, 0)
                } else {
                    libc::dup2(source, 9)
                };
                if result < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = command.spawn_alone().expect("spawn kinbase");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin)
        .expect("stdin");
    child.wait_with_output().expect("output")
}

fn ok(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

#[test]
fn install_writes_where_claude_config_dir_points() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let config_dir = temp.path().join("claude-config");
    let plan = ok(&kinbase(
        &world,
        &["hooks", "plan", "claude", "--json"],
        &[("CLAUDE_CONFIG_DIR", &config_dir)],
        b"",
    ));
    let settings = config_dir.join("settings.json");
    assert_eq!(
        plan["files"][0]["resolved_path"],
        settings.display().to_string()
    );
    assert_eq!(
        plan["files"][0]["path"],
        settings.display().to_string(),
        "outside HOME: absolute"
    );
    ok(&kinbase(
        &world,
        &["hooks", "install", "claude", "--json"],
        &[("CLAUDE_CONFIG_DIR", &config_dir)],
        b"",
    ));
    assert!(settings.is_file());
    assert!(!world.home.join(".claude").join("settings.json").exists());
    let doctor = kinbase(
        &world,
        &["doctor", "--json"],
        &[("CLAUDE_CONFIG_DIR", &config_dir)],
        b"",
    );
    let text = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        text.contains(&settings.display().to_string()),
        "doctor names the file: {text}"
    );

    let default = ok(&kinbase(
        &world,
        &["hooks", "plan", "claude", "--json"],
        &[],
        b"",
    ));
    assert_eq!(default["files"][0]["path"], ".claude/settings.json");
}

#[test]
fn install_keeps_a_settings_file_with_floats_and_multi_line_commands() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let settings = world.home.join(".claude").join("settings.json");
    fs::create_dir_all(settings.parent().expect("parent")).expect("dir");
    let existing = "{\n  \"model\": \"opus\",\n  \"temperature\": 0.7,\n  \"statusLine\": {\"type\": \"command\", \"command\": \"line one\\nline two \\u202e\"},\n  \"hooks\": {}\n}\n";
    fs::write(&settings, existing).expect("settings");
    ok(&kinbase(
        &world,
        &["hooks", "install", "claude", "--json"],
        &[],
        b"",
    ));
    let written = fs::read_to_string(&settings).expect("settings");
    let document: Value = serde_json::from_str(&written).expect("valid JSON");
    assert_eq!(document["temperature"], json!(0.7));
    assert_eq!(
        document["statusLine"]["command"],
        "line one\nline two \u{202e}"
    );
    let keys: Vec<&String> = document.as_object().expect("object").keys().collect();
    assert_eq!(
        keys,
        ["model", "temperature", "statusLine", "hooks"],
        "key order kept"
    );
    assert!(written.lines().count() > 1, "written for a person to read");
}

#[test]
fn a_refired_stop_does_not_checkpoint_again() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let stop = json!({
        "session_id": "host-session-9",
        "cwd": world.repo.display().to_string(),
        "hook_event_name": "Stop",
        "stop_hook_active": true
    });
    let output = kinbase(
        &world,
        &["hooks", "dispatch", "claude", "Stop"],
        &[],
        stop.to_string().as_bytes(),
    );
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!world.personal.join("session-checkpoints.jsonl").exists());
}

#[test]
fn a_prompt_reaches_the_sessions_checkpoint() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let base = json!({"session_id": "host-session-7", "cwd": world.repo.display().to_string()});
    let mut prompt = base.clone();
    prompt["hook_event_name"] = json!("UserPromptSubmit");
    prompt["prompt"] = json!("We decided to keep the retry budget at three attempts.");
    let output = kinbase(
        &world,
        &["hooks", "dispatch", "claude", "UserPromptSubmit"],
        &[],
        prompt.to_string().as_bytes(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let pending = world.personal.join("pending-observations");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let observed = fs::read_to_string(world.personal.join("observations.jsonl"))
            .map(|text| text.contains("\"source_identity\":\"session:host-session-7\""))
            .unwrap_or(false);
        let drained = fs::read_dir(&pending)
            .map(|entries| entries.count() == 0)
            .unwrap_or(true);
        if observed && drained {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the worker never finished"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let mut stop = base.clone();
    stop["hook_event_name"] = json!("Stop");
    // With work waiting, a Stop the host fired again still leaves it alone.
    for (host, flag) in [("claude", "stop_hook_active"), ("grok", "stopHookActive")] {
        let mut again = stop.clone();
        again[flag] = json!(true);
        let output = kinbase(
            &world,
            &["hooks", "dispatch", host, "Stop", "--json"],
            &[],
            again.to_string().as_bytes(),
        );
        assert!(output.status.success(), "{host}");
        assert!(
            output.stdout.is_empty(),
            "{host}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
    let receipt = ok(&kinbase(
        &world,
        &["hooks", "dispatch", "claude", "Stop", "--json"],
        &[],
        stop.to_string().as_bytes(),
    ));
    assert_eq!(receipt["observation_count"], 1, "{receipt}");
    assert!(
        receipt["atom_count"].as_u64().unwrap_or(0) >= 1,
        "{receipt}"
    );
}

#[test]
fn a_turn_the_harness_wrote_is_not_recorded_as_a_prompt() {
    // Claude Code sends a subagent's hand-back through UserPromptSubmit. Each
    // sentence of the report used to become a Personal claim.
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let prompt = json!({
        "session_id": "host-session-16",
        "cwd": world.repo.display().to_string(),
        "hook_event_name": "UserPromptSubmit",
        "prompt": "<task-notification>\n<task-id>a1</task-id>\n<status>completed</status>\n\
                   <result>Nothing is merged. The revoked-identity test then failed.</result>\n\
                   </task-notification>"
    });
    let output = kinbase(
        &world,
        &["hooks", "dispatch", "claude", "UserPromptSubmit"],
        &[],
        prompt.to_string().as_bytes(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let queued = fs::read_dir(pending_dir(&world))
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(queued, 0, "nothing was queued");
    for ledger in [
        "observations.jsonl",
        "session-events.jsonl",
        "atoms.jsonl",
        "candidates.jsonl",
    ] {
        let lines = fs::read_to_string(world.personal.join(ledger))
            .map(|text| text.lines().count())
            .unwrap_or(0);
        assert_eq!(lines, 0, "{ledger}");
    }
}

#[test]
fn a_prompt_given_to_a_headless_claude_is_not_recorded() {
    // `claude -p` takes its prompt from the program that started it. Another
    // tool's briefing became the person's constraints this way.
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let prompt = json!({
        "session_id": "host-session-18",
        "cwd": world.repo.display().to_string(),
        "hook_event_name": "UserPromptSubmit",
        "prompt": "System instructions: You are an interviewer. You must never write code."
    });
    let output = kinbase(
        &world,
        &["hooks", "dispatch", "claude", "UserPromptSubmit"],
        &[("CLAUDE_CODE_ENTRYPOINT", Path::new("sdk-cli"))],
        prompt.to_string().as_bytes(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let queued = fs::read_dir(pending_dir(&world))
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(queued, 0, "nothing was queued");
    for ledger in ["observations.jsonl", "session-events.jsonl", "atoms.jsonl"] {
        let lines = fs::read_to_string(world.personal.join(ledger))
            .map(|text| text.lines().count())
            .unwrap_or(0);
        assert_eq!(lines, 0, "{ledger}");
    }
}

#[test]
fn a_prompt_in_grok_build_is_recorded_as_grok_builds() {
    // Grok Build runs its own hooks and those in Claude Code's settings. Each
    // prompt is one record under its own name, and a subagent's is none.
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let session = "host-session-19";
    let prompt = |text: &str, more: Value| {
        let mut envelope = json!({
            "hookEventName": "user_prompt_submit",
            "hook_event_name": "UserPromptSubmit",
            "session_id": session,
            "cwd": world.repo.display().to_string(),
            "prompt": text
        });
        envelope
            .as_object_mut()
            .expect("object")
            .extend(more.as_object().expect("object").clone());
        for host in ["grok", "claude"] {
            let output = kinbase(
                &world,
                &["hooks", "dispatch", host, "UserPromptSubmit"],
                &[("GROK_SESSION_ID", Path::new(session))],
                envelope.to_string().as_bytes(),
            );
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    };
    prompt(
        "Explore the parser. We must never write code.",
        json!({"subagentType": "explore"}),
    );
    prompt("We decided to keep the retry budget at three.", json!({}));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let waiting = |name: std::ffi::OsString| !name.to_string_lossy().ends_with(".done");
    while fs::read_dir(pending_dir(&world))
        .is_ok_and(|mut entries| entries.any(|entry| waiting(entry.expect("entry").file_name())))
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the worker never finished"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let observed =
        fs::read_to_string(world.personal.join("observations.jsonl")).expect("observations");
    let rows: Vec<Value> = observed
        .lines()
        .map(|line| serde_json::from_str(line).expect("row"))
        .collect();
    assert_eq!(rows.len(), 1, "{observed}");
    assert_eq!(rows[0]["source_kind"], "grok_jsonl");
}

#[test]
fn a_prompt_that_only_begins_like_a_harness_frame_is_recorded() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let prompt = json!({
        "session_id": "host-session-17",
        "cwd": world.repo.display().to_string(),
        "hook_event_name": "UserPromptSubmit",
        "prompt": "The coordinator sent a message yesterday, but I decided to keep the retries bounded."
    });
    let output = kinbase(
        &world,
        &["hooks", "dispatch", "claude", "UserPromptSubmit"],
        &[],
        prompt.to_string().as_bytes(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !fs::read_to_string(world.personal.join("observations.jsonl"))
        .is_ok_and(|text| text.contains("\"source_identity\":\"session:host-session-17\""))
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the person's prompt was never recorded"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn the_same_prompt_seen_again_adds_no_record() {
    // A record seen again with only a new timestamp is the same record. The
    // whole-line duplicate check missed it (observed_at differs), so every
    // ledger the worker writes grew with each repeat.
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let prompt = json!({
        "session_id": "host-session-14",
        "cwd": world.repo.display().to_string(),
        "hook_event_name": "UserPromptSubmit",
        "prompt": "We decided to keep the retry budget at three attempts."
    });
    let ledgers = [
        "observations.jsonl",
        "session-events.jsonl",
        "atoms.jsonl",
        "candidates.jsonl",
    ];
    let counts = || {
        ledgers
            .iter()
            .map(|name| {
                fs::read_to_string(world.personal.join(name))
                    .map(|text| text.lines().count())
                    .unwrap_or(0)
            })
            .collect::<Vec<_>>()
    };
    let submit = || {
        let output = kinbase(
            &world,
            &["hooks", "dispatch", "claude", "UserPromptSubmit"],
            &[],
            prompt.to_string().as_bytes(),
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while fs::read_dir(pending_dir(&world))
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the worker never finished"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };

    submit();
    let first = counts();
    assert!(first[0] >= 1, "the prompt was observed: {first:?}");
    // observed_at is stamped in milliseconds: make the repeat's differ.
    std::thread::sleep(std::time::Duration::from_millis(5));
    submit();
    assert_eq!(counts(), first, "{ledgers:?}");
}

#[test]
fn the_transcript_copy_of_a_hook_prompt_is_the_same_message() {
    // The hook captured the prompt and the transcript then named it again
    // under the host's own id: each minted its own candidates and receipts,
    // so a Stop returned both sets (V-9 parity).
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let text = "We decided to keep the retry budget at three attempts.";
    let prompt = json!({
        "session_id": "host-session-15",
        "cwd": world.repo.display().to_string(),
        "hook_event_name": "UserPromptSubmit",
        "prompt": text
    });
    assert!(
        kinbase(
            &world,
            &["hooks", "dispatch", "claude", "UserPromptSubmit"],
            &[],
            prompt.to_string().as_bytes(),
        )
        .status
        .success()
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while fs::read_dir(pending_dir(&world))
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false)
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the worker never finished"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    // One observation, and with it one set of atoms and candidates.
    let observations = || {
        fs::read_to_string(world.personal.join("observations.jsonl"))
            .map(|text| text.lines().count())
            .unwrap_or(0)
    };
    let before = observations();
    assert_eq!(before, 1, "the prompt was observed");
    // The transcript carries the prompt again and an assistant turn that
    // echoes it word for word; the echo is a turn of its own.
    let transcript = temp.path().join("transcript.jsonl");
    let line = |id: &str, role: &str| {
        json!({"id": id, "role": role, "text": text,
               "observed_at": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
               "source_kind": "claude_jsonl"})
        .to_string()
    };
    fs::write(
        &transcript,
        format!(
            "{}\n{}\n",
            line("host-native-1", "user"),
            line("host-native-2", "assistant")
        ),
    )
    .expect("transcript");
    let observed = ok(&kinbase(
        &world,
        &[
            "session",
            "observe",
            "host-session-15",
            "--event",
            transcript.to_str().unwrap(),
            "--json",
        ],
        &[],
        b"",
    ));
    assert_eq!(observations(), before + 1, "{observed}");
}

fn pending_dir(world: &World) -> PathBuf {
    world.personal.join("pending-observations")
}

/// A queued prompt as a hook leaves it, with its metadata.
fn queue_entry(
    world: &World,
    name: &str,
    session: &str,
    record: &str,
    queued_ago: i64,
    spawned_ago: i64,
) -> PathBuf {
    let dir = pending_dir(world);
    fs::create_dir_all(&dir).expect("pending dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    let event = dir.join(format!("{name}.jsonl"));
    fs::write(&event, record).expect("event");
    let stamp = |ago: i64| {
        (chrono::Utc::now() - chrono::Duration::seconds(ago))
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string()
    };
    let meta = json!({
        "session": session,
        "repo": world.repo.display().to_string(),
        "queued_at": stamp(queued_ago),
        "spawned_at": stamp(spawned_ago),
        "attempts": 0
    });
    fs::write(dir.join(format!("{name}.meta.json")), meta.to_string()).expect("meta");
    event
}

const PROMPT_RECORD_ID: &str = "evt-q";

fn prompt_record(text: &str) -> String {
    format!(
        "{}\n",
        json!({"id": PROMPT_RECORD_ID, "role": "user", "text": text,
               "observed_at": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
               "source_kind": "claude_jsonl"})
    )
}

#[test]
fn a_prompt_its_worker_has_just_taken_is_not_lost() {
    // A worker with no id yet is judged by when it took the prompt, not by how
    // long the prompt had waited for it.
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let event = queue_entry(
        &world,
        "taken",
        "host-session-20",
        &prompt_record("We chose to keep three retries."),
        121,
        121,
    );
    let working = event.with_file_name("taken.working.jsonl");
    fs::rename(&event, &working).expect("taken");
    let stop = json!({"session_id": "host-session-20", "cwd": world.repo.display().to_string(),
                      "hook_event_name": "Stop"});
    kinbase(
        &world,
        &["hooks", "dispatch", "claude", "Stop", "--json"],
        &[],
        stop.to_string().as_bytes(),
    );
    assert!(working.exists() && !event.exists(), "it was queued again");
}

#[test]
fn both_hooks_of_grok_build_queue_a_prompt_once() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let session = "host-session-21";
    let prompt = json!({
        "hookEventName": "user_prompt_submit",
        "hook_event_name": "UserPromptSubmit",
        "session_id": session,
        "cwd": world.repo.display().to_string(),
        "id": "evt-21",
        "prompt": "We decided to keep the retry budget at three."
    });
    // The first hook's worker has it.
    let token = &kinbase::hash::sha256_text(&format!("{session}\0evt-21"))[..24];
    let event = queue_entry(
        &world,
        token,
        session,
        &prompt_record("the same prompt"),
        0,
        0,
    );
    fs::rename(
        &event,
        event.with_file_name(format!("{token}.working.jsonl")),
    )
    .expect("taken");
    let output = kinbase(
        &world,
        &["hooks", "dispatch", "claude", "UserPromptSubmit"],
        &[("GROK_SESSION_ID", Path::new(session))],
        prompt.to_string().as_bytes(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let queued: Vec<String> = fs::read_dir(pending_dir(&world))
        .expect("pending")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .filter(|name| name.ends_with(".jsonl"))
        .collect();
    assert_eq!(queued, [format!("{token}.working.jsonl")]);
}

#[test]
fn a_hook_of_grok_build_that_comes_late_does_not_queue_the_prompt_again() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let session = "host-session-22";
    let prompt = json!({
        "hookEventName": "user_prompt_submit",
        "hook_event_name": "UserPromptSubmit",
        "session_id": session,
        "cwd": world.repo.display().to_string(),
        "id": "evt-22",
        "prompt": "We decided to keep the retry budget at three."
    });
    let hook = |host: &str| {
        let output = kinbase(
            &world,
            &["hooks", "dispatch", host, "UserPromptSubmit"],
            &[("GROK_SESSION_ID", Path::new(session))],
            prompt.to_string().as_bytes(),
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let left = || {
        let mut names: Vec<String> = fs::read_dir(pending_dir(&world))
            .expect("pending")
            .map(|entry| {
                let name = entry.expect("entry").file_name();
                name.into_string().expect("name")
            })
            .collect();
        names.sort();
        names
    };
    let token = &kinbase::hash::sha256_text(&format!("{session}\0evt-22"))[..24];
    let receipt = vec![format!("{token}.done")];
    hook("grok");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while left() != receipt {
        assert!(std::time::Instant::now() < deadline, "{:?}", left());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    hook("claude");
    assert_eq!(left(), receipt);
    // The receipt says nothing, and goes when a prompt would.
    let path = pending_dir(&world).join(&receipt[0]);
    assert_eq!(fs::metadata(&path).expect("receipt").len(), 0);
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(25 * 3600);
    fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|file| file.set_modified(old))
        .expect("aged");
    let stop = json!({"session_id": session, "cwd": world.repo.display().to_string(),
                      "hook_event_name": "Stop"});
    kinbase(
        &world,
        &["hooks", "dispatch", "claude", "Stop", "--json"],
        &[],
        stop.to_string().as_bytes(),
    );
    assert_eq!(left(), Vec::<String>::new());
}

#[test]
fn a_settled_prompt_is_not_worked_again_when_its_removal_was_cut_short() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let session = "host-session-23";
    let queue = |name: &str| {
        let event = queue_entry(
            &world,
            name,
            session,
            &prompt_record("We chose to keep three retries."),
            121,
            121,
        );
        fs::write(event.with_file_name(format!("{name}.done")), "").expect("receipt");
        event
    };
    let left = || {
        let mut names: Vec<_> = fs::read_dir(pending_dir(&world))
            .expect("pending")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        names.sort();
        names
    };
    // The process ended before it removed the prompt a worker had, or one
    // still in the queue: the sweep ends the removal.
    let worked = queue("worked");
    fs::rename(&worked, worked.with_file_name("worked.working.jsonl")).expect("taken");
    queue("waiting");
    let stop = json!({"session_id": session, "cwd": world.repo.display().to_string(),
                      "hook_event_name": "Stop"});
    kinbase(
        &world,
        &["hooks", "dispatch", "claude", "Stop", "--json"],
        &[],
        stop.to_string().as_bytes(),
    );
    assert_eq!(left(), ["waiting.done", "worked.done"]);
    // A worker that was started for it takes nothing.
    let claimed = queue("claimed").display().to_string();
    let output = kinbase(
        &world,
        &["session", "observe", session, "--consume", "--json", "--event", &claimed],
        &[],
        b"",
    );
    assert!(output.status.success());
    assert_eq!(left(), ["claimed.done", "waiting.done", "worked.done"]);
    assert!(!world.personal.join("observations.jsonl").exists());
}

#[test]
fn a_failed_worker_keeps_the_prompt_for_a_bounded_retry() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let event = queue_entry(&world, "bad", "host-session-3", "not a record\n", 0, 0);
    let event_arg = event.display().to_string();
    for attempt in 1..=3 {
        let output = kinbase(
            &world,
            &[
                "session",
                "observe",
                "host-session-3",
                "--consume",
                "--json",
                "--event",
                &event_arg,
            ],
            &[],
            b"",
        );
        assert!(!output.status.success(), "a malformed event fails");
        if attempt < 3 {
            assert!(event.is_file(), "kept after attempt {attempt}");
            let meta: Value = serde_json::from_slice(
                &fs::read(pending_dir(&world).join("bad.meta.json")).expect("meta"),
            )
            .expect("meta JSON");
            assert_eq!(meta["attempts"], attempt);
        }
    }
    assert!(!event.exists(), "dropped after the last attempt");
    assert!(!pending_dir(&world).join("bad.meta.json").exists());
}

#[test]
fn a_stop_reports_prompts_still_being_classified() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let queued = queue_entry(
        &world,
        "busy",
        "host-session-4",
        &prompt_record("still working"),
        0,
        0,
    );
    // A live worker (this test process) holds it.
    let event = pending_dir(&world).join("busy.working.jsonl");
    fs::rename(&queued, &event).expect("claim");
    let meta_file = pending_dir(&world).join("busy.meta.json");
    let mut meta: Value = serde_json::from_slice(&fs::read(&meta_file).unwrap()).unwrap();
    meta["worker_pid"] = json!(std::process::id());
    fs::write(&meta_file, meta.to_string()).unwrap();
    let stop = json!({"session_id": "host-session-4", "cwd": world.repo.display().to_string(),
                      "hook_event_name": "Stop"});
    let started = std::time::Instant::now();
    let receipt = ok(&kinbase(
        &world,
        &["hooks", "dispatch", "claude", "Stop", "--json"],
        &[],
        stop.to_string().as_bytes(),
    ));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(receipt["pending_observation_count"], 1, "{receipt}");
    assert!(event.is_file(), "a held prompt is left to its worker");
}

#[test]
fn a_prompt_whose_worker_died_is_requeued_as_a_failed_attempt() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let queued = queue_entry(
        &world,
        "lost",
        "host-session-10",
        &prompt_record("lost work"),
        0,
        0,
    );
    fs::rename(&queued, pending_dir(&world).join("lost.working.jsonl")).expect("claim");
    let meta_file = pending_dir(&world).join("lost.meta.json");
    let mut meta: Value = serde_json::from_slice(&fs::read(&meta_file).unwrap()).unwrap();
    meta["worker_pid"] = json!(i32::MAX as u32); // no such process
    fs::write(&meta_file, meta.to_string()).unwrap();
    let stop = json!({"session_id": "host-session-11", "cwd": world.repo.display().to_string(),
                      "hook_event_name": "Stop"});
    kinbase(
        &world,
        &["hooks", "dispatch", "claude", "Stop", "--json"],
        &[],
        stop.to_string().as_bytes(),
    );
    assert!(queued.is_file(), "requeued");
    let meta: Value = serde_json::from_slice(&fs::read(&meta_file).unwrap()).unwrap();
    assert_eq!(meta["attempts"], 1);
    assert!(meta["worker_pid"].is_null());
}

fn wait_for_prompt(
    world: &World,
    event: &Path,
    session: &str,
    deadline: std::time::Instant,
) -> Result<(), String> {
    let working_path = event.with_extension("working.jsonl");
    let observations = world.personal.join("observations.jsonl");
    let identity = format!("session:{session}");
    loop {
        let queued = event.try_exists().expect("check queued prompt");
        let working = working_path.try_exists().expect("check working prompt");
        let observed = kinbase::store::read_jsonl_where(&observations, |_| true)
            .expect("read observations")
            .iter()
            .any(|row| row["source_identity"] == identity && row["native_id"] == PROMPT_RECORD_ID);
        if !queued && !working && observed {
            return Ok(());
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "queued={queued}, working={working}, observed={observed}"
            ));
        }
        std::thread::sleep(remaining.min(std::time::Duration::from_millis(50)));
    }
}

#[test]
fn a_claimed_prompt_is_still_pending_until_the_worker_finishes() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let session = "host-session-24";
    let record = prompt_record("Keep three retries.");
    let queued = queue_entry(&world, "held", session, &record, 0, 0);
    let working = pending_dir(&world).join("held.working.jsonl");
    fs::rename(&queued, &working).expect("claim");

    // An immediate deadline checks each state once without racing a worker.
    let poll = |session| wait_for_prompt(&world, &queued, session, std::time::Instant::now());
    poll(session).expect_err("the worker just claimed the prompt");

    // The worker records the observation before it removes the working file.
    let path = working.to_str().expect("event path");
    ok(&kinbase(
        &world,
        &["session", "observe", session, "--event", path, "--json"],
        &[],
        b"",
    ));
    poll(session).expect_err("the worker still holds the prompt");
    fs::rename(&working, &queued).expect("requeue");
    poll(session).expect_err("the prompt is queued for retry");
    fs::remove_file(&queued).expect("settle");
    poll("another-session").expect_err("the observation belongs to a different session");
    queue_entry(&world, "other", "another-session", &record, 0, 0);
    poll(session).expect("the prompt was recorded and released");
}

#[test]
fn a_stranded_prompt_is_classified_by_the_next_stop() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let session = "host-session-5";
    let event = queue_entry(
        &world,
        "stranded",
        session,
        &prompt_record("We chose to keep three retries."),
        600,
        600,
    );
    let expired = queue_entry(
        &world,
        "expired",
        "host-session-6",
        &prompt_record("an old prompt"),
        25 * 3600,
        25 * 3600,
    );
    let stop = json!({"session_id": session, "cwd": world.repo.display().to_string(),
                      "hook_event_name": "Stop"});
    kinbase(
        &world,
        &["hooks", "dispatch", "claude", "Stop", "--json"],
        &[],
        stop.to_string().as_bytes(),
    );
    assert!(!expired.exists(), "a raw prompt past retention is removed");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    wait_for_prompt(&world, &event, session, deadline).expect("stranded prompt did not finish");
    let receipt = ok(&kinbase(
        &world,
        &["hooks", "dispatch", "claude", "Stop", "--json"],
        &[],
        stop.to_string().as_bytes(),
    ));
    assert_eq!(receipt["observation_count"], 1, "{receipt}");
    assert_eq!(receipt["pending_observation_count"], 0);
}

#[test]
fn the_worker_runs_in_the_repository_the_host_names() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    // The host names a repository this process cannot enter; the prompt is
    // then recorded at once, which shows the named repository was used.
    let prompt = json!({
        "session_id": "host-session-8",
        "cwd": temp.path().join("gone").display().to_string(),
        "hook_event_name": "UserPromptSubmit",
        "prompt": "a prompt for a repository that is not here"
    });
    let output = kinbase(
        &world,
        &["hooks", "dispatch", "claude", "UserPromptSubmit"],
        &[],
        prompt.to_string().as_bytes(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let observations =
        fs::read_to_string(world.personal.join("observations.jsonl")).expect("recorded");
    assert!(observations.contains("\"source_identity\":\"session:host-session-8\""));
    assert_eq!(
        fs::read_dir(pending_dir(&world))
            .map(|entries| entries.count())
            .unwrap_or(0),
        0
    );
}

#[test]
fn one_failing_candidate_does_not_end_the_checkpoint() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let session = "host-session-12";
    let canonical = kinbase::json::canonical_text(&json!({
        "destination": "personal",
        "atom_kind": "constraint",
        "scope": "host-session",
        "statement": "Backoff is capped at 30 seconds."
    }));
    let candidate = |id: &str, digest: &str| {
        kinbase::json::canonical_text(&json!({
            "candidate_id": id,
            "session_id": session,
            "admission_mode": "automatic",
            "destination": "personal",
            "principal": "principal-a",
            "canonical": canonical,
            "payload_digest": digest,
            "confidence": 8000
        }))
    };
    // The first candidate (by id) no longer matches its content address.
    fs::write(
        world.personal.join("candidates.jsonl"),
        format!(
            "{}\n{}\n",
            candidate("cand_a", &"0".repeat(64)),
            candidate("cand_b", &kinbase::hash::sha256_text(&canonical))
        ),
    )
    .expect("candidates");

    let stop = json!({
        "session_id": session,
        "cwd": world.repo.display().to_string(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    });
    let output = kinbase(
        &world,
        &["hooks", "dispatch", "claude", "Stop", "--json"],
        &[],
        stop.to_string().as_bytes(),
    );
    // Every candidate was tried and the checkpoint written; the refusal is
    // still reported (its own exit, never 2).
    assert_eq!(
        output.status.code(),
        Some(5),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: Value = serde_json::from_slice(&output.stdout).expect("one JSON document");
    let admissions = response["admissions"].as_array().expect("admissions");
    assert_eq!(admissions.len(), 2, "{response}");
    assert_eq!(admissions[0]["candidate_id"], "cand_a");
    assert_eq!(admissions[0]["state"], "failed");
    assert_eq!(admissions[0]["error"]["code"], "DIGEST_MISMATCH");
    assert_eq!(admissions[1]["candidate_id"], "cand_b");
    assert_eq!(admissions[1]["state"], "committed", "{response}");
    assert_eq!(response["admission_failures"], 1);
    assert_eq!(response["checkpointed"], true);
}

#[test]
fn a_later_stop_counts_an_admitted_candidate_instead_of_admitting_it_again() {
    // Every Stop used to admit every automatic candidate of the session again
    // and list each receipt in its checkpoint, so checkpoints grew with the
    // session and the ledger with its square.
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let session = "host-session-13";
    let canonical = kinbase::json::canonical_text(&json!({
        "destination": "personal",
        "atom_kind": "constraint",
        "scope": "host-session",
        "statement": "Retries stop after five attempts."
    }));
    fs::write(
        world.personal.join("candidates.jsonl"),
        format!(
            "{}\n",
            kinbase::json::canonical_text(&json!({
                "candidate_id": "cand_c",
                "session_id": session,
                "admission_mode": "automatic",
                "destination": "personal",
                "principal": "principal-a",
                "canonical": canonical,
                "payload_digest": kinbase::hash::sha256_text(&canonical),
                "confidence": 8000
            }))
        ),
    )
    .expect("candidates");
    let stop = json!({
        "session_id": session,
        "cwd": world.repo.display().to_string(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    });
    let dispatch = || {
        ok(&kinbase(
            &world,
            &["hooks", "dispatch", "claude", "Stop", "--json"],
            &[],
            stop.to_string().as_bytes(),
        ))
    };

    let first = dispatch();
    assert_eq!(first["admissions"][0]["candidate_id"], "cand_c", "{first}");
    assert_eq!(first["admissions"][0]["state"], "committed", "{first}");
    assert_eq!(first["admissions_settled"], 0, "{first}");
    let decisions = fs::read_to_string(world.personal.join("proposal-decisions.jsonl"))
        .expect("the admission is decided");

    let second = dispatch();
    // The host still recovers the session's receipts from its Stop (V-9
    // parity): the settled receipt is returned unchanged, only not recorded.
    assert_eq!(second["admissions"], first["admissions"], "{second}");
    assert_eq!(second["admissions_settled"], 1, "{second}");
    assert_eq!(second["admission_failures"], 0, "{second}");
    assert_eq!(second["checkpointed"], true, "{second}");
    assert_eq!(
        fs::read_to_string(world.personal.join("proposal-decisions.jsonl")).expect("decisions"),
        decisions,
        "nothing is decided twice"
    );
    // The second Stop decided nothing: it is not recorded.
    assert_eq!(first["checkpoint_recorded"], true, "{first}");
    assert_eq!(second["checkpoint_recorded"], false, "{second}");
    let checkpoints =
        fs::read_to_string(world.personal.join("session-checkpoints.jsonl")).expect("checkpoints");
    let lines: Vec<&str> = checkpoints.lines().collect();
    assert_eq!(lines.len(), 1, "{checkpoints}");
    assert!(lines[0].contains("\"candidate_id\":\"cand_c\""));
}

#[test]
fn a_precompact_checkpoints_the_session_and_allows_the_compaction() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let compact = json!({
        "session_id": "host-session-compact",
        "cwd": world.repo.display().to_string(),
        "hook_event_name": "PreCompact",
        "trigger": "auto"
    });
    let receipt = ok(&kinbase(
        &world,
        &["hooks", "dispatch", "claude", "PreCompact", "--json"],
        &[],
        compact.to_string().as_bytes(),
    ));
    assert_eq!(receipt["compact_allowed"], true, "{receipt}");
    assert_eq!(receipt["checkpointed"], true, "{receipt}");
    // A checkpoint that decided nothing carries only counters the ledgers
    // already hold, so it is not recorded.
    assert_eq!(receipt["checkpoint_recorded"], false, "{receipt}");
    assert!(!world.personal.join("session-checkpoints.jsonl").exists());
}

/// A Codex PreToolUse dispatch with `inherit` leaked into it.
fn dispatch_with_inherited(world: &World, inherit: &Path) -> Output {
    let envelope = json!({
        "session_id": "host-session-leak",
        "cwd": world.repo.display().to_string(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {}
    });
    kinbase_inheriting(
        world,
        &["hooks", "dispatch", "codex", "PreToolUse"],
        &[],
        envelope.to_string().as_bytes(),
        Some(inherit),
    )
}

#[test]
fn a_descriptor_the_host_leaked_does_not_fail_the_hook() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let stray = temp.path().join("host-pipe-stand-in");
    fs::write(&stray, b"").expect("stray file");
    let output = dispatch_with_inherited(&world, &stray);
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains(r#"{"kinbase":"closed_inherited_descriptors","descriptors":[9]}"#),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "exit {:?}: {} {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn a_leaked_personal_descriptor_still_fails_the_hook() {
    let temp = TempDir::new().expect("tempdir");
    let world = world(&temp);
    let output = dispatch_with_inherited(&world, &world.personal);
    assert_eq!(
        output.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Personal root"));
}
