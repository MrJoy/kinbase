//! `--as-of snapshot` through a running `kinbase company serve`. The snapshot a
//! command fetches is the one it reads as of, so the first read after a fact is
//! signed already sees it.

mod support;

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use support::SpawnAlone;
use tempfile::TempDir;

struct Machine {
    home: PathBuf,
    repo: PathBuf,
    service: Option<Child>,
    _temp: TempDir,
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.stop_service();
    }
}

impl Machine {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let config = home.join("config/kinbase");
        let repo = home.join("repo");
        fs::create_dir_all(&config).unwrap();
        fs::create_dir_all(&repo).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap()
            .port();
        let mut machine = Machine {
            home,
            repo,
            service: None,
            _temp: temp,
        };
        let (home, dir) = (machine.home.display(), config.display());
        let service = config.join("service.toml");
        let private = |name: &str, text: String| {
            kinbase::crypto::write_0600(&config.join(name), text.as_bytes(), name).unwrap();
        };
        private(
            "service.toml",
            format!(
                r#"schema_version = "1"
company_id = "company-test"
sqlite_path = "{home}/company.sqlite"
bind = "127.0.0.1:{port}"
root_key_file = "{dir}/root.key"
facts_token_file = "{dir}/facts.token"
admin_token_file = "{dir}/admin.token"
auth_failures_per_minute = 100
default_fact_freshness_seconds = 900
candidate_lifetime_seconds = 900
clock_skew_seconds = 300
nonce_retention_seconds = 1300
"#
            ),
        );
        let service = service.display().to_string();
        let root = machine.run(&["company", "init", "--config", &service]);
        private(
            "root-public.key",
            format!("{}\n", root["root_public_key"].as_str().unwrap()),
        );
        private(
            "config.toml",
            format!(
                r#"schema_version = "1"
[personal]
data_root = "{home}/personal"
[company]
url = "http://127.0.0.1:{port}"
facts_token_file = "{dir}/facts.token"
admin_token_file = "{dir}/admin.token"
root_public_key_file = "{dir}/root-public.key"
cache_root = "{home}/cache"
client_key_file = "{dir}/client.key"
maintainer_key_file = "{dir}/maintainer.key"
"#
            ),
        );
        let mut child = machine
            .command(env!("CARGO_BIN_EXE_kinbase"))
            .args(["company", "serve", "--config", &service, "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn_alone()
            .unwrap();
        let mut banner = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut banner)
            .unwrap();
        machine.service = Some(child);
        assert!(banner.contains("company-serving"), "{banner}");

        machine.git(&["init", "--quiet"]);
        let company = format!("http://127.0.0.1:{port}");
        let issued = machine.run(&["repo", "issue", "--repo", ".", "--company", &company]);
        private("certificate.json", issued["certificate"].to_string());
        let certificate = config.join("certificate.json").display().to_string();
        machine.run(&["repo", "init", "--repo", ".", "--certificate", &certificate]);
        machine
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(&self.repo)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .env("XDG_STATE_HOME", self.home.join("state"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Value {
        let (answer, ok) = self.answer(args);
        assert!(ok, "{args:?}: {answer}");
        answer
    }

    /// A report exits non-zero when it holds open questions.
    fn read(&self, args: &[&str]) -> Value {
        self.answer(args).0
    }

    fn answer(&self, args: &[&str]) -> (Value, bool) {
        let output = self
            .command(env!("CARGO_BIN_EXE_kinbase"))
            .args(args)
            .arg("--json")
            .output_alone()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let answer = serde_json::from_str(&stdout).expect(&stdout);
        (answer, output.status.success())
    }

    fn git(&self, args: &[&str]) {
        let status = self.command("git").args(args).status_alone().unwrap();
        assert!(status.success(), "git {args:?}");
    }

    fn stop_service(&mut self) {
        if let Some(mut child) = self.service.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn the_first_read_as_of_the_snapshot_sees_a_fact_newer_than_the_cached_one() {
    let mut machine = Machine::new();
    fs::write(machine.repo.join("README.md"), "A repository.\n").unwrap();
    machine.git(&["add", "-A"]);
    machine.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--quiet",
        "-m",
        "Set up",
    ]);
    let export = include_str!("fixtures/kindex/export.jsonl");
    fs::write(machine.repo.join("export.jsonl"), export).unwrap();

    // The snapshot this machine holds, before the facts are signed.
    let clock = machine.repo.join(".kin/local/proof-clock");
    fs::create_dir_all(clock.parent().unwrap()).unwrap();
    fs::write(&clock, "2026-01-01T00:00:00.000Z").unwrap();
    let before = machine.read(&["status", "--as-of", "snapshot"]);
    assert_eq!(before["as_of_source"], "authority-snapshot:issued_at");
    let before = before["as_of"].as_str().unwrap().to_owned();
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(&clock, kinbase::time::proof_clock().as_of).unwrap();
    machine.run(&["ingest", "kindex", "export.jsonl", "--repo", "."]);
    machine.run(&["corpus", "admit", "--store", "codebase", "--repo", "."]);
    fs::write(&clock, "2026-01-01T00:00:00.000Z").unwrap();
    let event = signed_facts(&machine).pop().expect("no fact was signed");
    let key = event["logical_key"].as_str().unwrap();
    let signed = event["effective_from"].as_str().unwrap();
    assert!(signed > before.as_str(), "{signed} is not after {before}");

    // The machine still holds that older snapshot. The first read fetches a
    // newer one, and is as of it.
    let ask = |extra: &[&str]| {
        let mut args = vec!["explain", key, "--repo", ".", "--decision", "which"];
        args.extend(extra);
        machine.read(&args)
    };
    let first = ask(&["--as-of", "snapshot"]);
    assert!(first["as_of"].as_str().unwrap() >= signed, "{first}");
    assert_eq!(first["as_of_source"], "authority-snapshot:issued_at");
    assert_eq!(first["current"]["event_id"], event["event_id"], "{first}");
    // Left out, or given a time, the clock is the one asked for.
    let recorded = ask(&[]);
    assert_eq!(recorded["as_of"], "2026-01-01T00:00:00.000Z");
    assert!(recorded["current"].is_null(), "{recorded}");
    let explicit = ask(&["--as-of", &before]);
    assert_eq!(explicit["as_of"], before.as_str());
    assert!(explicit["current"].is_null(), "{explicit}");

    // Every other command with the option asks for a newer snapshot too.
    let mut newest = first["as_of"].as_str().unwrap().to_owned();
    for command in [
        &["status"][..],
        &["fsck"],
        &["corpus", "rebuild", "--store", "codebase"],
        &["project", "--task", "Retry", "--decision", "which"],
    ] {
        std::thread::sleep(std::time::Duration::from_millis(20));
        let result = machine.read(&[command, &["--repo", ".", "--as-of", "snapshot"]].concat());
        let as_of = result["as_of"].as_str().unwrap_or_default().to_owned();
        assert!(as_of > newest, "{command:?} read as of {as_of}: {result}");
        newest = as_of;
    }

    // With the Company out of reach, the last verified snapshot stands.
    machine.stop_service();
    let offline = machine.read(&["status", "--repo", ".", "--as-of", "snapshot"]);
    assert!(
        offline["as_of"].as_str().unwrap() >= newest.as_str(),
        "{offline}"
    );
    assert_eq!(offline["trusted_fact_count"], 4, "{offline}");
}

fn signed_facts(machine: &Machine) -> Vec<Value> {
    let mut facts = Vec::new();
    let mut directories = vec![machine.repo.join(".kin/events")];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
            } else {
                facts.push(serde_json::from_slice(&fs::read(path).unwrap()).unwrap());
            }
        }
    }
    facts
}
