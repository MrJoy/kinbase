//! Amendment 003 §5, questions ask D1–D3. A repeat interrupt can overwrite the
//! terminal ruling with an asked record, even when the caller uses the Unknown ID.

mod support;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use kinbase::crypto::PrivateKey;
use kinbase::model::{
    EVENT_SCHEMA, FactEvent, UnknownEvent, event_id, fact_id, logical_key, semantic_digest,
};
use kinbase::store::{append_jsonl, write_content_addressed_event};
use serde_json::{Value, json};
use support::SpawnAlone;

const OWNER: &str = "print-steward";
const SCOPE: &str = "design:print";
const QUESTION: &str = "Which ink should we use for the labels?";
const RULING_TIME: &str = "2026-01-02T00:00:00.000Z";
const AS_OF: &str = "2026-01-03T00:00:00.000Z";

fn command(home: &Path, program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").expect("git needs PATH"))
        .env("HOME", home)
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(home.join("repo"));
    cmd
}

fn cli(home: &Path, args: &[&str], exit: i32) -> Value {
    let output = command(home, env!("CARGO_BIN_EXE_kinbase"))
        .arg("--json")
        .args(args)
        .output_alone()
        .unwrap();
    assert_eq!(output.status.code(), Some(exit), "{args:?}: {output:?}");
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|err| panic!("{args:?}: {err}, {output:?}"))
}

fn open_question(company: &Path, key: &PrivateKey, id: &str, question: &str) -> String {
    let subject = logical_key("company", SCOPE, question);
    let mut unknown = UnknownEvent::new(
        "company",
        None,
        OWNER,
        SCOPE,
        &subject,
        SCOPE,
        question,
        "designer",
        OWNER,
        question,
        100,
        "2026-01-01T00:00:00.000Z",
        "2099-01-01T00:00:00.000Z",
        "defer",
        "0",
    );
    unknown.sign(key).unwrap();
    append_jsonl(&company.join("unknowns.jsonl"), &unknown.to_value()).unwrap();
    append_jsonl(
        &company.join("questions.jsonl"),
        &json!({
            "question_id": id, "unknown_id": unknown.fact_id, "logical_key": subject,
            "unknown_scope": SCOPE, "scope": SCOPE, "question_kind": "general",
            "authority_id": OWNER, "task_id": format!("task-{id}"),
            "decision": question, "question": question, "status": "open"
        }),
    )
    .unwrap();
    unknown.fact_id
}

fn admit_shrug(company: &Path, key: &PrivateKey) -> String {
    let statement = "Either ink is fine for the labels.";
    let signer = key.public().to_hex();
    let fact = fact_id("company", SCOPE, statement);
    let event = event_id(&fact, &semantic_digest(statement), RULING_TIME, &signer);
    let mut shrug: FactEvent = serde_json::from_value(json!({
        "schema": EVENT_SCHEMA, "event_id": event, "store_kind": "company",
        "authority_id": OWNER, "authority_scope": SCOPE, "fact_id": fact,
        "logical_key": logical_key("company", SCOPE, QUESTION),
        "atom_kind": "shrug", "scope": SCOPE, "statement": statement,
        "evidence_refs": ["answer-ink"], "asserted_at": RULING_TIME,
        "effective_from": RULING_TIME, "disposition": "current",
        "distortion": {
            "trigger": "label printing", "loss_if_absent": 100,
            "rationale": "Avoid asking about the ink again."
        },
        "parents": [], "supersedes": [], "redundancy_with": [], "complements": [],
        "company_refs": [], "authority_snapshot_cursor": "0",
        "standing": "authoritative", "provenance": "human", "signer": "", "signature": ""
    }))
    .unwrap();
    shrug.sign(key).unwrap();
    append_jsonl(
        &company.join("answers.jsonl"),
        &json!({
            "answer_id": "answer-ink", "answer": statement,
            "authority_scope": SCOPE, "signer": signer
        }),
    )
    .unwrap();
    write_content_addressed_event(company, &shrug).unwrap();
    fact
}

// Paths alone would miss an overwrite of a previous delivery or receipt.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut contents = BTreeMap::new();
    if dir.try_exists().unwrap() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                contents.extend(files(&path));
            } else {
                let bytes = fs::read(&path).unwrap();
                contents.insert(path, bytes);
            }
        }
    }
    contents
}

fn assert_unchanged(dir: &Path, before: &BTreeMap<PathBuf, Vec<u8>>, id: &str) {
    let after = files(dir);
    for path in before.keys().chain(after.keys()) {
        assert!(
            before.get(path) == after.get(path),
            "asking {id} changed {}",
            path.display()
        );
    }
}

#[test]
fn a_shrug_stops_delivery_by_question_and_unknown_id() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let company = home.join("state/kinbase/company-cache");
    let outbox = home.join("repo/.kin/outbox");
    let local = home.join("repo/.kin/local");
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dirs.mode(0o700);
    }
    dirs.create(&company).unwrap();
    dirs.create(home.join("config")).unwrap();
    dirs.create(&local).unwrap();
    fs::write(local.join("proof-clock"), AS_OF).unwrap();
    let init = command(home, "git")
        .args(["init", "--quiet", "--template="])
        .output_alone()
        .unwrap();
    assert!(init.status.success(), "{init:?}");

    let key = PrivateKey::generate();
    let registry = company.join("authority-registry.jsonl");
    append_jsonl(
        &registry,
        &json!({
            "authority_id": OWNER, "scope": SCOPE, "status": "active",
            "question_kind": "general", "capabilities": ["answer"],
            "public_key": key.public().to_hex(), "channel": "signed_outbox"
        }),
    )
    .unwrap();
    let unknown = open_question(&company, &key, "q-ink", QUESTION);
    let status = || cli(home, &["questions", "status", "q-ink"], 0);
    assert_eq!(status()["status"], "open");
    let ruling = admit_shrug(&company, &key);
    cli(
        home,
        &[
            "project",
            "--repo",
            ".",
            "--task",
            "Print labels",
            "--decision",
            QUESTION,
            "--as-of",
            AS_OF,
        ],
        0,
    );

    // D1. Bind status to a real event closing this Unknown with this shrug.
    let closed = status();
    assert_eq!(closed["question_id"], "q-ink");
    assert_eq!(closed["status"], "closed", "{closed}");
    let closure = closed["closure_event_id"]
        .as_str()
        .filter(|id| !id.trim().is_empty())
        .expect("closed question must name a closure event");
    let ledger = fs::read_to_string(company.join("unknowns.jsonl")).unwrap();
    assert!(
        ledger.lines().any(|line| {
            let row: Value = serde_json::from_str(line).unwrap();
            row["event_id"] == closure
                && row["fact_id"] == unknown
                && row["closure_evidence"]
                    .as_array()
                    .is_some_and(|refs| refs.contains(&json!(ruling)))
        }),
        "closure {closure} must cite {ruling} for {unknown}"
    );

    // D3. A blanket refusal, or a success response without delivery, must fail.
    open_question(&company, &key, "q-paper", "Which paper should we use?");
    let open = cli(home, &["questions", "status", "q-paper"], 0);
    assert_eq!(open["question_id"], "q-paper");
    assert_eq!(open["status"], "open");
    let before = files(&outbox);
    let receipts = company.join("question-receipts.jsonl");
    let prior_receipts = if receipts.try_exists().unwrap() {
        fs::read(&receipts).unwrap()
    } else {
        Vec::new()
    };
    let asked = cli(home, &["questions", "ask", "q-paper"], 0);
    assert_eq!(asked["question_id"], "q-paper");
    assert_eq!(asked["task_id"], "task-q-paper");
    assert_eq!(asked["status"], "asked");
    assert_eq!(asked["delivery"], "signed_outbox");
    let delivered = files(&outbox);
    assert!(
        delivered.iter().any(|(path, bytes)| {
            before.get(path) != Some(bytes)
                && serde_json::from_slice::<Value>(bytes)
                    .is_ok_and(|item| item["body"]["question_id"] == "q-paper")
        }),
        "open question produced no outbox delivery for q-paper"
    );
    let recorded = fs::read(receipts).unwrap();
    let receipt = recorded.strip_prefix(prior_receipts.as_slice()).unwrap();
    let receipt: Value = serde_json::from_slice(receipt).unwrap();
    assert_eq!(receipt["question_id"], "q-paper");

    // D1/D2. A refusal after a send, an appended row or a replaced closure
    // is still a failure. Inspect the files before another CLI call can run.
    let check_refusal = |id: &str| {
        let state = files(&company);
        let refusal = cli(home, &["questions", "ask", id], 4);
        assert_unchanged(&outbox, &delivered, id);
        assert_unchanged(&company, &state, id);
        let error = &refusal["error"];
        assert_eq!(error["code"], "CONFIG_INVARIANT", "{id}: {refusal}");
        assert_eq!(error["retryable"], false, "{id}: {refusal}");
        let message = error["message"].as_str().unwrap().to_ascii_lowercase();
        assert!(
            message
                .split(|c: char| !c.is_alphabetic())
                .any(|word| matches!(word, "closed" | "closure" | "terminal" | "settled")),
            "expected a closure explanation for {id}: {refusal}"
        );
        let after = status();
        assert_eq!(after["question_id"], "q-ink");
        assert_eq!(after["status"], "closed");
        assert_eq!(after["closure_event_id"], closure);
    };
    check_refusal("q-ink");
    check_refusal(&unknown);

    // C1. Losing the registry must not turn closure into an owner error.
    fs::remove_file(registry).unwrap();
    check_refusal(&unknown);
}

struct QuestionProcess(std::process::Child);

impl QuestionProcess {
    fn finish(&mut self, operation: &str) -> std::process::ExitStatus {
        use std::time::{Duration, Instant};

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {operation}");
            std::thread::yield_now();
        }
    }
}

impl Drop for QuestionProcess {
    fn drop(&mut self) {
        // A failed projection or assertion must not leave a writer in the fixture.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn receive_pending_ask(
    listener: &std::net::TcpListener,
    ask: &mut QuestionProcess,
) -> std::net::TcpStream {
    use std::io::{BufRead, BufReader, ErrorKind, Read};
    use std::time::{Duration, Instant};

    let timeout = Duration::from_secs(5);
    let deadline = Instant::now() + timeout;
    listener.set_nonblocking(true).unwrap();
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                assert_eq!(ask.0.try_wait().unwrap(), None, "ask exited before sending");
                assert!(Instant::now() < deadline, "timed out waiting for HTTP ask");
                std::thread::yield_now();
            }
            Err(e) => panic!("accepting HTTP ask failed: {e}"),
        }
    };

    // A connection alone does not establish that the request has been sent.
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    let mut request = BufReader::new(&stream);
    let mut length = 0;
    for line in request.by_ref().lines() {
        let line = line.unwrap();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse::<u64>().unwrap();
        }
    }
    assert!(length > 0, "expected an HTTP ask body");
    let received = std::io::copy(&mut request.take(length), &mut std::io::sink()).unwrap();
    assert_eq!(received, length, "incomplete HTTP ask body");
    stream
}

// Regression for #97, amendment 003 §5. Completing a real delivery must not
// replace a projected shrug with "asked" or clear the Unknown closure event.
#[test]
fn signed_shrug_survives_in_flight_http_ask() {
    use std::io::{ErrorKind, Seek, Write};
    use std::net::TcpListener;

    const ID: &str = "q-in-flight";
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let company = home.join("state/kinbase/company-cache");
    let local = home.join("repo/.kin/local");
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dirs, 0o700);
    for path in [&company, &home.join("config"), &local] {
        dirs.create(path).unwrap();
    }
    fs::write(local.join("proof-clock"), AS_OF).unwrap();
    let init = command(home, "git")
        .args(["init", "--quiet", "--template="])
        .spawn_alone()
        .unwrap();
    assert!(QuestionProcess(init).finish("git init").success());

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let key = PrivateKey::generate();
    append_jsonl(
        &company.join("authority-registry.jsonl"),
        &json!({
            "authority_id": OWNER, "scope": SCOPE, "status": "active",
            "question_kind": "general", "capabilities": ["answer"],
            "public_key": key.public().to_hex(),
            "channel": format!("http://{}/ask", listener.local_addr().unwrap()),
        }),
    )
    .unwrap();
    let unknown = open_question(&company, &key, ID, QUESTION);
    // Keep each command's output in the fixture without risking a full pipe.
    let capture = |args: &[&str]| {
        let output = tempfile::tempfile_in(home).unwrap();
        let process = QuestionProcess(
            command(home, env!("CARGO_BIN_EXE_kinbase"))
                .arg("--json")
                .args(args)
                .stdout(output.try_clone().unwrap())
                .spawn_alone()
                .unwrap(),
        );
        (process, output)
    };
    let read_output = |mut output: fs::File| {
        output.rewind().unwrap();
        serde_json::from_reader::<_, Value>(std::io::BufReader::new(output)).unwrap()
    };
    let run = |args: &[&str], exit: i32| {
        let (mut process, output) = capture(args);
        let status = process.finish(args[0]);
        assert_eq!(status.code(), Some(exit), "{args:?}");
        read_output(output)
    };
    let assert_closed_refusal = |refusal: Value| {
        assert_eq!(refusal["error"]["code"], "CONFIG_INVARIANT");
        assert_eq!(refusal["error"]["retryable"], false);
    };
    let rows = |name: &str| {
        fs::read_to_string(company.join(name))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>()
    };

    let (mut ask, ask_output) = capture(&["questions", "ask", ID]);
    let mut stream = receive_pending_ask(&listener, &mut ask);
    let ruling = admit_shrug(&company, &key);
    let (mut project, _) = capture(&[
        "project",
        "--repo",
        ".",
        "--task",
        "Print labels",
        "--decision",
        QUESTION,
        "--as-of",
        AS_OF,
    ]);
    assert!(project.finish("project").success());

    let closure = || {
        let status = run(&["questions", "status", ID], 0);
        assert_eq!(status["question_id"], ID);
        assert_eq!(status["status"], "closed");
        let event = status["closure_event_id"].as_str().expect("missing closure event");
        assert!(!event.is_empty());
        assert!(rows("unknowns.jsonl").iter().any(|row| {
            row["event_id"] == event
                && row["fact_id"] == unknown
                && row["closure_evidence"]
                    .as_array()
                    .is_some_and(|ids| ids.contains(&json!(ruling)))
        }));
        event.to_owned()
    };

    let projected = closure();
    assert_eq!(ask.0.try_wait().unwrap(), None, "ask ended before response");
    stream
        .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .unwrap();
    drop(stream);
    let outcome = ask.finish("HTTP ask");
    if !outcome.success() {
        assert_eq!(outcome.code(), Some(4), "HTTP ask failed with {outcome}");
        assert_closed_refusal(read_output(ask_output));
    }

    // The receipt must account for our successful response, even if the CLI
    // reports that the question was closed during delivery.
    let receipts = rows("question-receipts.jsonl");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["question_id"], ID);
    assert_eq!(receipts[0]["delivery"], "http");
    assert_eq!(receipts[0]["http_status"], 202);
    assert_eq!(closure(), projected);

    for id in [unknown.as_str(), ID] {
        assert_closed_refusal(run(&["questions", "ask", id], 4));
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        assert!(rows("question-receipts.jsonl") == receipts, "refusal changed receipts");
        assert_eq!(closure(), projected);
    }
}
