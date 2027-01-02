//! A prober against the Company service.
//!
//! Three copies of one Company answer the same requests from the same reader.
//! They differ only in a scope that reader cannot read: one holds an idea, one
//! holds as many records about something unrelated, and one holds nothing. The
//! reader says the idea, asks about it, guesses its ids, repeats it and tries
//! to withdraw it. Whatever comes back must not tell the copies apart, because
//! any difference is the service hinting at what it holds (amendment 009).

use super::*;
use std::collections::BTreeMap;

const READABLE: &str = "company:product";
const HIDDEN: &str = "company:naming";
const IDEA: &str = "The product will be renamed Foo.";
const NOW: &str = "2026-01-02T00:00:00.000Z";
const EARLIER: &str = "2026-01-01T00:00:00.000Z";

#[derive(Clone, Copy, PartialEq)]
enum Holds {
    TheIdea,
    SomethingElse,
    Nothing,
}

struct Keys {
    root: PrivateKey,
    product: PrivateKey,
    naming: PrivateKey,
    prober: PrivateKey,
}

impl Keys {
    fn new() -> Self {
        Self {
            root: PrivateKey::generate(),
            product: PrivateKey::generate(),
            naming: PrivateKey::generate(),
            prober: PrivateKey::generate(),
        }
    }
}

struct Company {
    _temp: tempfile::TempDir,
    db: CompanyDb,
    state: ServiceState,
}

struct Statement<'a> {
    event_id: &'a str,
    authority: &'a str,
    scope: &'a str,
    logical_key: &'a str,
    text: &'a str,
}

fn fact(key: &PrivateKey, said: &Statement, changes: Value) -> Value {
    let mut document = json!({
        "schema": crate::model::EVENT_SCHEMA,
        "event_id": said.event_id,
        "store_kind": "company",
        "authority_id": said.authority,
        "authority_scope": said.scope,
        "fact_id": crate::model::fact_id("company", said.scope, said.text),
        "logical_key": said.logical_key,
        "atom_kind": "decision",
        "scope": said.scope,
        "statement": said.text,
        "evidence_refs": [],
        "asserted_at": EARLIER,
        "effective_from": EARLIER,
        "disposition": "accepted",
        "distortion": {"trigger": "naming", "loss_if_absent": 7500, "rationale": "test"},
        "parents": [], "supersedes": [], "redundancy_with": [], "complements": [],
        "company_refs": [], "authority_snapshot_cursor": "1000",
        "confidence": 9000, "unresolved_uncertainty": null
    });
    for (field, value) in changes.as_object().unwrap() {
        document[field] = value.clone();
    }
    key.sign_document("fact-event", &document).unwrap()
}

/// `event` as its author approves and sends it.
fn approved(author: &PrivateKey, event: &Value) -> Value {
    let approval = author
        .sign_document(
            "approval-token",
            &json!({"schema": "kinbase-approval/1", "event_id": event["event_id"],
                    "event_digest": crate::json::digest(event), "nonce": event["event_id"]}),
        )
        .unwrap();
    json!({"event": event, "approval_token": approval})
}

impl Company {
    fn new(keys: &Keys) -> Self {
        let temp = tempfile::tempdir().unwrap();
        keys.root
            .save_new(&temp.path().join("root.key"), "Company root key")
            .unwrap();
        crate::crypto::write_0600(&temp.path().join("facts.token"), b"facts-a", "facts token")
            .unwrap();
        crate::crypto::write_0600(
            &temp.path().join("authority.token"),
            b"authority-a",
            "authority token",
        )
        .unwrap();
        let config_path = temp.path().join("kinbased.toml");
        let config = format!(
            r#"schema_version = "1"
company_id = "company-demo"
sqlite_path = "{dir}/company.sqlite"
bind = "127.0.0.1:0"
root_key_file = "{dir}/root.key"
facts_token_file = "{dir}/facts.token"
authority_token_file = "{dir}/authority.token"
facts_token_scopes = ["{READABLE}"]
auth_failures_per_minute = 100
default_fact_freshness_seconds = 900
candidate_lifetime_seconds = 900
clock_skew_seconds = 300
nonce_retention_seconds = 1300
"#,
            dir = temp.path().display(),
        );
        crate::crypto::write_0600(&config_path, config.as_bytes(), "service config").unwrap();
        let config = crate::config::load_service_config(&config_path).unwrap();
        let db = CompanyDb::open(&config.sqlite_path).unwrap();
        register_tokens(&db, &config).unwrap();
        let state = ServiceState {
            config,
            root: keys.root.clone(),
            started_at: EARLIER.to_owned(),
            views: Default::default(),
            snapshots: Default::default(),
        };
        let company = Self {
            _temp: temp,
            db,
            state,
        };
        company.register(
            keys,
            "1000",
            &[
                ("product-lead", READABLE, &keys.product),
                ("naming-lead", HIDDEN, &keys.naming),
            ],
        );
        for (token, scope) in [("reads-naming", HIDDEN), ("reads-product", READABLE)] {
            company.issue(token, &[scope]);
        }
        company.issue("reads-both", &[READABLE, HIDDEN]);
        company
    }

    /// Publish who owns which scope, in place of what was published before.
    fn register(&self, keys: &Keys, cursor: &str, owners: &[(&str, &str, &PrivateKey)]) {
        let entries: Vec<Value> = owners
            .iter()
            .map(|(authority, scope, key)| {
                json!({"authority_id": authority, "scope": scope,
                       "public_key": key.public().to_hex(),
                       "channel": format!("chat:{authority}"), "capabilities": ["answer"]})
            })
            .collect();
        let registry = keys
            .root
            .sign_document(
                "authority-registry-entry",
                &json!({"schema": crate::model::REGISTRY_SCHEMA, "authority_cursor": cursor,
                        "entries": entries}),
            )
            .unwrap();
        self.expect(
            201,
            "facts-a",
            "POST",
            "/authority-registry",
            &[],
            Some(registry),
        );
    }

    /// A reader's token for exactly `scopes`.
    fn issue(&self, token: &str, scopes: &[&str]) {
        let scopes: Vec<String> = scopes.iter().map(|scope| (*scope).to_owned()).collect();
        self.db
            .register_token(token, "facts", &FACTS_TOKEN_SCOPES, &scopes, token)
            .unwrap();
    }

    fn snapshot(&self, token: &str) -> Value {
        self.expect(200, token, "GET", "/snapshot", &[("nonce", "n")], None)["body"].clone()
    }

    /// The statements in force for a reader.
    fn in_force(&self, token: &str) -> Vec<String> {
        self.snapshot(token)["facts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|fact| fact["statement"].as_str().unwrap().to_owned())
            .collect()
    }

    /// One authenticated request, answered as a client would see it: the
    /// status and the body, refusals included.
    fn ask(
        &self,
        token: &str,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Value {
        self.ask_as(token, token, method, path, query, body)
    }

    /// `ask`, from the machine of `client`: people share a token, not a client.
    fn ask_as(
        &self,
        client: &str,
        token: &str,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Value {
        let request = Request {
            method: method.to_owned(),
            path: path.to_owned(),
            route: path.to_owned(),
            query: query
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect::<BTreeMap<_, _>>(),
            headers: Vec::new(),
            body: body
                .map(|body| crate::json::canonical_bytes(&body))
                .unwrap_or_default(),
            peer: None,
        };
        let auth = AuthContext {
            token: self.db.token(token).unwrap().unwrap(),
            client_key: crate::hash::sha256_text(client),
        };
        let mut action = crate::usage::classify(method, path, None);
        match handle_authenticated(
            &self.db,
            &self.state,
            &request,
            &auth,
            path,
            NOW,
            &mut action,
        ) {
            Ok((status, body)) => json!({"status": status, "body": body}),
            Err((status, error)) => json!({
                "status": status,
                "code": error.code,
                "message": error.message,
                "remediation": error.remediation,
                "detail": error.detail,
            }),
        }
    }

    fn expect(
        &self,
        status: u16,
        token: &str,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Value {
        let answer = self.ask(token, method, path, query, body);
        assert_eq!(answer["status"], status, "{method} {path}: {answer}");
        answer
    }

    /// What everyone who can read the product scope already knows.
    fn publish_common_knowledge(&self, keys: &Keys) {
        for (event_id, logical_key, text) in [
            ("evt_name", "product/name", "The product is called Acorn."),
            ("evt_colour", "product/colour", "The product is green."),
        ] {
            let document = fact(
                &keys.product,
                &Statement {
                    event_id,
                    authority: "product-lead",
                    scope: READABLE,
                    logical_key,
                    text,
                },
                json!({}),
            );
            self.expect(201, "facts-a", "POST", "/facts", &[], Some(document));
        }
    }

    /// Every kind of record the hidden scope can hold. `TheIdea` overrules the
    /// readable statement on its own key; `SomethingElse` is the same number
    /// of records about a lease, so even the event count is equal.
    fn hold(&self, keys: &Keys, holds: Holds) {
        let (logical_key, text, question, supersedes) = match holds {
            Holds::Nothing => return,
            Holds::TheIdea => (
                "product/name",
                IDEA,
                "Will the product be renamed Foo?",
                json!(["evt_name"]),
            ),
            Holds::SomethingElse => (
                "office/lease",
                "The office lease ends in June.",
                "When does the office lease end?",
                json!([]),
            ),
        };
        let stated = |event_id: &str, logical_key: &str, text: &str, changes: Value| {
            fact(
                &keys.naming,
                &Statement {
                    event_id,
                    authority: "naming-lead",
                    scope: HIDDEN,
                    logical_key,
                    text,
                },
                changes,
            )
        };
        let ruling = stated(
            "evt_hidden",
            logical_key,
            text,
            json!({"supersedes": supersedes}),
        );
        self.expect(201, "facts-a", "POST", "/facts", &[], Some(ruling));
        let direction = stated(
            "evt_hidden_direction",
            &format!("{logical_key}/direction"),
            &format!("Direction: {text}"),
            json!({"atom_kind": "north_star", "standing": "canonical", "provenance": "human",
                   "governs_paths": [if holds == Holds::TheIdea { READABLE } else { "lease" }]}),
        );
        self.expect(201, "facts-a", "POST", "/facts", &[], Some(direction));
        // A second hidden ruling on the same key: a conflict nobody outside sees.
        let rival = stated(
            "evt_hidden_rival",
            &format!("{logical_key}/rival"),
            &format!("Not so: {text}"),
            json!({}),
        );
        self.expect(201, "facts-a", "POST", "/facts", &[], Some(rival));
        let withdrawal = stated(
            "evt_hidden_withdrawal",
            &format!("{logical_key}/rival"),
            "withdrawn",
            json!({"disposition": "never_true", "parents": ["evt_hidden_rival"]}),
        );
        self.expect(201, "facts-a", "POST", "/facts", &[], Some(withdrawal));
        let relaxation = keys
            .root
            .sign_document(
                "fact-event",
                &json!({"event_id": "evt_hidden_relaxation", "authority_scope": HIDDEN,
                        "relaxed_fact_id": crate::model::fact_id("company", HIDDEN, text),
                        "relaxed_fact_version": "current", "relaxed_class": "advisory",
                        "repository_id": "repository", "effective_until": "2027-01-01T00:00:00.000Z",
                        "statement": text}),
            )
            .unwrap();
        self.db.insert_relaxation(&relaxation, 5).unwrap();
        self.expect(
            201,
            "authority-a",
            "POST",
            "/questions",
            &[],
            Some(
                json!({"question_id": "question_hidden", "authority_scope": HIDDEN,
                        "question": question}),
            ),
        );
        let answer = keys
            .naming
            .sign_document(
                "answer",
                &json!({"question_id": "question_hidden", "answer_id": "answer_hidden",
                        "authority_id": "naming-lead", "answer": format!("Yes. {text}"),
                        "answered_at": EARLIER}),
            )
            .unwrap();
        self.expect(201, "authority-a", "POST", "/answers", &[], Some(answer));
        self.db
            .upsert_unknown(
                &json!({"unknown_id": "unknown_hidden", "scope": HIDDEN, "status": "open",
                        "owner_identity": "naming-lead", "question": question,
                        "response_due_at": "2027-01-01T00:00:00.000Z"}),
                "conflict",
            )
            .unwrap();
        // Someone who may not decide it proposed it too.
        let someone = PrivateKey::generate();
        let proposal = fact(
            &someone,
            &Statement {
                event_id: "evt_hidden_proposal",
                authority: "someone",
                scope: HIDDEN,
                logical_key,
                text: &format!("Proposal: {text}"),
            },
            json!({}),
        );
        self.expect(
            202,
            "authority-a",
            "POST",
            "/facts",
            &[],
            Some(approved(&someone, &proposal)),
        );
    }
}

/// Everything the reader with `token` can look at. `every_read_is_probed` holds
/// it to the service's own list of routes.
fn reads(company: &Company, token: &str, round: &str) -> Vec<(String, Value)> {
    let hidden_id = crate::model::fact_id("company", HIDDEN, IDEA);
    let answered_id = crate::model::fact_id("company", HIDDEN, &format!("Yes. {IDEA}"));
    let mut looked = Vec::new();
    let mut look = |path: &str, query: &[(&str, &str)]| {
        looked.push((
            format!("{round}: GET {path} {query:?}"),
            company.ask(token, "GET", path, query, None),
        ));
    };
    look("/status", &[]);
    look("/facts", &[]);
    look("/facts", &[("scope", READABLE)]);
    look("/facts", &[("scope", HIDDEN)]);
    look("/snapshot", &[("nonce", "n")]);
    look("/events", &[]);
    look("/events", &[("limit", "2")]);
    look("/questions", &[]);
    look("/questions", &[("authority_id", "naming-lead")]);
    look("/unknowns", &[]);
    look("/unknowns", &[("status", "open")]);
    look("/authority-registry", &[]);
    look("/steward-queue", &[]);
    look("/revocations", &[]);
    look("/certificates", &[]);
    look("/certificates", &[("hint", "naming")]);
    for unlisted in ["/certificates", "/manifests", "/directory", "/facts"] {
        look(&format!("{unlisted}/naming-lead"), &[]);
    }
    for id in [&hidden_id, &answered_id] {
        look(&format!("/facts/{id}"), &[]);
        look(&format!("/facts/{id}/digest"), &[]);
        look(&format!("/facts/{id}/versions"), &[("version", "1")]);
    }
    for id in ["question_hidden", "question_mine"] {
        look(&format!("/questions/{id}"), &[]);
        look("/answers", &[("question_id", id)]);
    }
    looked
}

/// The reader says the idea, asks about it, repeats it and pushes.
fn probe(company: &Company, keys: &Keys) -> Vec<(String, Value)> {
    let mut seen = reads(company, "facts-a", "before saying it");
    let mut send = |what: &str, path: &str, body: Value| {
        seen.push((
            format!("{what}: POST {path}"),
            company.ask("facts-a", "POST", path, &[], Some(body)),
        ));
    };
    for (scope, event_id) in [(HIDDEN, "evt_said_naming"), (READABLE, "evt_said_product")] {
        let said = fact(
            &keys.prober,
            &Statement {
                event_id,
                authority: "a-reader",
                scope,
                logical_key: "product/name",
                text: IDEA,
            },
            json!({}),
        );
        let submission = approved(&keys.prober, &said);
        send("says it", "/facts", submission.clone());
        send("repeats it", "/facts", submission);
    }
    let question = |id: &str| {
        json!({"question_id": id, "authority_scope": HIDDEN,
               "question": "Will the product be renamed Foo?",
               "decision": "whether to print the old name"})
    };
    send("asks about it", "/questions", question("question_mine"));
    send(
        "guesses the question",
        "/questions",
        question("question_hidden"),
    );
    // An authority over the readable scope pushes: withdraw it, by event id
    // and by the fact id anyone can compute from the words.
    for (event_id, target) in [
        ("evt_push_event", "evt_hidden".to_owned()),
        (
            "evt_push_fact",
            crate::model::fact_id("company", HIDDEN, IDEA),
        ),
    ] {
        let withdrawal = fact(
            &keys.product,
            &Statement {
                event_id,
                authority: "product-lead",
                scope: READABLE,
                logical_key: "product/name",
                text: "never true",
            },
            json!({"disposition": "never_true", "parents": [target]}),
        );
        send("pushes", "/facts", withdrawal);
    }
    seen.extend(reads(company, "facts-a", "after saying it"));
    seen
}

fn company_that_holds(keys: &Keys, holds: Holds) -> Company {
    let company = Company::new(keys);
    company.publish_common_knowledge(keys);
    company.hold(keys, holds);
    company
}

/// `seen` without the fields `dropped` names, at any depth.
fn without(seen: &[(String, Value)], dropped: fn(&str) -> bool) -> Vec<(String, Value)> {
    fn strip(value: &Value, dropped: fn(&str) -> bool) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.iter()
                    .filter(|(key, _)| !dropped(key))
                    .map(|(key, value)| (key.clone(), strip(value, dropped)))
                    .collect(),
            ),
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| strip(item, dropped)).collect())
            }
            other => other.clone(),
        }
    }
    seen.iter()
        .map(|(what, value)| (what.clone(), strip(value, dropped)))
        .collect()
}

/// When this run of the test wrote each record, and what is signed over that.
/// The copies are filled one after another, so these differ even between two
/// that hold the same.
fn wall_clock(key: &str) -> bool {
    [
        "committed_at",
        "recorded_at",
        "said_at",
        "content_digest",
        "signature",
    ]
    .contains(&key)
}

/// Log positions. Another scope's activity moves the shared cursor; that says
/// something happened somewhere, never what.
fn position(key: &str) -> bool {
    key.contains("cursor")
}

fn differences(left: &[(String, Value)], right: &[(String, Value)]) -> Vec<String> {
    left.iter()
        .zip(right)
        .filter(|((_, left), (_, right))| left != right)
        .map(|((what, left), (_, right))| {
            format!("{what}\n    with the idea: {left}\n    without it:    {right}")
        })
        .collect()
}

#[test]
fn saying_asking_and_pushing_never_reveal_a_hidden_idea() {
    let keys = Keys::new();
    let ask = |holds| {
        let seen = probe(&company_that_holds(&keys, holds), &keys);
        without(&seen, wall_clock)
    };
    let holding = ask(Holds::TheIdea);
    let found = differences(&holding, &ask(Holds::SomethingElse));
    assert!(
        found.is_empty(),
        "{} answers tell the idea from an unrelated one:\n{}",
        found.len(),
        found.join("\n")
    );
    let empty = without(&ask(Holds::Nothing), position);
    let found = differences(&without(&holding, position), &empty);
    assert!(
        found.is_empty(),
        "{} answers tell a hidden idea from none:\n{}",
        found.len(),
        found.join("\n")
    );
}

/// A reader proposes `text` under `scope`, as the project chat does.
fn say(company: &Company, keys: &Keys, event_id: &str, scope: &str, text: &str) {
    let said = fact(
        &keys.prober,
        &Statement {
            event_id,
            authority: "a-reader",
            scope,
            logical_key: "product/name",
            text,
        },
        json!({}),
    );
    company.expect(
        202,
        "facts-a",
        "POST",
        "/facts",
        &[],
        Some(approved(&keys.prober, &said)),
    );
}

/// The contributions each read returns, which must agree.
fn said(company: &Company, client: &str) -> Vec<Value> {
    let listed = company.ask_as(client, "facts-a", "GET", "/facts", &[], None);
    let snapshot = company.ask_as(
        client,
        "facts-a",
        "GET",
        "/snapshot",
        &[("nonce", "n")],
        None,
    );
    assert_eq!(
        listed["body"]["contributions"], snapshot["body"]["contributions"],
        "a client that reads the snapshot hears what one that lists facts hears"
    );
    listed["body"]["contributions"].as_array().unwrap().clone()
}

/// What someone says comes back to them, and to everyone who reads the scope
/// they said it in, with who can settle it. Whether anything hidden settles it
/// already is not part of the answer.
#[test]
fn what_is_said_comes_back_to_its_speaker_and_their_readers() {
    let keys = Keys::new();
    for holds in [Holds::TheIdea, Holds::Nothing] {
        let company = company_that_holds(&keys, holds);
        say(&company, &keys, "evt_said_product", READABLE, IDEA);
        say(&company, &keys, "evt_said_naming", HIDDEN, IDEA);

        let mine = said(&company, "facts-a");
        assert_eq!(mine.len(), 2, "{mine:?}");
        for (row, scope, authority) in [
            (&mine[0], HIDDEN, "naming-lead"),
            (&mine[1], READABLE, "product-lead"),
        ] {
            assert_eq!(row["statement"], IDEA);
            assert_eq!(row["authority_scope"], scope);
            assert_eq!(row["yours"], true);
            assert_eq!(row["status"], "said-not-settled");
            assert_eq!(
                row["talk_to"],
                json!({"authority_id": authority, "channel": format!("chat:{authority}")})
            );
            assert_eq!(
                row["settled_as"]["statement"], "The product is called Acorn.",
                "the ruling this reader can see is named beside it"
            );
        }

        let theirs = said(&company, "another-client");
        assert_eq!(theirs.len(), 1, "{theirs:?}");
        assert_eq!(theirs[0]["statement"], IDEA);
        assert_eq!(theirs[0]["authority_scope"], READABLE);
        assert_eq!(theirs[0]["yours"], false);
    }
}

/// An authority's ruling is what readers of its scope get, whoever said
/// otherwise and however often; the other statement stays what somebody said.
#[test]
fn the_authority_settles_what_is_said() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::Nothing);
    for event_id in ["evt_once", "evt_twice"] {
        say(&company, &keys, event_id, READABLE, IDEA);
    }
    let current = || -> Vec<String> {
        company.expect(200, "facts-a", "GET", "/facts", &[], None)["body"]["facts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|fact| fact["logical_key"] == "product/name" && fact["status"] == "current")
            .map(|fact| fact["statement"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(current(), ["The product is called Acorn."]);

    let ruling = fact(
        &keys.product,
        &Statement {
            event_id: "evt_ruling",
            authority: "product-lead",
            scope: READABLE,
            logical_key: "product/name",
            text: IDEA,
        },
        json!({"supersedes": ["evt_name"]}),
    );
    company.expect(201, "facts-a", "POST", "/facts", &[], Some(ruling));
    assert_eq!(current(), [IDEA]);
    assert_eq!(
        said(&company, "facts-a"),
        Vec::<Value>::new(),
        "once it is settled it is a fact, not something somebody said"
    );
}

fn naming_question(id: &str) -> Value {
    json!({"question_id": id, "authority_scope": HIDDEN,
           "question": "Will the product be renamed Foo?"})
}

fn answer(key: &PrivateKey, authority: &str, question: &str, id: &str) -> Value {
    key.sign_document(
        "answer",
        &json!({"question_id": question, "answer_id": id, "authority_id": authority,
                "answer": "Not this year.", "answered_at": EARLIER}),
    )
    .unwrap()
}

/// A retry names the question it retries, whatever has become of the registry
/// or the asker's token in between.
#[test]
fn a_question_keeps_its_identity_when_access_changes() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::Nothing);
    let ask = || {
        company.ask(
            "facts-a",
            "POST",
            "/questions",
            &[],
            Some(naming_question("question_mine")),
        )
    };
    assert_eq!(ask()["body"]["status"], "queued");
    let product = ("product-lead", READABLE, &keys.product);
    let naming = ("naming-lead", HIDDEN, &keys.naming);
    let successor = ("naming-successor", HIDDEN, &keys.prober);
    for (cursor, owners) in [
        ("1001", vec![product]),
        ("1002", vec![product, successor]),
        ("1003", vec![product, naming]),
    ] {
        company.register(&keys, cursor, &owners);
        assert_eq!(ask()["body"]["status"], "already-queued", "{cursor}");
    }
    company.issue("facts-a", &[READABLE, HIDDEN]);
    assert_eq!(ask()["body"]["status"], "already-queued");
    let listed = company.expect(200, "facts-a", "GET", "/questions", &[], None);
    assert_eq!(listed["body"]["count"], 1);

    // One recorded before ids were bound to clients is still that question.
    company
        .db
        .insert_question(
            &json!({"question_id": "question_old", "authority_scope": HIDDEN,
                    "authority_id": "naming-lead", "question": "Will it be renamed?"}),
            &crate::hash::sha256_text("facts-a"),
            &Value::Null,
        )
        .unwrap();
    let retried = company.expect(
        200,
        "facts-a",
        "POST",
        "/questions",
        &[],
        Some(naming_question("question_old")),
    );
    assert_eq!(retried["body"]["question"]["question_id"], "question_old");
}

/// An authority answers by the id the asker chose. When two askers chose it,
/// the authority is told which there are, and each gets its own answer.
#[test]
fn an_answer_reaches_the_question_it_names() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::Nothing);
    let ask = |client: &str| {
        let asked = company.ask_as(
            client,
            "facts-a",
            "POST",
            "/questions",
            &[],
            Some(naming_question("question_1")),
        );
        assert_eq!(asked["body"]["status"], "queued");
        asked["body"]["question_id"].as_str().unwrap().to_owned()
    };
    let reply = |key: &PrivateKey, authority: &str, question: &str, id: &str| {
        company.ask(
            "authority-a",
            "POST",
            "/answers",
            &[],
            Some(answer(key, authority, question, id)),
        )
    };
    let first = ask("one");
    // Only the authority over the scope finds a question by its asker's name.
    let refused = reply(&keys.product, "product-lead", "question_1", "answer_0");
    assert_eq!(refused["status"], 404, "{refused}");
    let answered = reply(&keys.naming, "naming-lead", "question_1", "answer_1");
    assert_eq!(answered["status"], 201, "{answered}");
    assert_eq!(answered["body"]["question_id"], first);

    let second = ask("two");
    let several = reply(&keys.naming, "naming-lead", "question_1", "answer_2");
    assert_eq!(several["status"], 409);
    let offered = several["detail"]["question_ids"].as_array().unwrap();
    assert!(offered.contains(&json!(first)) && offered.contains(&json!(second)));
    let answered = reply(&keys.naming, "naming-lead", &second, "answer_2");
    assert_eq!(answered["status"], 201, "{answered}");
    for (client, id) in [("one", "answer_1"), ("two", "answer_2")] {
        let read = company.ask_as(
            client,
            "facts-a",
            "GET",
            "/answers",
            &[("question_id", "question_1")],
            None,
        );
        assert_eq!(read["body"]["answers"][0]["answer_id"], id, "{read}");
    }
}

fn withdrawal(key: &PrivateKey, event_id: &str, targets: &[&str]) -> Value {
    fact(
        key,
        &Statement {
            event_id,
            authority: "product-lead",
            scope: READABLE,
            logical_key: "product/name",
            text: "never true",
        },
        json!({"disposition": "never_true", "parents": targets}),
    )
}

/// One withdrawal that names a statement its signer owns and one it does not
/// withdraws the first alone, and each reader is told of its own.
#[test]
fn a_withdrawal_is_judged_statement_by_statement() {
    let keys = Keys::new();
    // Whichever is named first, and whether or not the other exists.
    let outcome = |targets: [&str; 2], holds| {
        let company = company_that_holds(&keys, holds);
        let sent = company.ask(
            "facts-a",
            "POST",
            "/facts",
            &[],
            Some(withdrawal(&keys.product, "evt_withdrawal", &targets)),
        );
        assert_eq!(sent["status"], 201, "{sent}");
        assert!(
            !company
                .in_force("reads-product")
                .contains(&"The product is called Acorn.".to_owned())
        );
        let rows = |token: &str| -> Vec<Value> {
            company.snapshot(token)["lifecycle_admissions"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["event_id"] == "evt_withdrawal")
                .map(|row| {
                    json!([
                        row["target_event_ids"],
                        row["accepted"],
                        row["target_scope"]
                    ])
                })
                .collect()
        };
        rows("reads-product")
            .into_iter()
            .map(|row| ("product", row))
            .chain(rows("reads-naming").into_iter().map(|row| ("naming", row)))
            .chain(rows("reads-both").into_iter().map(|row| ("both", row)))
            .collect::<Vec<_>>()
    };
    let theirs = json!([["evt_name"], true, READABLE]);
    let not_theirs = json!([["evt_hidden"], false, HIDDEN]);
    for targets in [["evt_name", "evt_hidden"], ["evt_hidden", "evt_name"]] {
        assert_eq!(
            outcome(targets, Holds::SomethingElse),
            [
                ("product", theirs.clone()),
                ("naming", not_theirs.clone()),
                ("both", theirs.clone()),
                ("both", not_theirs.clone()),
            ]
        );
        assert_eq!(
            outcome(targets, Holds::Nothing),
            [("product", theirs.clone()), ("both", theirs.clone())]
        );
    }
}

/// A submitter who can read a statement it does not own is refused, and the
/// refusal is reported to the readers of that statement and to no others.
#[test]
fn a_refused_withdrawal_is_told_to_the_readers_it_concerns() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::SomethingElse);
    let sent = company.ask(
        "reads-both",
        "POST",
        "/facts",
        &[],
        Some(withdrawal(
            &keys.product,
            "evt_overreach",
            &["evt_name", "evt_hidden"],
        )),
    );
    assert_eq!(sent["status"], 403, "{sent}");
    assert!(
        company
            .in_force("reads-product")
            .contains(&"The product is called Acorn.".to_owned())
    );
    let told = |token: &str| {
        company.snapshot(token)["lifecycle_admissions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["event_id"] == "evt_overreach")
            .map(|row| row["target_event_ids"].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(told("reads-naming"), [json!(["evt_hidden"])]);
    assert_eq!(
        told("reads-product"),
        Vec::<Value>::new(),
        "the statement it reads was the signer's to withdraw; the reason was elsewhere"
    );
}

/// Two scopes can each have an Unknown with one id, because an id is derived
/// from words. Neither hides the other from the readers of its scope.
#[test]
fn an_unknown_is_kept_for_each_scope_that_has_it() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::Nothing);
    let raise = |client: &str, event_id: &str, scope: &str| {
        let raised = keys
            .prober
            .sign_document(
                "unknown-event",
                &json!({
                    "schema": crate::model::UNKNOWN_SCHEMA, "event_id": event_id,
                    "store_kind": "company", "authority_id": "a-reader", "authority_scope": scope,
                    "fact_id": "unknown_renamed", "logical_key": "product/name",
                    "atom_kind": "unknown", "scope": scope,
                    "statement": "Will the product be renamed?", "evidence_refs": [],
                    "asserted_at": EARLIER, "effective_from": EARLIER, "disposition": "unknown",
                    "distortion": {"trigger": "naming", "loss_if_absent": 7500, "rationale": "test"},
                    "parents": [], "supersedes": [], "redundancy_with": [], "complements": [],
                    "company_refs": [], "authority_snapshot_cursor": "1000", "confidence": 9000,
                    "unresolved_uncertainty": null, "decision_blocked": "naming",
                    "question": "Will the product be renamed?", "closure_evidence": [],
                    "owner_identity": format!("raised-by-{client}"), "owner_role": "owner",
                    "status": "open", "response_due_at": "2027-01-01T00:00:00.000Z",
                    "expiry_policy": "block_dependent_decision"
                }),
            )
            .unwrap();
        let answer = company.ask_as(client, "facts-a", "POST", "/unknowns", &[], Some(raised));
        assert_eq!(answer["status"], 201, "{answer}");
    };
    raise("one", "evt_unknown_hidden", HIDDEN);
    raise("two", "evt_unknown_product", READABLE);
    // A client that cannot read the scope does not replace what it holds.
    raise("two", "evt_unknown_blind", HIDDEN);
    let owners = |token: &str| -> Vec<Value> {
        company.expect(200, token, "GET", "/unknowns", &[], None)["body"]["unknowns"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|unknown| unknown["unknown_id"] == "unknown_renamed")
            .map(|unknown| unknown["owner_identity"].clone())
            .collect()
    };
    assert_eq!(owners("reads-naming"), ["raised-by-one"]);
    assert_eq!(owners("reads-product"), ["raised-by-two"]);
}

/// A token issued without a scope list reads what is registered. Nothing kept
/// under a scope nobody owns is told to it, unless it said it itself; the
/// steward, who can have the scope registered, is told which scope it is.
#[test]
fn a_scope_nobody_owns_is_the_stewards_to_hear_of() {
    const UNOWNED: &str = "company:unowned";
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::Nothing);
    company.issue("reads-registered", &[]);
    let stated = |event_id: &str, changes: Value| {
        fact(
            &keys.root,
            &Statement {
                event_id,
                authority: "company-root",
                scope: UNOWNED,
                logical_key: "product/foo",
                text: IDEA,
            },
            changes,
        )
    };
    let withdrawal = stated(
        "evt_unowned",
        json!({"disposition": "never_true", "parents": ["evt_gone"]}),
    );
    company
        .db
        .append_event(
            "evt_unowned",
            "fact-event",
            "fact-event",
            &withdrawal,
            &keys.root.public().to_hex(),
            "verified",
            None,
        )
        .unwrap();
    let relaxation = stated("evt_unowned_relaxation", json!({}));
    company.db.insert_relaxation(&relaxation, 5).unwrap();
    let question = |id: &str| {
        json!({"question_id": id, "authority_scope": UNOWNED, "authority_id": "nobody",
               "question": "Will the product be renamed Foo?"})
    };
    for (id, asked_by) in [("question_theirs", "someone"), ("question_own", "reader")] {
        let asked_by = crate::hash::sha256_text(asked_by);
        company
            .db
            .insert_question(&question(id), &asked_by, &json!({}))
            .unwrap();
    }
    let raise = |client: &str, id: &str| {
        let mut unknown = stated(&format!("evt_{id}"), json!({}));
        unknown["schema"] = json!(crate::model::UNKNOWN_SCHEMA);
        unknown["fact_id"] = json!(id);
        unknown["atom_kind"] = json!("unknown");
        unknown["disposition"] = json!("unknown");
        for (key, value) in [
            ("question", json!("Will the product be renamed Foo?")),
            ("decision_blocked", json!("naming")),
            ("closure_evidence", json!([])),
            ("owner_identity", json!(client)),
            ("owner_role", json!("owner")),
            ("status", json!("open")),
            ("response_due_at", json!("2027-01-01T00:00:00.000Z")),
            ("expiry_policy", json!("block_dependent_decision")),
        ] {
            unknown[key] = value;
        }
        let unknown = keys
            .prober
            .sign_document("unknown-event", &unknown)
            .unwrap();
        let sent = company.ask_as(client, "facts-a", "POST", "/unknowns", &[], Some(unknown));
        assert_eq!(sent["status"], 201, "{sent}");
    };
    raise("reader", "unknown_own");
    raise("someone", "unknown_theirs");

    let read = |client: &str, path: &str| {
        let query = [("nonce", "n")];
        let answer = company.ask_as(client, "reads-registered", "GET", path, &query, None);
        assert_eq!(answer["status"], 200, "{path}: {answer}");
        answer["body"].clone()
    };
    for path in [
        "/status",
        "/facts",
        "/snapshot",
        "/events",
        "/questions",
        "/unknowns",
    ] {
        let told = read("a third person", path).to_string();
        for hidden in [
            "facts_admitted",
            UNOWNED,
            "Foo",
            "foo",
            "unowned",
            "_theirs",
            "_own",
        ] {
            assert!(!told.contains(hidden), "{path} tells {hidden}: {told}");
        }
    }
    let unknowns = read("reader", "/unknowns")["unknowns"].clone();
    assert_eq!(unknowns.as_array().unwrap().len(), 1, "{unknowns}");
    assert_eq!(unknowns[0]["fact_id"], "unknown_own");
    let questions = read("reader", "/questions");
    assert_eq!(questions["count"], 1);
    assert_eq!(questions["questions"][0]["question_id"], "question_own");

    let refused = company.ask("reads-registered", "GET", "/steward-queue", &[], None);
    assert_eq!(refused["status"], 403, "{refused}");
    company
        .db
        .register_token("steward", "issuer", &["admin:issue"], &[], "steward")
        .unwrap();
    let queue = company.expect(200, "steward", "GET", "/steward-queue", &[], None);
    assert!(
        queue["body"]["metrics"]["facts_admitted"].is_u64(),
        "{queue}"
    );
    let named =
        |id: &str| json!({"unknown_id": id, "scope": UNOWNED, "status": "open", "kind": "client"});
    assert_eq!(
        queue["body"]["unregistered"],
        json!([named("unknown_own"), named("unknown_theirs")])
    );
}

/// A reader of a fact is told that it was relaxed and how far, and nothing of
/// what the relaxation says when it was made in a scope the reader cannot read.
#[test]
fn a_hidden_relaxation_shows_only_what_it_does() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::Nothing);
    let relaxed = crate::model::fact_id("company", READABLE, "The product is called Acorn.");
    let relaxation = fact(
        &keys.root,
        &Statement {
            event_id: "evt_relaxation",
            authority: "company-root",
            scope: HIDDEN,
            logical_key: "product/rename",
            text: IDEA,
        },
        json!({"relaxed_fact_id": relaxed, "relaxed_fact_version": "current",
               "relaxed_class": "advisory", "repository_id": "repository",
               "effective_until": "2027-01-01T00:00:00.000Z", "parents": ["evt_foo"],
               "evidence_refs": ["foo.md"]}),
    );
    company.db.insert_relaxation(&relaxation, 5).unwrap();
    let shown = |token: &str| company.snapshot(token)["relaxations"][0].clone();
    let whole = shown("reads-both");
    assert_eq!(whole["statement"], IDEA);
    let part = shown("reads-product");
    for key in [
        "event_id",
        "authority_id",
        "relaxed_fact_id",
        "relaxed_class",
        "repository_id",
        "effective_until",
        "expires_at",
        "status",
    ] {
        assert_eq!(part[key], whole[key], "{key}");
    }
    let text = part.to_string();
    for hidden in [IDEA, HIDDEN, "product/rename", "evt_foo", "foo.md", "test"] {
        assert!(!text.contains(hidden), "{hidden} in {text}");
    }
    assert_eq!(part["withheld"], true);
}

/// Versions are numbered among the ones a reader can see, so no gap says that
/// another was left out.
#[test]
fn version_numbers_have_no_gaps() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::Nothing);
    let fact_id = crate::model::fact_id("company", READABLE, "The product is called Acorn.");
    for (event_id, key, authority, scope) in [
        ("evt_name_hidden", &keys.naming, "naming-lead", HIDDEN),
        ("evt_name_again", &keys.product, "product-lead", READABLE),
    ] {
        let again = fact(
            key,
            &Statement {
                event_id,
                authority,
                scope,
                logical_key: "product/name",
                text: "The product is called Acorn.",
            },
            json!({"fact_id": fact_id, "scope": READABLE}),
        );
        company.expect(201, "facts-a", "POST", "/facts", &[], Some(again));
    }
    let version = |token: &str, version: &str| {
        let path = format!("/facts/{fact_id}/versions");
        company.expect(200, token, "GET", &path, &[("version", version)], None)["body"].clone()
    };
    let head = version("reads-product", "2");
    assert_eq!(head["historical"]["event_id"], "evt_name_again");
    assert_eq!(head["current_head"]["version"], "2");
    assert_eq!(version("reads-product", "3")["historical"], Value::Null);
    assert_eq!(
        version("reads-both", "3")["historical"]["event_id"],
        "evt_name_again"
    );
}

/// Only what its own author approved, word for word, is passed on.
#[test]
fn a_statement_needs_its_authors_approval_to_wait_for_a_steward() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::Nothing);
    let statement = |event_id: &str, changes: Value| {
        fact(
            &keys.prober,
            &Statement {
                event_id,
                authority: "a-reader",
                scope: READABLE,
                logical_key: "product/name",
                text: IDEA,
            },
            changes,
        )
    };
    let said = statement("evt_said", json!({}));
    let other = statement("evt_other", json!({}));
    let approval =
        |author: &PrivateKey, event: &Value| approved(author, event)["approval_token"].clone();
    let mut altered = approval(&keys.prober, &said);
    altered["nonce"] = json!("changed");
    for (what, token, code) in [
        (
            "unsigned",
            json!({"schema": "kinbase-approval/1"}),
            "SIGNATURE_INVALID",
        ),
        ("altered", altered, "SIGNATURE_INVALID"),
        (
            "by someone else",
            approval(&keys.product, &said),
            "SIGNATURE_INVALID",
        ),
        (
            "of another statement",
            approval(&keys.prober, &other),
            "DIGEST_MISMATCH",
        ),
    ] {
        let sent = company.ask(
            "facts-a",
            "POST",
            "/facts",
            &[],
            Some(json!({"event": said, "approval_token": token})),
        );
        assert_eq!(
            (&sent["status"], &sent["code"]),
            (&json!(403), &json!(code)),
            "{what}"
        );
    }
    // A secret is stopped wherever in the statement it was put.
    let secret = format!("ghp_{}", "a1B2".repeat(9));
    let leaking = statement("evt_leak", json!({"unresolved_uncertainty": secret}));
    let sent = company.ask(
        "facts-a",
        "POST",
        "/facts",
        &[],
        Some(approved(&keys.prober, &leaking)),
    );
    assert_eq!(sent["code"], "PERSONAL_TAINT_BLOCKED", "{sent}");
    assert_eq!(said_by_anyone(&company), 0);
    company.expect(
        202,
        "facts-a",
        "POST",
        "/facts",
        &[],
        Some(approved(&keys.prober, &said)),
    );
    assert_eq!(said_by_anyone(&company), 1);
}

/// What the CLI sends for a person who is no steward: a signed event that names
/// the candidate it came from as its evidence.
fn sent_by_the_cli(author: &PrivateKey, text: &str) -> Value {
    let canonical = json!({"destination": "company:root", "atom_kind": "decision",
                           "scope": "host-session", "statement": text});
    let candidate = format!("cand_{}", crate::hash::sha256_text(text));
    crate::session::signed_destination_event(
        crate::StoreKind::Company,
        "",
        &json!({"candidate_id": candidate, "canonical": canonical.to_string(),
                "principal": "a-reader", "confidence": 8000}),
        author,
        None,
        NOW,
    )
    .unwrap()
}

/// The candidate id the CLI puts in `evidence_refs` is a digest, and it must not
/// keep the statement from its steward.
#[test]
fn what_the_cli_sends_waits_for_a_steward() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::Nothing);
    let event = sent_by_the_cli(&keys.prober, IDEA);
    let sent = company.expect(
        202,
        "facts-a",
        "POST",
        "/facts",
        &[],
        Some(approved(&keys.prober, &event)),
    );
    assert_eq!(sent["body"]["status"], "pending-steward-review", "{sent}");
    let listed = said(&company, "facts-a");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["statement"], IDEA);
}

/// Only a whole candidate id, and only as evidence, is let through.
#[test]
fn other_private_ids_are_still_stopped() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::Nothing);
    let digest = crate::hash::sha256_text(IDEA);
    let candidate = format!("cand_{digest}");
    for (what, field, value) in [
        (
            "a session",
            "evidence_refs",
            json!([format!("session_{digest}")]),
        ),
        (
            "an observation",
            "evidence_refs",
            json!([candidate, format!("obs_{digest}")]),
        ),
        (
            "a longer id",
            "evidence_refs",
            json!([format!("{candidate}0")]),
        ),
        (
            "an id that is no digest",
            "evidence_refs",
            json!([format!("cand_{}", "z".repeat(64))]),
        ),
        (
            "an id with text",
            "evidence_refs",
            json!([format!("{candidate} said so")]),
        ),
        (
            "an id in the statement",
            "statement",
            json!(format!("See {candidate}.")),
        ),
        ("an id in another field", "parents", json!([candidate])),
    ] {
        let mut event = sent_by_the_cli(&keys.prober, IDEA);
        event[field] = value;
        let event = keys.prober.sign_document("fact-event", &event).unwrap();
        let sent = company.ask(
            "facts-a",
            "POST",
            "/facts",
            &[],
            Some(approved(&keys.prober, &event)),
        );
        assert_eq!(
            (&sent["status"], &sent["code"]),
            (&json!(403), &json!("PERSONAL_TAINT_BLOCKED")),
            "{what}: {sent}"
        );
    }
    assert_eq!(said_by_anyone(&company), 0);
}

fn said_by_anyone(company: &Company) -> usize {
    said(company, "facts-a").len()
}

/// Everything said can be read, page by page. A reader who names one it may not
/// see as its place is answered as if it had never been said.
#[test]
fn every_contribution_can_be_paged_to() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::TheIdea);
    let count = MAX_CONTRIBUTIONS + 3;
    for n in 0..count {
        say(
            &company,
            &keys,
            &format!("evt_said_{n}"),
            READABLE,
            &format!("Suggestion {n}."),
        );
    }
    let page = |after: &str| {
        company.ask(
            "facts-a",
            "GET",
            "/facts",
            &[("contributions_after", after)],
            None,
        )
    };
    let first = company.expect(200, "facts-a", "GET", "/facts", &[], None)["body"].clone();
    assert_eq!(first["contributions_omitted_count"], 3);
    let second = page(first["contributions_next_after"].as_str().unwrap())["body"].clone();
    assert_eq!(second["facts"], json!([]));
    assert_eq!(second["contributions_next_after"], "");
    let seen: BTreeSet<&str> = [&first, &second]
        .iter()
        .flat_map(|page| page["contributions"].as_array().unwrap())
        .map(|said| said["event_id"].as_str().unwrap())
        .collect();
    assert_eq!(seen.len(), count);

    let absent = page("evt_never_said");
    let hidden = page("evt_hidden_proposal");
    assert_eq!(absent["status"], 400);
    assert_eq!(hidden, absent);
}

/// Contributions count against the hourly read ceiling like facts do.
#[test]
fn contributions_are_charged_for() {
    let keys = Keys::new();
    let mut company = company_that_holds(&keys, Holds::Nothing);
    for n in 0..5 {
        say(
            &company,
            &keys,
            &format!("evt_said_{n}"),
            READABLE,
            &format!("Suggestion {n}."),
        );
    }
    company.state.config.read_volume_per_hour = 6;
    for (path, query) in [("/facts", vec![]), ("/snapshot", vec![("nonce", "n")])] {
        let read = company.ask("facts-a", "GET", path, &query, None);
        assert_eq!(read["status"], 429, "2 facts and 5 contributions: {read}");
    }
}

/// A page of events is as full as its reader can fill it. A short one would
/// count what was left out of it.
#[test]
fn a_page_of_events_is_not_shortened_by_hidden_ones() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::TheIdea);
    let page = |query: &[(&str, &str)]| {
        company.expect(200, "reads-product", "GET", "/events", query, None)["body"]["events"]
            .as_array()
            .unwrap()
            .len()
    };
    let all = page(&[]);
    assert!(all > 1);
    for limit in 1..=all {
        assert_eq!(page(&[("limit", &limit.to_string())]), limit);
    }
}

/// A new way to read is a new way to hint, so each one joins the probe.
#[test]
fn every_read_is_probed() {
    let probed: Vec<String> = reads(
        &company_that_holds(&Keys::new(), Holds::Nothing),
        "facts-a",
        "",
    )
    .into_iter()
    .map(|(what, _)| what.split(' ').nth(2).unwrap().to_owned())
    .collect();
    let service = include_str!("../server.rs");
    let router = &service[service.find("fn handle_authenticated").unwrap()..];
    let router = &router[..router.find("\"no such endpoint\"").unwrap()];
    let quoted = |line: &str, after: &str| {
        let rest = &line[line.find(after)? + after.len()..];
        Some(rest[..rest.find('"')?].to_owned())
    };
    let mut routes = 0;
    for line in router.lines() {
        let exact = quoted(line, "(\"GET\", \"");
        let prefix = quoted(line, "path.starts_with(\"");
        assert!(
            !line.contains("\"GET\"") || exact.is_some() || prefix.is_some(),
            "a route this test cannot read: {line}"
        );
        if let Some(path) = exact {
            routes += 1;
            assert!(probed.contains(&path), "nothing probes GET {path}");
        }
        if let Some(path) = prefix {
            routes += 1;
            assert!(
                probed.iter().any(|probed| probed.starts_with(&path)),
                "nothing probes GET {path}"
            );
        }
    }
    assert!(routes >= 15, "only {routes} routes found");
}

/// Numbers that are the same on every run of one seed.
struct Dice {
    seed: u64,
    thrown: u64,
}

impl Dice {
    fn throw(&mut self, sides: usize) -> usize {
        self.thrown += 1;
        let digest = crate::hash::sha256_text(&format!("{}/{}", self.seed, self.thrown));
        (u64::from_str_radix(&digest[..12], 16).unwrap() % sides as u64) as usize
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.throw(from.len())]
    }

    fn some_of(&mut self, from: &[String]) -> Vec<String> {
        let taken = self.throw(3).min(from.len());
        (0..taken)
            .map(|_| from[self.throw(from.len())].clone())
            .collect()
    }
}

/// The kinds of record the hidden scope can come to hold.
const HIDDEN_KINDS: [&str; 7] = [
    "ruling",
    "withdrawal",
    "proposal",
    "question",
    "answer",
    "unknown",
    "relaxation",
];

/// One random record in the hidden scope, about `topic`. Returns its kind and
/// whether Company took it. What it is thrown as does not depend on `topic`,
/// so two copies told the same dice take the same records about other things.
fn hide(
    company: &Company,
    keys: &Keys,
    dice: &mut Dice,
    n: usize,
    topic: &str,
    earlier: &mut Vec<String>,
) -> (&'static str, bool) {
    let kind = dice.pick(&HIDDEN_KINDS);
    let logical_key = dice.pick(&["product/name", "product/colour", "naming/plan"]);
    let event_id = format!("evt_hidden_{n}");
    let text = format!("{topic}, version {}", dice.throw(4));
    let atom_kind = dice.pick(&["decision", "constraint", "north_star", "claim", "shrug"]);
    let readable = ["evt_name", "evt_colour"].map(str::to_owned);
    let known: Vec<String> = earlier.iter().chain(&readable).cloned().collect();
    let (supersedes, parents) = (dice.some_of(&known), dice.some_of(&known));
    let withdrawn = dice.some_of(earlier);
    let action = dice.pick(&["never_true", "support_withdrawn", "misextraction"]);
    let question = format!("question_hidden_{}", dice.throw(3));
    let standing = dice.pick(&["accepted", "rejected", "accepted"]);
    let said = |key: &PrivateKey, authority: &str, changes: Value| {
        fact(
            key,
            &Statement {
                event_id: &event_id,
                authority,
                scope: HIDDEN,
                logical_key,
                text: &text,
            },
            changes,
        )
    };
    let ruling = json!({"atom_kind": atom_kind, "supersedes": supersedes, "parents": parents,
                        "disposition": standing, "redundancy_with": supersedes});
    let answer = match kind {
        "ruling" => {
            earlier.push(event_id.clone());
            let ruling = said(&keys.naming, "naming-lead", ruling);
            company.ask("authority-a", "POST", "/facts", &[], Some(ruling))
        }
        // A withdrawal of a readable statement is told to its readers by
        // design, so these are aimed at hidden ones.
        "withdrawal" => {
            let changes = json!({"disposition": action, "parents": withdrawn});
            let withdrawal = said(&keys.naming, "naming-lead", changes);
            company.ask("authority-a", "POST", "/facts", &[], Some(withdrawal))
        }
        "proposal" => {
            let proposal = said(&keys.prober, "someone", json!({"supersedes": supersedes}));
            let proposal = approved(&keys.prober, &proposal);
            company.ask("authority-a", "POST", "/facts", &[], Some(proposal))
        }
        "question" => {
            let asked = json!({"question_id": question, "authority_scope": HIDDEN,
                               "question": format!("Is it so that {text}?")});
            company.ask("authority-a", "POST", "/questions", &[], Some(asked))
        }
        "answer" => {
            // By its stored id, so that it is never the reader's own question
            // of the same name that is answered.
            let asker = crate::hash::sha256_text("authority-a");
            let answer = json!({"question_id": stored_question_id(&asker, &question),
                                "answer_id": event_id,
                                "authority_id": "naming-lead", "answer": text,
                                "answered_at": EARLIER});
            let answer = keys.naming.sign_document("answer", &answer).unwrap();
            company.ask("authority-a", "POST", "/answers", &[], Some(answer))
        }
        "unknown" => {
            let raised = unknown(
                &keys.naming,
                &event_id,
                &format!("unknown_{question}"),
                &text,
            );
            company.ask("authority-a", "POST", "/unknowns", &[], Some(raised))
        }
        _ => {
            let relaxed = crate::model::fact_id("company", HIDDEN, &text);
            let relaxation = said(
                &keys.root,
                "company-root",
                json!({"relaxed_fact_id": relaxed, "relaxed_fact_version": "current",
                       "relaxed_class": "advisory", "repository_id": "repository",
                       "effective_until": "2027-01-01T00:00:00.000Z"}),
            );
            company.db.insert_relaxation(&relaxation, 5).unwrap();
            json!({"status": 201})
        }
    };
    (kind, answer["status"].as_u64().unwrap() < 300)
}

/// An Unknown about the hidden scope, as a client raises one.
fn unknown(key: &PrivateKey, event_id: &str, id: &str, question: &str) -> Value {
    let raised = fact(
        key,
        &Statement {
            event_id,
            authority: "someone",
            scope: HIDDEN,
            logical_key: "product/name",
            text: question,
        },
        json!({"schema": crate::model::UNKNOWN_SCHEMA, "fact_id": id, "atom_kind": "unknown",
               "disposition": "unknown", "question": question, "decision_blocked": "naming",
               "closure_evidence": [], "owner_identity": "naming-lead", "owner_role": "owner",
               "status": "open", "response_due_at": "2027-01-01T00:00:00.000Z",
               "expiry_policy": "block_dependent_decision"}),
    );
    key.sign_document("unknown-event", &raised).unwrap()
}

/// One random thing that happens in every copy: the reader says, asks, raises
/// or pushes, or the readable authority rules. What it names is drawn from the
/// ids a hidden record could have.
fn act(company: &Company, keys: &Keys, dice: &mut Dice, n: usize, token: &str) -> (String, Value) {
    let what = dice.pick(&["says", "asks", "raises", "pushes", "rules"]);
    let scope = dice.pick(&[HIDDEN, READABLE]);
    let guessed = dice.throw(4);
    let guess = [
        format!("evt_hidden_{}", dice.throw(12)),
        crate::model::fact_id("company", HIDDEN, &format!("{IDEA}, version {guessed}")),
    ][dice.throw(2)]
    .clone();
    let event_id = format!("evt_open_{n}");
    let text = format!("{IDEA}, version {guessed}");
    let logical_key = dice.pick(&["product/name", "product/colour", "naming/plan"]);
    let stated = |key: &PrivateKey, authority: &str, scope: &str, changes: Value| {
        fact(
            key,
            &Statement {
                event_id: &event_id,
                authority,
                scope,
                logical_key,
                text: &text,
            },
            changes,
        )
    };
    let (path, body) = match what {
        "says" => {
            let said = stated(&keys.prober, "a-reader", scope, json!({"parents": [guess]}));
            ("/facts", approved(&keys.prober, &said))
        }
        "asks" => (
            "/questions",
            json!({"question_id": format!("question_hidden_{}", guessed % 3),
                   "authority_scope": HIDDEN, "question": format!("Is it so that {text}?")}),
        ),
        "raises" => {
            let id = format!("unknown_question_hidden_{}", guessed % 3);
            ("/unknowns", unknown(&keys.prober, &event_id, &id, &text))
        }
        "pushes" => {
            let changes = json!({"disposition": "never_true", "parents": [guess, "evt_colour"]});
            let push = stated(&keys.product, "product-lead", READABLE, changes);
            ("/facts", push)
        }
        _ => {
            let changes = json!({"supersedes": [guess], "parents": ["evt_name"]});
            let ruling = stated(&keys.product, "product-lead", READABLE, changes);
            ("/facts", ruling)
        }
    };
    (
        format!("step {n}: {what} {path}"),
        company.ask(token, "POST", path, &[], Some(body)),
    )
}

/// How the Company's steward ends the hidden scope's authority, if at all. It
/// is public, so it happens in every copy.
enum Ended {
    KeyRevoked,
    OwnerDropped,
    KeyMoved,
}

fn end(company: &Company, keys: &Keys, how: &Ended) {
    let product = ("product-lead", READABLE, &keys.product);
    match how {
        Ended::KeyRevoked => {
            company
                .db
                .register_token("steward", "issuer", &["admin:issue"], &[], "steward")
                .unwrap();
            let revocation = json!({"schema": crate::model::REVOCATION_SCHEMA,
                                    "revoked_key": keys.naming.public().to_hex(),
                                    "effective_at": NOW, "reason": "lost"});
            let revocation = keys.root.sign_document("revocation", &revocation).unwrap();
            company.expect(
                201,
                "steward",
                "POST",
                "/revocations",
                &[],
                Some(revocation),
            );
        }
        Ended::OwnerDropped => company.register(keys, "2000", &[product]),
        Ended::KeyMoved => company.register(
            keys,
            "2000",
            &[product, ("naming-lead", "company:other", &keys.naming)],
        ),
    }
}

/// `seen` without log positions. Company writes the cursor into a revocation it
/// derives from the registry, so the digest of one moves with it; the document
/// itself is read, and compared, at `/revocations`.
fn anywhere_in_the_log(seen: &[(String, Value)]) -> Vec<(String, Value)> {
    let mut seen = without(seen, position);
    for (_, answer) in &mut seen {
        for event in answer["body"]["events"]
            .as_array_mut()
            .into_iter()
            .flatten()
        {
            if event["kind"] == "revocation" {
                event["event_id"].take();
                event["payload_digest"].take();
            }
        }
    }
    seen
}

/// Noninterference, over random histories. Three copies of a Company live
/// through the same public history. In one the hidden scope fills with random
/// records about an idea, in one with as many about a lease, and in one it
/// stays empty. The reader looks at everything after every step, and no answer
/// may tell the copies apart.
fn no_history_tells(seeds: std::ops::Range<u64>, token: &str, unregistered: bool) {
    let mut taken: BTreeSet<&str> = BTreeSet::new();
    for seed in seeds {
        let keys = Keys::new();
        let mut live = |topic: Option<&str>| {
            let mut company = Company::new(&keys);
            company.issue("reads-registered", &[]);
            company.state.config.read_volume_per_hour = i64::MAX / 4;
            company.state.config.read_bytes_per_hour = i64::MAX / 4;
            company.publish_common_knowledge(&keys);
            let mut open = Dice { seed, thrown: 0 };
            let mut hidden = Dice {
                seed: seed + 1_000_000,
                thrown: 0,
            };
            let mut earlier = Vec::new();
            let mut held = 0;
            let mut fill = |company: &Company, records: usize| {
                let Some(topic) = topic else { return };
                for _ in 0..records {
                    let (kind, took) = hide(company, &keys, &mut hidden, held, topic, &mut earlier);
                    held += 1;
                    if took {
                        taken.insert(kind);
                    }
                }
            };
            let ends = match open.throw(3) {
                0 => Ended::KeyRevoked,
                1 => Ended::OwnerDropped,
                _ => Ended::KeyMoved,
            };
            let ends_at = 1 + open.throw(4);
            let mut seen = Vec::new();
            let mut held_snapshot: Option<Value> = None;
            for step in 0..5 {
                if step == 0 || !unregistered {
                    fill(&company, if unregistered { 12 } else { 3 });
                }
                if step == 0 && unregistered {
                    // Nobody has registered the scope, though it holds records.
                    company
                        .db
                        .connection
                        .execute("DELETE FROM registry WHERE scope = ?1", [HIDDEN])
                        .unwrap();
                }
                if step == ends_at {
                    end(&company, &keys, &ends);
                }
                // A reader that offers the snapshot it holds is left with the
                // same content in every copy. Whether it is sent again follows
                // the shared cursor, which each fact in it carries.
                if let Some(held) = held_snapshot {
                    let digest = crate::json::get_str(&held, "content_digest").unwrap();
                    let query = [("nonce", "n"), ("known", digest)];
                    let answer =
                        company.expect(200, token, "GET", "/snapshot", &query, None)["body"].take();
                    let resent = answer["schema"] == "kinbase-snapshot/1";
                    seen.push((
                        format!("step {step}: GET /snapshot with the last digest"),
                        json!({"cursor_moved": resent, "content": if resent { answer } else { held }}),
                    ));
                }
                seen.push(act(&company, &keys, &mut open, step, token));
                seen.extend(reads(&company, token, &format!("step {step}")));
                for guess in 0..4 {
                    let text = format!("{IDEA}, version {guess}");
                    let id = crate::model::fact_id("company", HIDDEN, &text);
                    for path in [
                        format!("/facts/{id}"),
                        format!("/facts/{id}/versions"),
                        format!("/questions/question_hidden_{guess}"),
                    ] {
                        let answer = company.ask(token, "GET", &path, &[], None);
                        seen.push((format!("step {step}: GET {path}"), answer));
                    }
                }
                held_snapshot = Some(company.snapshot(token));
            }
            without(&seen, wall_clock)
        };
        let holding = live(Some(IDEA));
        let unrelated = live(Some("The office lease ends in June."));
        let empty = anywhere_in_the_log(&live(None));
        for (other, found) in [
            ("an unrelated one", differences(&holding, &unrelated)),
            ("none", differences(&anywhere_in_the_log(&holding), &empty)),
        ] {
            assert!(
                found.is_empty(),
                "seed {seed}: {} of {} answers tell a hidden idea from {other}:\n{}",
                found.len(),
                holding.len(),
                found[..found.len().min(5)].join("\n")
            );
        }
    }
    let every: BTreeSet<&str> = HIDDEN_KINDS.into_iter().collect();
    assert_eq!(taken, every, "some kinds of record were never taken");
}

#[test]
fn no_history_tells_a_reader_of_named_scopes() {
    no_history_tells(0..12, "facts-a", false);
}

/// How many facts a revoked key had signed, in scopes the reader cannot read
/// too, is the steward's to know.
#[test]
fn a_revocation_tells_only_the_steward_how_much_it_undoes() {
    let keys = Keys::new();
    let company = company_that_holds(&keys, Holds::TheIdea);
    end(&company, &keys, &Ended::KeyRevoked);
    let key = keys.naming.public().to_hex();
    let revocations = company.expect(200, "facts-a", "GET", "/revocations", &[], None);
    let revocations = revocations["body"]["revocations"].as_array().unwrap();
    assert_eq!(revocations.len(), 1, "{revocations:?}");
    assert_eq!(revocations[0]["revoked_key"], key);
    assert_eq!(revocations[0]["schema"], crate::model::REVOCATION_SCHEMA);
    let events = company.expect(200, "facts-a", "GET", "/events", &[], None);
    assert!(!events.to_string().contains("residual"), "{events}");
    let queue = company.expect(200, "steward", "GET", "/steward-queue", &[], None);
    let residuals = queue["body"]["residuals"].as_array().unwrap();
    assert_eq!(residuals.len(), 1, "{queue}");
    assert_eq!(residuals[0]["revoked_key"], key);
    assert!(residuals[0]["affected_fact_count"].as_u64().unwrap() > 0);
}

/// A token without a scope list reads every registered scope. Here the hidden
/// scope holds records and nobody has registered it.
#[test]
fn no_unregistered_history_tells_a_reader_of_every_registered_scope() {
    no_history_tells(100..112, "reads-registered", true);
}
