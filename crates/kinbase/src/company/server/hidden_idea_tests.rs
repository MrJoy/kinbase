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
        let entry = |authority: &str, scope: &str, key: &PrivateKey| {
            json!({"authority_id": authority, "scope": scope, "public_key": key.public().to_hex(),
                   "channel": format!("chat:{authority}"), "capabilities": ["answer"]})
        };
        let registry = keys
            .root
            .sign_document(
                "authority-registry-entry",
                &json!({
                    "schema": crate::model::REGISTRY_SCHEMA,
                    "authority_cursor": "1000",
                    "entries": [
                        entry("product-lead", READABLE, &keys.product),
                        entry("naming-lead", HIDDEN, &keys.naming),
                    ]
                }),
            )
            .unwrap();
        company.expect(
            201,
            "facts-a",
            "POST",
            "/authority-registry",
            &[],
            Some(registry),
        );
        company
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
            principal_key: token.to_owned(),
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
        let proposal = fact(
            &PrivateKey::generate(),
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
            Some(json!({"event": proposal, "approval_token": {"nonce": "hidden-proposal"}})),
        );
    }
}

/// Everything the reader can look at.
fn reads(company: &Company, round: &str) -> Vec<(String, Value)> {
    let hidden_id = crate::model::fact_id("company", HIDDEN, IDEA);
    let answered_id = crate::model::fact_id("company", HIDDEN, &format!("Yes. {IDEA}"));
    let mut looked = Vec::new();
    let mut look = |path: &str, query: &[(&str, &str)]| {
        looked.push((
            format!("{round}: GET {path} {query:?}"),
            company.ask("facts-a", "GET", path, query, None),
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
    let mut seen = reads(company, "before saying it");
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
        let submission = json!({"event": said, "approval_token": {"nonce": event_id}});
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
    seen.extend(reads(company, "after saying it"));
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
        Some(json!({"event": said, "approval_token": {"nonce": event_id}})),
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
