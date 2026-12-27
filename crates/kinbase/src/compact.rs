//! `kinbase compact-facts`: collapse the events that repeat an assertion.
//!
//! Before an admission returned the event its destination already held, each
//! admission of a statement signed one more event for it, and a race between
//! the observe worker and a Stop signed some candidates twice. On one machine
//! the Personal store held 61,216 events for 19,260 facts and a repository's
//! tracked `.kin/events` 3,655 for 672; Core held 12,708 current Personal
//! facts for 4,130 statements.
//!
//! Compaction keeps, of each group of events that make the same assertion
//! (`session::held_assertion`: the same document but for when it was signed
//! and which candidate it came from), the earliest, and deletes the rest. A
//! group is left whole when its fact has an event of another disposition,
//! when another event names one of its events, or when an unfinished fan-out
//! has bound one's bytes. An event a published manifest lists is never
//! deleted, since fsck holds every published manifest to a subset of the
//! local events, and the earliest of those is kept when there is one. An
//! event an earlier retraction recorded is never the one kept, since
//! `retract --repo` deletes it from a clone it had not visited. The principal
//! receipts that named a deleted event
//! name the kept one instead, with `"reused": true`; every Personal receipt
//! gains the `event_digest` a later admission reads its held event back by.
//! Core marks a Personal fact whose statement another current fact states
//! `duplicate`, the earliest staying current.
//!
//! A dry run unless `--apply`. It holds the dream lease and the Personal
//! admission lock for the whole run, and each repository's admission lock
//! while it plans and deletes that repository's events.

use crate::error::ContractError;
use crate::model::FactEvent;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// The event a deleted one gives way to.
#[derive(Debug, Clone)]
struct Kept {
    event_id: String,
    digest: String,
    relative: String,
}

/// What compaction does to one store.
#[derive(Debug, Default)]
struct Collapse {
    /// Every event the store holds, by id: its digest and path.
    events: HashMap<String, Kept>,
    /// Each event to delete, by id, and the event it gives way to.
    replaced: HashMap<String, Kept>,
    /// The files to delete.
    paths: Vec<PathBuf>,
    /// Groups of more than one event that make one assertion.
    groups: usize,
    /// Of those, groups left whole, by why.
    left: BTreeMap<&'static str, usize>,
    /// Repeats kept because a published manifest lists them.
    kept_listed: usize,
}

impl Collapse {
    fn report(&self) -> Value {
        json!({
            "event_count": self.events.len(),
            "repeated_assertions": self.groups,
            "events_to_delete": self.replaced.len(),
            "left_whole": self.left,
            "repeats_kept_for_manifests": self.kept_listed,
        })
    }
}

pub fn compact_facts(repos: &[PathBuf], apply: bool, json: bool) -> Result<(), ContractError> {
    let cwd =
        std::env::current_dir().map_err(|error| ContractError::io("current directory", error))?;
    let root = crate::store::store_root(crate::StoreKind::Personal, &cwd);
    let Some(_lease) = crate::dream::try_lease(&root)? else {
        return Err(ContractError::refused(
            "CONFIG_INVARIANT",
            "a dream or a retraction is running in the Personal store",
            "Retry when it finishes.",
        ));
    };
    let _admitting =
        crate::paths::lock_file(&root.join(".admission.lock"), "personal admission lock")?;
    let recorded = crate::retract::recorded_events(&root)?;
    let none = HashSet::new();
    let personal = plan(
        &root.join("events"),
        &Protected {
            bound: &none,
            listed: Some(&none),
            recorded: recorded.get("personal").unwrap_or(&none),
        },
    )?;
    let mut result = json!({
        "status": if apply { "applied" } else { "planned" },
        "personal": personal.report(),
    });
    // Every repository's lock is held until its events are deleted, so no
    // admission holds an event this run deletes.
    let mut found = Vec::new();
    let mut named: HashMap<String, &PathBuf> = HashMap::new();
    for repo in repos {
        let repository = crate::codebase::Repository::discover(repo)?;
        let Some(uuid) = repository
            .config
            .as_ref()
            .map(|config| config.repository_uuid_hint.clone())
        else {
            return Err(ContractError::refused(
                "CONFIG_INVARIANT",
                format!("{} has no Codebase store", repo.display()),
                "Pass a repository `kinbase repo init` initialized.",
            ));
        };
        // A second path to one repository (a linked worktree, or the same
        // path twice) would wait on the lock the first already holds.
        if let Some(first) = named.insert(uuid.clone(), repo) {
            return Err(ContractError::refused(
                "CONFIG_INVARIANT",
                format!(
                    "{} and {} are one repository ({uuid})",
                    first.display(),
                    repo.display()
                ),
                "Pass each repository once.",
            ));
        }
        found.push((repository, uuid));
    }
    let mut repositories = Vec::new();
    for (repository, uuid) in found {
        let lock = repository.admission_lock(&uuid)?;
        let collapse = plan(
            &repository.kin.join("events"),
            &Protected {
                bound: &bound_digests(&repository),
                listed: published_digests(&repository)?.as_ref(),
                recorded: recorded.get(&format!("codebase:{uuid}")).unwrap_or(&none),
            },
        )?;
        repositories.push((repository, uuid, lock, collapse));
    }
    result["codebases"] = json!(
        repositories
            .iter()
            .map(|(repository, uuid, _, collapse)| {
                let mut report = collapse.report();
                report["repo"] = json!(repository.root);
                report["destination"] = json!(format!("codebase:{uuid}"));
                report
            })
            .collect::<Vec<_>>()
    );
    let mut stores: HashMap<String, &Collapse> = HashMap::new();
    stores.insert("personal".to_owned(), &personal);
    for (_, uuid, _, collapse) in &repositories {
        stores.insert(format!("codebase:{uuid}"), collapse);
    }
    let decisions = root.join("proposal-decisions.jsonl");
    let core = crate::private::PrivateStore::core_exists()
        .then(crate::private::PrivateStore::open_core)
        .transpose()?;
    if apply {
        // Receipts first: a run that stops before the deletions leaves every
        // receipt naming an event that is still there.
        result["receipts"] =
            crate::dream::amend_records(&decisions, &|record| amend(record, &stores))?;
        result["personal"]["events_deleted"] = json!(delete(&personal.paths)?);
        for (index, (repository, _, _, collapse)) in repositories.iter().enumerate() {
            let deleted = delete(&collapse.paths)?;
            if deleted > 0 {
                repository.update_index_cache()?;
            }
            result["codebases"][index]["events_deleted"] = json!(deleted);
        }
        result["core_duplicates"] = json!(match &core {
            Some(core) => core.mark_duplicate_personal_facts()?,
            None => 0,
        });
    } else {
        let mut amended = 0usize;
        crate::retract::for_each_record(&decisions, |record| {
            let mut record = record.clone();
            if amend(&mut record, &stores) {
                amended += 1;
            }
        })?;
        result["receipts_to_amend"] = json!(amended);
        result["core_duplicates"] = json!(match &core {
            Some(core) => core.duplicate_personal_fact_count()?,
            None => 0,
        });
    }
    drop(repositories);
    if json {
        println!("{}", crate::json::canonical_text(&result));
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&result).unwrap_or_default()
        );
    }
    Ok(())
}

/// What compaction must not delete, or must not keep, in one store.
struct Protected<'a> {
    /// Digests an unfinished fan-out has bound.
    bound: &'a HashSet<String>,
    /// Digests a published manifest lists; `None` when a manifest can't be
    /// read, so any event may be listed.
    listed: Option<&'a HashSet<String>>,
    /// Event ids an earlier retraction recorded.
    recorded: &'a HashSet<String>,
}

/// Group a store's events by what they assert and choose what to delete.
fn plan(events_root: &Path, protected: &Protected<'_>) -> Result<Collapse, ContractError> {
    struct Stored {
        path: PathBuf,
        kept: Kept,
        event: FactEvent,
    }
    let mut stored = Vec::new();
    // Every event id any event names, other than its own.
    let mut named: HashSet<String> = HashSet::new();
    // Facts with an event of another disposition.
    let mut unsettled: HashSet<String> = HashSet::new();
    let mut collapse = Collapse::default();
    for path in crate::retract::event_files(events_root)? {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let digest = crate::hash::sha256_bytes(&bytes);
        let Ok(relative) = path.strip_prefix(events_root) else {
            continue;
        };
        if crate::paths::digest_from_sharded(relative).as_deref() != Some(digest.as_str()) {
            continue;
        }
        let Ok(event) = FactEvent::parse(&bytes) else {
            continue;
        };
        if let Ok(document) = serde_json::from_slice::<Value>(&bytes) {
            collect_event_ids(&document, &event.event_id, &mut named);
        }
        if event.disposition != "current" {
            unsettled.insert(event.fact_id.clone());
        }
        let kept = Kept {
            event_id: event.event_id.clone(),
            digest,
            relative: relative.to_string_lossy().into_owned(),
        };
        collapse.events.insert(event.event_id.clone(), kept.clone());
        stored.push(Stored { path, kept, event });
    }
    let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, item) in stored.iter().enumerate() {
        if let Some(assertion) = crate::session::held_assertion(&item.event) {
            groups
                .entry(crate::json::canonical_text(&assertion))
                .or_default()
                .push(index);
        }
    }
    for members in groups.values_mut() {
        if members.len() < 2 {
            continue;
        }
        collapse.groups += 1;
        let why = if unsettled.contains(&stored[members[0]].event.fact_id) {
            Some("fact_not_current")
        } else if members
            .iter()
            .any(|&index| named.contains(&stored[index].event.event_id))
        {
            Some("named_by_another_event")
        } else if members
            .iter()
            .any(|&index| protected.bound.contains(&stored[index].kept.digest))
        {
            Some("bound_by_unfinished_fanout")
        } else if protected.listed.is_none() {
            Some("published_manifest_unreadable")
        } else {
            None
        };
        if let Some(why) = why {
            *collapse.left.entry(why).or_default() += 1;
            continue;
        }
        let key = |index: usize| {
            (
                stored[index].event.asserted_at.as_str(),
                stored[index].event.event_id.as_str(),
            )
        };
        let listed = |index: usize| {
            protected
                .listed
                .is_some_and(|digests| digests.contains(&stored[index].kept.digest))
        };
        let keepable = || {
            members
                .iter()
                .copied()
                .filter(|&index| !protected.recorded.contains(&stored[index].event.event_id))
        };
        let Some(keep) = keepable()
            .filter(|&index| listed(index))
            .min_by_key(|&index| key(index))
            .or_else(|| keepable().min_by_key(|&index| key(index)))
        else {
            *collapse.left.entry("recorded_for_retraction").or_default() += 1;
            continue;
        };
        let deleted: Vec<usize> = members
            .iter()
            .copied()
            .filter(|&index| index != keep && !listed(index))
            .collect();
        if deleted.is_empty() {
            *collapse
                .left
                .entry("listed_in_published_manifests")
                .or_default() += 1;
            continue;
        }
        collapse.kept_listed += members.len() - 1 - deleted.len();
        let kept = stored[keep].kept.clone();
        for index in deleted {
            collapse
                .replaced
                .insert(stored[index].event.event_id.clone(), kept.clone());
            collapse.paths.push(stored[index].path.clone());
        }
    }
    collapse.paths.sort();
    Ok(collapse)
}

/// Every string in `document` that names an event, other than `own`.
fn collect_event_ids(document: &Value, own: &str, named: &mut HashSet<String>) {
    match document {
        Value::String(text) if text.starts_with("event_") && text != own => {
            named.insert(text.clone());
        }
        Value::Array(values) => {
            for value in values {
                collect_event_ids(value, own, named);
            }
        }
        Value::Object(map) => {
            for value in map.values() {
                collect_event_ids(value, own, named);
            }
        }
        _ => {}
    }
}

/// The event digests an unfinished fan-out of this repository has bound.
fn bound_digests(repository: &crate::codebase::Repository) -> HashSet<String> {
    let root = repository.local_dir().join("journal").join("fanout");
    let mut bound = HashSet::new();
    let Ok(entries) = fs::read_dir(&root) else {
        return bound;
    };
    for entry in entries.flatten() {
        let saga = entry.path();
        if saga.join("done.json").exists() {
            continue;
        }
        for marker in ["nonce_reservation.json", "event_append_rename.json"] {
            if let Ok(bytes) = fs::read(saga.join(marker))
                && let Ok(value) = serde_json::from_slice::<Value>(&bytes)
                && let Some(digest) = crate::json::get_str(&value, "event_digest")
            {
                bound.insert(digest.to_owned());
            }
        }
    }
    bound
}

/// The event digests this repository's published manifests list, or `None`
/// when one of them can't be read: it may list any event, and deleting one it
/// lists would leave fsck reporting the store incomplete for good.
fn published_digests(
    repository: &crate::codebase::Repository,
) -> Result<Option<HashSet<String>>, ContractError> {
    let mut listed = HashSet::new();
    for file in repository.stored_manifests()? {
        let document = crate::json::parse_strict_value(&file.bytes).ok();
        let Some(digests) = document
            .as_ref()
            .and_then(|document| crate::json::get_array(document, "event_digests"))
        else {
            return Ok(None);
        };
        listed.extend(digests.iter().filter_map(Value::as_str).map(str::to_owned));
    }
    Ok(Some(listed))
}

/// Point a principal receipt at the event that stands for the one it named,
/// and give a Personal receipt the digest of the event it names.
fn amend(record: &mut Map<String, Value>, stores: &HashMap<String, &Collapse>) -> bool {
    let (Some(destination), Some(event_id)) = (
        record.get("destination").and_then(Value::as_str),
        record.get("event_id").and_then(Value::as_str),
    ) else {
        return false;
    };
    let Some(collapse) = stores.get(destination) else {
        return false;
    };
    let codebase = destination.starts_with("codebase:");
    if let Some(kept) = collapse.replaced.get(event_id) {
        let kept = kept.clone();
        record.insert("event_id".to_owned(), json!(kept.event_id));
        record.insert("event_digest".to_owned(), json!(kept.digest));
        if codebase {
            record.insert(
                "event_path".to_owned(),
                json!(format!(".kin/events/{}", kept.relative)),
            );
        }
        record.insert("reused".to_owned(), json!(true));
        return true;
    }
    if !codebase
        && record.get("event_digest").is_none()
        && let Some(kept) = collapse.events.get(event_id)
    {
        record.insert("event_digest".to_owned(), json!(kept.digest));
        return true;
    }
    false
}

fn delete(paths: &[PathBuf]) -> Result<usize, ContractError> {
    let mut deleted = 0;
    for path in paths {
        match fs::remove_file(path) {
            Ok(()) => deleted += 1,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(ContractError::io("delete repeated event", error)),
        }
        if let Some(parent) = path.parent() {
            // Only an emptied shard directory goes.
            let _ = fs::remove_dir(parent);
            if let Some(grandparent) = parent.parent() {
                let _ = fs::remove_dir(grandparent);
            }
        }
    }
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing bound, listed or recorded.
    fn nothing() -> Protected<'static> {
        static NONE: std::sync::LazyLock<HashSet<String>> = std::sync::LazyLock::new(HashSet::new);
        Protected {
            bound: &NONE,
            listed: Some(&NONE),
            recorded: &NONE,
        }
    }

    const UUID: &str = "01234567-89ab-cdef-0123-456789abcdef";
    const STATEMENT: &str = "The retry scheduler caps backoff at 30 seconds.";

    fn event(key: &crate::crypto::PrivateKey, statement: &str, at: &str) -> Value {
        let record = json!({
            "candidate_id": format!("cand_{at}"),
            "canonical": crate::json::record_text(&json!({
                "atom_kind": "claim",
                "destination": format!("codebase:{UUID}"),
                "scope": "host-session",
                "statement": statement
            }))
            .expect("canonical"),
            "confidence": 8000
        });
        crate::session::signed_destination_event(
            crate::StoreKind::Codebase,
            UUID,
            &record,
            key,
            None,
            at,
        )
        .expect("event")
    }

    /// `event`, changed by `change` and signed again.
    fn resigned(
        key: &crate::crypto::PrivateKey,
        event: &Value,
        change: impl FnOnce(&mut Map<String, Value>),
    ) -> Value {
        let mut document = event.as_object().expect("object").clone();
        document.remove("signature");
        document.remove("signer");
        change(&mut document);
        key.sign_document("fact-event", &Value::Object(document))
            .expect("sign")
    }

    /// Store `event` under `root`; returns its digest.
    fn store(root: &Path, event: &Value) -> String {
        let parsed = FactEvent::from_value(event).expect("parse");
        crate::store::write_content_addressed_event(root, &parsed)
            .expect("write")
            .1
    }

    fn id(event: &Value) -> String {
        event["event_id"].as_str().expect("id").to_owned()
    }

    #[test]
    fn repeats_collapse_to_the_earliest() {
        let root = tempfile::tempdir().expect("store");
        let key = crate::crypto::PrivateKey::generate();
        let first = event(&key, STATEMENT, "2026-12-01T00:00:00.000Z");
        let second = event(&key, STATEMENT, "2026-12-02T00:00:00.000Z");
        let third = event(&key, STATEMENT, "2026-12-03T00:00:00.000Z");
        let other = event(
            &key,
            "The cache holds 64 entries.",
            "2026-12-02T00:00:00.000Z",
        );
        let kept = store(root.path(), &first);
        for event in [&third, &second, &other] {
            store(root.path(), event);
        }
        let collapse = plan(&root.path().join("events"), &nothing()).expect("plan");
        assert_eq!(collapse.groups, 1);
        assert_eq!(collapse.replaced.len(), 2);
        for removed in [&second, &third] {
            let standing = &collapse.replaced[&id(removed)];
            assert_eq!(standing.event_id, id(&first));
            assert_eq!(standing.digest, kept);
        }
        assert_eq!(collapse.paths.len(), 2);
    }

    #[test]
    fn another_signer_or_kind_is_another_assertion() {
        let root = tempfile::tempdir().expect("store");
        let key = crate::crypto::PrivateKey::generate();
        let other = crate::crypto::PrivateKey::generate();
        store(
            root.path(),
            &event(&key, STATEMENT, "2026-12-01T00:00:00.000Z"),
        );
        store(
            root.path(),
            &event(&other, STATEMENT, "2026-12-02T00:00:00.000Z"),
        );
        store(
            root.path(),
            &resigned(
                &key,
                &event(&key, STATEMENT, "2026-12-03T00:00:00.000Z"),
                |document| {
                    document.insert("atom_kind".to_owned(), json!("decision"));
                },
            ),
        );
        let collapse = plan(&root.path().join("events"), &nothing()).expect("plan");
        assert_eq!(collapse.groups, 0);
        assert!(collapse.replaced.is_empty());
    }

    #[test]
    fn a_group_is_left_whole_when_its_fact_is_settled_named_or_bound() {
        let key = crate::crypto::PrivateKey::generate();
        let first = event(&key, STATEMENT, "2026-12-01T00:00:00.000Z");
        let second = event(&key, STATEMENT, "2026-12-02T00:00:00.000Z");

        let withdrawn = tempfile::tempdir().expect("store");
        store(withdrawn.path(), &first);
        store(withdrawn.path(), &second);
        store(
            withdrawn.path(),
            &resigned(
                &key,
                &event(&key, STATEMENT, "2026-12-03T00:00:00.000Z"),
                |document| {
                    document.insert("disposition".to_owned(), json!("withdrawn"));
                },
            ),
        );
        let collapse = plan(&withdrawn.path().join("events"), &nothing()).expect("plan");
        assert!(collapse.replaced.is_empty());
        assert_eq!(collapse.left.get("fact_not_current"), Some(&1));

        let named = tempfile::tempdir().expect("store");
        store(named.path(), &first);
        store(named.path(), &second);
        store(
            named.path(),
            &resigned(
                &key,
                &event(
                    &key,
                    "The retry scheduler caps backoff at 60 seconds.",
                    "2026-12-03T00:00:00.000Z",
                ),
                |document| {
                    document.insert("supersedes".to_owned(), json!([id(&second)]));
                },
            ),
        );
        let collapse = plan(&named.path().join("events"), &nothing()).expect("plan");
        assert!(collapse.replaced.is_empty());
        assert_eq!(collapse.left.get("named_by_another_event"), Some(&1));

        let bound = tempfile::tempdir().expect("store");
        store(bound.path(), &first);
        let digest = store(bound.path(), &second);
        let digests = HashSet::from([digest]);
        let none = HashSet::new();
        let collapse = plan(
            &bound.path().join("events"),
            &Protected {
                bound: &digests,
                listed: Some(&none),
                recorded: &none,
            },
        )
        .expect("plan");
        assert!(collapse.replaced.is_empty());
        assert_eq!(collapse.left.get("bound_by_unfinished_fanout"), Some(&1));
    }

    #[test]
    fn nothing_goes_when_a_published_manifest_cannot_be_read() {
        let temp = tempfile::tempdir().expect("repository");
        assert!(
            std::process::Command::new("git")
                .args(["init", "-q"])
                .current_dir(temp.path())
                .status()
                .expect("git")
                .success()
        );
        let kin = temp.path().join(".kin");
        let shard = kin.join("manifests").join("11").join("22");
        fs::create_dir_all(&shard).expect("manifests");
        fs::write(
            kin.join(crate::codebase::CONFIG_FILE),
            format!(
                "schema_version = \"kinbase-repo/1\"\nrepository_uuid_hint = \"{UUID}\"\nsafe_name = \"probe\"\ndomains = []\n"
            ),
        )
        .expect("config");
        let key = crate::crypto::PrivateKey::generate();
        let first = store(&kin, &event(&key, STATEMENT, "2026-12-01T00:00:00.000Z"));
        store(&kin, &event(&key, STATEMENT, "2026-12-02T00:00:00.000Z"));
        let repository = crate::codebase::Repository::discover(temp.path()).expect("discover");
        let name = |fill: char| format!("{}.json", fill.to_string().repeat(60));
        let none = HashSet::new();
        let collapse = || {
            let listed = published_digests(&repository).expect("manifests");
            plan(
                &kin.join("events"),
                &Protected {
                    bound: &none,
                    listed: listed.as_ref(),
                    recorded: &none,
                },
            )
            .expect("plan")
        };

        // A readable manifest protects what it lists; the repeat still goes.
        fs::write(
            shard.join(name('3')),
            json!({"event_digests": [first]}).to_string(),
        )
        .expect("manifest");
        assert_eq!(collapse().replaced.len(), 1);

        // One that is torn, or has no list, could list either event.
        for text in ["{\"event_digests\": [", "{}"] {
            fs::write(shard.join(name('4')), text).expect("manifest");
            let collapse = collapse();
            assert!(collapse.replaced.is_empty(), "{text}");
            assert_eq!(collapse.left.get("published_manifest_unreadable"), Some(&1));
        }
    }

    #[test]
    fn a_listed_event_stays_and_a_recorded_one_is_not_kept() {
        let key = crate::crypto::PrivateKey::generate();
        let first = event(&key, STATEMENT, "2026-12-01T00:00:00.000Z");
        let second = event(&key, STATEMENT, "2026-12-02T00:00:00.000Z");
        let third = event(&key, STATEMENT, "2026-12-03T00:00:00.000Z");
        let none = HashSet::new();

        // A published manifest lists the second: it stays and is kept.
        let manifest = tempfile::tempdir().expect("store");
        store(manifest.path(), &first);
        let listed = HashSet::from([store(manifest.path(), &second)]);
        store(manifest.path(), &third);
        let collapse = plan(
            &manifest.path().join("events"),
            &Protected {
                bound: &none,
                listed: Some(&listed),
                recorded: &none,
            },
        )
        .expect("plan");
        assert_eq!(collapse.replaced.len(), 2);
        for removed in [&first, &third] {
            assert_eq!(collapse.replaced[&id(removed)].event_id, id(&second));
        }

        // Every event but one listed: those stay beside the kept one.
        let listed = HashSet::from([
            store(manifest.path(), &first),
            store(manifest.path(), &second),
        ]);
        let collapse = plan(
            &manifest.path().join("events"),
            &Protected {
                bound: &none,
                listed: Some(&listed),
                recorded: &none,
            },
        )
        .expect("plan");
        assert_eq!(collapse.replaced.len(), 1);
        assert_eq!(collapse.replaced[&id(&third)].event_id, id(&first));
        assert_eq!(collapse.kept_listed, 1);

        // Every event listed: nothing goes.
        let all = HashSet::from([
            store(manifest.path(), &first),
            store(manifest.path(), &second),
            store(manifest.path(), &third),
        ]);
        let collapse = plan(
            &manifest.path().join("events"),
            &Protected {
                bound: &none,
                listed: Some(&all),
                recorded: &none,
            },
        )
        .expect("plan");
        assert!(collapse.replaced.is_empty());
        assert_eq!(collapse.left.get("listed_in_published_manifests"), Some(&1));

        // An earlier retraction recorded the first: the second is kept.
        let retracted = tempfile::tempdir().expect("store");
        for event in [&first, &second, &third] {
            store(retracted.path(), event);
        }
        let recorded = HashSet::from([id(&first)]);
        let collapse = plan(
            &retracted.path().join("events"),
            &Protected {
                bound: &none,
                listed: Some(&none),
                recorded: &recorded,
            },
        )
        .expect("plan");
        assert_eq!(collapse.replaced.len(), 2);
        for removed in [&first, &third] {
            assert_eq!(collapse.replaced[&id(removed)].event_id, id(&second));
        }

        // All of them recorded: the group is left to the retraction.
        let recorded = HashSet::from([id(&first), id(&second), id(&third)]);
        let collapse = plan(
            &retracted.path().join("events"),
            &Protected {
                bound: &none,
                listed: Some(&none),
                recorded: &recorded,
            },
        )
        .expect("plan");
        assert!(collapse.replaced.is_empty());
        assert_eq!(collapse.left.get("recorded_for_retraction"), Some(&1));
    }

    #[test]
    fn a_receipt_follows_its_event_and_a_personal_receipt_learns_its_digest() {
        let kept = Kept {
            event_id: "event_kept".to_owned(),
            digest: "d".repeat(64),
            relative: "dd/dd/kept.json".to_owned(),
        };
        let mut personal = Collapse::default();
        personal
            .events
            .insert("event_kept".to_owned(), kept.clone());
        personal
            .replaced
            .insert("event_gone".to_owned(), kept.clone());
        let mut codebase = Collapse::default();
        codebase
            .replaced
            .insert("event_gone".to_owned(), kept.clone());
        let destination = format!("codebase:{UUID}");
        let stores = HashMap::from([
            ("personal".to_owned(), &personal),
            (destination.clone(), &codebase),
        ]);
        let record = |value: Value| value.as_object().expect("object").clone();

        let mut moved = record(
            json!({"destination": "personal", "event_id": "event_gone", "event_digest": "e".repeat(64)}),
        );
        assert!(amend(&mut moved, &stores));
        assert_eq!(moved["event_id"], "event_kept");
        assert_eq!(moved["event_digest"], kept.digest);
        assert_eq!(moved["reused"], true);

        let mut learned = record(json!({"destination": "personal", "event_id": "event_kept"}));
        assert!(amend(&mut learned, &stores));
        assert_eq!(learned["event_digest"], kept.digest);
        assert!(learned.get("reused").is_none());
        assert!(
            !amend(&mut learned, &stores),
            "a second pass changes nothing"
        );

        let mut shared = record(json!({"destination": destination, "event_id": "event_gone"}));
        assert!(amend(&mut shared, &stores));
        assert_eq!(shared["event_path"], ".kin/events/dd/dd/kept.json");

        let mut elsewhere =
            record(json!({"destination": "codebase:other", "event_id": "event_gone"}));
        assert!(!amend(&mut elsewhere, &stores));
    }
}
