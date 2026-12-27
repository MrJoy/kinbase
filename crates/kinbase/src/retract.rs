//! `kinbase retract`: withdraw what a source prompt became, in every store
//! this machine wrote it to.
//!
//! A prompt the host recorded is one Personal observation. Its sentences
//! became atoms, its atoms candidates, and each admitted candidate a signed
//! event in the store it was destined for: the Personal store, or a
//! repository's Codebase store under `.kin/events`. When the prompt was never
//! the person's (a task notification, a subagent's hand-back), all of that is
//! wrong, and nothing else removes it.
//!
//! A retraction selects observations (by the harness frame their text opens
//! with, by message id, or by session), then:
//!
//! - appends one record per observation to `retractions.jsonl`, the audit of
//!   what was removed and why;
//! - marks the Personal facts derived from its atoms `retracted` in Core;
//! - deletes its admitted events: the Personal store's, and in each
//!   repository named with `--repo`, the Codebase store's (under the
//!   repository's admission lock), refreshing that repository's index;
//! - removes its records from the Personal ledgers, the way a dream rewrites
//!   them, keeping each replaced ledger as a dated backup for a week.
//!
//! Without `--apply` it changes nothing and reports what it would do. The
//! Codebase deletions are working-tree changes the person commits.
//!
//! An event a published manifest lists is not deleted. The manifest is signed
//! and stays in `.kin/manifests`, and fsck compares every manifest there, so
//! the store would be INCOMPLETE against it for good. An apply that would
//! delete one is refused with `MANIFEST_HEAD_REGRESSION` before anything
//! changes, in any store; a dry run marks the repository `apply_refused` and
//! names the manifests under `manifests_listing_retracted_events`. Withdrawing
//! such a fact takes a signed supersession or rollback. Events admitted to a
//! Company store are not deleted; the plan lists them under
//! `company_events_not_deleted`.

use crate::error::ContractError;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::BufRead as _;
use std::path::{Path, PathBuf};

pub const RETRACTIONS: &str = "retractions.jsonl";

/// How much of an observation's text, rejoined from its atoms, the harness
/// check reads.
const OPENING_BYTES: usize = 4096;

/// What to retract. At least one selector is required.
#[derive(Debug, Default, Clone)]
pub struct Selection {
    /// Observations whose text opens with a harness frame.
    pub harness_turns: bool,
    /// Observations with these native (message) ids.
    pub messages: Vec<String>,
    /// Every observation of these sessions.
    pub sessions: Vec<String>,
}

impl Selection {
    fn is_empty(&self) -> bool {
        !self.harness_turns && self.messages.is_empty() && self.sessions.is_empty()
    }

    /// The selector that chose an observation, for its retraction record.
    /// `closing` is the prompt's last sentence, where a Factory message carries
    /// its marker, however far past the opening that is.
    fn chose(
        &self,
        message: &str,
        session: &str,
        opening: &str,
        closing: &str,
    ) -> Option<&'static str> {
        if self.messages.iter().any(|id| id == message) {
            Some("message")
        } else if self.sessions.iter().any(|id| id == session) {
            Some("session")
        } else if self.harness_turns
            && (crate::classify::is_harness_turn(opening)
                || crate::classify::is_factory_message(opening, closing))
        {
            Some("harness-turn")
        } else {
            None
        }
    }
}

/// One selected observation and everything derived from it.
#[derive(Debug, Default)]
struct Retracted {
    observation_id: String,
    message_id: String,
    session_id: String,
    selector: &'static str,
    atom_ids: Vec<String>,
    candidate_ids: BTreeSet<String>,
    /// Admitted event ids, by destination.
    events: BTreeMap<String, BTreeSet<String>>,
}

pub fn retract(
    selection: &Selection,
    reason: Option<&str>,
    repos: &[PathBuf],
    apply: bool,
    json: bool,
) -> Result<(), ContractError> {
    if selection.is_empty() {
        return Err(ContractError::refused(
            "CONFIG_INVARIANT",
            "retract needs a selector",
            "Pass --harness-turns, --message <id> or --session <id>.",
        ));
    }
    let cwd =
        std::env::current_dir().map_err(|error| ContractError::io("current directory", error))?;
    let root = crate::store::store_root(crate::StoreKind::Personal, &cwd);
    // The lease keeps a dream from rewriting the ledgers under the plan; a
    // dry run takes it too, so what it reports is what an apply would see.
    let Some(_lease) = crate::dream::try_lease(&root)? else {
        return Err(ContractError::refused(
            "CONFIG_INVARIANT",
            "a dream or another retraction is running in the Personal store",
            "Retry when it finishes.",
        ));
    };
    let (plan, kept) = plan(&root, selection)?;
    // A repository is cleaned of everything retracted so far, not only of
    // this run's selection: a clone or worktree visited after the first
    // retraction still holds events the ledgers no longer name.
    let mut recorded = recorded_events(&root)?;
    for ids in recorded.values_mut() {
        ids.retain(|id| !kept.contains(id));
    }
    // Publishing a manifest takes the same locks, so none can come to list an
    // event between this survey and the deletions below.
    let (codebases, locks) = survey_codebases(repos, &plan, &recorded)?;
    let mut result = summarize(&plan, repos);
    result["applied"] = json!(apply);
    if !apply {
        result["codebases"] = json!(
            codebases
                .iter()
                .map(|codebase| codebase.report(None))
                .collect::<Vec<_>>()
        );
    } else {
        refuse_listed(&codebases)?;
        result["status"] = json!("applied");
        let now = crate::time::now_rfc3339_millis();
        // The record goes first: a run that stops after it can be repeated,
        // since the ledgers it reads are pruned last.
        result["retractions_recorded"] = json!(record(&root, &plan, reason, &now)?);
        let mut reports = Vec::new();
        for codebase in &codebases {
            reports.push(codebase.report(Some(codebase.delete()?)));
        }
        result["codebases"] = json!(reports);
        // Admissions wait on these; the Personal side below can take a while.
        drop(locks);
        let fact_ids = plan
            .iter()
            .flat_map(|item| item.atom_ids.iter().map(|atom| format!("fact_{atom}")))
            .collect::<Vec<_>>();
        result["core_facts_retracted"] = if crate::private::PrivateStore::core_exists() {
            json!(crate::private::PrivateStore::open_core()?.retract_personal_facts(&fact_ids)?)
        } else {
            json!(0)
        };
        let personal_events = event_ids(&plan, |destination| destination == "personal");
        result["personal_events_deleted"] =
            json!(delete_events(&root, &personal_events, true, None)?.0);
        result["ledgers"] = prune(&root, &plan)?;
    }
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

/// Read the Personal ledgers once each and gather what the selection reaches.
/// What the selection reaches, and the events receipts outside it name: a
/// receipt that holds another candidate's event keeps that event standing.
fn plan(
    root: &Path,
    selection: &Selection,
) -> Result<(Vec<Retracted>, HashSet<String>), ContractError> {
    // observation id -> (message id, session id)
    let mut observations: HashMap<String, (String, String)> = HashMap::new();
    for_each_record(&root.join("observations.jsonl"), |record| {
        let (Some(observation), Some(message)) = (
            str_of(record, "observation_id"),
            str_of(record, "native_id"),
        ) else {
            return;
        };
        let session = str_of(record, "source_identity")
            .and_then(|identity| identity.strip_prefix("session:"))
            .unwrap_or_default();
        observations.insert(
            observation.to_owned(),
            (message.to_owned(), session.to_owned()),
        );
    })?;
    // observation id -> (opening text, last statement, atom ids), in ledger order. The
    // opening is the observation's first sentences, rejoined: enough to see a
    // frame, and to see past a reminder block to the words after it.
    let mut atoms: HashMap<String, (String, String, Vec<String>)> = HashMap::new();
    for_each_record(&root.join("atoms.jsonl"), |record| {
        let (Some(observation), Some(atom)) =
            (str_of(record, "observation_id"), str_of(record, "atom_id"))
        else {
            return;
        };
        let statement = str_of(record, "statement").unwrap_or_default();
        let (opening, closing, atom_ids) = atoms.entry(observation.to_owned()).or_default();
        if opening.len() < OPENING_BYTES {
            if !opening.is_empty() {
                opening.push('\n');
            }
            opening.push_str(statement);
        }
        closing.clear();
        closing.push_str(statement);
        atom_ids.push(atom.to_owned());
    })?;
    // Keyed by observation: two observations can share a (session, message)
    // pair, as ingest sources, which have no session, often do.
    let mut selected: BTreeMap<String, Retracted> = BTreeMap::new();
    for (observation, (message, session)) in &observations {
        let (opening, closing, atom_ids) = atoms
            .get(observation)
            .map(|(opening, closing, ids)| (opening.as_str(), closing.as_str(), ids.clone()))
            .unwrap_or_default();
        let Some(selector) = selection.chose(message, session, opening, closing) else {
            continue;
        };
        selected.insert(
            observation.clone(),
            Retracted {
                observation_id: observation.clone(),
                message_id: message.clone(),
                session_id: session.clone(),
                selector,
                atom_ids,
                ..Retracted::default()
            },
        );
    }
    // A candidate names its prompt by (session, message), not by observation;
    // the first selected observation of a pair carries it.
    let mut by_pair: HashMap<(String, String), String> = HashMap::new();
    for (observation, item) in &selected {
        by_pair
            .entry((item.session_id.clone(), item.message_id.clone()))
            .or_insert_with(|| observation.clone());
    }
    let mut by_candidate: HashMap<String, String> = HashMap::new();
    for_each_record(&root.join("candidates.jsonl"), |record| {
        let (Some(candidate), Some(session), Some(message)) = (
            str_of(record, "candidate_id"),
            str_of(record, "session_id"),
            str_of(record, "message_id"),
        ) else {
            return;
        };
        let pair = (session.to_owned(), message.to_owned());
        if let Some(observation) = by_pair.get(&pair)
            && let Some(item) = selected.get_mut(observation)
        {
            item.candidate_ids.insert(candidate.to_owned());
            by_candidate.insert(candidate.to_owned(), observation.clone());
        }
    })?;
    let mut kept: HashSet<String> = HashSet::new();
    for_each_record(&root.join("proposal-decisions.jsonl"), |record| {
        let (Some(destination), Some(event)) =
            (str_of(record, "destination"), str_of(record, "event_id"))
        else {
            return;
        };
        let Some(key) = str_of(record, "candidate_id").and_then(|id| by_candidate.get(id)) else {
            kept.insert(event.to_owned());
            return;
        };
        if let Some(item) = selected.get_mut(key) {
            item.events
                .entry(destination.to_owned())
                .or_default()
                .insert(event.to_owned());
        }
    })?;
    for item in selected.values_mut() {
        for events in item.events.values_mut() {
            events.retain(|event| !kept.contains(event));
        }
        item.events.retain(|_, events| !events.is_empty());
    }
    Ok((selected.into_values().collect(), kept))
}

fn summarize(plan: &[Retracted], repos: &[PathBuf]) -> Value {
    let mut selectors: BTreeMap<&str, usize> = BTreeMap::new();
    let mut destinations: BTreeMap<&str, usize> = BTreeMap::new();
    for item in plan {
        *selectors.entry(item.selector).or_default() += 1;
        for (destination, events) in &item.events {
            *destinations.entry(destination.as_str()).or_default() += events.len();
        }
    }
    let visited: BTreeSet<String> = repos
        .iter()
        .filter_map(|repo| crate::codebase::Repository::discover(repo).ok())
        .filter_map(|repository| repository.config.map(|config| config.repository_uuid_hint))
        .map(|uuid| format!("codebase:{uuid}"))
        .collect();
    // Events admitted to a Company store live in its remote; nothing here
    // deletes them.
    let company_events: BTreeMap<&str, usize> = destinations
        .iter()
        .filter(|(destination, _)| destination.starts_with("company:"))
        .map(|(destination, count)| (*destination, *count))
        .collect();
    let unvisited: Vec<&str> = destinations
        .keys()
        .copied()
        .filter(|destination| {
            destination.starts_with("codebase:") && !visited.contains(*destination)
        })
        .collect();
    json!({
        "status": "planned",
        "observation_count": plan.len(),
        "selectors": selectors,
        "atom_count": plan.iter().map(|item| item.atom_ids.len()).sum::<usize>(),
        "candidate_count": plan.iter().map(|item| item.candidate_ids.len()).sum::<usize>(),
        "admitted_events": destinations,
        // A Codebase store reached but not named with --repo keeps its events.
        "codebases_not_visited": unvisited,
        // Company events stay in the remote store; the Personal receipts that
        // name them are still pruned.
        "company_events_not_deleted": company_events,
    })
}

fn event_ids(plan: &[Retracted], destination: impl Fn(&str) -> bool) -> HashSet<String> {
    plan.iter()
        .flat_map(|item| item.events.iter())
        .filter(|(name, _)| destination(name))
        .flat_map(|(_, events)| events.iter().cloned())
        .collect()
}

/// Append one retraction record per observation not already retracted.
fn record(
    root: &Path,
    plan: &[Retracted],
    reason: Option<&str>,
    now: &str,
) -> Result<usize, ContractError> {
    let path = root.join(RETRACTIONS);
    let mut known = HashSet::new();
    for_each_record(&path, |record| {
        if let Some(id) = str_of(record, "retraction_id") {
            known.insert(id.to_owned());
        }
    })?;
    let mut recorded = 0;
    for item in plan {
        let retraction_id = format!(
            "retraction_{}",
            &crate::hash::sha256_text(&item.observation_id)[..40]
        );
        if known.contains(&retraction_id) {
            continue;
        }
        let events: BTreeMap<&str, &BTreeSet<String>> = item
            .events
            .iter()
            .map(|(destination, events)| (destination.as_str(), events))
            .collect();
        crate::store::append_jsonl(
            &path,
            &json!({
                "retraction_id": retraction_id,
                "observation_id": item.observation_id,
                "message_id": item.message_id,
                "session_id": item.session_id,
                "selector": item.selector,
                "reason": reason,
                "retracted_at": now,
                "atom_ids": item.atom_ids,
                "candidate_ids": item.candidate_ids,
                "events": events,
            }),
        )?;
        recorded += 1;
    }
    Ok(recorded)
}

/// The events earlier retractions recorded, by destination.
pub(crate) fn recorded_events(
    root: &Path,
) -> Result<HashMap<String, HashSet<String>>, ContractError> {
    let mut recorded: HashMap<String, HashSet<String>> = HashMap::new();
    for_each_record(&root.join(RETRACTIONS), |record| {
        let Some(events) = record.get("events").and_then(Value::as_object) else {
            return;
        };
        for (destination, ids) in events {
            let ids = ids
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str);
            recorded
                .entry(destination.clone())
                .or_default()
                .extend(ids.map(str::to_owned));
        }
    })?;
    Ok(recorded)
}

/// Find the events with these ids in a store's `events/` tree and, when
/// `delete`, remove them; returns how many were found.
///
/// `receipts` is a Codebase store's local receipts directory. A deleted
/// event's receipt (named by the event's digest) goes with it, so nothing
/// local still vouches for an event that is gone.
fn delete_events(
    store: &Path,
    ids: &HashSet<String>,
    delete: bool,
    receipts: Option<&Path>,
) -> Result<(usize, BTreeSet<String>), ContractError> {
    let mut digests = BTreeSet::new();
    if ids.is_empty() {
        return Ok((0, digests));
    }
    let mut deleted = 0;
    for path in event_files(&store.join("events"))? {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<Map<String, Value>>(&bytes) else {
            continue;
        };
        if str_of(&record, "event_id").is_some_and(|id| ids.contains(id)) {
            if let Ok(relative) = path.strip_prefix(store.join("events"))
                && let Some(digest) = crate::paths::digest_from_sharded(relative)
            {
                digests.insert(digest);
            }
            if !delete {
                deleted += 1;
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => deleted += 1,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(ContractError::io("delete retracted event", error)),
            }
            if let Some(receipts) = receipts
                && let Ok(relative) = path.strip_prefix(store.join("events"))
                && let Some(digest) = crate::paths::digest_from_sharded(relative)
            {
                match fs::remove_file(receipts.join(format!("{digest}.json"))) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(ContractError::io("delete event receipt", error)),
                }
            }
            if let Some(parent) = path.parent() {
                // Only an emptied shard directory goes.
                let _ = fs::remove_dir(parent);
                if let Some(grandparent) = parent.parent() {
                    let _ = fs::remove_dir(grandparent);
                }
            }
        }
    }
    Ok((deleted, digests))
}

/// Every regular file under `root`, which is sharded two levels deep.
pub(crate) fn event_files(root: &Path) -> Result<Vec<PathBuf>, ContractError> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(ContractError::io("read event store", error)),
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path());
            }
        }
    }
    files.sort();
    Ok(files)
}

/// One `--repo`, and what this run would delete from its Codebase store.
struct Codebase {
    repository: crate::codebase::Repository,
    /// `None` when the repository has no Codebase store.
    uuid: Option<String>,
    /// The events to delete, by id.
    ids: HashSet<String>,
    selected: usize,
    earlier: usize,
    present: usize,
    /// Published manifests that list one of them.
    listing: Vec<String>,
}

/// Find what each repository holds of the plan and of earlier retractions,
/// under its admission lock. The locks are returned held.
fn survey_codebases(
    repos: &[PathBuf],
    plan: &[Retracted],
    recorded: &HashMap<String, HashSet<String>>,
) -> Result<(Vec<Codebase>, Vec<crate::codebase::AdmissionLock>), ContractError> {
    let mut codebases = Vec::new();
    let mut locks = Vec::new();
    let mut locked = HashSet::new();
    for repo in repos {
        let repository = crate::codebase::Repository::discover(repo)?;
        let mut codebase = Codebase {
            uuid: repository
                .config
                .as_ref()
                .map(|config| config.repository_uuid_hint.clone()),
            repository,
            ids: HashSet::new(),
            selected: 0,
            earlier: 0,
            present: 0,
            listing: Vec::new(),
        };
        if let Some(uuid) = &codebase.uuid {
            // Linked worktrees share one lock; a second would wait on the first.
            if locked.insert((codebase.repository.common_dir.clone(), uuid.clone())) {
                locks.push(codebase.repository.admission_lock(uuid)?);
            }
            let destination = format!("codebase:{uuid}");
            codebase.ids = event_ids(plan, |name| name == destination);
            codebase.selected = codebase.ids.len();
            if let Some(earlier) = recorded.get(&destination) {
                codebase.earlier = earlier.len();
                codebase.ids.extend(earlier.iter().cloned());
            }
            let (present, digests) =
                delete_events(&codebase.repository.kin, &codebase.ids, false, None)?;
            codebase.present = present;
            codebase.listing = manifests_listing(&codebase.repository, &digests)?;
        }
        codebases.push(codebase);
    }
    Ok((codebases, locks))
}

/// Refuse an apply that would delete an event a published manifest lists.
/// A manifest is signed and permanent, so fsck would hold the store INCOMPLETE
/// against it from then on, and no later manifest could change that.
fn refuse_listed(codebases: &[Codebase]) -> Result<(), ContractError> {
    let listed: Vec<Value> = codebases
        .iter()
        .filter(|codebase| !codebase.listing.is_empty())
        .map(|codebase| json!({"repo": codebase.repository.root, "manifests": codebase.listing}))
        .collect();
    if listed.is_empty() {
        return Ok(());
    }
    Err(ContractError::refused(
        "MANIFEST_HEAD_REGRESSION",
        "a published manifest lists an event this retraction would delete; nothing was changed",
        "Withdraw those facts with a maintainer-signed supersession or rollback. To retract the rest, leave this repository out of --repo; its events stay.",
    )
    .with_detail(json!({"codebases": listed, "shared_work_performed": false})))
}

impl Codebase {
    /// Delete the events, returning how many went. The caller holds the lock.
    fn delete(&self) -> Result<usize, ContractError> {
        let Some(uuid) = &self.uuid else {
            return Ok(0);
        };
        let receipts = self.repository.local_dir().join("receipts").join(uuid);
        let (deleted, _) = delete_events(&self.repository.kin, &self.ids, true, Some(&receipts))?;
        if deleted > 0 {
            self.repository.update_index_cache()?;
        }
        Ok(deleted)
    }

    /// The report of a dry run, or of an apply that deleted `deleted` events.
    fn report(&self, deleted: Option<usize>) -> Value {
        let Some(uuid) = &self.uuid else {
            return json!({
                "repo": self.repository.root,
                "status": "not_initialized",
                "events_present": 0,
                "events_deleted": 0
            });
        };
        json!({
            "repo": self.repository.root,
            "destination": format!("codebase:{uuid}"),
            "status": if deleted.is_some() { "retracted" } else { "planned" },
            "events_selected": self.selected,
            "events_recorded_earlier": self.earlier,
            "events_present": self.present,
            "events_deleted": deleted.unwrap_or(0),
            "manifests_listing_retracted_events": self.listing,
            "apply_refused": !self.listing.is_empty()
        })
    }
}

/// The published manifests (paths relative to the repository) that list, or
/// can't be read to rule out that they list, any
/// of these event digests.
fn manifests_listing(
    repository: &crate::codebase::Repository,
    digests: &BTreeSet<String>,
) -> Result<Vec<String>, ContractError> {
    let mut listing = Vec::new();
    if digests.is_empty() {
        return Ok(listing);
    }
    for file in repository.stored_manifests()? {
        let document = crate::json::parse_strict_value(&file.bytes).ok();
        let lists = document
            .as_ref()
            .and_then(|document| crate::json::get_array(document, "event_digests"))
            .is_none_or(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|digest| digests.contains(digest))
            });
        if lists {
            listing.push(format!(".kin/manifests/{}", file.relative.display()));
        }
    }
    listing.sort();
    Ok(listing)
}

/// Remove the retracted records from the Personal ledgers.
fn prune(root: &Path, plan: &[Retracted]) -> Result<Value, ContractError> {
    let observations: HashSet<&str> = plan
        .iter()
        .map(|item| item.observation_id.as_str())
        .collect();
    let messages: HashSet<(&str, &str)> = plan
        .iter()
        .map(|item| (item.session_id.as_str(), item.message_id.as_str()))
        .collect();
    let candidates: HashSet<&str> = plan
        .iter()
        .flat_map(|item| item.candidate_ids.iter().map(String::as_str))
        .collect();
    let by_observation = |record: &Map<String, Value>| {
        str_of(record, "observation_id").is_some_and(|id| observations.contains(id))
    };
    let by_candidate = |record: &Map<String, Value>| {
        str_of(record, "candidate_id").is_some_and(|id| candidates.contains(id))
    };
    let by_message = |record: &Map<String, Value>| {
        matches!(
            (str_of(record, "session_id"), str_of(record, "event_id")),
            (Some(session), Some(event)) if messages.contains(&(session, event))
        )
    };
    let ledgers: [(&str, crate::dream::Removal<'_>); 6] = [
        ("observations.jsonl", &by_observation),
        ("session-events.jsonl", &by_message),
        ("atoms.jsonl", &by_observation),
        ("candidates.jsonl", &by_candidate),
        ("proposal-decisions.jsonl", &by_candidate),
        ("nonce-reservations.jsonl", &by_candidate),
    ];
    let mut reports = Map::new();
    for (name, remove) in ledgers {
        let mut report = crate::dream::remove_records(&root.join(name), remove)?;
        report["ledger"] = json!(name);
        reports.insert(name.to_owned(), report);
    }
    Ok(Value::Object(reports))
}

fn str_of<'a>(record: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    record.get(key).and_then(Value::as_str)
}

/// Call `visit` with each readable record of a JSONL ledger; an absent
/// ledger has none.
pub(crate) fn for_each_record(
    path: &Path,
    mut visit: impl FnMut(&Map<String, Value>),
) -> Result<(), ContractError> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(ContractError::io("read ledger", error)),
    };
    let mut reader = std::io::BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(|error| ContractError::io("read ledger", error))?;
        if read == 0 {
            return Ok(());
        }
        if let Ok(record) = serde_json::from_slice::<Map<String, Value>>(&line) {
            visit(&record);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git_repo(uuid: &str) -> tempfile::TempDir {
        let temp = tempfile::tempdir().expect("tempdir");
        assert!(
            std::process::Command::new("git")
                .args(["init", "-q"])
                .current_dir(temp.path())
                .status()
                .expect("git")
                .success()
        );
        let kin = temp.path().join(".kin");
        fs::create_dir_all(&kin).expect("kin");
        fs::write(
            kin.join(crate::codebase::CONFIG_FILE),
            format!(
                "schema_version = \"kinbase-repo/1\"\nrepository_uuid_hint = \"{uuid}\"\nsafe_name = \"probe\"\ndomains = []\n"
            ),
        )
        .expect("config");
        temp
    }

    fn event(kin: &Path, shard: &str, event_id: &str) -> PathBuf {
        let path = kin
            .join("events")
            .join(shard)
            .join("ab")
            .join(format!("{event_id}.json"));
        fs::create_dir_all(path.parent().unwrap()).expect("shard");
        fs::write(&path, json!({"event_id": event_id}).to_string()).expect("event");
        path
    }

    #[test]
    fn only_the_retracted_events_of_this_repositorys_codebase_are_deleted() {
        let uuid = "01234567-89ab-cdef-0123-456789abcdef";
        let repo = git_repo(uuid);
        let kin = repo.path().join(".kin");
        let retracted = event(&kin, "aa", "event_retracted");
        let kept = event(&kin, "bb", "event_kept");
        let elsewhere = event(&kin, "cc", "event_other_store");
        let mut events = BTreeMap::new();
        events.insert(
            format!("codebase:{uuid}"),
            BTreeSet::from(["event_retracted".to_owned()]),
        );
        // The same id destined for another store is not this repository's.
        events.insert(
            "codebase:fedcba98-7654-3210-fedc-ba9876543210".to_owned(),
            BTreeSet::from(["event_other_store".to_owned()]),
        );
        let plan = vec![Retracted {
            observation_id: "obs_1".to_owned(),
            events,
            ..Retracted::default()
        }];
        let report = retract_codebase(repo.path(), &plan, &HashMap::new(), true).expect("retract");
        assert_eq!(report["events_deleted"], 1, "{report}");
        assert!(!retracted.exists());
        assert!(
            !retracted.parent().unwrap().exists(),
            "an emptied shard goes"
        );
        assert!(kept.exists());
        assert!(elsewhere.exists());
    }

    /// Store a published manifest and return its path in the repository.
    fn manifest(kin: &Path, fill: char, text: &str) -> String {
        let shard = kin.join("manifests").join("11").join("22");
        fs::create_dir_all(&shard).expect("manifests");
        let name = format!("{}.json", fill.to_string().repeat(60));
        fs::write(shard.join(&name), text).expect("manifest");
        format!(".kin/manifests/11/22/{name}")
    }

    /// Survey one repository and, with `apply`, delete, as `retract` does.
    fn retract_codebase(
        repo: &Path,
        plan: &[Retracted],
        recorded: &HashMap<String, HashSet<String>>,
        apply: bool,
    ) -> Result<Value, ContractError> {
        let (codebases, _locks) = survey_codebases(&[repo.to_path_buf()], plan, recorded)?;
        if !apply {
            return Ok(codebases[0].report(None));
        }
        refuse_listed(&codebases)?;
        Ok(codebases[0].report(Some(codebases[0].delete()?)))
    }

    #[test]
    fn an_event_a_manifest_lists_or_may_list_is_not_deleted() {
        let uuid = "01234567-89ab-cdef-0123-456789abcdef";
        let digest = format!("aa{}", "0".repeat(62));
        for text in [
            json!({"event_digests": [digest]}).to_string(),
            "{\"event_digests\": [".to_owned(),
        ] {
            let repo = git_repo(uuid);
            let kin = repo.path().join(".kin");
            let shard = kin.join("events").join("aa").join("00");
            fs::create_dir_all(&shard).expect("shard");
            let path = shard.join(format!("{}.json", "0".repeat(60)));
            fs::write(&path, json!({"event_id": "event_listed"}).to_string()).expect("event");
            let named = manifest(&kin, '3', &text);
            let plan = vec![Retracted {
                events: BTreeMap::from([(
                    format!("codebase:{uuid}"),
                    BTreeSet::from(["event_listed".to_owned()]),
                )]),
                ..Retracted::default()
            }];
            let planned =
                retract_codebase(repo.path(), &plan, &HashMap::new(), false).expect("plan");
            assert_eq!(planned["apply_refused"], true, "{planned}");
            assert_eq!(
                planned["manifests_listing_retracted_events"],
                json!([named])
            );
            let error = retract_codebase(repo.path(), &plan, &HashMap::new(), true)
                .expect_err("the apply is refused");
            assert_eq!(error.code, "MANIFEST_HEAD_REGRESSION");
            assert!(path.exists());
        }
    }

    #[test]
    fn linked_worktrees_of_one_repository_are_visited_in_one_run() {
        let uuid = "01234567-89ab-cdef-0123-456789abcdef";
        let repo = git_repo(uuid);
        let path = event(&repo.path().join(".kin"), "aa", "event_retracted");
        let plan = vec![Retracted {
            events: BTreeMap::from([(
                format!("codebase:{uuid}"),
                BTreeSet::from(["event_retracted".to_owned()]),
            )]),
            ..Retracted::default()
        }];
        // Both take one lock; a second acquisition would wait for the first.
        let repos = [repo.path().to_path_buf(), repo.path().to_path_buf()];
        let (codebases, locks) = survey_codebases(&repos, &plan, &HashMap::new()).expect("survey");
        assert_eq!((codebases.len(), locks.len()), (2, 1));
        assert_eq!(codebases[0].delete().expect("delete"), 1);
        assert_eq!(codebases[1].delete().expect("nothing left"), 0);
        assert!(!path.exists());
    }

    #[test]
    fn a_deleted_events_receipt_goes_with_it() {
        let uuid = "01234567-89ab-cdef-0123-456789abcdef";
        let repo = git_repo(uuid);
        let kin = repo.path().join(".kin");
        let digest = "ab".repeat(32);
        let path = kin
            .join("events")
            .join(&digest[0..2])
            .join(&digest[2..4])
            .join(format!("{}.json", &digest[4..]));
        fs::create_dir_all(path.parent().unwrap()).expect("shard");
        fs::write(&path, json!({"event_id": "event_signed"}).to_string()).expect("event");
        let receipts = kin.join("local").join("receipts").join(uuid);
        fs::create_dir_all(&receipts).expect("receipts");
        let receipt = receipts.join(format!("{digest}.json"));
        let other = receipts.join(format!("{}.json", "cd".repeat(32)));
        fs::write(&receipt, "{}").expect("receipt");
        fs::write(&other, "{}").expect("other receipt");
        // A published manifest that lists something else is no obstacle.
        manifest(
            &kin,
            '4',
            &json!({"event_digests": ["f".repeat(64)]}).to_string(),
        );
        let plan = vec![Retracted {
            events: BTreeMap::from([(
                format!("codebase:{uuid}"),
                BTreeSet::from(["event_signed".to_owned()]),
            )]),
            ..Retracted::default()
        }];
        let report = retract_codebase(repo.path(), &plan, &HashMap::new(), true).expect("retract");
        assert_eq!(report["events_deleted"], 1, "{report}");
        assert_eq!(report["manifests_listing_retracted_events"], json!([]));
        assert_eq!(report["apply_refused"], false);
        assert!(!path.exists());
        assert!(!receipt.exists());
        assert!(other.exists(), "another event's receipt stays");
    }

    #[test]
    fn two_observations_sharing_a_message_pair_are_both_selected() {
        let root = tempfile::tempdir().expect("personal");
        let text: String = [
            json!({"observation_id": "obs_1", "native_id": "m", "source_identity": "file:x"}),
            json!({"observation_id": "obs_2", "native_id": "m", "source_identity": "file:y"}),
        ]
        .iter()
        .map(|record| format!("{record}\n"))
        .collect();
        fs::write(root.path().join("observations.jsonl"), text).expect("observations");
        let selection = Selection {
            messages: vec!["m".to_owned()],
            ..Selection::default()
        };
        let (plan, _) = plan(root.path(), &selection).expect("plan");
        assert_eq!(plan.len(), 2);
    }

    #[test]
    fn a_clone_visited_later_is_cleaned_of_what_was_retracted_before() {
        let uuid = "01234567-89ab-cdef-0123-456789abcdef";
        let personal = tempfile::tempdir().expect("personal");
        fs::write(
            personal.path().join(RETRACTIONS),
            format!(
                "{}\n",
                json!({
                    "retraction_id": "retraction_1",
                    "events": {format!("codebase:{uuid}"): ["event_retracted"], "personal": ["event_personal"]}
                })
            ),
        )
        .expect("retractions");
        let recorded = recorded_events(personal.path()).expect("recorded");
        let clone = git_repo(uuid);
        let kin = clone.path().join(".kin");
        let retracted = event(&kin, "aa", "event_retracted");
        let kept = event(&kin, "bb", "event_kept");

        // Nothing is selected this time; a dry run counts and keeps.
        let planned = retract_codebase(clone.path(), &[], &recorded, false).expect("plan");
        assert_eq!(planned["events_recorded_earlier"], 1, "{planned}");
        assert_eq!(planned["events_present"], 1);
        assert_eq!(planned["events_deleted"], 0);
        assert!(retracted.exists());

        let applied = retract_codebase(clone.path(), &[], &recorded, true).expect("apply");
        assert_eq!(applied["events_deleted"], 1, "{applied}");
        assert!(!retracted.exists());
        assert!(kept.exists());
    }

    #[test]
    fn a_factory_message_longer_than_the_opening_is_selected_by_its_marker() {
        let root = tempfile::tempdir().expect("personal");
        let observation = |id: &str| json!({"observation_id": id, "native_id": id, "source_identity": "session:s"});
        let atom = |id: &str, n: usize, text: &str| json!({"observation_id": id, "atom_id": format!("{id}_{n}"), "statement": text});
        let write = |name: &str, records: &[Value]| {
            let text: String = records.iter().map(|record| format!("{record}\n")).collect();
            fs::write(root.path().join(name), text).expect(name);
        };
        let long = "The gate passed. ".repeat(OPENING_BYTES / 8);
        write(
            "observations.jsonl",
            &[
                observation("mail"),
                observation("typed"),
                observation("quoted"),
            ],
        );
        // The host closed the paste early, so the opening shows words after it
        // and only the marker, past the opening, tells who wrote them.
        let opening = format!(
            "<pasted_content id=\"1\">\nFACTORY_REVIEW verdict=REPAIR\nFix the r</pasted_content id=\"1\">etry. {long}"
        );
        write(
            "atoms.jsonl",
            &[
                atom("mail", 1, &opening),
                atom("mail", 2, "Then report. [factory-message:c8e9ec95cd4147bf]"),
                atom("typed", 1, &opening),
                atom("typed", 2, "Then report."),
                atom("quoted", 1, &long),
                atom("quoted", 2, "Why? [factory-message:c8e9ec95cd4147bf]"),
            ],
        );
        let selection = Selection {
            harness_turns: true,
            ..Selection::default()
        };
        let (plan, _) = plan(root.path(), &selection).expect("plan");
        let selected: Vec<&str> = plan
            .iter()
            .map(|item| item.observation_id.as_str())
            .collect();
        assert_eq!(selected, ["mail"]);
    }

    #[test]
    fn an_event_a_surviving_receipt_names_is_kept() {
        let root = tempfile::tempdir().expect("personal");
        let write = |name: &str, records: &[Value]| {
            let text: String = records.iter().map(|record| format!("{record}\n")).collect();
            fs::write(root.path().join(name), text).expect(name);
        };
        write(
            "observations.jsonl",
            &[
                json!({"observation_id": "obs_a", "native_id": "m_a", "source_identity": "session:s1"}),
                json!({"observation_id": "obs_b", "native_id": "m_b", "source_identity": "session:s2"}),
            ],
        );
        write(
            "atoms.jsonl",
            &[
                json!({"observation_id": "obs_a", "atom_id": "atom_a", "statement": "<task-notification> <task-id>a1</task-id> <status>completed</status>"}),
                json!({"observation_id": "obs_b", "atom_id": "atom_b", "statement": "The retry test then failed."}),
            ],
        );
        write(
            "candidates.jsonl",
            &[
                json!({"candidate_id": "cand_a", "session_id": "s1", "message_id": "m_a"}),
                json!({"candidate_id": "cand_b", "session_id": "s2", "message_id": "m_b"}),
            ],
        );
        // cand_b's receipt holds the event cand_a's admission signed.
        write(
            "proposal-decisions.jsonl",
            &[
                json!({"candidate_id": "cand_a", "destination": "personal", "event_id": "event_shared"}),
                json!({"candidate_id": "cand_a", "destination": "codebase:x", "event_id": "event_own"}),
                json!({"candidate_id": "cand_b", "destination": "personal", "event_id": "event_shared", "held": true}),
            ],
        );
        let selection = Selection {
            harness_turns: true,
            ..Selection::default()
        };
        let (plan, kept) = plan(root.path(), &selection).expect("plan");
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].observation_id, "obs_a");
        assert!(kept.contains("event_shared"));
        assert_eq!(
            plan[0].events,
            BTreeMap::from([(
                "codebase:x".to_owned(),
                BTreeSet::from(["event_own".to_owned()])
            )])
        );
    }

    #[test]
    fn a_turn_is_judged_by_its_opening_not_only_its_first_sentence() {
        let selection = Selection {
            harness_turns: true,
            ..Selection::default()
        };
        assert_eq!(
            selection.chose("m", "s", "<task-notification> <task-id>a1</task-id>", ""),
            Some("harness-turn")
        );
        assert_eq!(
            selection.chose(
                "m",
                "s",
                "<system-reminder> Today is Tuesday.\n</system-reminder> Keep the retries bounded.",
                ""
            ),
            None
        );
        assert_eq!(
            selection.chose("m", "s", "Keep the retries bounded.", ""),
            None
        );
    }
}
