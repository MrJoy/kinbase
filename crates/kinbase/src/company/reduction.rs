//! The Company reduction and the log-derived rows built beside it.
//!
//! Shared by the request handlers and the view cache, so neither depends on
//! the other for how the Company log is reduced.
//!
//! Every reduction is one reader's: it is computed from the events whose
//! authority scope that reader may read, never from the whole log and then
//! filtered. Filtering afterwards leaves traces -- a demoted fact, a count, a
//! dangling parent -- that say a statement the reader may not see exists.

use super::db::CompanyDb;
use super::trust::TrustState;
use crate::error::ContractError;
use crate::model::FactEvent;
use crate::reducer::{AdmittedEvent, ReducerInput, Verification};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Reduce the Company event log into the current view of a reader of `readable`.
pub fn current_view(
    db: &CompanyDb,
    trust_state: &TrustState,
    readable: &BTreeSet<String>,
    as_of: &str,
) -> Result<crate::reducer::CurrentView, ContractError> {
    Ok(crate::reducer::reduce(&company_reducer_input(
        db,
        trust_state,
        readable,
        as_of,
    )?))
}

/// The reducer's input for one reader: the admitted fact events of the scopes
/// it may read with their recorded verification, lifecycle tombstones, unknowns
/// and the trust state. The view cache reads its validity window from these
/// events.
///
/// One thing crosses scopes: a withdrawal of a statement the reader can see
/// applies whatever scope it was issued under, because leaving the statement
/// standing would be wrong. Its reason stays in its own scope.
pub(crate) fn company_reducer_input(
    db: &CompanyDb,
    trust_state: &TrustState,
    readable: &BTreeSet<String>,
    as_of: &str,
) -> Result<ReducerInput, ContractError> {
    let mut admitted = Vec::new();
    let mut tombstones = Vec::new();
    let log = db.events_of_kind("fact-event")?;
    for (cursor, payload, verification) in &log {
        let Ok(event) = FactEvent::from_value(payload) else {
            continue;
        };
        let verification = match verification.as_str() {
            "verified" => Verification::Verified,
            "wrong-scope" => Verification::WrongScope,
            "revoked" => Verification::Revoked,
            "signature-invalid" => Verification::SignatureInvalid,
            _ => Verification::Unverified,
        };
        if let Some(action) = crate::model::action_of(&event) {
            if matches!(action, "misextraction" | "never_true" | "support_withdrawn") {
                let own_scope = readable.contains(&event.authority_scope);
                // Only a statement in this reader's reduction can be withdrawn
                // from it, each on the withdrawer's authority over that one.
                for target in lifecycle_targets(&log, trust_state, &event, action) {
                    if !target.readable_by(readable) || !target.named_by_event_id {
                        continue;
                    }
                    tombstones.push(crate::reducer::Tombstone {
                        kind: action.to_owned(),
                        target_event_id: target.event_id,
                        signer_authorized: verification == Verification::Verified
                            && target.authorized,
                        reason_code: withdrawal_reason(&event, own_scope),
                        tombstone_id: event.event_id.clone(),
                    });
                }
                continue;
            }
        }
        if !readable.contains(&event.authority_scope) {
            continue;
        }
        let signer = event.signer.clone();
        admitted.push(AdmittedEvent {
            event,
            verification,
            store_cursor: cursor.to_string(),
            origin_trust: None,
            reachable: None,
            source_identity: Some(signer),
            environment_registered: None,
        });
    }
    let mut unknowns = Vec::new();
    for (_, payload, _) in db.events_of_kind("unknown-event")? {
        if let Ok(unknown) = crate::model::UnknownEvent::from_value(&payload)
            && readable.contains(&unknown.authority_scope)
        {
            unknowns.push(unknown);
        }
    }
    let input = ReducerInput {
        store_kind: "company".to_owned(),
        events: admitted,
        unknowns,
        tombstones,
        revocations: trust_state.observed_revocations(),
        as_of: as_of.to_owned(),
        authority_cursor: trust_state.cursor.to_string(),
        revocation_fresh: true,
        fact_valid_until: None,
        certificate_valid: true,
        authority_owner_by_scope: trust_state.authority_owner_by_scope(),
        steward_authority_id: trust_state.steward_authority_id(),
    };
    Ok(input)
}

/// Why a statement was withdrawn, for a reader who may not read the scope the
/// withdrawal was issued under: who withdrew it, never what they said.
fn withdrawal_reason(event: &FactEvent, own_scope: bool) -> String {
    if own_scope {
        event.statement.clone()
    } else {
        format!("withdrawn by {}", event.authority_id)
    }
}

/// A statement a lifecycle action names, and whether the action's signer may
/// withdraw that statement.
///
/// The authority is decided here, against the whole log, for each target on its
/// own. A reader is then shown the targets it may read; which of the others the
/// signer could withdraw never changes what it is told about these.
pub(crate) struct LifecycleTarget {
    pub event_id: String,
    pub logical_key: String,
    pub authority_scope: String,
    pub authorized: bool,
    /// Named by its own event id, which is what withdraws it from a reduction,
    /// not only by the fact id it shares with others.
    pub named_by_event_id: bool,
}

impl LifecycleTarget {
    pub fn readable_by(&self, readable: &BTreeSet<String>) -> bool {
        readable.contains(&self.authority_scope)
    }
}

/// Resolve the events a lifecycle action names (parents and supersedes, by
/// event id or fact id) from the admitted fact-event log.
pub(crate) fn lifecycle_targets(
    log: &[(i64, Value, String)],
    trust_state: &TrustState,
    event: &FactEvent,
    action: &str,
) -> Vec<LifecycleTarget> {
    let named: BTreeSet<&str> = event
        .parents
        .iter()
        .chain(event.supersedes.iter())
        .map(String::as_str)
        .collect();
    if named.is_empty() {
        return Vec::new();
    }
    log.iter()
        .filter_map(|(_, payload, _)| {
            let field = |key| crate::json::get_str(payload, key).unwrap_or_default();
            let named_by_event_id = named.contains(field("event_id"));
            (named_by_event_id || named.contains(field("fact_id"))).then(|| LifecycleTarget {
                event_id: field("event_id").to_owned(),
                logical_key: field("logical_key").to_owned(),
                authority_scope: field("authority_scope").to_owned(),
                authorized: withdraws_anything(trust_state, event, action)
                    || trust_state
                        .entries_for_key(&event.signer)
                        .iter()
                        .any(|entry| {
                            crate::json::get_str(entry, "scope") == Some(field("authority_scope"))
                        }),
                named_by_event_id,
            })
        })
        .collect()
}

/// Whether the signer may issue a lifecycle action whatever it names.
/// `misextraction` is an approver-owned claim about bytes versus evidence, so
/// any verified signer may issue it; `never_true` and `support_withdrawn` are
/// semantic withdrawals reserved for the Company steward or the registered
/// owner of the withdrawn fact's exact scope.
pub(crate) fn withdraws_anything(
    trust_state: &TrustState,
    event: &FactEvent,
    action: &str,
) -> bool {
    action == "misextraction" || trust_state.is_steward(&event.signer)
}

/// What a reader of `readable` is told about a lifecycle action over `targets`:
/// one row for the statements it may read that the signer could withdraw, one
/// for those it could not. A reader of the action's own scope who may read none
/// of its targets is told of an action that found nothing, whether the targets
/// are hidden or were never made.
pub(crate) fn lifecycle_rows(
    base: &Value,
    event_logical_key: &Value,
    targets: &[LifecycleTarget],
    readable: &BTreeSet<String>,
    own_scope: bool,
    accepted_unresolved: bool,
) -> Vec<Value> {
    let row = |accepted: bool, shown: &[&LifecycleTarget]| {
        let mut row = base.clone();
        let first = shown.first();
        row["logical_key"] = first.map_or_else(
            || event_logical_key.clone(),
            |target| json!(target.logical_key),
        );
        row["target_event_ids"] = shown.iter().map(|target| json!(target.event_id)).collect();
        row["target_scope"] = json!(first.map(|target| &target.authority_scope));
        row["accepted"] = json!(accepted);
        row["refusal_code"] = json!((!accepted).then_some("AUTHORITY_WRONG_SCOPE"));
        row
    };
    let shown: Vec<&LifecycleTarget> = targets
        .iter()
        .filter(|target| target.readable_by(readable))
        .collect();
    if shown.is_empty() {
        return if own_scope {
            vec![row(accepted_unresolved, &[])]
        } else {
            Vec::new()
        };
    }
    [true, false]
        .into_iter()
        .filter_map(|authorized| {
            let some: Vec<&LifecycleTarget> = shown
                .iter()
                .copied()
                .filter(|target| target.authorized == authorized)
                .collect();
            (!some.is_empty()).then(|| row(authorized, &some))
        })
        .collect()
}

/// Lifecycle admissions a reader of `readable` can see: those issued under a
/// scope it reads, or withdrawing a statement it reads. Each one resolves its
/// targets against the whole log, so the view cache builds them once per change
/// of the log, not once per read.
pub(crate) fn lifecycle_event_rows(
    db: &CompanyDb,
    trust_state: &TrustState,
    readable: &BTreeSet<String>,
) -> Vec<Value> {
    let mut rows = Vec::new();
    let log = db.events_of_kind("fact-event").unwrap_or_default();
    for (cursor, payload, verification) in &log {
        let Ok(event) = FactEvent::from_value(payload) else {
            continue;
        };
        let Some(action) = crate::model::action_of(&event) else {
            continue;
        };
        if !matches!(action, "misextraction" | "never_true" | "support_withdrawn") {
            continue;
        }
        let own_scope = readable.contains(&event.authority_scope);
        let verified = verification == "verified";
        let mut targets = lifecycle_targets(&log, trust_state, &event, action);
        for target in &mut targets {
            target.authorized &= verified;
        }
        rows.extend(lifecycle_rows(
            &json!({
                "action": action,
                "event_id": event.event_id,
                "cursor": cursor.to_string(),
                "authority_id": event.authority_id,
                "authority_scope": own_scope.then(|| event.authority_scope.clone()),
                "asserted_at": event.asserted_at,
                "reason_code": withdrawal_reason(&event, own_scope)
            }),
            &json!(event.logical_key),
            &targets,
            readable,
            own_scope,
            verified && withdraws_anything(trust_state, &event, action),
        ));
    }
    rows
}
