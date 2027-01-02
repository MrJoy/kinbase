//! `kinbased`: the loopback Company service (architecture §6, §7, §2).
//! Every accepted connection receives exactly one bounded typed JSON
//! response, including auth failures, malformed bodies, oversized bodies,
//! wrong Host/Origin/content type, and internal errors.

use super::db::CompanyDb;
use super::reduction::{LifecycleTarget, lifecycle_rows, lifecycle_targets, withdraws_anything};
use super::trust::{self, TrustState};
use crate::config::ServiceConfig;
use crate::crypto::{PrivateKey, PublicKey};
use crate::error::ContractError;
use crate::http::{self, Request};
use crate::model::{CurrentFact, FactEvent};
use crate::reducer::Verification;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub const FACTS_TOKEN_SCOPES: [&str; 2] = ["facts:read", "questions:write"];
pub const DIRECTORY_TOKEN_SCOPES: [&str; 2] = ["directory:read", "admin:issue"];
pub const AUTHORITY_TOKEN_SCOPES: [&str; 2] = ["answers:write", "questions:write"];
/// The failure-counter subject for a request presenting no known token.
const UNAUTHENTICATED_SUBJECT: &str = "unauthenticated";
pub const REQUEST_EXPIRY_MAX_SECONDS: i64 = 15 * 60;
pub const MAX_READ_ITEMS: usize = 500;
/// The ceiling on connections being served at once. Every accepted
/// connection costs a thread that waits out a five-second read timeout
/// before any credential is looked at, so on a routable bind a few thousand
/// silent sockets starve the real clients of threads. The ceiling keeps that
/// cost a property of the service rather than of the peer.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 64;

/// Connections being served right now. The process serves one listener, so
/// one counter is the whole population.
static LIVE_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

/// Holds one place under [`MAX_CONCURRENT_CONNECTIONS`] for as long as it
/// lives. Releasing on drop is what gives the place back when a handler
/// panics or returns early: a leaked place is capacity lost until restart.
struct ConnectionSlot;

impl ConnectionSlot {
    /// `None` when the ceiling is already taken. The count rises in one
    /// compare-and-set, so two accepts cannot both claim the last place.
    fn acquire() -> Option<Self> {
        LIVE_CONNECTIONS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |live| {
                (live < MAX_CONCURRENT_CONNECTIONS).then_some(live + 1)
            })
            .ok()
            .map(|_| ConnectionSlot)
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        LIVE_CONNECTIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Snapshots assembled at once. A warm snapshot still materializes the facts,
/// their JSON and a signed copy (a few hundred MiB at a large store), and the
/// connection ceiling alone let eight overlapping refreshes take one service to
/// 3 GiB. Beyond this a refresh is refused, not queued: it keeps its cached
/// snapshot and asks again rather than holding memory in line.
pub const MAX_CONCURRENT_SNAPSHOTS: usize = 2;

/// The refusal past [`MAX_CONCURRENT_SNAPSHOTS`]. `LIMIT_EXCEEDED` is ratified
/// as conditionally retryable (spec/cli.md error contract), and this ceiling
/// clears as soon as an assembly finishes, so it is marked retryable: the
/// client keeps its cached snapshot and asks again shortly.
fn snapshot_ceiling_refusal() -> ContractError {
    ContractError::new(
        "LIMIT_EXCEEDED",
        "the service is already assembling its ceiling of concurrent snapshots",
        "Retry shortly; the cached snapshot stays in use meanwhile and nothing was truncated silently.",
        true,
        crate::error::ExitCode::Refused,
    )
    .with_detail(json!({"refused_count": 1, "omitted_count": 1, "ceiling": MAX_CONCURRENT_SNAPSHOTS}))
}

/// The places under [`MAX_CONCURRENT_SNAPSHOTS`].
#[derive(Default)]
pub struct SnapshotSlots(AtomicUsize);

/// One place, given back on drop so an early return or panic cannot leak it.
pub struct SnapshotSlot<'a>(&'a AtomicUsize);

impl SnapshotSlots {
    /// `None` when every place is taken; the count rises in one
    /// compare-and-set, so two requests cannot both claim the last place.
    pub fn acquire(&self) -> Option<SnapshotSlot<'_>> {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |live| {
                (live < MAX_CONCURRENT_SNAPSHOTS).then_some(live + 1)
            })
            .ok()
            .map(|_| SnapshotSlot(&self.0))
    }
}

impl Drop for SnapshotSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct ServiceState {
    pub config: ServiceConfig,
    pub root: PrivateKey,
    pub started_at: String,
    /// The reduced Company view, shared across connections.
    pub views: super::view_cache::ViewCache,
    /// Snapshot assemblies in flight.
    pub snapshots: SnapshotSlots,
}

type Handled = Result<(u16, Value), (u16, ContractError)>;

fn refuse(status: u16, error: ContractError) -> (u16, ContractError) {
    (status, error)
}

/// Run a destination write as one immediate SQLite transaction. Every side
/// effect in `work` commits together or rolls back together.
fn with_immediate_transaction<T>(
    db: &CompanyDb,
    work: impl FnOnce() -> Result<T, (u16, ContractError)>,
) -> Result<T, (u16, ContractError)> {
    db.connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| {
            refuse(
                500,
                ContractError::internal(format!("begin transaction: {error}")),
            )
        })?;
    let result = work();
    match result {
        Ok(value) => db
            .connection
            .execute_batch("COMMIT")
            .map(|_| value)
            .map_err(|error| {
                let _ = db.connection.execute_batch("ROLLBACK");
                refuse(
                    500,
                    ContractError::internal(format!("commit transaction: {error}")),
                )
            }),
        Err(error) => {
            let _ = db.connection.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

/// The one indistinguishable auth refusal body (architecture §6).
fn auth_refusal() -> (u16, ContractError) {
    (
        401,
        ContractError::refused(
            "AUTHORITY_SCOPE_DENIED",
            "request not authorized",
            "Present a valid scoped bearer token, a client public key, a fresh nonce and expiry, and a valid request signature.",
        ),
    )
}

pub struct AuthContext {
    pub token: super::db::TokenRow,
    pub client_key: String,
}

fn now_minute() -> i64 {
    crate::time::now_utc().timestamp() / 60
}

fn now_hour() -> i64 {
    crate::time::now_utc().timestamp() / 3600
}

/// Register/refresh the token records from the token files (idempotent at
/// startup) and validate `facts_token_scopes`.
pub fn register_tokens(db: &CompanyDb, config: &ServiceConfig) -> Result<Value, ContractError> {
    // A role's file holds its one current token. Registering it retires
    // every other token of that role, and a role whose file is no longer
    // configured keeps none: rotating a file used to leave the previous
    // bearer token valid forever.
    // Every file is read before anything changes, and the registrations and
    // retirements commit together: a later unreadable file used to abort
    // startup after earlier roles had already lost their tokens.
    let mut loaded = Vec::new();
    for (path, label, role, scopes, authority_scopes, principal) in [
        (
            Some(&config.facts_token_file),
            "facts token",
            "facts",
            &FACTS_TOKEN_SCOPES[..],
            &config.facts_token_scopes[..],
            "facts-principal",
        ),
        (
            config.directory_token_file.as_ref(),
            "directory token",
            "directory",
            &DIRECTORY_TOKEN_SCOPES[..],
            &[][..],
            "directory-principal",
        ),
        (
            config.admin_token_file.as_ref(),
            "administrative token",
            "admin",
            &["admin:issue"][..],
            &[][..],
            "admin-principal",
        ),
        (
            config.authority_token_file.as_ref(),
            "authority token",
            "authority",
            &AUTHORITY_TOKEN_SCOPES[..],
            &[][..],
            "authority-principal",
        ),
    ] {
        let record = path
            .map(|path| crate::config::TokenRecord::load(path, label))
            .transpose()?;
        loaded.push((record, role, scopes, authority_scopes, principal));
    }
    let (roles, retired) = with_immediate_transaction(db, || {
        let mut roles = Vec::new();
        let mut retired = 0usize;
        for (record, role, scopes, authority_scopes, principal) in &loaded {
            let Some(record) = record else {
                retired += db
                    .retire_tokens_with_role(role)
                    .map_err(|error| refuse(500, error))?;
                continue;
            };
            db.register_token(&record.token, role, scopes, authority_scopes, principal)
                .map_err(|error| refuse(500, error))?;
            retired += db
                .retire_other_tokens(role, &record.token)
                .map_err(|error| refuse(500, error))?;
            roles.push(*role);
        }
        Ok((roles, retired))
    })
    .map_err(|(_, error)| error)?;
    Ok(json!({
        "roles": roles,
        "facts_token_scopes_configured": !config.facts_token_scopes.is_empty(),
        "retired_token_count": retired
    }))
}

pub fn serve(
    config: ServiceConfig,
    root: PrivateKey,
    json_output: bool,
) -> Result<(), ContractError> {
    let db = CompanyDb::open(&config.sqlite_path)?;
    db.set_meta("company_id", &config.company_id)?;
    db.set_meta("root_public_key", &root.public().to_hex())?;
    register_tokens(&db, &config)?;
    drop(db);
    let listener = TcpListener::bind(config.bind).map_err(|error| {
        ContractError::unreachable(format!(
            "cannot bind the declared loopback address ({})",
            error.kind()
        ))
    })?;
    let state = Arc::new(ServiceState {
        config,
        root,
        started_at: crate::time::now_rfc3339_millis(),
        views: Default::default(),
        snapshots: Default::default(),
    });
    let banner = json!({
        "status": "company-serving",
        "bind": state.config.bind.to_string(),
        "company_id": state.config.company_id,
        "root_public_key": state.root.public().to_hex(),
        "started_at": state.started_at
    });
    if json_output {
        println!("{}", crate::json::canonical_text(&banner));
    } else {
        println!("status: company-serving");
        println!("bind: {}", state.config.bind);
    }
    // A service whose database has been deleted is serving nothing and should
    // say so by exiting. Without this a `serve` outlives its own state forever:
    // one acceptance run left 3,800 orphaned daemons holding ports and memory,
    // each one pointed at a temporary directory that no longer existed. The
    // check is cheap, it is the service's own liveness rather than a caller's,
    // and it never fires for a real deployment whose database stays put.
    let watched = state.config.sqlite_path.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(30));
            if !watched.exists() {
                eprintln!(
                    "company store {} no longer exists; exiting rather than serving a store that is gone",
                    watched.display()
                );
                std::process::exit(0);
            }
        }
    });
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        // The place is claimed on the accept thread, before the worker
        // exists. Claiming it inside the worker would hand every peer a
        // thread first and leave the ceiling decorative.
        let Some(slot) = ConnectionSlot::acquire() else {
            refuse_over_ceiling(stream);
            continue;
        };
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            let _slot = slot;
            handle_connection(stream, state)
        });
    }
    Ok(())
}

/// The typed refusal for a connection over the ceiling, written from the
/// accept thread. The socket goes non-blocking first: a peer advertising no
/// receive window would otherwise hold the accept loop for a whole write
/// timeout per connection, which is the starvation the ceiling exists to
/// stop. A refusal that does not fit the send buffer goes with the socket.
fn refuse_over_ceiling(mut stream: TcpStream) {
    let error = ContractError::limit(
        "the service is already serving its ceiling of concurrent connections",
        json!({"refused_count": 1, "omitted_count": 1, "ceiling": MAX_CONCURRENT_CONNECTIONS}),
    );
    let _ = stream.set_nonblocking(true);
    let _ = http::respond(&mut stream, 503, &http::error_body(&error));
}

fn handle_connection(mut stream: TcpStream, state: Arc<ServiceState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let request = match http::read_request(&stream, crate::model::MAX_EVENT_BYTES * 4) {
        Ok(request) => request,
        Err(http::ReadError::Empty) => return,
        Err(http::ReadError::Bad(status, error)) => {
            let _ = http::respond(&mut stream, status, &http::error_body(&error));
            return;
        }
    };
    // Rendering the refusal happens inside the guard as well: a panic there
    // closed the connection with no response at all, which the client
    // reports as an outage.
    let mut usage = None;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match handle(&state, &request, &mut usage) {
            Ok(answer) => answer,
            Err((status, error)) => (status, http::error_body(&error)),
        }
    }));
    // The fallback's message is constant ASCII, so rendering it cannot panic;
    // it keeps the whole typed envelope (remediation, retryable, evidence).
    let (status, body) = outcome.unwrap_or_else(|_| {
        (
            500,
            http::error_body(&ContractError::internal(
                "request handler failed; evidence preserved in the service audit",
            )),
        )
    });
    let _ = http::respond(&mut stream, status, &body);
    // The caller has its answer before the usage row is written. Written
    // first, a row queued behind another request's write lock held a
    // committed answer back, and a client that timed out and retried with a
    // fresh nonce had its fact admitted twice.
    drop(stream);
    if let Some(usage) = usage {
        usage.write();
    }
}

/// How long a usage row waits for the write lock before it is dropped.
const USAGE_LOCK_WAIT: Duration = Duration::from_millis(100);

/// A usage row held until the request's answer is on the wire, with the
/// connection that will write it.
struct PendingUsage {
    db: CompanyDb,
    event: crate::usage::UsageEvent,
}

impl PendingUsage {
    /// A busy store costs the row, reported by `usage::record`, rather than
    /// holding this worker and its connection slot for the ten seconds every
    /// other write waits.
    fn write(self) {
        let _ = self.db.connection.busy_timeout(USAGE_LOCK_WAIT);
        crate::usage::record(&self.db, &self.event);
    }
}

/// Answer one request. An authenticated request that got past the rate
/// ceiling leaves its usage row in `usage`, for the caller to write once the
/// answer has gone out.
fn handle(state: &ServiceState, request: &Request, usage: &mut Option<PendingUsage>) -> Handled {
    let started = std::time::Instant::now();
    let host = request.header("host").unwrap_or_default();
    // A Host that must be loopback is a DNS-rebinding guard for a service on the
    // operator's own machine. On a non-loopback bind the Host is the Service
    // name, so keeping the check there refuses every request; the two move together.
    if !host_is_loopback(host) && !state.config.allow_non_loopback {
        return Err(refuse(
            403,
            ContractError::refused(
                "CONFIG_INVARIANT",
                "Host header is not the loopback endpoint",
                "Address the service by its loopback bind address.",
            ),
        ));
    }
    if request.header("origin").is_some() {
        return Err(refuse(
            403,
            ContractError::refused(
                "CONFIG_INVARIANT",
                "Origin-bearing requests are refused",
                "Do not send an Origin header; browser contexts are not clients.",
            ),
        ));
    }
    if !request.body.is_empty() || request.method == "POST" {
        let content_type = request
            .header("content-type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !content_type.starts_with("application/json") {
            return Err(refuse(
                415,
                ContractError::refused(
                    "CONFIG_INVARIANT",
                    "bodies must be application/json",
                    "Send canonical JSON with Content-Type: application/json.",
                ),
            ));
        }
    }
    // The store opens before the credential is examined because
    // authentication reads it: the token record, the per-subject failure
    // counters and the request nonce all live here.
    let db = CompanyDb::connect(&state.config.sqlite_path).map_err(|error| refuse(500, error))?;
    let now = crate::time::now_rfc3339_millis();
    let route = normalize_route(&request.route);
    if route == "/status"
        && request.method == "GET"
        && request.header("authorization").is_none()
        && request.header("x-kinbase-token").is_none()
        && request.header("x-kinbase-signature").is_none()
    {
        // Unauthenticated status is refused like every other read.
        db.record_auth_failure(now_minute(), UNAUTHENTICATED_SUBJECT)
            .map_err(|error| refuse(500, error))?;
        return Err(auth_refusal());
    }
    let auth = authenticate(&db, state, request, &now)?;
    // Usage is recorded for authenticated requests under the rate ceiling
    // only. A refusal before authentication has no principal to attribute
    // it to and is already counted per subject by the auth-failure throttle;
    // writing a row for it would hand every peer that can reach the port one
    // SQLite write per connect. A request over the ceiling is likewise
    // counted by the rate table it was refused from, and a row for it let a
    // token holder past the limit grow the usage table until the disk filled.
    enforce_request_rate(&db, state, &auth)?;
    let mut action = crate::usage::classify(&request.method, &route, None);
    let answer = handle_authenticated(&db, state, request, &auth, &route, &now, &mut action);
    if state.config.record_usage {
        let (status, error_code) = match &answer {
            Ok((status, _)) => (*status, None),
            Err((status, error)) => (*status, Some(error.code.clone())),
        };
        let event = crate::usage::UsageEvent {
            recorded_at: now,
            principal_id: auth.token.principal_id.clone(),
            client: auth.client_key.chars().take(16).collect(),
            token_role: auth.token.role.clone(),
            action: action.name,
            target: action.target,
            status,
            error_code,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
        *usage = Some(PendingUsage { db, event });
    }
    answer
}

/// Everything an authenticated request does. `action` starts as the route's
/// classification and is refined once the body is parsed.
fn handle_authenticated(
    db: &CompanyDb,
    state: &ServiceState,
    request: &Request,
    auth: &AuthContext,
    route: &str,
    now: &str,
    action: &mut crate::usage::Action,
) -> Handled {
    let parsed_body = if request.body.is_empty() {
        Ok(None)
    } else {
        crate::json::parse_strict_value(&request.body).map(Some)
    };
    // Classified before maintenance can refuse: a supersession that met a
    // maintenance failure was otherwise recorded as a new fact.
    if let Ok(body) = &parsed_body {
        *action = crate::usage::classify(&request.method, route, body.as_ref());
    }
    // Periodic obligations run behind authentication, never in front of it.
    // They prune nonces, retire lapsed manifest observations and sign
    // fact-events with the Company root key; running them on arrival meant an
    // unauthenticated peer drove SQLite writes and root-key signatures by
    // connecting, which on a routable bind is anyone who can reach the port.
    maintenance(db, state, now).map_err(|error| refuse(500, error))?;
    let parsed_body: Option<Value> = parsed_body.map_err(|error| {
        refuse(
            400,
            ContractError::invariant(format!("body is not canonical strict JSON ({error})")),
        )
    })?;
    let trust_state = trust::load(db, &state.root.public()).map_err(|error| refuse(500, error))?;
    match (request.method.as_str(), route) {
        ("GET", "/status") => status(db, state, auth, &trust_state),
        ("GET", "/facts") => facts(db, state, auth, &trust_state, request, now),
        ("POST", "/facts") => admit_fact(db, state, auth, &trust_state, parsed_body, now),
        ("GET", "/snapshot") => snapshot(db, state, auth, &trust_state, request, now),
        ("GET", "/events") => events(db, state, auth, &trust_state, request),
        ("POST", "/authority-registry") => {
            publish_registry(db, auth, &trust_state, parsed_body, now)
        }
        ("GET", "/authority-registry") => authority_registry(db, auth),
        ("POST", "/directory") => directory_write(db, state, auth, &trust_state, parsed_body, now),
        ("POST", "/questions") => post_question(db, state, auth, &trust_state, parsed_body, now),
        ("GET", "/questions") => {
            require_scope(auth, "facts:read")?;
            let readable = readable_scopes(auth, &trust_state);
            let questions: Vec<Value> = db
                .questions(request.query.get("authority_id").map(String::as_str))
                .map_err(|error| refuse(500, error))?
                .into_iter()
                .filter(|(question, asked_by)| {
                    question_visible(&auth.client_key, &readable, question, asked_by)
                })
                .map(|(question, _)| question)
                .collect();
            Ok((
                200,
                json!({"questions": questions, "count": questions.len()}),
            ))
        }
        ("POST", "/answers") => post_answer(db, state, auth, &trust_state, parsed_body, now),
        ("GET", "/answers") => {
            require_scope(auth, "facts:read")?;
            let question_id = request
                .query
                .get("question_id")
                .cloned()
                .unwrap_or_default();
            let answers = match visible_question(db, auth, &trust_state, &question_id)? {
                Some((id, _)) => db
                    .answers_for_question(&id)
                    .map_err(|error| refuse(500, error))?,
                None => Vec::new(),
            };
            Ok((200, json!({"answers": answers})))
        }
        ("POST", "/unknowns") => post_unknown(db, auth, &trust_state, parsed_body, now),
        ("GET", "/unknowns") => {
            require_scope(auth, "facts:read")?;
            let readable = readable_scopes(auth, &trust_state);
            let status = request.query.get("status").map(String::as_str);
            let unknowns = visible_unknowns(db, auth, &readable, status)?;
            Ok((200, json!({"unknowns": unknowns})))
        }
        ("POST", "/certificates") => {
            issue_certificate(db, state, auth, &trust_state, parsed_body, now)
        }
        ("GET", "/certificates") => {
            require_scope(auth, "facts:read")?;
            let hint = request.query.get("hint").cloned().unwrap_or_default();
            let certificates = if hint.is_empty() {
                db.all_certificates().map_err(|error| refuse(500, error))?
            } else {
                db.certificates_for_hint(&hint)
                    .map_err(|error| refuse(500, error))?
            };
            Ok((200, json!({"certificates": certificates})))
        }
        ("POST", "/manifests") => post_manifest(db, auth, &trust_state, parsed_body, now),
        ("POST", "/revocations") => steward_event(
            db,
            auth,
            &trust_state,
            parsed_body,
            "revocation",
            "revocation",
            now,
        ),
        ("GET", "/revocations") => revocations(db, auth),
        ("POST", "/rotations") => steward_event(
            db,
            auth,
            &trust_state,
            parsed_body,
            "rotation",
            "rotation",
            now,
        ),
        ("POST", "/tokens") => issue_token(db, auth, parsed_body, now),
        ("GET", "/steward-queue") => {
            require_scope(auth, "admin:issue")?;
            // Whoever can have a scope registered is told which ones records
            // wait under, and not what the records say.
            let unregistered: Vec<Value> = db
                .unknowns(None)
                .map_err(|error| refuse(500, error))?
                .iter()
                .filter(|unknown| {
                    let scope = super::db::unknown_scope(unknown);
                    !trust_state
                        .registry
                        .iter()
                        .any(|entry| crate::json::get_str(entry, "scope") == Some(scope))
                })
                .map(|unknown| {
                    json!({
                        "unknown_id": unknown["unknown_id"],
                        "scope": super::db::unknown_scope(unknown),
                        "status": unknown["status"],
                        "kind": unknown["kind"]
                    })
                })
                .collect();
            let residuals: Vec<Value> = db
                .events_of_kind("unreachable_clone_residual")
                .map_err(|error| refuse(500, error))?
                .into_iter()
                .map(|(_, residual, _)| residual)
                .collect();
            Ok((
                200,
                json!({
                    "queue": db.steward_queue().map_err(|error| refuse(500, error))?,
                    "unregistered": unregistered,
                    "residuals": residuals,
                    // Service-wide counters move with every scope's activity,
                    // so no reader is given them.
                    "metrics": db.metrics().map_err(|error| refuse(500, error))?
                }),
            ))
        }
        ("GET", path) if path.starts_with("/questions/") => {
            require_scope(auth, "facts:read")?;
            let id = path.trim_start_matches("/questions/");
            match visible_question(db, auth, &trust_state, id)? {
                Some((id, mut question)) => {
                    question["answers"] = Value::Array(
                        db.answers_for_question(&id)
                            .map_err(|error| refuse(500, error))?,
                    );
                    Ok((200, question))
                }
                None => Err(refuse(
                    404,
                    ContractError::invariant("question not found")
                        .with_detail(json!({"talk_to": trust_state.talk_to("company:root")})),
                )),
            }
        }
        ("GET", path) if path.starts_with("/directory/") => {
            require_scope(auth, "directory:read")?;
            let id = path.trim_start_matches("/directory/");
            match db.directory(id, now).map_err(|error| refuse(500, error))? {
                Some(entry) => Ok((200, entry)),
                None => Err(refuse(
                    404,
                    ContractError::invariant("directory entry not found or past retention"),
                )),
            }
        }
        ("GET", path) if path.starts_with("/certificates/") => {
            require_scope(auth, "facts:read")?;
            let id = path.trim_start_matches("/certificates/");
            match db.certificate(id).map_err(|error| refuse(500, error))? {
                // Hand back exactly what was signed; the read-time annotations
                // would otherwise land in the caller's verification preimage.
                Some(certificate) => Ok((200, super::db::signed_certificate(&certificate))),
                None => Err(refuse(
                    404,
                    ContractError::invariant("certificate not found"),
                )),
            }
        }
        ("GET", path) if path.starts_with("/manifests/") => {
            require_scope(auth, "facts:read")?;
            let id = path.trim_start_matches("/manifests/");
            let branch = request
                .query
                .get("branch")
                .cloned()
                .unwrap_or_else(|| "main".to_owned());
            match db
                .latest_manifest_observation(id, &branch)
                .map_err(|error| refuse(500, error))?
            {
                Some(observation) => Ok((200, observation)),
                None => Err(refuse(
                    404,
                    ContractError::invariant(
                        "no manifest observation for that repository and branch",
                    ),
                )),
            }
        }
        ("GET", path) if path.starts_with("/facts/") => {
            fact_detail(db, state, auth, &trust_state, path, request, now)
        }
        _ => Err(refuse(404, ContractError::invariant("no such endpoint"))),
    }
}

fn normalize_route(route: &str) -> String {
    let mut route = route.to_owned();
    if let Some(rest) = route.strip_prefix("/v1") {
        route = rest.to_owned();
    }
    if let Some(rest) = route.strip_prefix("/company") {
        route = rest.to_owned();
    }
    if route.is_empty() {
        route = "/".to_owned();
    }
    route.trim_end_matches('/').to_owned().replace("//", "/")
}

fn host_is_loopback(host: &str) -> bool {
    let host = host.trim();
    let name = host.rsplit_once(':').map(|(name, _)| name).unwrap_or(host);
    let name = name.trim_start_matches('[').trim_end_matches(']');
    name == "localhost"
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn authenticate(
    db: &CompanyDb,
    state: &ServiceState,
    request: &Request,
    now: &str,
) -> Result<AuthContext, (u16, ContractError)> {
    let minute = now_minute();
    let bearer = request
        .header("x-kinbase-token")
        .or_else(|| {
            request.header("authorization").and_then(|value| {
                value
                    .strip_prefix("Bearer ")
                    .or_else(|| value.strip_prefix("bearer "))
            })
        })
        .map(str::trim)
        .filter(|token| !token.is_empty());
    let token = match bearer {
        Some(bearer) => db.token(bearer).map_err(|error| refuse(500, error))?,
        None => None,
    };
    // Failures are counted per subject: the presented token, or one bucket
    // for requests presenting none the service holds. A single global
    // counter checked before credentials let any local process lock every
    // client out for the rest of the minute.
    let subject = token
        .as_ref()
        .map(|token| token.digest.clone())
        .unwrap_or_else(|| UNAUTHENTICATED_SUBJECT.to_owned());
    let failures = db
        .auth_failures(minute, &subject)
        .map_err(|error| refuse(500, error))?;
    if failures >= state.config.auth_failures_per_minute {
        return Err(refuse(
            429,
            ContractError::limit(
                "authentication failure ceiling reached for this minute",
                json!({"refused_count": 1, "omitted_count": 1, "ceiling": state.config.auth_failures_per_minute}),
            ),
        ));
    }
    let fail = |db: &CompanyDb| -> (u16, ContractError) {
        let _ = db.record_auth_failure(minute, &subject);
        auth_refusal()
    };
    let Some(token) = token else {
        return Err(fail(db));
    };
    let nonce = request
        .header("x-kinbase-nonce")
        .unwrap_or_default()
        .to_owned();
    let expires_at = request
        .header("x-kinbase-expires-at")
        .unwrap_or_default()
        .to_owned();
    let client_key = request
        .header("x-kinbase-client-key")
        .unwrap_or_default()
        .to_owned();
    let signature = request
        .header("x-kinbase-signature")
        .unwrap_or_default()
        .to_owned();
    if nonce.is_empty()
        || expires_at.is_empty()
        || client_key.is_empty()
        || signature.is_empty()
        || nonce.len() > 128
    {
        return Err(fail(db));
    }
    let Ok(expires) = crate::time::parse_rfc3339_millis(&expires_at) else {
        return Err(fail(db));
    };
    let now_dt = crate::time::parse_rfc3339_millis(now).unwrap_or_else(|_| crate::time::now_utc());
    // R-14: the request expiry is a receipt-time claim. More than the
    // configured skew bound ahead of or behind the proof clock is quarantined
    // as CLOCK_SKEW; an expiry within the bound but already past is an
    // ordinary expired request.
    let skew_seconds = expires.signed_duration_since(now_dt).num_seconds();
    let skew_bound = state.config.clock_skew_seconds.max(0);
    if skew_seconds.abs() > skew_bound {
        let _ = db.record_auth_failure(minute, &subject);
        let direction = if skew_seconds > 0 { "ahead" } else { "behind" };
        let _ = db.audit(
            "request-clock-skew",
            &json!({"client_key": client_key, "direction": direction, "skew_seconds": skew_seconds, "bound_seconds": skew_bound, "expires_at": expires_at, "proof_clock": now}),
        );
        return Err((
            401,
            ContractError::refused(
                "AUTHORITY_SCOPE_DENIED",
                format!(
                    "request expiry claim is {} seconds {direction} of the proof clock; quarantined as CLOCK_SKEW until the owner supplies a corrected receipt time",
                    skew_seconds.abs()
                ),
                "Correct the client clock or the request expiry; receipt-time claims must lie within the five-minute skew bound.",
            )
            .with_detail(json!({
                "disposition": "CLOCK_SKEW",
                "direction": direction,
                "skew_seconds": skew_seconds,
                "bound_seconds": skew_bound,
                "field": "expires_at"
            })),
        ));
    }
    if expires <= now_dt || skew_seconds > REQUEST_EXPIRY_MAX_SECONDS {
        return Err(fail(db));
    }
    let Ok(key) = PublicKey::from_hex(&client_key) else {
        return Err(fail(db));
    };
    let signed = json!({
        "method": request.method,
        "path": request.path,
        "body_sha256": crate::hash::sha256_bytes(&request.body),
        "nonce": nonce,
        "expires_at": expires_at
    });
    let bytes = crate::json::canonical_bytes(&signed);
    if !key.verify("receipt", &bytes, &signature) {
        return Err(fail(db));
    }
    let client_hex = key.to_hex();
    if !db
        .consume_request_nonce(&client_hex, &nonce, &expires_at, now)
        .map_err(|error| refuse(500, error))?
    {
        return Err(fail(db));
    }
    db.record_token_client_pair(&token.digest, &client_hex, now)
        .map_err(|error| refuse(500, error))?;
    Ok(AuthContext {
        token,
        client_key: client_hex,
    })
}

/// The per-token request ceiling, checked once the credential is known
/// and before `handle` keeps a usage row: a refusal here writes none.
fn enforce_request_rate(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
) -> Result<(), (u16, ContractError)> {
    let rate = db
        .bump_request_rate(&auth.token.digest, now_minute())
        .map_err(|error| refuse(500, error))?;
    if rate > state.config.requests_per_minute {
        return Err(refuse(
            429,
            ContractError::limit(
                "request rate ceiling exceeded for this token",
                json!({"refused_count": 1, "omitted_count": 1, "ceiling": state.config.requests_per_minute}),
            ),
        ));
    }
    Ok(())
}

fn require_scope(auth: &AuthContext, scope: &str) -> Result<(), (u16, ContractError)> {
    if auth.token.has_scope(scope) {
        Ok(())
    } else {
        Err(auth_refusal_403())
    }
}

fn auth_refusal_403() -> (u16, ContractError) {
    let (_, error) = auth_refusal();
    (403, error)
}

/// Exact authority-scope membership: configured list, else (C6) exactly the
/// scopes present in the admitted registry.
fn readable_scopes(auth: &AuthContext, trust_state: &TrustState) -> BTreeSet<String> {
    if !auth.token.authority_scopes.is_empty() {
        return auth.token.authority_scopes.iter().cloned().collect();
    }
    if auth.token.role == "facts" {
        return trust_state
            .registry
            .iter()
            .filter_map(|entry| crate::json::get_str(entry, "scope").map(str::to_owned))
            .collect();
    }
    BTreeSet::new()
}

/// A question is visible to readers of its scope, and always to whoever asked
/// it: asking is theirs, and so is what they were told.
fn question_visible(
    client_key: &str,
    readable: &BTreeSet<String>,
    question: &Value,
    asked_by: &str,
) -> bool {
    asked_by == client_key
        || crate::json::get_str(question, "authority_scope")
            .is_some_and(|scope| readable.contains(scope))
}

/// The id a question is stored under: the client's own name for it, bound to
/// its client key. Two clients that choose one id ask two questions, so an id
/// already used in a scope the client cannot read answers like any other, and
/// neither the registry nor the token's scopes enter into it, so a retry names
/// the same question whatever has changed since.
fn stored_question_id(client_key: &str, posted: &str) -> String {
    format!(
        "question_{}",
        &crate::hash::sha256_text(&format!("{client_key}\0{posted}"))[..24]
    )
}

/// The question a client asked under the id it posted, with the id it is stored
/// under. Questions recorded before ids were bound keep the posted one.
fn own_question(
    db: &CompanyDb,
    client_key: &str,
    posted: &str,
) -> Result<Option<(String, Value)>, (u16, ContractError)> {
    for id in [stored_question_id(client_key, posted), posted.to_owned()] {
        let found = db.question(&id).map_err(|error| refuse(500, error))?;
        if let Some((question, asked_by)) = found
            && asked_by == client_key
        {
            return Ok(Some((id, question)));
        }
    }
    Ok(None)
}

/// The question a reader means by `id`, with the id it is stored under: its
/// own question if it asked one under that id, else one it may see.
fn visible_question(
    db: &CompanyDb,
    auth: &AuthContext,
    trust_state: &TrustState,
    id: &str,
) -> Result<Option<(String, Value)>, (u16, ContractError)> {
    if let Some(own) = own_question(db, &auth.client_key, id)? {
        return Ok(Some(own));
    }
    let readable = readable_scopes(auth, trust_state);
    Ok(db
        .question(id)
        .map_err(|error| refuse(500, error))?
        .filter(|(question, asked_by)| {
            question_visible(&auth.client_key, &readable, question, asked_by)
        })
        .map(|(question, _)| (id.to_owned(), question)))
}

/// The question an answer signed by `signer` is about, with the id it is stored
/// under. An answer may name the stored id, or the one its asker chose. Askers
/// choose alone, so the latter means the question so named that is the signer's
/// to answer; when several are, the signer is told which to choose from.
fn answered_question(
    db: &CompanyDb,
    trust_state: &TrustState,
    named: &str,
    signer: Option<&PublicKey>,
) -> Result<Option<(String, Value)>, (u16, ContractError)> {
    let signer = signer.map(PublicKey::to_hex);
    let theirs = |question: &Value| {
        let scope = crate::json::get_str(question, "authority_scope").unwrap_or_default();
        matches!(trust_state.authority_for_scope(scope), Ok(Some(authority))
            if signer.is_some()
                && crate::json::get_str(&authority, "public_key") == signer.as_deref())
    };
    let stored = db
        .question(named)
        .map_err(|error| refuse(500, error))?
        .map(|(question, _)| (named.to_owned(), question));
    if stored
        .as_ref()
        .is_some_and(|(_, question)| theirs(question))
    {
        return Ok(stored);
    }
    let mut asked = db
        .questions_asked_as(named)
        .map_err(|error| refuse(500, error))?;
    asked.retain(|(_, question)| theirs(question));
    match asked.as_slice() {
        [] => Ok(stored),
        [one] => Ok(Some(one.clone())),
        several => Err(refuse(
            409,
            ContractError::invariant(
                "several askers gave their question this id; answer each by the id it is stored under",
            )
            .with_detail(json!({
                "question_ids": several.iter().map(|(id, _)| id).collect::<Vec<_>>()
            })),
        )),
    }
}

/// The Unknowns a reader may see: those of scopes it reads, and those it
/// raised itself, which are read from what it posted.
fn visible_unknowns(
    db: &CompanyDb,
    auth: &AuthContext,
    readable: &BTreeSet<String>,
    status: Option<&str>,
) -> Result<Vec<Value>, (u16, ContractError)> {
    let hidden = |unknown: &Value| !readable.contains(super::db::unknown_scope(unknown));
    let mut unknowns = db.unknowns(status).map_err(|error| refuse(500, error))?;
    unknowns.retain(|unknown| !hidden(unknown));
    let raised = db
        .unknowns_raised_by(&auth.client_key)
        .map_err(|error| refuse(500, error))?;
    unknowns.extend(raised.into_iter().filter(|unknown| {
        hidden(unknown)
            && status.is_none_or(|wanted| crate::json::get_str(unknown, "status") == Some(wanted))
    }));
    Ok(unknowns)
}

/// Contributions one read returns at most, newest first; the rest are counted.
const MAX_CONTRIBUTIONS: usize = 200;

/// One page of what people have said that no authority has settled.
struct Contributions {
    rows: Vec<Value>,
    /// How many older ones this reader has yet to be shown.
    omitted: usize,
    /// Pass back as `?contributions_after=` for the next page; empty at the end.
    next_after: String,
}

/// What people have said that no authority has settled yet, for the readers of
/// the scope they said it under and, always, for whoever said it.
///
/// A statement is returned as said. Nothing about it depends on whether a
/// scope the reader cannot read settles the same thing: marking, delaying or
/// dropping it there would tell the reader that something does. Where this
/// reader's own view already settles the key, the ruling is named beside it,
/// and either way it names who can settle it. `only` narrows the answer to one
/// scope; empty means every scope. `after` is the event id of the last one the
/// reader was shown; empty means the newest.
fn contributions(
    db: &CompanyDb,
    auth: &AuthContext,
    trust_state: &TrustState,
    readable: &BTreeSet<String>,
    view: &crate::reducer::CurrentView,
    only: &str,
    after: &str,
) -> Result<Contributions, (u16, ContractError)> {
    let current: BTreeMap<&str, &CurrentFact> = view
        .facts
        .iter()
        .map(|fact| (fact.logical_key.as_str(), fact))
        .collect();
    let audience = super::db::ContributionAudience {
        client_key: &auth.client_key,
        readable,
        only,
        settled: view
            .facts
            .iter()
            .map(|fact| fact.fact_id.as_str())
            .collect(),
    };
    let before = if after.is_empty() {
        i64::MAX
    } else {
        // One the reader may not see is answered as one that was never said.
        db.contribution_position(&audience, after)
            .map_err(|error| refuse(500, error))?
            .ok_or_else(|| {
                refuse(
                    400,
                    ContractError::invariant(
                        "contributions_after names no contribution this reader was shown",
                    ),
                )
            })?
    };
    let (pending, omitted) = db
        .pending_contributions(&audience, before, MAX_CONTRIBUTIONS)
        .map_err(|error| refuse(500, error))?;
    let next_after = pending
        .last()
        .filter(|_| omitted > 0)
        .and_then(|last| crate::json::get_str(&last.document, "event_id"))
        .unwrap_or_default()
        .to_owned();
    let mut rows = Vec::new();
    for pending in &pending {
        let field = |key| crate::json::get_str(&pending.document, key).unwrap_or_default();
        // One that was queued before the scan covered it is not handed out.
        if carries_hard_block(&pending.document) {
            continue;
        }
        let scope = field("authority_scope");
        rows.push(json!({
            "fact_id": field("fact_id"),
            "event_id": field("event_id"),
            "logical_key": field("logical_key"),
            "statement": field("statement"),
            "atom_kind": field("atom_kind"),
            "scope": field("scope"),
            "authority_scope": scope,
            "said_at": pending.queued_at,
            "yours": pending.submitted_by == auth.client_key,
            "status": "said-not-settled",
            "settled_as": current.get(field("logical_key")).map(|fact| json!({
                "fact_id": fact.fact_id,
                "statement": fact.statement,
                "authority_id": fact.authority_id
            })),
            "talk_to": trust_state.talk_to(scope)
        }));
    }
    Ok(Contributions {
        rows,
        omitted,
        next_after,
    })
}

/// Whether any text in a signed document is hard-blocking material. The keys
/// and signatures that sign it are not text anyone wrote, and neither is the
/// candidate id that the CLI gives as an event's evidence.
fn carries_hard_block(document: &Value) -> bool {
    match document {
        Value::String(text) => crate::scanner::hard_blocked(text),
        Value::Array(items) => items.iter().any(carries_hard_block),
        Value::Object(fields) => fields.iter().any(|(name, value)| match name.as_str() {
            "signer" | "signature" => false,
            "evidence_refs" => match value.as_array() {
                Some(refs) => refs
                    .iter()
                    .any(|reference| !is_candidate_id(reference) && carries_hard_block(reference)),
                None => carries_hard_block(value),
            },
            _ => carries_hard_block(value),
        }),
        _ => false,
    }
}

/// Exactly `cand_` and a SHA-256 digest in lowercase hex, which says nothing of
/// the session it was made in.
fn is_candidate_id(reference: &Value) -> bool {
    reference
        .as_str()
        .and_then(|text| text.strip_prefix("cand_"))
        .is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// A relaxation as this reader may see it: whole when it reads the relaxation's
/// own scope. A reader held to the relaxed fact and no more is told that it was
/// relaxed, for which repository, to what level, until when and by whom, which
/// is what it takes to apply it. What the relaxation says, why, and what it
/// answers stay with the scope it was made in.
fn shown_relaxation(
    readable: &BTreeSet<String>,
    view: &crate::reducer::CurrentView,
    relaxation: Value,
) -> Option<Value> {
    let field = |key| crate::json::get_str(&relaxation, key).unwrap_or_default();
    if readable.contains(field("authority_scope")) {
        return Some(relaxation);
    }
    if !view
        .facts
        .iter()
        .any(|fact| fact.fact_id == field("relaxed_fact_id"))
    {
        return None;
    }
    let mut shown = json!({"withheld": true});
    for key in [
        "schema",
        "event_id",
        "authority_id",
        "relaxed_fact_id",
        "relaxed_fact_version",
        "relaxed_class",
        "repository_id",
        "repository_uuid",
        "effective_from",
        "effective_until",
        "expires_at",
        "status",
    ] {
        if let Some(value) = relaxation.get(key) {
            shown[key] = value.clone();
        }
    }
    if let Some(level) = relaxation
        .get("distortion")
        .and_then(|distortion| distortion.get("loss_if_absent"))
    {
        shown["distortion"] = json!({"loss_if_absent": level});
    }
    Some(shown)
}

/// Whether a reader may see a derived Unknown: every authority scope whose
/// evidence it came from is readable. Its `scope` is the evidence's subject
/// scope, which is not an authority scope whenever the two differ.
fn unknown_readable(unknown: &crate::reducer::DerivedUnknown, readable: &BTreeSet<String>) -> bool {
    if unknown.authority_scopes.is_empty() {
        return readable.contains(&unknown.scope);
    }
    unknown
        .authority_scopes
        .iter()
        .all(|scope| readable.contains(scope))
}

fn charge_read(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    count: usize,
    bytes: usize,
) -> Result<(), (u16, ContractError)> {
    let (total_count, total_bytes) = db
        .add_read_volume(&auth.token.digest, now_hour(), count as i64, bytes as i64)
        .map_err(|error| refuse(500, error))?;
    if total_count > state.config.read_volume_per_hour
        || total_bytes > state.config.read_bytes_per_hour
    {
        return Err(refuse(
            429,
            ContractError::limit(
                "hourly read volume ceiling exceeded for this token",
                json!({"refused_count": count, "omitted_count": count, "count_ceiling": state.config.read_volume_per_hour, "bytes_ceiling": state.config.read_bytes_per_hour}),
            ),
        ));
    }
    Ok(())
}

/// Lifecycle admissions and refusals as the Company records them: admitted
/// withdrawal events (with the authority outcome the reducer applied) plus
/// audited refusals, so a client can report who was allowed to withdraw what.
/// A reader sees a row when it may read the withdrawing event's scope or the
/// scope of a statement it named, and each row names only the statements that
/// reader may read.
fn lifecycle_admissions(
    db: &CompanyDb,
    event_rows: &[Value],
    readable: &BTreeSet<String>,
) -> Vec<Value> {
    let mut rows = event_rows.to_vec();
    for record in db.audit_records("lifecycle-refusal").unwrap_or_default() {
        let own_scope = crate::json::get_str(&record, "authority_scope")
            .is_some_and(|scope| readable.contains(scope));
        let mut base = json!({});
        for field in [
            "action",
            "event_id",
            "authority_id",
            "asserted_at",
            "recorded_at",
        ] {
            base[field] = record[field].clone();
        }
        base["authority_scope"] = json!(own_scope.then(|| record["authority_scope"].clone()));
        // Everything in the submission was refused. A reader is shown the
        // statements that were not the signer's to withdraw; one who may read
        // only statements that were is shown nothing, because the reason is
        // something it may not read.
        rows.extend(
            lifecycle_rows(
                &base,
                &record["event_logical_key"],
                &refused_targets(&record),
                readable,
                own_scope,
                false,
            )
            .into_iter()
            .filter(|row| row["accepted"] == false),
        );
    }
    rows
}

/// The statements a refused lifecycle action named. A record made before each
/// was kept says only the scope of the first, so only that one is known.
fn refused_targets(record: &Value) -> Vec<LifecycleTarget> {
    let field = |value: &Value, key| {
        crate::json::get_str(value, key)
            .unwrap_or_default()
            .to_owned()
    };
    if let Some(targets) = crate::json::get_array(record, "targets") {
        return targets
            .iter()
            .map(|target| LifecycleTarget {
                event_id: field(target, "event_id"),
                logical_key: field(target, "logical_key"),
                authority_scope: field(target, "authority_scope"),
                authorized: target["authorized"] == true,
                named_by_event_id: true,
            })
            .collect();
    }
    crate::json::get_str(record, "target_scope")
        .map(|scope| LifecycleTarget {
            event_id: record["target_event_ids"][0]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            logical_key: field(record, "logical_key"),
            authority_scope: scope.to_owned(),
            authorized: false,
            named_by_event_id: true,
        })
        .into_iter()
        .collect()
}

/// Parent bindings of every current fact sent, resolved to the parent's
/// logical key, so a client holding other stores can reopen dependent decisions
/// when a parent fact loses its last support anywhere. Resolved once per
/// reduction; a snapshot only picks the facts it sends.
fn fact_parents(
    resolved: &BTreeMap<String, Value>,
    view: &crate::reducer::CurrentView,
    sent_ids: &BTreeSet<String>,
) -> Value {
    let mut map = serde_json::Map::new();
    for fact in view
        .facts
        .iter()
        .filter(|fact| sent_ids.contains(&fact.fact_id))
    {
        if let Some(parents) = resolved.get(&fact.fact_id) {
            map.insert(fact.fact_id.clone(), parents.clone());
        }
    }
    Value::Object(map)
}

fn status(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    trust_state: &TrustState,
) -> Handled {
    require_scope(auth, "facts:read")?;
    let readable = readable_scopes(auth, trust_state);
    let cursor = db.cursor().map_err(|error| refuse(500, error))?;
    // Company's own lifecycle events (observation expiry, orphan abandonment,
    // ...): the events it emits on its own clock, without client activity.
    let lifecycle_events: Vec<Value> = db
        .events_of_kind("fact-event")
        .map_err(|error| refuse(500, error))?
        .into_iter()
        .filter(|(_, document, _)| {
            crate::json::get_str(document, "disposition")
                .is_some_and(|disposition| crate::model::ACTION_DISPOSITIONS.contains(&disposition))
                && crate::json::get_str(document, "authority_scope")
                    .is_some_and(|scope| readable.contains(scope))
        })
        .map(|(cursor, document, _)| {
            json!({
                "cursor": cursor.to_string(),
                "event_id": crate::json::get_str(&document, "event_id"),
                "atom_kind": crate::json::get_str(&document, "atom_kind"),
                "disposition": crate::json::get_str(&document, "disposition"),
                "logical_key": crate::json::get_str(&document, "logical_key"),
                "statement": crate::json::get_str(&document, "statement"),
                "asserted_at": crate::json::get_str(&document, "asserted_at"),
                "observation_status": crate::json::get_str(&document, "observation_status")
            })
        })
        .collect();
    let open_unknowns = visible_unknowns(db, auth, &readable, Some("open"))?;
    Ok((
        200,
        json!({
            "status": "ok",
            "events": lifecycle_events,
            "unknowns": open_unknowns,
            "company_id": state.config.company_id,
            "bind": state.config.bind.to_string(),
            "cursor": cursor.to_string(),
            "authority_cursor": trust_state.authority_cursor.clone(),
            "service_cursor": cursor.to_string(),
            "revocation_cursor": db.revocation_cursor().map_err(|error| refuse(500, error))?,
            "token_role": auth.token.role,
            "token_scopes": auth.token.scopes,
            "authority_scopes": readable,
            "client_key_bound": false,
            "client_keys_seen": db.token_client_key_count(&auth.token.digest).map_err(|error| refuse(500, error))?,
            "registry_entries": trust_state.registry.len(),
            "started_at": state.started_at
        }),
    ))
}

fn facts(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    trust_state: &TrustState,
    request: &Request,
    now: &str,
) -> Handled {
    require_scope(auth, "facts:read")?;
    let scope = request.query.get("scope").cloned().unwrap_or_default();
    let readable = readable_scopes(auth, trust_state);
    let as_of = request
        .query
        .get("as_of")
        .cloned()
        .unwrap_or_else(|| now.to_owned());
    let cached = state
        .views
        .read(db, trust_state, &readable, &as_of, now)
        .map_err(|error| refuse(500, error))?;
    let view = &cached.view;
    let selected: Vec<Value> = view
        .facts
        .iter()
        .filter(|fact| scope.is_empty() || fact.authority_scope == scope)
        .map(|fact| {
            let mut value = crate::model::value_of(fact);
            value["semantic_digest"] =
                Value::String(crate::model::semantic_digest(&fact.statement));
            value["digest_alg_version"] =
                Value::String(crate::model::DIGEST_ALG_VERSION.to_owned());
            value
        })
        .collect();
    if !scope.is_empty() && !readable.contains(&scope) {
        // The same refusal, naming the same authority, whether or not the
        // scope holds anything: who owns a scope is public.
        return Err(refuse(
            403,
            ContractError::refused(
                "AUTHORITY_SCOPE_DENIED",
                "token lacks the exact canonical authority scope",
                "Talk to the authority that owns the scope, or issue a least-privilege exact-scope token; empty and wildcard-like sets grant nothing.",
            )
            .with_detail(json!({"talk_to": trust_state.talk_to(&scope)})),
        ));
    }
    // Every admitted event carries the Company's evaluation at this cursor,
    // not only the keys that reduce to a current fact: a superseded, retracted,
    // expired, conflicting or lower-authority head is published with that
    // status, so a reader sees why a key has no current statement and every
    // admission visibly changes the published view (Helland: the transaction
    // record is immutable; the evaluation is recomputed, never rewritten).
    let mut selected = selected;
    let current_event_ids: BTreeSet<String> = view
        .facts
        .iter()
        .map(|fact| fact.event_id.clone())
        .collect();
    let payloads = &cached.payloads;
    for trace in &view.traces {
        let mut evaluated: Vec<(String, &str, String)> = Vec::new();
        for event_id in &trace.admitted_event_ids {
            if current_event_ids.contains(event_id) {
                continue;
            }
            let disposition = payloads
                .get(event_id)
                .and_then(|payload| crate::json::get_str(payload, "disposition"))
                .unwrap_or_default();
            let status = if trace.conflict_event_ids.contains(event_id) {
                "conflict"
            } else if trace.expired_event_ids.contains(event_id) {
                "expired"
            } else if trace.negative_evidence_event_ids.contains(event_id) {
                "negative"
            } else if matches!(disposition, "retracted" | "withdrawn") {
                "retracted"
            } else if trace
                .steps
                .iter()
                .any(|step| step.step == 2 && step.event_ids.contains(event_id))
            {
                "superseded"
            } else {
                "withheld"
            };
            evaluated.push((event_id.clone(), status, String::new()));
        }
        for rejected in &trace.rejected {
            if let Some(event_id) = crate::json::get_str(rejected, "event_id") {
                let reason = crate::json::get_str(rejected, "reason")
                    .unwrap_or_default()
                    .to_owned();
                evaluated.push((event_id.to_owned(), "rejected", reason));
            }
        }
        for (event_id, status, reason) in evaluated {
            let Some(payload) = payloads.get(&event_id) else {
                continue;
            };
            let authority_scope =
                crate::json::get_str(payload, "authority_scope").unwrap_or_default();
            if !scope.is_empty() && authority_scope != scope {
                continue;
            }
            let statement = crate::json::get_str(payload, "statement").unwrap_or_default();
            selected.push(json!({
                "fact_id": payload.get("fact_id").cloned().unwrap_or(Value::Null),
                "event_id": event_id,
                "logical_key": trace.logical_key,
                "statement": statement,
                "status": status,
                "state": trace.state,
                "disposition": payload.get("disposition").cloned().unwrap_or(Value::Null),
                "atom_kind": payload.get("atom_kind").cloned().unwrap_or(Value::Null),
                "authority_id": payload.get("authority_id").cloned().unwrap_or(Value::Null),
                "authority_scope": authority_scope,
                "store_kind": "company",
                "asserted_at": payload.get("asserted_at").cloned().unwrap_or(Value::Null),
                "effective_until": payload.get("effective_until").cloned().unwrap_or(Value::Null),
                "semantic_digest": crate::model::semantic_digest(statement),
                "digest_alg_version": crate::model::DIGEST_ALG_VERSION,
                "unknown_id": trace.unknown_id,
                "reason": reason,
                "trust": "withheld"
            }));
        }
    }
    // Paged, because a reader that cannot enumerate the whole set cannot tell a
    // fact that does not exist from one it was not shown. Without `after` the
    // response silently stopped at 500 and a client correcting its own
    // publication superseded nothing beyond that point -- the failure is
    // invisible from the caller's side, which is what makes it dangerous.
    // `after` is the `logical_key` of the last fact already read; ordering is
    // by logical_key so the page boundary is stable across calls.
    selected.sort_by(|left, right| {
        crate::json::get_str(left, "logical_key")
            .unwrap_or_default()
            .cmp(crate::json::get_str(right, "logical_key").unwrap_or_default())
    });
    let after = request.query.get("after").cloned().unwrap_or_default();
    // Contributions are paged on their own, by `contributions_after`: a page of
    // them carries no facts, so a reader of one list is not charged for both.
    let contributions_after = request
        .query
        .get("contributions_after")
        .cloned()
        .unwrap_or_default();
    if !contributions_after.is_empty() {
        selected.clear();
    }
    if !after.is_empty() {
        let start = selected
            .iter()
            .position(|fact| {
                crate::json::get_str(fact, "logical_key").unwrap_or_default() > after.as_str()
            })
            .unwrap_or(selected.len());
        selected.drain(..start);
    }
    let truncated = selected.len() > MAX_READ_ITEMS;
    let remaining = selected.len().saturating_sub(MAX_READ_ITEMS);
    let facts: Vec<Value> = selected.into_iter().take(MAX_READ_ITEMS).collect();
    // With the first page only, so a reader paging the facts meets them once.
    let contributions = if after.is_empty() || !contributions_after.is_empty() {
        contributions(
            db,
            auth,
            trust_state,
            &readable,
            view,
            &scope,
            &contributions_after,
        )?
    } else {
        Contributions {
            rows: Vec::new(),
            omitted: 0,
            next_after: String::new(),
        }
    };
    // Charge the page served, as /events does. Charging the whole selection on
    // every page made one full read of the 10k-fact corpus cost ~20x its size
    // and exhaust the hourly budget mid-read.
    let bytes: usize = facts
        .iter()
        .chain(contributions.rows.iter())
        .map(|item| crate::json::canonical_bytes(item).len())
        .sum();
    charge_read(
        db,
        state,
        auth,
        (facts.len() + contributions.rows.len()).max(1),
        bytes,
    )?;
    let next_after = if truncated {
        facts
            .last()
            .and_then(|fact| crate::json::get_str(fact, "logical_key"))
            .unwrap_or_default()
            .to_owned()
    } else {
        String::new()
    };
    Ok((
        200,
        json!({
            "facts": facts,
            "contributions": contributions.rows,
            "contributions_omitted_count": contributions.omitted,
            // As `next_after`, for `?contributions_after=`.
            "contributions_next_after": contributions.next_after,
            "omitted_count": remaining,
            // Present and non-empty exactly when more pages remain; pass it back
            // as `?after=` to continue.
            "next_after": next_after,
            "as_of": as_of,
            "authority_cursor": trust_state.cursor.to_string(),
            "unknowns": view.unknowns.iter().filter(|u| unknown_readable(u, &readable) && (scope.is_empty() || u.scope == scope || u.authority_scopes.contains(&scope))).map(crate::model::value_of).collect::<Vec<_>>()
        }),
    ))
}

fn fact_detail(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    trust_state: &TrustState,
    path: &str,
    request: &Request,
    now: &str,
) -> Handled {
    require_scope(auth, "facts:read")?;
    let rest = path.trim_start_matches("/facts/");
    let (fact_id, sub) = rest.split_once('/').unwrap_or((rest, ""));
    let readable = readable_scopes(auth, trust_state);
    if sub == "digest" || sub == "versions" {
        // P-8 historical digest lookup: version-bound digest plus current head.
        let alg = request
            .query
            .get("alg")
            .cloned()
            .unwrap_or_else(|| crate::model::DIGEST_ALG_VERSION.to_owned());
        if alg != crate::model::DIGEST_ALG_VERSION {
            return Err(refuse(
                400,
                ContractError::degraded(
                    "DIGEST_ALGORITHM_UNSUPPORTED",
                    format!("digest algorithm {alg} is not published by this Company"),
                    "Upgrade the adapter; do not recompute with a guessed algorithm.",
                ),
            ));
        }
        let versions = db
            .fact_versions(fact_id, &readable)
            .map_err(|error| refuse(500, error))?;
        let requested = request.query.get("version").cloned();
        let historical = requested.as_ref().and_then(|version| {
            versions
                .iter()
                .find(|item| crate::json::get_str(item, "version") == Some(version.as_str()))
                .cloned()
        });
        let head = versions.last().cloned();
        charge_read(db, state, auth, 1, 256)?;
        return Ok((
            200,
            json!({
                "fact_id": fact_id,
                "requested_version": requested,
                "historical": historical.clone(),
                "retained": historical.as_ref().is_some_and(|item| item.get("retained") == Some(&Value::Bool(true))),
                "current_head": head,
                "version_count": versions.len(),
                "digest_alg_version": crate::model::DIGEST_ALG_VERSION
            }),
        ));
    }
    let cached = state
        .views
        .read(db, trust_state, &readable, now, now)
        .map_err(|error| refuse(500, error))?;
    let view = &cached.view;
    let Some(fact) = view.facts.iter().find(|fact| fact.fact_id == fact_id) else {
        return Err(refuse(
            404,
            // A fact in a scope this reader may not read is not in its view,
            // so it is answered here too, in the same words.
            ContractError::invariant("fact not found in the current view")
                .with_detail(json!({"talk_to": trust_state.talk_to("company:root")})),
        ));
    };
    let mut value = crate::model::value_of(fact);
    value["semantic_digest"] = Value::String(crate::model::semantic_digest(&fact.statement));
    value["digest_alg_version"] = Value::String(crate::model::DIGEST_ALG_VERSION.to_owned());
    charge_read(
        db,
        state,
        auth,
        1,
        crate::json::canonical_bytes(&value).len(),
    )?;
    Ok((
        200,
        json!({"fact": value, "versions": db.fact_versions(fact_id, &readable).map_err(|error| refuse(500, error))?}),
    ))
}

/// An approval lets a statement wait for a steward when the key that signed the
/// statement signed the approval of those exact bytes.
fn verify_approval(
    approval: &Value,
    document: &Value,
    event: &FactEvent,
) -> Result<(), ContractError> {
    let signed_by_author = PublicKey::verify_document("approval-token", approval)
        .is_some_and(|key| key.to_hex() == event.signer);
    let field = |key| crate::json::get_str(approval, key);
    if !signed_by_author || field("schema") != Some("kinbase-approval/1") {
        return Err(ContractError::integrity(
            "SIGNATURE_INVALID",
            "the approval is not signed by the key that signed the statement",
            "Approve the statement again; an approval is never written by hand.",
        ));
    }
    if field("event_id") != Some(event.event_id.as_str())
        || field("event_digest") != Some(crate::json::digest(document).as_str())
    {
        return Err(ContractError::integrity(
            "DIGEST_MISMATCH",
            "the approval is for another statement",
            "Approve the exact bytes that are sent.",
        ));
    }
    Ok(())
}

/// Admit a fact event (architecture §2 admission order): parse once; verify
/// canonical bytes, domain, signature, scope, and revocation cursor; then
/// the idempotent destination transaction keyed by content digest.
fn admit_fact(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    trust_state: &TrustState,
    body: Option<Value>,
    now: &str,
) -> Handled {
    let readable = readable_scopes(auth, trust_state);
    let body = body.ok_or_else(|| {
        refuse(
            400,
            ContractError::invariant("a fact-event body is required"),
        )
    })?;
    let (document, approval) = if body.get("schema").is_some() {
        // A fact-event names itself. An empty event_id was admitted once and
        // then blocked every later empty-id post as a digest mismatch.
        if crate::json::get_str(&body, "event_id").unwrap_or_default().trim().is_empty() {
            return Err(refuse(
                400,
                ContractError::invariant(
                    "a fact-event must carry a non-empty event_id derived from its own bytes",
                ),
            ));
        }
        (body.clone(), None)
    } else if let Some(event) = body.get("event") {
        (event.clone(), body.get("approval_token").cloned())
    } else if body.get("company_id").is_some() && body.get("statement").is_some() {
        (
            company_fact_document_to_event(&body, state, now)
                .map_err(|error| refuse(400, error))?,
            None,
        )
    } else {
        return Err(refuse(
            400,
            ContractError::invariant(
                "body is neither a kinbase-event/1 document nor a Company fact document",
            ),
        ));
    };
    let bytes = crate::json::canonical_bytes(&document);
    if bytes.len() > crate::model::MAX_EVENT_BYTES {
        return Err(refuse(
            413,
            ContractError::limit(
                "shared event exceeds the 64 KiB ceiling",
                json!({"refused_count": 1, "omitted_count": 1, "bytes": bytes.len()}),
            ),
        ));
    }
    let event = FactEvent::parse(&bytes).map_err(|error| {
        refuse(
            400,
            ContractError::integrity(
                "DIGEST_MISMATCH",
                format!("event does not parse as a canonical kinbase-event/1 document ({error})"),
                "Send the exact canonical signed event bytes.",
            ),
        )
    })?;
    if event.store_kind != "company" {
        return Err(refuse(
            400,
            ContractError::refused(
                "FOREIGN_REPO_EVENTS",
                "only company store events are admitted by the Company service",
                "Send codebase events to the repository store.",
            ),
        ));
    }
    let digest = crate::hash::sha256_bytes(&bytes);
    // Path-exists fast path (architecture §3, V-4 replay): bytes Company
    // already admitted are answered with the historical receipt, and only to
    // the client that admitted them. Nothing is re-admitted or projected,
    // and a revocation observed since is reported on the receipt rather than
    // refusing history that was valid when it was made. A new event under a
    // revoked key still refuses below.
    if let Some(existing_cursor) = db
        .event_cursor(&event.event_id)
        .map_err(|error| refuse(500, error))?
    {
        let existing = db
            .all_events(existing_cursor - 1, 1)
            .map_err(|error| refuse(500, error))?;
        let existing_digest = existing
            .first()
            .and_then(|record| record.get("payload"))
            .map(|payload| crate::json::digest(payload))
            .unwrap_or_default();
        if existing_digest == digest {
            let record = db
                .nonce_record("company", &digest)
                .map_err(|error| refuse(500, error))?;
            let same_client = record
                .as_ref()
                .and_then(|record| crate::json::get_str(record, "client_key"))
                == Some(auth.client_key.as_str());
            if !same_client {
                return Err(refuse(
                    409,
                    ContractError::refused(
                        "APPROVAL_REPLAY",
                        "a historical receipt is returned only to the original scoped client",
                        "Use the original client's receipt; replayed bytes are never re-admitted.",
                    ),
                ));
            }
            db.bump("retry_receipt_returned")
                .map_err(|error| refuse(500, error))?;
            let (revocation_observed, support_withdrawn) =
                replay_projection(db, trust_state, &readable, &event);
            let mut receipt =
                receipt_for(&event, &digest, existing_cursor, "committed", "duplicate");
            receipt["retry"] = Value::Bool(true);
            receipt["historical_receipt"] = Value::Bool(true);
            receipt["readmitted"] = Value::Bool(false);
            receipt["projected"] = Value::Bool(false);
            receipt["receipt_scope_restricted"] = Value::Bool(true);
            receipt["revocation_observed"] = Value::Bool(revocation_observed);
            receipt["support_withdrawn"] = Value::Bool(support_withdrawn);
            receipt["projection_state"] = Value::String(if support_withdrawn {
                "support_withdrawn".to_owned()
            } else {
                "historical".to_owned()
            });
            receipt["state_changed"] = Value::Bool(false);
            receipt["ambient_clock_read"] = Value::Bool(false);
            return Ok((200, receipt));
        }
    }
    let verification = trust_state.verify_fact_signer(&event);
    // Lifecycle withdrawals (architecture "SessionCandidate ... misextraction"):
    // an approver may only assert the evidence/byte mismatch; the semantic
    // `never_true` withdrawal is admissible only from the subject-matter
    // authority of the withdrawn fact. The refusal is a recorded admission
    // outcome, never a silent drop.
    if verification == Verification::Verified {
        if let Some(action) = crate::model::action_of(&event) {
            let log = db
                .events_of_kind("fact-event")
                .map_err(|error| refuse(500, error))?;
            let targets = lifecycle_targets(&log, trust_state, &event, action);
            // A statement in a scope neither the submitter's token nor its key
            // reaches is answered as one that was never made: it does not
            // refuse the withdrawal of the others, and it stays as it is.
            let not_theirs = targets
                .iter()
                .find(|target| !target.authorized && readable.contains(&target.authority_scope));
            let authorized = withdraws_anything(trust_state, &event, action)
                || (not_theirs.is_none() && targets.iter().any(|target| target.authorized));
            if !authorized {
                // The submitter is told the scope it may read, and otherwise
                // the same words whether its target is hidden or absent.
                let refusal = ContractError::refused(
                    "AUTHORITY_WRONG_SCOPE",
                    format!(
                        "a {action} withdrawal must be signed by the subject-matter authority of the withdrawn fact ({}); {} owns only {}",
                        not_theirs.map_or("unresolved scope", |target| &target.authority_scope),
                        event.authority_id,
                        event.authority_scope
                    ),
                    "Ask the registered authority for the fact's exact scope (or the Company steward) to sign the withdrawal; an approver may only issue a misextraction notice.",
                );
                let _ = db.audit(
                    "lifecycle-refusal",
                    &json!({
                        "action": action,
                        "event_id": event.event_id,
                        "authority_id": event.authority_id,
                        "authority_scope": event.authority_scope,
                        "event_logical_key": event.logical_key,
                        "targets": targets.iter().map(|target| json!({
                            "event_id": target.event_id,
                            "logical_key": target.logical_key,
                            "authority_scope": target.authority_scope,
                            "authorized": target.authorized
                        })).collect::<Vec<_>>(),
                        "refusal_code": "AUTHORITY_WRONG_SCOPE",
                        "asserted_at": event.asserted_at,
                        "recorded_at": now
                    }),
                );
                return Err(refuse(403, refusal));
            }
        }
    }
    // A repository maintainer may request an exception, but only a Company
    // steward may relax Company-owned architecture. Signature failures retain
    // their integrity attribution.
    if crate::model::action_of(&event) == Some("relaxation")
        && verification == Verification::Verified
        && !trust_state.is_steward(&event.signer)
    {
        return Err(refuse(
            403,
            ContractError::refused(
                "AUTHORITY_WRONG_SCOPE",
                "a relaxation is Company-owned; a repository maintainer may submit an exception_request but cannot mint it",
                "Ask the Company steward to admit a relaxation scoped to this repository.",
            ),
        ));
    }
    let (status_code, admission_status, verification_text) = match verification {
        Verification::Verified => (201, "committed", "verified"),
        Verification::SignatureInvalid => {
            return Err(refuse(
                400,
                ContractError::integrity(
                    "SIGNATURE_INVALID",
                    "fact-event signature failed",
                    "Quarantine the bytes and contact the named owner; never resign locally.",
                ),
            ));
        }
        Verification::Revoked => {
            // Architecture §2: a pre-revocation committed retry may return
            // its historical receipt to its original scoped client, but is
            // never re-admitted and its projection is recalculated under the
            // current revocation state.
            if let Some(existing_cursor) = db
                .event_cursor(&event.event_id)
                .map_err(|error| refuse(500, error))?
            {
                let existing_digest = db
                    .all_events(existing_cursor - 1, 1)
                    .map_err(|error| refuse(500, error))?
                    .first()
                    .and_then(|record| record.get("payload"))
                    .map(|payload| crate::json::digest(payload))
                    .unwrap_or_default();
                let same_client = db
                    .nonce_record("company", &digest)
                    .map_err(|error| refuse(500, error))?
                    .as_ref()
                    .and_then(|record| crate::json::get_str(record, "client_key"))
                    == Some(auth.client_key.as_str());
                if existing_digest == digest && same_client {
                    let mut receipt =
                        receipt_for(&event, &digest, existing_cursor, "committed", "historical");
                    let (revocation_observed, support_withdrawn) =
                        replay_projection(db, trust_state, &readable, &event);
                    receipt["historical_receipt"] = Value::Bool(true);
                    receipt["readmitted"] = Value::Bool(false);
                    receipt["revocation_observed"] = Value::Bool(revocation_observed);
                    receipt["support_withdrawn"] = Value::Bool(support_withdrawn);
                    receipt["receipt_scope_restricted"] = Value::Bool(true);
                    receipt["projection_state"] = Value::String(if support_withdrawn {
                        "support_withdrawn".to_owned()
                    } else {
                        "current".to_owned()
                    });
                    let _ = db.audit(
                        "historical-receipt",
                        &json!({"event_id": event.event_id, "digest": digest, "revoked_key": event.signer}),
                    );
                    return Ok((200, receipt));
                }
            }
            return Err(refuse(
                403,
                ContractError::refused(
                    "AUTHORITY_WRONG_SCOPE",
                    "signer key is revoked at the current authority cursor",
                    "Rotate to an authorized key; post-revocation events refuse.",
                ),
            ));
        }
        Verification::WrongScope | Verification::Unverified | Verification::Foreign => {
            // Approved contribution from a non-steward: steward review queue.
            if let Some(approval) = &approval
                && auth.token.has_scope("questions:write")
            {
                // What waits for a steward is also returned to readers of its
                // scope, so it is only what its author approved, word for word,
                // and a secret in any part of it is stopped here.
                verify_approval(approval, &document, &event).map_err(|error| refuse(403, error))?;
                if carries_hard_block(&document) {
                    return Err(refuse(
                        403,
                        ContractError::integrity(
                            "PERSONAL_TAINT_BLOCKED",
                            "hard-blocking material reached Company admission",
                            "Keep the source private; contribute a minimized statement.",
                        ),
                    ));
                }
                (202, "pending-steward-review", "pending")
            } else {
                return Err(refuse(
                    403,
                    ContractError::refused(
                        "AUTHORITY_WRONG_SCOPE",
                        "signer does not own the exact authority scope of this fact",
                        "Resolve the registered authority for the scope; role prestige cannot widen scope.",
                    ),
                ));
            }
        }
    };
    // Destination admission is one idempotent SQLite transaction. The nonce is
    // reserved first; event append, version/relaxation writes, receipt, audit,
    // and metrics either all commit or all roll back.
    let nonce = approval
        .as_ref()
        .and_then(|token| crate::json::get_str(token, "nonce").map(str::to_owned))
        .unwrap_or_else(|| digest.clone());
    let expires_at = crate::time::plus_seconds(now, state.config.nonce_retention_seconds)
        .unwrap_or_else(|_| now.to_owned());
    let reserved_receipt = json!({"schema": crate::model::RECEIPT_SCHEMA, "destination": "company", "status": "reserved"});
    let transaction: Result<(u16, Value), (u16, ContractError)> = (|| {
        db.connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|error| {
                refuse(
                    500,
                    ContractError::internal(format!("begin fact admission: {error}")),
                )
            })?;
        let inserted_nonce = db
            .connection
            .execute(
                "INSERT OR IGNORE INTO nonces(destination, nonce, payload_digest, client_key, authority_scope, receipt, consumed_at, expires_at) VALUES ('company', ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![nonce, digest, auth.client_key, event.authority_scope, crate::json::canonical_text(&reserved_receipt), now, expires_at],
            )
            .map_err(|error| refuse(500, ContractError::internal(format!("reserve fact nonce: {error}"))))?;
        if inserted_nonce == 0 {
            let record = db
                .nonce_record("company", &nonce)
                .map_err(|error| refuse(500, error))?;
            let same_bytes = record
                .as_ref()
                .and_then(|record| crate::json::get_str(record, "payload_digest"))
                == Some(digest.as_str());
            let same_client = record
                .as_ref()
                .and_then(|record| crate::json::get_str(record, "client_key"))
                == Some(auth.client_key.as_str());
            if same_bytes && same_client {
                let mut receipt = record
                    .and_then(|record| record.get("receipt").cloned())
                    .unwrap_or(Value::Null);
                if !receipt.is_object() {
                    receipt = json!({"schema": crate::model::RECEIPT_SCHEMA, "destination": "company", "status": "committed"});
                }
                // A submission that waited for a steward: committed once the
                // event is in the log; admitted now (below) when its signer
                // has since become an authority for the scope; otherwise
                // still waiting, as the stored receipt says.
                let awaiting_steward =
                    crate::json::get_str(&receipt, "status") == Some("pending-steward-review");
                let admitted_since = awaiting_steward
                    && db
                        .event_cursor(&event.event_id)
                        .map_err(|error| refuse(500, error))?
                        .is_some();
                let admit_now =
                    awaiting_steward && !admitted_since && admission_status == "committed";
                if !admit_now {
                    // Path-exists fast path: the original scoped client
                    // replays bytes Company already admitted. It receives the
                    // historical receipt for that admission and nothing is
                    // re-admitted or projected; a revocation observed since is
                    // reported on it.
                    db.bump("retry_receipt_returned")
                        .map_err(|error| refuse(500, error))?;
                    if admitted_since {
                        receipt["status"] = Value::String("committed".to_owned());
                        receipt["steward_admitted"] = Value::Bool(true);
                    }
                    let (revocation_observed, support_withdrawn) =
                        replay_projection(db, trust_state, &readable, &event);
                    receipt["retry"] = Value::Bool(true);
                    receipt["historical_receipt"] = Value::Bool(true);
                    receipt["readmitted"] = Value::Bool(false);
                    receipt["projected"] = Value::Bool(false);
                    receipt["receipt_scope_restricted"] = Value::Bool(true);
                    receipt["revocation_observed"] = Value::Bool(revocation_observed);
                    receipt["support_withdrawn"] = Value::Bool(support_withdrawn);
                    receipt["projection_state"] = Value::String(if support_withdrawn {
                        "support_withdrawn".to_owned()
                    } else {
                        "historical".to_owned()
                    });
                    return Ok((200, receipt));
                }
            } else {
                return Err(refuse(
                    409,
                    ContractError::refused(
                        "APPROVAL_REPLAY",
                        "consumed nonce reused with nonmatching bytes, destination, or client",
                        "Use the original receipt or create and review a new candidate.",
                    ),
                ));
            }
        }

        if let Some(existing_cursor) = db
            .event_cursor(&event.event_id)
            .map_err(|error| refuse(500, error))?
        {
            let existing = db
                .all_events(existing_cursor - 1, 1)
                .map_err(|error| refuse(500, error))?;
            let existing_digest = existing
                .first()
                .and_then(|record| record.get("payload"))
                .map(|payload| crate::json::digest(payload))
                .unwrap_or_default();
            if existing_digest != digest {
                return Err(refuse(
                    409,
                    ContractError::integrity(
                        "DIGEST_MISMATCH",
                        "event_id already admitted with different canonical bytes",
                        "Use a fresh event_id derived from the content digest.",
                    ),
                ));
            }
            let mut receipt =
                receipt_for(&event, &digest, existing_cursor, "committed", "duplicate");
            let (revocation_observed, support_withdrawn) =
                replay_projection(db, trust_state, &readable, &event);
            receipt["historical_receipt"] = Value::Bool(true);
            receipt["readmitted"] = Value::Bool(false);
            receipt["revocation_observed"] = Value::Bool(revocation_observed);
            receipt["support_withdrawn"] = Value::Bool(support_withdrawn);
            receipt["projection_state"] = Value::String(if support_withdrawn {
                "support_withdrawn".to_owned()
            } else {
                "current".to_owned()
            });
            db.connection
                .execute(
                    "UPDATE nonces SET receipt=?2 WHERE destination='company' AND nonce=?1",
                    rusqlite::params![nonce, crate::json::canonical_text(&receipt)],
                )
                .map_err(|error| {
                    refuse(
                        500,
                        ContractError::internal(format!("store historical receipt: {error}")),
                    )
                })?;
            return Ok((200, receipt));
        }

        let cursor = if admission_status == "committed" {
            let transaction_cursor = db
                .append_event(
                    &event.event_id,
                    "fact-event",
                    "fact-event",
                    &document,
                    &event.signer,
                    verification_text,
                    Some(&auth.client_key),
                )
                .map_err(|error| refuse(500, error))?;
            match transaction_cursor {
                Some(cursor) => {
                    db.record_fact_version(
                        &event.fact_id,
                        &event.semantic_digest(),
                        &event.event_id,
                        cursor,
                    )
                    .map_err(|error| refuse(500, error))?;
                    if crate::model::action_of(&event) == Some("relaxation") {
                        db.insert_relaxation(&document, cursor)
                            .map_err(|error| refuse(500, error))?;
                    }
                    cursor
                }
                None => db
                    .event_cursor(&event.event_id)
                    .map_err(|error| refuse(500, error))?
                    .unwrap_or(0),
            }
        } else {
            db.queue_for_steward(
                &event.event_id,
                &document,
                approval.as_ref().unwrap_or(&Value::Null),
                &auth.client_key,
            )
            .map_err(|error| refuse(500, error))?;
            0
        };
        if admission_status == "committed" {
            db.resolve_steward_queue(&event.event_id)
                .map_err(|error| refuse(500, error))?;
        }
        let mut receipt = receipt_for(&event, &digest, cursor, admission_status, "new");
        receipt["state_changed"] = Value::Bool(admission_status == "committed");
        receipt["ambient_clock_read"] = Value::Bool(false);
        db.connection
            .execute(
                "UPDATE nonces SET receipt=?2 WHERE destination='company' AND nonce=?1",
                rusqlite::params![nonce, crate::json::canonical_text(&receipt)],
            )
            .map_err(|error| {
                refuse(
                    500,
                    ContractError::internal(format!("store fact receipt: {error}")),
                )
            })?;
        db.audit("fact-admission", &json!({"event_id": event.event_id, "digest": digest, "status": admission_status, "scope": event.authority_scope}))
            .map_err(|error| refuse(500, error))?;
        db.bump(if admission_status == "committed" {
            "facts_admitted"
        } else {
            "facts_queued"
        })
        .map_err(|error| refuse(500, error))?;
        Ok((status_code, receipt))
    })();
    let result = match transaction {
        Ok(result) => match db.connection.execute_batch("COMMIT") {
            Ok(()) => Ok(result),
            Err(error) => {
                let _ = db.connection.execute_batch("ROLLBACK");
                Err(refuse(
                    500,
                    ContractError::internal(format!("commit fact admission: {error}")),
                ))
            }
        },
        Err(error) => {
            let _ = db.connection.execute_batch("ROLLBACK");
            Err(error)
        }
    };
    result
}

/// Whether a replayed event's key has since been revoked, and whether that
/// leaves its statement without support. Only support the submitter may read
/// counts: support it may not is not its to learn of.
fn replay_projection(
    db: &CompanyDb,
    trust_state: &TrustState,
    readable: &BTreeSet<String>,
    event: &FactEvent,
) -> (bool, bool) {
    let revocation_observed = trust_state.is_revoked_in(&event.signer, &event.authority_scope);
    if !revocation_observed {
        return (false, false);
    }
    let independent_support = db
        .events_of_kind("fact-event")
        .ok()
        .into_iter()
        .flatten()
        .filter(|(_, payload, _)| {
            payload.get("event_id").and_then(Value::as_str) != Some(event.event_id.as_str())
                && payload.get("logical_key").and_then(Value::as_str)
                    == Some(event.logical_key.as_str())
                && crate::json::get_str(payload, "authority_scope")
                    .is_some_and(|scope| scope == event.authority_scope || readable.contains(scope))
                && payload
                    .get("signer")
                    .and_then(Value::as_str)
                    .is_some_and(|signer| {
                        !trust_state.is_revoked_in(
                            signer,
                            payload
                                .get("authority_scope")
                                .and_then(Value::as_str)
                                .unwrap_or_default(),
                        )
                    })
        })
        .count();
    (true, independent_support == 0)
}

fn receipt_for(
    event: &FactEvent,
    digest: &str,
    cursor: i64,
    status: &str,
    admission: &str,
) -> Value {
    json!({
        "schema": crate::model::RECEIPT_SCHEMA,
        "destination": "company",
        "status": status,
        "admission": admission,
        "event_id": event.event_id,
        "fact_id": event.fact_id,
        "event_digest": digest,
        "authority_scope": event.authority_scope,
        "semantic_digest": event.semantic_digest(),
        "digest_alg_version": crate::model::DIGEST_ALG_VERSION,
        "cursor": cursor.to_string(),
        "committed_at": crate::time::now_rfc3339_millis()
    })
}

/// Convert the interface-contract §3.5 Company fact document into a
/// FactEvent with the ratified field set (signature carried through: the
/// document's own signature is verified as the fact-event message type).
fn company_fact_document_to_event(
    document: &Value,
    state: &ServiceState,
    now: &str,
) -> Result<Value, ContractError> {
    let signer = crate::json::get_str(document, "signer").unwrap_or_default();
    let statement = crate::json::get_str(document, "statement").unwrap_or_default();
    let fact_id = crate::json::get_str(document, "fact_id").unwrap_or_default();
    let version = document.get("version").and_then(Value::as_i64).unwrap_or(1);
    let expected_digest = crate::model::semantic_digest(statement);
    let supplied_digest = crate::json::get_str(document, "semantic_digest").unwrap_or_default();
    if !supplied_digest.is_empty() && supplied_digest != expected_digest {
        return Err(ContractError::integrity(
            "DIGEST_MISMATCH",
            "semantic_digest does not match the published digest algorithm over the statement",
            "Recompute sha256(JCS({\"statement\"})) with kinbase-digest/1.",
        ));
    }
    let alg = crate::json::get_str(document, "digest_alg_version")
        .unwrap_or(crate::model::DIGEST_ALG_VERSION);
    if alg != crate::model::DIGEST_ALG_VERSION {
        return Err(ContractError::degraded(
            "DIGEST_ALGORITHM_UNSUPPORTED",
            format!("digest algorithm {alg} is unknown"),
            "Use kinbase-digest/1.",
        ));
    }
    let criticality = crate::json::get_str(document, "company_criticality").unwrap_or("advisory");
    let valid_from = crate::json::get_str(document, "valid_from")
        .unwrap_or(now)
        .to_owned();
    let mut event = json!({
        "schema": crate::model::EVENT_SCHEMA,
        "event_id": format!("evt_{}", &crate::hash::sha256_text(&format!("{fact_id}\0{version}\0{statement}"))[..24]),
        "store_kind": "company",
        "authority_id": "company-steward",
        "authority_scope": crate::json::get_str(document, "authority_scope").unwrap_or("company:root"),
        "fact_id": fact_id,
        "logical_key": crate::json::get_str(document, "logical_key").unwrap_or(fact_id),
        "atom_kind": if crate::model::criticality_is_safety(criticality) { "constraint" } else { "decision" },
        "scope": crate::json::get_str(document, "authority_scope").unwrap_or("company:root"),
        "statement": statement,
        "evidence_refs": [format!("company-fact-document:{fact_id}:v{version}")],
        "asserted_at": valid_from,
        "effective_from": valid_from,
        "effective_until": document.get("valid_until").cloned().unwrap_or(Value::Null),
        "disposition": "accepted",
        "distortion": {"trigger": "company architecture reference", "loss_if_absent": if crate::model::criticality_is_safety(criticality) { 9000 } else { 3000 }, "rationale": format!("Company criticality {criticality}")},
        "parents": [],
        "supersedes": [],
        "redundancy_with": [],
        "complements": [],
        "company_refs": [],
        "authority_snapshot_cursor": version.to_string(),
        "confidence": 9000,
        "unresolved_uncertainty": null,
        "company_criticality": criticality,
        "fact_version": version.to_string(),
        "semantic_digest": expected_digest,
        "digest_alg_version": alg,
        "company_id": crate::json::get_str(document, "company_id").unwrap_or(&state.config.company_id)
    });
    if let Some(map) = event.as_object_mut() {
        if map.get("effective_until") == Some(&Value::Null) {
            map.remove("effective_until");
        }
    }
    // The document's own steward signature authorizes the conversion; the
    // converted event is re-signed by the root key it was verified against.
    let key = PublicKey::verify_document("fact-event", document).ok_or_else(|| {
        ContractError::integrity(
            "SIGNATURE_INVALID",
            "Company fact document signature failed",
            "Sign the document with the steward root key as message type fact-event.",
        )
    })?;
    if key.to_hex() != state.root.public().to_hex() && key.to_hex() != signer {
        return Err(ContractError::refused(
            "AUTHORITY_WRONG_SCOPE",
            "Company fact document is not steward-signed",
            "Only the Company steward may publish Company facts.",
        ));
    }
    if key.to_hex() != state.root.public().to_hex() {
        return Err(ContractError::refused(
            "AUTHORITY_WRONG_SCOPE",
            "Company fact document signer is not the steward root key",
            "Only the Company steward may publish Company facts.",
        ));
    }
    state.root.sign_document("fact-event", &event)
}

fn authority_registry(db: &CompanyDb, auth: &AuthContext) -> Handled {
    require_scope(auth, "facts:read")?;
    let mut latest: Option<(i64, Value)> = None;
    for (cursor, document, verification) in db
        .events_of_kind("registry")
        .map_err(|error| refuse(500, error))?
    {
        if verification == "verified"
            && latest
                .as_ref()
                .is_none_or(|(existing, _)| cursor > *existing)
        {
            latest = Some((cursor, document));
        }
    }
    let (cursor, document) = latest.ok_or_else(|| {
        refuse(
            404,
            ContractError::degraded(
                "CACHE_EXPIRED",
                "no signed authority registry document has been published",
                "Ask the Company steward to publish the registry; authority is withheld rather than assumed absent.",
            ),
        )
    })?;
    let entries = document
        .get("entries")
        .cloned()
        .unwrap_or(Value::Array(Vec::new()));
    Ok((
        200,
        json!({
            "registry": document,
            "entries": entries,
            "cursor": cursor.to_string(),
            "authority_cursor": crate::json::get_str(&document, "authority_cursor").map(str::to_owned).unwrap_or_else(|| cursor.to_string())
        }),
    ))
}

fn revocations(db: &CompanyDb, auth: &AuthContext) -> Handled {
    require_scope(auth, "facts:read")?;
    // The revocations alone. The residual recorded beside each one counts what
    // the key had signed in every scope, and is the steward's.
    let documents = db
        .events_of_kind("revocation")
        .map_err(|error| refuse(500, error))?
        .into_iter()
        .filter(|(_, document, verification)| {
            verification == "verified" && crate::json::get_str(document, "revoked_key").is_some()
        })
        .map(|(_, document, _)| document)
        .collect::<Vec<_>>();
    Ok((
        200,
        json!({
            "revocations": documents,
            "revocation_cursor": db.revocation_cursor().map_err(|error| refuse(500, error))?
        }),
    ))
}

fn snapshot(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    trust_state: &TrustState,
    request: &Request,
    now: &str,
) -> Handled {
    require_scope(auth, "facts:read")?;
    let client_nonce = request.query.get("nonce").cloned().unwrap_or_default();
    if client_nonce.is_empty() || client_nonce.len() > 128 {
        return Err(refuse(
            400,
            ContractError::invariant("a fresh client nonce is required for a signed snapshot"),
        ));
    }
    // The content digest of the snapshot the client already holds, if any.
    let known = request.query.get("known").cloned().unwrap_or_default();
    if known.len() > 128 {
        return Err(refuse(
            400,
            ContractError::invariant("a known content digest is at most 128 bytes"),
        ));
    }
    let readable = readable_scopes(auth, trust_state);
    let cached = state
        .views
        .read(db, trust_state, &readable, now, now)
        .map_err(|error| refuse(500, error))?;
    let view = &cached.view;
    // A repository asks for its own direction, not the company's entire corpus.
    // A ruling that governs `example/sync` is not direction for `booking`:
    // shipping it anyway made the snapshot grow with the estate until it passed
    // the client's body ceiling and no repository could refresh at all, and in
    // the meantime it filled every projection with other services' rulings. A
    // fact that governs nothing in particular is company-wide and always sent.
    let repository = request.query.get("repository").cloned().unwrap_or_default();
    let events_since = request
        .query
        .get("events_since")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(0);
    // Everything the content depends on besides the reduction the cache entry
    // already names. Relaxations are replaced in place, and contributions, fact
    // versions and lifecycle refusals land without an event, so they are read,
    // not assumed.
    // Like a withdrawal, a relaxation follows the fact it acts on: a reader
    // held to a fact is told when it was relaxed, and no other reader is told
    // that there was something to relax.
    let relaxations: Vec<Value> = db
        .relaxations()
        .map_err(|error| refuse(500, error))?
        .into_iter()
        .filter_map(|relaxation| shown_relaxation(&readable, view, relaxation))
        .collect();
    let contributions = contributions(db, auth, trust_state, &readable, view, "", "")?;
    let lifecycle_admissions = lifecycle_admissions(db, &cached.lifecycle_rows, &readable);
    let certificates = db.all_certificates().map_err(|error| refuse(500, error))?;
    let content_key = crate::hash::sha256_bytes(&crate::json::canonical_bytes(&json!({
        "readable": readable,
        "repository": repository,
        "events_since": events_since,
        "relaxations": relaxations,
        "contributions": contributions.rows,
        "contributions_omitted_count": contributions.omitted,
        "certificates": certificates,
        "fact_versions": db.fact_versions_mark().map_err(|error| refuse(500, error))?,
        "lifecycle_refusals": db.audit_mark("lifecycle-refusal").map_err(|error| refuse(500, error))?,
    })));
    // A client whose snapshot is still the content is answered with a signed
    // receipt instead of the content again: between ingests nearly every
    // refresh is this, and resending tens of megabytes to say "no change" is
    // what made refreshes expensive for both ends.
    if !known.is_empty() && cached.content_digest(&content_key).as_deref() == Some(known.as_str()) {
        return unchanged_receipt(
            db,
            state,
            auth,
            trust_state,
            &client_nonce,
            &repository,
            &known,
            now,
        );
    }
    // Only assembly is bounded: a receipt costs a signature, not the content.
    let Some(_assembly) = state.snapshots.acquire() else {
        return Err(refuse(503, snapshot_ceiling_refusal()));
    };
    // Ownership rulings say where work lands. A ticket in one repository
    // that edits paths in another needs the other's rulings, so they are
    // delivered to every repository whatever they govern; there are few and
    // the brief matches them by path.
    let governs_this_repository = |fact: &CurrentFact| -> bool {
        repository.is_empty()
            || fact.governs_paths.is_empty()
            || fact.logical_key.starts_with("ownership/")
            || fact.governs_paths.iter().any(|path| path == &repository)
    };
    let facts: Vec<Value> = view
        .facts
        .iter()
        .filter(|fact| governs_this_repository(fact))
        .map(crate::model::value_of)
        .collect();
    // Stated, never silent: a fact withheld because it governs somewhere else
    // is reported by count, and `GET /facts` still serves the whole set.
    let facts_elsewhere_count = view.facts.len() - facts.len();
    // Facts the token may not read are not mentioned, not even as a number: a
    // count that moves when a scope the reader cannot see changes says that
    // something is there. Unknowns, traces, parents and lifecycle rows are
    // reduced from the same readable scopes as the facts.
    let unknowns: Vec<Value> = view
        .unknowns
        .iter()
        .filter(|unknown| unknown_readable(unknown, &readable))
        .map(crate::model::value_of)
        .collect();
    // The admitted event set behind the view, so a client reducer can reduce
    // Company and Codebase evidence for one logical key from immutable
    // signed events (architecture §6: the reducer is a pure function of the
    // admitted event set). Company remains the authority for its own current
    // view; the events are the inputs it reduced, not a second opinion.
    let (mut events, events_omitted_count, events_sealed_cursor) =
        snapshot_events(db, &cached.event_index, events_since)
            .map_err(|error| refuse(500, error))?;
    // A partial window is one the client must not reduce over -- it would drop
    // the supersession that retired a head -- so it falls back to the derived
    // `facts`. Sending it anyway is a third of a megabyte the reader is
    // contractually required to ignore, and it was the difference between a
    // snapshot that fits the body ceiling and one that does not.
    if events_omitted_count > 0 {
        events.clear();
    }
    // The version index answers "what else has been said about this fact", so it
    // covers the facts actually sent and not the ones withheld as another
    // repository's business.
    // Everything derived from the view is scoped the same way the view is: a
    // repository that is not sent a fact has no use for that fact's version
    // history or its reduction trace, and shipping them anyway put the response
    // back over the body ceiling from a different direction.
    let sent_ids: BTreeSet<String> = facts
        .iter()
        .filter_map(|fact| crate::json::get_str(fact, "fact_id").map(str::to_owned))
        .collect();
    let sent_keys: BTreeSet<&str> = facts
        .iter()
        .filter_map(|fact| crate::json::get_str(fact, "logical_key"))
        .chain(
            view.unknowns
                .iter()
                .filter(|unknown| unknown_readable(unknown, &readable))
                .map(|unknown| unknown.logical_key.as_str()),
        )
        .collect();
    let mut fact_versions =
        fact_versions_index(db, view, &readable).map_err(|error| refuse(500, error))?;
    if let Some(map) = fact_versions.as_object_mut() {
        // Only the facts sent: the index named every fact in every scope.
        map.retain(|fact_id, _| sent_ids.contains(fact_id.as_str()));
        // A client needs to know a fact has been revised and what the newest
        // revisions were, not every revision ever made. Four republications of
        // 563 claims put 315 KiB of superseded history into every snapshot.
        for versions in map.values_mut() {
            if let Some(list) = versions.as_array_mut() {
                if list.len() > FACT_VERSIONS_KEPT {
                    let start = list.len() - FACT_VERSIONS_KEPT;
                    list.drain(..start);
                }
            }
        }
    }
    let bytes: usize = facts
        .iter()
        .chain(events.iter())
        .chain(contributions.rows.iter())
        .map(|item| crate::json::canonical_bytes(item).len())
        .sum();
    let mut snapshot = json!({
        "schema": "kinbase-snapshot/1",
        "company_id": state.config.company_id,
        "facts": facts,
        "facts_scope": if repository.is_empty() { String::new() } else { format!("repository:{repository}") },
        "facts_governing_elsewhere_count": facts_elsewhere_count,
        "events": events,
        // Stated, never silent: a client that needs the omitted history pages
        // `GET /events?since=<events_sealed_cursor>` for it.
        "events_omitted_count": events_omitted_count,
        "events_since": events_since,
        "events_sealed_cursor": events_sealed_cursor,
        "contributions": contributions.rows,
        "contributions_omitted_count": contributions.omitted,
        "unknowns": unknowns,
        "registry": trust_state.public_registry(),
        "revocations": trust_state.revocations,
        "scope_revocations": trust_state.scope_revocations,
        "relaxations": relaxations,
        "certificates": certificates,
        "fact_versions": fact_versions,
        "lifecycle_admissions": lifecycle_admissions,
        // Every revocation ever recorded, including keys the steward later
        // republished: a later epoch authorizes new events, but facts asserted
        // before the revocation remain historical (architecture §3).
        "revocation_history": db
            .events_of_kind("revocation")
            .unwrap_or_default()
            .into_iter()
            .filter(|(_, _, verification)| verification == "verified")
            .filter_map(|(cursor, payload, _)| {
                let key = crate::json::get_str(&payload, "revoked_key")?.to_owned();
                Some(json!({
                    "revoked_key": key,
                    "cursor": crate::json::get_str(&payload, "authority_cursor")
                        .filter(|value| !value.is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(|| cursor.to_string()),
                    "effective_at": crate::json::get_str(&payload, "effective_at").unwrap_or_default(),
                    "governing": trust_state.revocations.iter().any(|r| r.revoked_key == crate::json::get_str(&payload, "revoked_key").unwrap_or_default())
                }))
            })
            .collect::<Vec<_>>(),
        "fact_parents": fact_parents(&cached.fact_parents, view, &sent_ids),
        "traces": view.traces.iter().filter(|trace| sent_keys.contains(trace.logical_key.as_str())).map(|trace| json!({
            "logical_key": trace.logical_key,
            "state": trace.state,
            "admitted_event_ids": trace.admitted_event_ids,
            "current_fact_id": trace.current_fact_id,
            "unknown_id": trace.unknown_id
        })).collect::<Vec<_>>()
    });
    // The digest names what the snapshot holds, without when or for whom it
    // was answered; it is signed inside the snapshot, so a client can later
    // offer it back as `known`.
    let content_digest = crate::hash::sha256_bytes(&crate::json::canonical_bytes(&snapshot));
    cached.remember_content_digest(content_key, content_digest.clone());
    if !known.is_empty() && known == content_digest {
        return unchanged_receipt(
            db,
            state,
            auth,
            trust_state,
            &client_nonce,
            &repository,
            &known,
            now,
        );
    }
    charge_read(
        db,
        state,
        auth,
        (facts.len() + contributions.rows.len()).max(1),
        bytes,
    )?;
    if let Value::Object(map) = &mut snapshot {
        map.extend(snapshot_freshness(
            db,
            state,
            trust_state,
            &client_nonce,
            now,
        )?);
        map.insert("content_digest".to_owned(), Value::String(content_digest));
    }
    let signed = state
        .root
        .sign_document("receipt", &snapshot)
        .map_err(|error| refuse(500, error))?;
    db.bump("snapshots").map_err(|error| refuse(500, error))?;
    Ok((200, signed))
}

/// When and for whom a snapshot was answered, as opposed to what it holds:
/// the cursors, the client's nonce, and both validity clocks. These sit
/// outside the content digest, and they are what an unchanged receipt signs
/// afresh (architecture §2: every refresh signs the client's nonce and a
/// cursor no older than the current revocation cursor).
fn snapshot_freshness(
    db: &CompanyDb,
    state: &ServiceState,
    trust_state: &TrustState,
    client_nonce: &str,
    now: &str,
) -> Result<serde_json::Map<String, Value>, (u16, ContractError)> {
    let revocation_cursor = db.revocation_cursor().map_err(|error| refuse(500, error))?;
    let valid_until = |seconds| crate::time::plus_seconds(now, seconds).unwrap_or_default();
    let mut fields = serde_json::Map::new();
    for (key, value) in [
        ("cursor", trust_state.cursor.to_string()),
        ("authority_cursor", trust_state.authority_cursor.clone()),
        ("service_cursor", trust_state.cursor.to_string()),
        ("revocation_cursor", revocation_cursor),
        ("client_nonce", client_nonce.to_owned()),
        ("issued_at", now.to_owned()),
        (
            "revocation_valid_until",
            valid_until(state.config.revocation_freshness_seconds),
        ),
        (
            "fact_valid_until",
            valid_until(state.config.default_fact_freshness_seconds),
        ),
    ] {
        fields.insert(key.to_owned(), Value::String(value));
    }
    Ok(fields)
}

/// A signed statement that the snapshot whose content digest the client
/// offered is still Company's answer for its scopes and repository, with
/// fresh cursors, nonce and validity clocks. The client keeps the content it
/// already verified and takes its freshness from this receipt.
#[allow(clippy::too_many_arguments)]
fn unchanged_receipt(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    trust_state: &TrustState,
    client_nonce: &str,
    repository: &str,
    content_digest: &str,
    now: &str,
) -> Handled {
    let mut receipt = snapshot_freshness(db, state, trust_state, client_nonce, now)?;
    receipt.insert(
        "schema".to_owned(),
        Value::String(SNAPSHOT_UNCHANGED_SCHEMA.to_owned()),
    );
    receipt.insert(
        "company_id".to_owned(),
        Value::String(state.config.company_id.clone()),
    );
    receipt.insert(
        "facts_scope".to_owned(),
        Value::String(if repository.is_empty() {
            String::new()
        } else {
            format!("repository:{repository}")
        }),
    );
    receipt.insert(
        "content_digest".to_owned(),
        Value::String(content_digest.to_owned()),
    );
    let receipt = Value::Object(receipt);
    charge_read(
        db,
        state,
        auth,
        1,
        crate::json::canonical_bytes(&receipt).len(),
    )?;
    let signed = state
        .root
        .sign_document("receipt", &receipt)
        .map_err(|error| refuse(500, error))?;
    db.bump("snapshots_unchanged")
        .map_err(|error| refuse(500, error))?;
    Ok((200, signed))
}

/// The immutable admitted `fact-event` documents whose authority scope the
/// token may read, each with the store cursor and the verification recorded
/// at admission. Unknown events ride along so a client sees the same Unknown
/// queue Company reduced.
/// How many admitted events one snapshot carries. The snapshot's `facts` are
/// Company's current view and are always complete; `events` are the inputs that
/// view reduced, and an append-only log has no upper bound. The reference deployment's Company
/// store reached 1.7 MB and the client's body ceiling refused every refresh --
/// the cache froze at the last snapshot that happened to fit, which is the worst
/// possible failure because it looks like nothing is wrong. Older events stay
/// reachable through `GET /events?since=`, which has always paged.
const SNAPSHOT_EVENT_LIMIT: usize = 400;
/// The schema of a signed "your snapshot is still current" receipt.
pub const SNAPSHOT_UNCHANGED_SCHEMA: &str = "kinbase-snapshot-unchanged/1";
/// And a byte budget, which is the ceiling that actually binds. The client
/// refuses a response over `MAX_BODY_BYTES * 4` (1 MiB); the rest of the
/// snapshot -- the current view, certificates, registry, revocation history --
/// is what a client needs to establish trust and must always fit, so the event
/// window gets what is left rather than the other way round. A count limit
/// alone let 400 multi-kilobyte architecture statements blow the body ceiling.
const SNAPSHOT_EVENT_BYTES: usize = 384 * 1024;
/// Newest revisions of a fact carried in a snapshot. `GET /facts/<id>` serves
/// the rest.
const FACT_VERSIONS_KEPT: usize = 3;

fn snapshot_events(
    db: &CompanyDb,
    index: &[super::view_cache::EventRef],
    since: i64,
) -> Result<(Vec<Value>, usize, String), ContractError> {
    // Newest first, so a truncated window carries the most recent history
    // rather than whichever kind sorted first. The cached index already holds
    // that order, of readable events only; already-sealed ones are skipped here.
    let candidates: Vec<&super::view_cache::EventRef> =
        index.iter().filter(|event| event.cursor > since).collect();
    let readable_count = candidates.len();
    // Load and size only the window that can be sent. Parsing the whole log to
    // keep at most SNAPSHOT_EVENT_LIMIT of it cost every snapshot the log's
    // size in memory, for a window the caller then discards when anything was
    // omitted.
    let window: Vec<&super::view_cache::EventRef> =
        candidates.into_iter().take(SNAPSHOT_EVENT_LIMIT).collect();
    let cursors: Vec<i64> = window.iter().map(|event| event.cursor).collect();
    let mut rows: BTreeMap<i64, (Value, String)> = db
        .events_at(&cursors)?
        .into_iter()
        .map(|(cursor, payload, verification)| (cursor, (payload, verification)))
        .collect();
    let mut selected: Vec<(i64, Value)> = Vec::new();
    let mut spent = 0usize;
    for event in window {
        let Some((payload, verification)) = rows.remove(&event.cursor) else {
            continue;
        };
        let record = json!({
            "cursor": event.cursor.to_string(),
            "kind": event.kind,
            "verification": verification,
            "document": payload
        });
        let size = crate::json::canonical_bytes(&record).len();
        if !selected.is_empty() && spent + size > SNAPSHOT_EVENT_BYTES {
            break;
        }
        spent += size;
        selected.push((event.cursor, record));
    }
    let omitted = readable_count - selected.len();
    // The client may seal up to the oldest event it actually received; anything
    // older was omitted and must still be reachable from `/events`.
    let sealed = selected
        .iter()
        .map(|(cursor, _)| *cursor)
        .min()
        .map(|cursor| (cursor - 1).max(since))
        .unwrap_or(since);
    selected.sort_by_key(|(cursor, _)| *cursor);
    Ok((
        selected.into_iter().map(|(_, value)| value).collect(),
        omitted,
        sealed.to_string(),
    ))
}

fn fact_versions_index(
    db: &CompanyDb,
    view: &crate::reducer::CurrentView,
    readable: &BTreeSet<String>,
) -> Result<Value, ContractError> {
    let mut map = serde_json::Map::new();
    for fact in &view.facts {
        map.insert(
            fact.fact_id.clone(),
            Value::Array(db.fact_versions(&fact.fact_id, readable)?),
        );
    }
    Ok(Value::Object(map))
}

/// The admitted event log, paged. A facts reader receives the bodies of
/// events in scopes it may read (this is where a snapshot's omitted history
/// is paged from), and nothing at all of an event in a scope it may not:
/// a withheld row still said that something was recorded, when, and under a
/// digest a guess could be checked against. Governance events, which belong to
/// no scope, and everything the administrative issuance capability sees, are
/// metadata with a payload digest: issuance cannot read fact bodies
/// (architecture §6).
fn events(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    trust_state: &TrustState,
    request: &Request,
) -> Handled {
    let reads_facts = auth.token.has_scope("facts:read");
    if !reads_facts {
        require_scope(auth, "admin:issue")?;
    }
    let readable = if reads_facts {
        readable_scopes(auth, trust_state)
    } else {
        BTreeSet::new()
    };
    let since = request
        .query
        .get("since")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(0);
    // SQLite reads a negative LIMIT as no limit at all.
    let limit = request
        .query
        .get("limit")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(200)
        .clamp(1, 1000);
    let scope_of = |row: &Value| {
        row.get("payload")
            .and_then(|payload| crate::json::get_str(payload, "authority_scope"))
            .unwrap_or_default()
            .to_owned()
    };
    // Filtered where it is read, so a page is short only at the end of the log
    // and what a reader may not be told of costs it nothing it could measure.
    let told_of = reads_facts.then_some(&readable);
    let mut rows = db
        .events_for(since, limit, told_of)
        .map_err(|error| refuse(500, error))?;
    for row in &mut rows {
        let scope = scope_of(row);
        if readable.contains(&scope) {
            continue;
        }
        if let Some(Value::Object(map)) = Some(&mut *row)
            && let Some(payload) = map.remove("payload")
        {
            map.insert(
                "payload_digest".to_owned(),
                Value::String(crate::json::digest(&payload)),
            );
            map.insert("payload_withheld".to_owned(), Value::Bool(true));
        }
    }
    // Event bodies are fact reads, under the same per-token budget as
    // /facts and /snapshot; a reader refused there was served here.
    if reads_facts {
        let bytes: usize = rows
            .iter()
            .filter_map(|row| row.get("payload"))
            .map(|payload| crate::json::canonical_bytes(payload).len())
            .sum();
        charge_read(db, state, auth, rows.len().max(1), bytes)?;
    }
    Ok((200, json!({"events": rows})))
}

fn publish_registry(
    db: &CompanyDb,
    auth: &AuthContext,
    trust_state: &TrustState,
    body: Option<Value>,
    now: &str,
) -> Handled {
    let _ = auth;
    let document = body.ok_or_else(|| {
        refuse(
            400,
            ContractError::invariant("a registry document body is required"),
        )
    })?;
    if crate::json::get_str(&document, "schema") != Some(crate::model::REGISTRY_SCHEMA) {
        return Err(refuse(
            400,
            ContractError::invariant(
                "registry document schema must be kinbase-authority-registry/1",
            ),
        ));
    }
    trust::verify_steward_document(trust_state, "authority-registry-entry", &document).map_err(
        |error| {
            refuse(
                if error.code == "SIGNATURE_INVALID" {
                    400
                } else {
                    403
                },
                error,
            )
        },
    )?;
    let entries = crate::json::get_array(&document, "entries").ok_or_else(|| {
        refuse(
            400,
            ContractError::invariant("registry document lacks entries"),
        )
    })?;
    for entry in entries {
        for field in ["authority_id", "scope", "public_key"] {
            if crate::json::get_str(entry, field)
                .unwrap_or_default()
                .is_empty()
            {
                return Err(refuse(
                    400,
                    ContractError::invariant(format!("registry entry lacks {field}")),
                ));
            }
        }
        let scope = crate::json::get_str(entry, "scope").unwrap_or_default();
        if scope.contains('*') || scope.contains('%') || scope.contains('?') {
            return Err(refuse(
                400,
                ContractError::invariant(
                    "registry scopes are exact strings; wildcards do not exist",
                ),
            ));
        }
        if entry.get("email").is_some()
            || entry.get("private_key").is_some()
            || entry.get("contact").is_some()
        {
            return Err(refuse(
                400,
                ContractError::integrity(
                    "PERSONAL_TAINT_BLOCKED",
                    "registry entries may not carry directory/contact data or private keys",
                    "Publish contact data through the directory endpoint and keep private keys out of the registry.",
                ),
            ));
        }
        PublicKey::from_hex(crate::json::get_str(entry, "public_key").unwrap_or_default())
            .map_err(|_| {
                refuse(
                    400,
                    ContractError::invariant(
                        "registry entry public_key is not a 64-hex Ed25519 key",
                    ),
                )
            })?;
    }
    let digest = crate::json::digest(&document);
    let event_id = format!("registry_{}", &digest[..40]);
    let published_cursor = crate::json::get_str(&document, "authority_cursor")
        .unwrap_or_default()
        .to_owned();
    if published_cursor.is_empty() {
        return Err(refuse(
            400,
            ContractError::invariant(
                "registry document lacks authority_cursor; a publication must say where it stands",
            ),
        ));
    }
    let outcome = with_immediate_transaction(db, || {
        // Publication only moves the registry forward. A registry document is
        // a steward's statement at one authority cursor, and its signature stays
        // valid forever: any token holder could fetch an old one and post it
        // again, and every entry added since came back as an R-10 revocation.
        // Decided here, inside the write transaction, against the service's own
        // record rather than the trust state read before the request.
        let latest = trust::published_registry(db).map_err(|error| refuse(500, error))?;
        let current = latest
            .as_ref()
            .map(|(_, cursor)| cursor.clone())
            .unwrap_or_default();
        if let Some(existing) = db
            .event_cursor(&event_id)
            .map_err(|error| refuse(500, error))?
        {
            // Identity, not cursor equality: the document posted again is the
            // one the service holds as current.
            if latest.as_ref().is_some_and(|(row, _)| *row == existing) {
                // The current document, posted again: the same receipt, no effects.
                return Ok((
                    200,
                    registry_receipt(db, &digest, entries.len(), existing, &published_cursor)?,
                ));
            }
            return Err(refuse(
                409,
                ContractError::refused(
                    "APPROVAL_REPLAY",
                    "this registry document was published before and has been superseded",
                    "Publish a newly signed registry at a newer authority_cursor.",
                ),
            ));
        }
        if !current.is_empty()
            && crate::reducer::cursor_order(&published_cursor, &current)
                != std::cmp::Ordering::Greater
        {
            return Err(refuse(
                409,
                ContractError::refused(
                    "APPROVAL_REPLAY",
                    format!(
                        "registry authority_cursor {published_cursor} does not advance past the published {current}"
                    ),
                    "Publish a newly signed registry at a newer authority_cursor.",
                ),
            ));
        }
        let previous_entries = db.registry_entries().map_err(|error| refuse(500, error))?;
        let cursor = match db
            .append_event(
                &event_id,
                "authority-registry-entry",
                "registry",
                &document,
                crate::json::get_str(&document, "signer").unwrap_or_default(),
                "verified",
                None,
            )
            .map_err(|error| refuse(500, error))?
        {
            Some(cursor) => cursor,
            None => db
                .event_cursor(&event_id)
                .map_err(|error| refuse(500, error))?
                .unwrap_or(0),
        };
        // R-10: republication at a strictly newer cursor without an entry is
        // that entry's revocation. The vanished key is recorded as a signed
        // revocation event with its own cursor and effective time, so every
        // client observing this cursor runs the architecture §3 cascade.
        let published: BTreeSet<(String, String)> = entries
            .iter()
            .map(|entry| {
                (
                    crate::json::get_str(entry, "authority_id")
                        .unwrap_or_default()
                        .to_owned(),
                    crate::json::get_str(entry, "scope")
                        .unwrap_or_default()
                        .to_owned(),
                )
            })
            .collect();
        let mut revoked_count = 0usize;
        for existing in db.registry_entries().map_err(|error| refuse(500, error))? {
            if crate::json::get_str(&existing, "status") != Some("active") {
                continue;
            }
            let identity = (
                crate::json::get_str(&existing, "authority_id")
                    .unwrap_or_default()
                    .to_owned(),
                crate::json::get_str(&existing, "scope")
                    .unwrap_or_default()
                    .to_owned(),
            );
            if published.contains(&identity) {
                continue;
            }
            let public_key = crate::json::get_str(&existing, "public_key")
                .unwrap_or_default()
                .to_owned();
            let mut retired = existing.clone();
            retired["status"] = Value::String("revoked".to_owned());
            db.upsert_registry_entry(&retired, cursor)
                .map_err(|error| refuse(500, error))?;
            revoked_count += 1;
            // Revocations name keys, not scopes. A key the new document still
            // lists under another scope stays authorized there (as the loop
            // below already holds); revoking it here withdrew it everywhere.
            if entries
                .iter()
                .any(|published| crate::json::get_str(published, "public_key") == Some(&public_key))
            {
                continue;
            }
            let revocation = json!({
                "schema": "kinbase-revocation/1",
                "revoked_key": public_key,
                "revoked_authority_id": identity.0,
                "scope": identity.1,
                "cursor": cursor.to_string(),
                "authority_cursor": crate::json::get_str(&document, "authority_cursor").unwrap_or_default(),
                "effective_at": now,
                "reason": "registry republication omitted the entry (R-10)",
                "signer": crate::json::get_str(&document, "signer").unwrap_or_default()
            });
            let revocation_id = format!("revocation_{}", &crate::json::digest(&revocation)[..40]);
            db.append_event(
                &revocation_id,
                "revocation",
                "revocation",
                &revocation,
                crate::json::get_str(&document, "signer").unwrap_or_default(),
                "verified",
                None,
            )
            .map_err(|error| refuse(500, error))?;
        }
        if revoked_count > 0 {
            db.set_meta("revocation_cursor", &cursor.to_string())
                .map_err(|error| refuse(500, error))?;
        }
        for entry in entries {
            let mut entry = entry.clone();
            if entry.get("status").is_none() {
                entry["status"] = Value::String("active".to_owned());
            }
            db.upsert_registry_entry(&entry, cursor)
                .map_err(|error| refuse(500, error))?;
        }
        // R-10: the steward republishing the registry without an entry (or
        // with a rotated key) is the revocation event; the cursor at which
        // the entry vanished is the revocation cursor, and the §3 cascade
        // runs from it.
        let listed = |entry: &Value| {
            entries.iter().any(|published| {
                crate::json::get_str(published, "authority_id")
                    == crate::json::get_str(entry, "authority_id")
                    && crate::json::get_str(published, "scope")
                        == crate::json::get_str(entry, "scope")
            })
        };
        let mut revoked_keys: BTreeSet<String> = BTreeSet::new();
        let mut revoked_scopes: BTreeSet<(String, String)> = BTreeSet::new();
        for entry in &previous_entries {
            if crate::json::get_str(entry, "status") != Some("active") {
                continue;
            }
            let key = crate::json::get_str(entry, "public_key").unwrap_or_default();
            let rotated = entries.iter().any(|published| {
                crate::json::get_str(published, "authority_id")
                    == crate::json::get_str(entry, "authority_id")
                    && crate::json::get_str(published, "scope")
                        == crate::json::get_str(entry, "scope")
                    && crate::json::get_str(published, "public_key") != Some(key)
            });
            if listed(entry) && !rotated {
                continue;
            }
            if !listed(entry) {
                db.mark_registry_entry_revoked(
                    crate::json::get_str(entry, "authority_id").unwrap_or_default(),
                    crate::json::get_str(entry, "scope").unwrap_or_default(),
                    cursor,
                )
                .map_err(|error| refuse(500, error))?;
            }
            // A key still listed under another exact scope stays authorized
            // there; only a key no published entry carries is revoked. What
            // it warranted in the scope it lost is withdrawn all the same:
            // otherwise a dropped scope kept every fact it had admitted current.
            let scope = crate::json::get_str(entry, "scope").unwrap_or_default();
            let still_listed = entries
                .iter()
                .any(|published| crate::json::get_str(published, "public_key") == Some(key));
            let still_in_scope = entries.iter().any(|published| {
                crate::json::get_str(published, "public_key") == Some(key)
                    && crate::json::get_str(published, "scope") == Some(scope)
            });
            if !still_listed {
                revoked_keys.insert(key.to_owned());
            } else if !still_in_scope {
                revoked_scopes.insert((key.to_owned(), scope.to_owned()));
            }
        }
        for key in &revoked_keys {
            let revocation = json!({
                "schema": crate::model::REVOCATION_SCHEMA,
                "revoked_key": key,
                "authority_cursor": published_cursor,
                "effective_at": now,
                "derived_from": event_id,
                "reason": "entry absent from the steward-republished authority registry"
            });
            let revocation_id = format!(
                "revocation_{}",
                &crate::hash::sha256_text(&format!("{key}\0{published_cursor}"))[..40]
            );
            let revocation_cursor = db
                .append_event(
                    &revocation_id,
                    "revocation",
                    "revocation",
                    &revocation,
                    crate::json::get_str(&document, "signer").unwrap_or_default(),
                    "verified",
                    None,
                )
                .map_err(|error| refuse(500, error))?
                .unwrap_or(cursor);
            revocation_cascade(
                db,
                key,
                None,
                revocation_cursor,
                &published_cursor,
                now,
                &digest,
            )?;
        }
        for (key, scope) in &revoked_scopes {
            let revocation = json!({
                "schema": crate::model::REVOCATION_SCHEMA,
                "revoked_key": key,
                "revoked_scope": scope,
                "authority_cursor": published_cursor,
                "effective_at": now,
                "derived_from": event_id,
                "reason": "entry absent from the steward-republished authority registry; the key stays registered under other scopes"
            });
            let revocation_id = format!(
                "revocation_{}",
                &crate::hash::sha256_text(&format!("{key}\0{scope}\0{published_cursor}"))[..40]
            );
            let revocation_cursor = db
                .append_event(
                    &revocation_id,
                    "revocation",
                    "revocation",
                    &revocation,
                    crate::json::get_str(&document, "signer").unwrap_or_default(),
                    "verified",
                    None,
                )
                .map_err(|error| refuse(500, error))?
                .unwrap_or(cursor);
            revocation_cascade(
                db,
                key,
                Some(scope),
                revocation_cursor,
                &published_cursor,
                now,
                &digest,
            )?;
        }
        db.audit(
            "registry-published",
            &json!({"digest": digest, "entries": entries.len(), "cursor": cursor, "revoked": revoked_count, "revoked_keys": revoked_keys.len(), "revoked_scopes": revoked_scopes.len()}),
        )
        .map_err(|error| refuse(500, error))?;
        Ok((
            201,
            registry_receipt(db, &digest, entries.len(), cursor, &published_cursor)?,
        ))
    });
    if let Err((_, error)) = &outcome
        && error.code == "APPROVAL_REPLAY"
    {
        // A refused replay is itself worth knowing about; the transaction
        // that decided it has rolled back, so the record is written after.
        let _ = db.audit(
            "registry-publication-refused",
            &json!({"digest": digest, "authority_cursor": published_cursor, "reason": error.message}),
        );
    }
    outcome
}

/// The receipt of one registry publication, read back from the row that
/// recorded it, so a retry of the current document answers with the bytes the
/// first post did rather than a receipt stamped with the retry's own clock.
fn registry_receipt(
    db: &CompanyDb,
    digest: &str,
    entries: usize,
    cursor: i64,
    authority_cursor: &str,
) -> Result<Value, (u16, ContractError)> {
    let recorded_at = db
        .all_events(cursor - 1, 1)
        .map_err(|error| refuse(500, error))?
        .first()
        .and_then(|row| crate::json::get_str(row, "recorded_at"))
        .unwrap_or_default()
        .to_owned();
    Ok(json!({
        "schema": crate::model::RECEIPT_SCHEMA,
        "status": "published",
        "registry_digest": digest,
        "entries": entries,
        "cursor": cursor.to_string(),
        "authority_cursor": authority_cursor,
        "recorded_at": recorded_at
    }))
}

fn directory_write(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    trust_state: &TrustState,
    body: Option<Value>,
    now: &str,
) -> Handled {
    require_scope(auth, "admin:issue")?;
    let document = body.ok_or_else(|| {
        refuse(
            400,
            ContractError::invariant("a directory document is required"),
        )
    })?;
    trust::verify_steward_document(trust_state, "authority-registry-entry", &document)
        .map_err(|error| refuse(403, error))?;
    let authority_id = crate::json::get_str(&document, "authority_id").unwrap_or_default();
    let retention = crate::time::plus_seconds(now, state.config.directory_retention_seconds)
        .unwrap_or_default();
    db.upsert_directory(
        authority_id,
        crate::json::get_str(&document, "display_name").unwrap_or_default(),
        crate::json::get_str(&document, "contact").unwrap_or_default(),
        &retention,
    )
    .map_err(|error| refuse(500, error))?;
    Ok((
        201,
        json!({"status": "recorded", "authority_id": authority_id, "retention_until": retention}),
    ))
}

fn post_question(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    trust_state: &TrustState,
    body: Option<Value>,
    now: &str,
) -> Handled {
    require_scope(auth, "questions:write")?;
    let document = body.ok_or_else(|| {
        refuse(
            400,
            ContractError::invariant("a question document is required"),
        )
    })?;
    let scope = crate::json::get_str(&document, "authority_scope")
        .or(crate::json::get_str(&document, "scope"))
        .unwrap_or_default()
        .to_owned();
    let question_text = crate::json::get_str(&document, "question")
        .unwrap_or_default()
        .to_owned();
    if scope.is_empty() || question_text.is_empty() {
        return Err(refuse(
            400,
            ContractError::invariant("a question requires authority_scope and question"),
        ));
    }
    // A question already asked is answered for as it stands, before the registry
    // is read: who owns the scope now is not part of whether it was asked.
    if let Some(posted) = crate::json::get_str(&document, "question_id")
        && let Some((_, existing)) = own_question(db, &auth.client_key, posted)?
    {
        return Ok((
            200,
            json!({"status": "already-queued", "question": existing}),
        ));
    }
    let authority = trust_state
        .authority_for_scope(&scope)
        .map_err(|error| refuse(409, error))?
        .ok_or_else(|| {
            refuse(
                404,
                ContractError::degraded(
                    "UNKNOWN_OWNER_UNRESOLVED",
                    format!("no registered authority owns the exact scope {scope}"),
                    "The Company steward must register an authority for the scope; a Company-steward Unknown was opened.",
                ),
            )
        });
    let authority = match authority {
        Ok(authority) => authority,
        Err((status, error)) => {
            // Registry gap becomes a Company-steward Unknown.
            let unknown = json!({
                "unknown_id": format!("unknown_registry_{}", &crate::hash::sha256_text(&scope)[..24]),
                "scope": scope,
                "owner_identity": "company-steward",
                "owner_role": "company-steward",
                "status": "open",
                "question": format!("Register exactly one authority for scope {scope}"),
                "response_due_at": crate::time::plus_seconds(now, 24 * 3600).unwrap_or_default(),
                "kind": "registry"
            });
            db.upsert_unknown(&unknown, "registry")
                .map_err(|error| refuse(500, error))?;
            return Err((status, error));
        }
    };
    let authority_id = crate::json::get_str(&authority, "authority_id")
        .unwrap_or_default()
        .to_owned();
    if let Some(supplied) = crate::json::get_str(&document, "authority_id") {
        if supplied != authority_id {
            return Err(refuse(
                403,
                ContractError::refused(
                    "AUTHORITY_WRONG_SCOPE",
                    "supplied authority does not own the exact scope",
                    "Address the registered authority for the scope.",
                ),
            ));
        }
    }
    let question_id = crate::json::get_str(&document, "question_id")
        .map(str::to_owned)
        .unwrap_or_else(|| {
            format!(
                "question_{}",
                &crate::hash::sha256_text(&format!("{scope}\0{question_text}\0{now}"))[..24]
            )
        });
    let asked_as = question_id;
    let question_id = stored_question_id(&auth.client_key, &asked_as);
    let due = crate::json::get_str(&document, "response_due_at")
        .map(str::to_owned)
        .unwrap_or_else(|| crate::time::plus_seconds(now, 24 * 3600).unwrap_or_default());
    let stored = json!({
        "schema": crate::model::QUESTION_SCHEMA,
        "question_id": question_id,
        // What the client called it, so an answer that names that finds it.
        "asked_as": asked_as,
        "unknown_id": document.get("unknown_id").cloned().unwrap_or(Value::Null),
        "authority_id": authority_id,
        "authority_scope": scope,
        "question_kind": crate::json::get_str(&document, "question_kind").unwrap_or("architecture"),
        "decision": document.get("decision").cloned().unwrap_or(Value::Null),
        "evidence_examined": document.get("evidence_examined").cloned().unwrap_or(Value::Array(Vec::new())),
        "remaining_alternatives": document.get("remaining_alternatives").cloned().unwrap_or(Value::Array(Vec::new())),
        "distortion_if_wrong": document.get("distortion_if_wrong").cloned().unwrap_or(Value::Null),
        "question": question_text,
        "task_id": document.get("task_id").cloned().unwrap_or(Value::Null),
        "created_at": now,
        "response_due_at": due,
        "expiry_policy": crate::model::normalize_policy(crate::json::get_str(&document, "expiry_policy").unwrap_or("block_dependent_decision"))
    });
    let delivery = json!({"channel": authority.get("channel").cloned().unwrap_or(Value::Null), "status": "queued", "queued_at": now});
    let _ = state;
    with_immediate_transaction(db, || {
        if let Some((_, existing)) = own_question(db, &auth.client_key, &asked_as)? {
            return Ok((
                200,
                json!({"status": "already-queued", "question": existing}),
            ));
        }
        db.insert_question(&stored, &auth.client_key, &delivery)
            .map_err(|error| refuse(500, error))?;
        db.append_event(
            &format!("question_event_{question_id}"),
            "question",
            "question",
            &stored,
            &auth.client_key,
            "verified",
            None,
        )
        .map_err(|error| refuse(500, error))?;
        db.bump("questions").map_err(|error| refuse(500, error))?;
        Ok((
            201,
            json!({
                "status": "queued",
                "question_id": question_id,
                "authority_id": authority_id,
                "authority_scope": stored["authority_scope"],
                "channel": authority.get("channel").cloned().unwrap_or(Value::Null),
                "response_due_at": stored["response_due_at"]
            }),
        ))
    })
}

fn post_answer(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    trust_state: &TrustState,
    body: Option<Value>,
    now: &str,
) -> Handled {
    // Architecture §6: the ordinary facts token (which may write questions)
    // cannot post an answer; only an answer-scoped token can.
    if !auth.token.has_scope("answers:write") {
        return Err(auth_refusal_403());
    }
    let document = body.ok_or_else(|| {
        refuse(
            400,
            ContractError::invariant("an answer document is required"),
        )
    })?;
    let signer = PublicKey::verify_document("answer", &document);
    let named = crate::json::get_str(&document, "question_id").unwrap_or_default();
    let (question_id, question) = answered_question(db, trust_state, named, signer.as_ref())?
        .ok_or_else(|| refuse(404, ContractError::invariant("question not found")))?;
    let scope = crate::json::get_str(&question, "authority_scope")
        .unwrap_or_default()
        .to_owned();
    let authority = trust_state
        .authority_for_scope(&scope)
        .map_err(|error| refuse(409, error))?
        .ok_or_else(|| {
            refuse(
                409,
                ContractError::degraded(
                    "UNKNOWN_OWNER_UNRESOLVED",
                    "no registered authority owns the question scope",
                    "The Company steward must repair the registry.",
                ),
            )
        })?;
    let expected_key = crate::json::get_str(&authority, "public_key").unwrap_or_default();
    let expected_id = crate::json::get_str(&authority, "authority_id").unwrap_or_default();
    // The registry signer must have produced the signature (C26: key file is informational).
    let key = signer.ok_or_else(|| {
        refuse(
            400,
            ContractError::integrity(
                "SIGNATURE_INVALID",
                "answer signature failed",
                "Quarantine the answer and contact the named authority.",
            ),
        )
    })?;
    if key.to_hex() != expected_key {
        db.bump("answers_refused_wrong_scope")
            .map_err(|error| refuse(500, error))?;
        return Err(refuse(
            403,
            ContractError::refused(
                "AUTHORITY_WRONG_SCOPE",
                "answer signer does not own the exact question scope",
                "Route the answer through the registered in-scope authority; role prestige cannot widen scope.",
            ),
        ));
    }
    if let Some(supplied) = crate::json::get_str(&document, "authority_id") {
        if supplied != expected_id {
            return Err(refuse(
                403,
                ContractError::refused(
                    "AUTHORITY_WRONG_SCOPE",
                    "answer names another authority",
                    "Use the registered authority id for the scope.",
                ),
            ));
        }
    }
    let answer_text = crate::json::get_str(&document, "answer").unwrap_or_default();
    if answer_text.is_empty() {
        return Err(refuse(
            400,
            ContractError::invariant("answer text is required"),
        ));
    }
    if crate::scanner::hard_blocked(answer_text) {
        return Err(refuse(
            403,
            ContractError::integrity(
                "PERSONAL_TAINT_BLOCKED",
                "hard-blocking material reached Company admission",
                "Keep the source private; provide a minimized answer.",
            ),
        ));
    }
    if document.get("contains_code") == Some(&Value::Bool(true)) || looks_like_code(answer_text) {
        return Err(refuse(
            400,
            ContractError::refused(
                "CONFIG_INVARIANT",
                "answers carry fact and rationale only, never code or a solution",
                "Remove code from the answer.",
            ),
        ));
    }
    with_immediate_transaction(db, || {
        let existing = db
            .answers_for_question(&question_id)
            .map_err(|error| refuse(500, error))?;
        let parents: Vec<String> = crate::json::get_array(&document, "parents")
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let mut supersedes: Option<String> = None;
        let mut conflict = false;
        if !existing.is_empty() {
            let prior_ids: Vec<String> = existing
                .iter()
                .filter_map(|answer| crate::json::get_str(answer, "answer_id").map(str::to_owned))
                .collect();
            if let Some(parent) = parents.iter().find(|parent| {
                prior_ids.iter().any(|id| {
                    id == *parent || parent.ends_with(id.as_str()) || id.ends_with(parent.as_str())
                })
            }) {
                supersedes = Some(parent.clone());
            } else if parents.iter().any(|parent| parent.contains('#')) {
                // "<qid>#1" style parent references the first answer.
                supersedes = prior_ids.first().cloned();
            } else {
                conflict = true;
            }
        }
        let answer_id = crate::json::get_str(&document, "answer_id")
            .map(str::to_owned)
            .unwrap_or_else(|| format!("answer_{}", &crate::json::digest(&document)[..24]));
        let mut stored = document.clone();
        stored["answer_id"] = Value::String(answer_id.clone());
        stored["authority_scope"] = Value::String(scope.clone());
        stored["authority_id"] = Value::String(expected_id.to_owned());
        if stored.get("answered_at").is_none() {
            stored["answered_at"] = Value::String(now.to_owned());
        }
        let cursor = db
            .append_event(
                &format!("answer_event_{answer_id}"),
                "answer",
                "answer",
                &stored,
                &key.to_hex(),
                "verified",
                None,
            )
            .map_err(|error| refuse(500, error))?
            .unwrap_or(0);
        db.insert_answer(&question_id, &stored, cursor, supersedes.as_deref())
            .map_err(|error| refuse(500, error))?;
        // The admitted answer is a Company observation and fact event closing the Unknown.
        let rationale = crate::json::get_str(&document, "rationale").unwrap_or_default();
        let mut fact = json!({
            "schema": crate::model::EVENT_SCHEMA,
            "event_id": format!("evt_answer_{}", &answer_id.trim_start_matches("answer_")[..24.min(answer_id.trim_start_matches("answer_").len())]),
            "store_kind": "company",
            "authority_id": expected_id,
            "authority_scope": scope,
            "fact_id": crate::model::fact_id("company", &scope, answer_text),
            "logical_key": crate::json::get_str(&question, "logical_key").map(str::to_owned).unwrap_or_else(|| crate::model::logical_key("company", &scope, &question_id)),
            "atom_kind": "decision",
            "scope": scope,
            "statement": answer_text,
            "evidence_refs": [question_id.clone(), answer_id.clone()],
            "asserted_at": now,
            "effective_from": now,
            "disposition": "accepted",
            "distortion": {"trigger": crate::json::get_str(&question, "decision").unwrap_or("dependent decision"), "loss_if_absent": 9000, "rationale": rationale},
            "parents": supersedes.iter().cloned().collect::<Vec<_>>(),
            "supersedes": [],
            "redundancy_with": [],
            "complements": [],
            "company_refs": [],
            "authority_snapshot_cursor": cursor.to_string(),
            "confidence": 9800,
            "unresolved_uncertainty": null
        });
        if let Some(prior) = supersedes.as_ref().and_then(|id| {
            existing.iter().find(|answer| {
                crate::json::get_str(answer, "answer_id") == Some(id.as_str()) || id.contains('#')
            })
        }) {
            let prior_id = crate::json::get_str(prior, "answer_id").unwrap_or_default();
            fact["supersedes"] = json!([format!(
                "evt_answer_{}",
                &prior_id.trim_start_matches("answer_")
                    [..24.min(prior_id.trim_start_matches("answer_").len())]
            )]);
        }
        let signed_fact = state
            .root
            .sign_document("fact-event", &fact)
            .map_err(|error| refuse(500, error))?;
        let fact_event = FactEvent::from_value(&signed_fact)
            .map_err(|error| refuse(500, ContractError::internal(error)))?;
        let fact_cursor = db
            .append_event(
                &fact_event.event_id,
                "fact-event",
                "fact-event",
                &signed_fact,
                &fact_event.signer,
                if conflict { "verified" } else { "verified" },
                Some(&key.to_hex()),
            )
            .map_err(|error| refuse(500, error))?
            .unwrap_or(cursor);
        db.record_fact_version(
            &fact_event.fact_id,
            &fact_event.semantic_digest(),
            &fact_event.event_id,
            fact_cursor,
        )
        .map_err(|error| refuse(500, error))?;
        let status = if conflict { "conflict" } else { "answered" };
        db.set_question_status(&question_id, status)
            .map_err(|error| refuse(500, error))?;
        if let Some(unknown_id) = crate::json::get_str(&question, "unknown_id") {
            if let Some(mut unknown) = db
                .unknown(unknown_id, &scope)
                .map_err(|error| refuse(500, error))?
            {
                unknown["status"] = Value::String(if conflict {
                    "open".to_owned()
                } else {
                    "closed".to_owned()
                });
                unknown["closure_evidence"] =
                    json!([answer_id.clone(), fact_event.event_id.clone()]);
                db.upsert_unknown(&unknown, "answer")
                    .map_err(|error| refuse(500, error))?;
            }
        }
        db.bump("answers").map_err(|error| refuse(500, error))?;
        Ok((
            201,
            json!({
                "status": status,
                "answer_id": answer_id,
                "question_id": question_id,
                "authority_id": expected_id,
                "fact_id": fact_event.fact_id,
                "closure_event_id": fact_event.event_id,
                "cursor": fact_cursor.to_string(),
                "supersedes": supersedes,
                "conflict": conflict
            }),
        ))
    })
}

fn looks_like_code(text: &str) -> bool {
    let markers = [
        "```", "def ", "class ", "fn ", "import ", "#include", "return ", "=> {", ");", "};",
    ];
    let hits = markers
        .iter()
        .filter(|marker| text.contains(*marker))
        .count();
    hits >= 2
}

fn post_unknown(
    db: &CompanyDb,
    auth: &AuthContext,
    trust_state: &TrustState,
    body: Option<Value>,
    now: &str,
) -> Handled {
    require_scope(auth, "questions:write")?;
    let document = body.ok_or_else(|| {
        refuse(
            400,
            ContractError::invariant("an unknown-event document is required"),
        )
    })?;
    let unknown = crate::model::UnknownEvent::from_value(&document).map_err(|error| {
        refuse(
            400,
            ContractError::invariant(format!("unknown-event does not parse ({error})")),
        )
    })?;
    let signer = unknown.verify_signature().ok_or_else(|| {
        refuse(
            400,
            ContractError::integrity(
                "SIGNATURE_INVALID",
                "unknown-event signature failed",
                "Sign the Unknown with the client key.",
            ),
        )
    })?;
    // An Unknown's id is derived from its statement, so a guess can name one that
    // is already open in a scope the poster cannot read. That one stays as it
    // is, and the poster is answered as if there were none.
    let hidden = !readable_scopes(auth, trust_state).contains(super::db::unknown_scope(&document));
    let held = db
        .holds_unknown(&unknown.fact_id, super::db::unknown_scope(&document))
        .map_err(|error| refuse(500, error))?;
    db.append_event(
        &unknown.event_id,
        "unknown-event",
        "unknown-event",
        &document,
        &signer.to_hex(),
        "verified",
        Some(&auth.client_key),
    )
    .map_err(|error| refuse(500, error))?;
    let mut record = document.clone();
    record["unknown_id"] = Value::String(unknown.fact_id.clone());
    if !(hidden && held) {
        db.upsert_unknown(
            &record,
            crate::json::get_str(&document, "kind").unwrap_or("client"),
        )
        .map_err(|error| refuse(500, error))?;
    }
    Ok((
        201,
        json!({"status": "recorded", "unknown_id": unknown.fact_id, "response_due_at": unknown.response_due_at, "recorded_at": now}),
    ))
}

fn issue_certificate(
    db: &CompanyDb,
    state: &ServiceState,
    auth: &AuthContext,
    trust_state: &TrustState,
    body: Option<Value>,
    now: &str,
) -> Handled {
    require_scope(auth, "admin:issue")?;
    let request = body.ok_or_else(|| {
        refuse(
            400,
            ContractError::invariant("a certificate request is required"),
        )
    })?;
    let hint = crate::json::get_str(&request, "discovery_hint").map(str::to_owned);
    let repository_uuid = crate::json::get_str(&request, "repository_uuid")
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    if let Some(hint) = &hint {
        let existing = db
            .certificates_for_hint(hint)
            .map_err(|error| refuse(500, error))?;
        if let Some(certificate) = existing.first() {
            if crate::json::get_str(certificate, "repository_uuid")
                != Some(repository_uuid.as_str())
                && request.get("lineage_parent_uuid").is_none()
            {
                return Ok((
                    200,
                    json!({
                        "status": "existing",
                        "certificate": super::db::signed_certificate(certificate),
                        "certificate_digest": crate::json::digest(&super::db::signed_certificate(certificate)),
                    }),
                ));
            }
        }
    }
    let mut document = json!({
        "schema": crate::model::CERTIFICATE_SCHEMA,
        "repository_uuid": repository_uuid,
        "issued_at": now,
        "company_id": state.config.company_id
    });
    if let Some(parent) = request.get("lineage_parent_uuid") {
        document["lineage_parent_uuid"] = parent.clone();
    }
    let signed = state
        .root
        .sign_document("repo-certificate", &document)
        .map_err(|error| refuse(500, error))?;
    let event_id = format!("certificate_{repository_uuid}");
    let cursor = db
        .append_event(
            &event_id,
            "repo-certificate",
            "certificate",
            &signed,
            &state.root.public().to_hex(),
            "verified",
            None,
        )
        .map_err(|error| refuse(500, error))?
        .unwrap_or(trust_state.cursor);
    db.upsert_certificate(&signed, hint.as_deref(), cursor)
        .map_err(|error| refuse(500, error))?;
    Ok((
        201,
        json!({"status": "issued", "certificate": signed, "certificate_digest": crate::json::digest(&signed), "cursor": cursor.to_string()}),
    ))
}

fn post_manifest(
    db: &CompanyDb,
    _auth: &AuthContext,
    trust_state: &TrustState,
    body: Option<Value>,
    now: &str,
) -> Handled {
    // Ruling C6: no token scope is demanded, but the manifest signer itself
    // must be the active registered maintainer for codebase:<repository_uuid>.
    let document = body.ok_or_else(|| {
        refuse(
            400,
            ContractError::invariant("a manifest document is required"),
        )
    })?;
    if crate::json::get_str(&document, "schema") != Some(crate::model::MANIFEST_SCHEMA) {
        return Err(refuse(
            400,
            ContractError::invariant("manifest schema must be kinbase-manifest/1"),
        ));
    }
    let key = PublicKey::verify_document("manifest", &document).ok_or_else(|| {
        refuse(
            400,
            ContractError::integrity(
                "SIGNATURE_INVALID",
                "manifest signature failed",
                "Sign the manifest with the registered maintainer key.",
            ),
        )
    })?;
    let repository_uuid = crate::json::get_str(&document, "repository_uuid")
        .unwrap_or_default()
        .to_owned();
    let maintainer_scope = format!("codebase:{repository_uuid}");
    let registered_maintainer = trust_state.registry.iter().any(|entry| {
        crate::json::get_str(entry, "scope") == Some(maintainer_scope.as_str())
            && crate::json::get_str(entry, "public_key") == Some(key.to_hex().as_str())
            && crate::json::get_str(entry, "status") == Some("active")
    });
    if !registered_maintainer {
        return Err(refuse(
            403,
            ContractError::refused(
                "AUTHORITY_WRONG_SCOPE",
                "manifest signer is not the registered maintainer for this codebase",
                "Register the exact maintainer key with scope codebase:<uuid>.",
            ),
        ));
    }
    let branch = crate::json::get_str(&document, "branch")
        .unwrap_or("main")
        .to_owned();
    let count = crate::json::get_u64(&document, "event_count").unwrap_or(0) as i64;
    let revision = crate::json::get_str(&document, "observed_default_branch_revision")
        .unwrap_or_default()
        .to_owned();
    let rollback =
        document.get("rollback_event").is_some() || document.get("rewrite_event").is_some();
    let digest = crate::json::digest(&document);
    let transaction: Result<(u16, Value), (u16, ContractError)> = (|| {
        db.connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|error| {
                refuse(
                    500,
                    ContractError::internal(format!("begin manifest admission: {error}")),
                )
            })?;
        let latest = db
            .latest_manifest_observation(&repository_uuid, &branch)
            .map_err(|error| refuse(500, error))?;
        if let Some(latest) = &latest {
            if latest
                .get("observed_default_branch_revision")
                .and_then(Value::as_str)
                == Some(revision.as_str())
            {
                return Ok((
                    200,
                    json!({
                        "status": "existing",
                        "observation_id": latest.get("observation_id").cloned().unwrap_or(Value::Null),
                        "manifest_digest": latest.get("manifest_digest").cloned().unwrap_or(Value::Null),
                        "recorded_at": latest.get("observed_at").cloned().unwrap_or(Value::Null)
                    }),
                ));
            }
            let prior = latest
                .get("event_count")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if count < prior
                && !rollback
                && crate::json::get_str(latest, "status") == Some("current")
            {
                return Err(refuse(
                    409,
                    ContractError::refused(
                        "MANIFEST_HEAD_REGRESSION",
                        format!(
                            "published reachable lineage lowers the event count from {prior} to {count} without a signed rewrite event"
                        ),
                        "Supply a maintainer-signed rollback/rewrite event (atom_kind rollback_exception) or correct the publication.",
                    ),
                ));
            }
        }
        let cursor = db
            .append_event(
                &format!("manifest_{digest}"),
                "manifest",
                "manifest-observation",
                &document,
                &key.to_hex(),
                "verified",
                None,
            )
            .map_err(|error| refuse(500, error))?
            .unwrap_or(trust_state.cursor);
        let id = db
            .insert_manifest_observation(&document, cursor)
            .map_err(|error| refuse(500, error))?;
        db.audit("manifest-recorded", &json!({"digest": digest, "repository_uuid": repository_uuid, "branch": branch, "revision": revision}))
            .map_err(|error| refuse(500, error))?;
        Ok((
            201,
            json!({"status": "recorded", "observation_id": id, "manifest_digest": digest, "cursor": cursor.to_string(), "recorded_at": now}),
        ))
    })();
    let result = match transaction {
        Ok(result) => match db.connection.execute_batch("COMMIT") {
            Ok(()) => Ok(result),
            Err(error) => {
                let _ = db.connection.execute_batch("ROLLBACK");
                Err(refuse(
                    500,
                    ContractError::internal(format!("commit manifest admission: {error}")),
                ))
            }
        },
        Err(error) => {
            let _ = db.connection.execute_batch("ROLLBACK");
            Err(error)
        }
    };
    result
}
fn steward_event(
    db: &CompanyDb,
    auth: &AuthContext,
    trust_state: &TrustState,
    body: Option<Value>,
    message_type: &str,
    kind: &str,
    now: &str,
) -> Handled {
    require_scope(auth, "admin:issue")?;
    let document = body.ok_or_else(|| {
        refuse(
            400,
            ContractError::invariant(format!("a {kind} document is required")),
        )
    })?;
    trust::verify_steward_document(trust_state, message_type, &document)
        .map_err(|error| refuse(403, error))?;
    let digest = crate::json::digest(&document);
    let event_id = format!("{kind}_{}", &digest[..40]);
    with_immediate_transaction(db, || {
        let cursor = db
            .append_event(
                &event_id,
                message_type,
                kind,
                &document,
                crate::json::get_str(&document, "signer").unwrap_or_default(),
                "verified",
                None,
            )
            .map_err(|error| refuse(500, error))?
            .unwrap_or(trust_state.cursor);
        if kind == "revocation" {
            let revoked = crate::json::get_str(&document, "revoked_key").unwrap_or_default();
            revocation_cascade(db, revoked, None, cursor, &cursor.to_string(), now, &digest)?;
        }
        Ok((
            201,
            json!({"status": "recorded", "kind": kind, "cursor": cursor.to_string(), "digest": digest}),
        ))
    })
}

/// Compromise response (architecture §3): advance the revocation cursor,
/// enumerate the facts the revoked key warranted, emit destination-owned
/// apology Unknowns, and record the immutable unreachable-clone residual.
fn revocation_cascade(
    db: &CompanyDb,
    revoked: &str,
    scope: Option<&str>,
    cursor: i64,
    authority_cursor: &str,
    now: &str,
    digest: &str,
) -> Result<(), (u16, ContractError)> {
    db.set_meta("revocation_cursor", &cursor.to_string())
        .map_err(|error| refuse(500, error))?;
    let mut affected = 0usize;
    for (_, payload, verification) in db
        .events_of_kind("fact-event")
        .map_err(|error| refuse(500, error))?
    {
        if verification == "verified"
            && crate::json::get_str(&payload, "signer") == Some(revoked)
            && scope.is_none_or(|scope| {
                crate::json::get_str(&payload, "authority_scope") == Some(scope)
            })
        {
            affected += 1;
            let fact_id = crate::json::get_str(&payload, "fact_id").unwrap_or_default();
            let unknown = json!({
                "unknown_id": format!("unknown_apology_{}", &crate::hash::sha256_text(&format!("{revoked}\0{fact_id}"))[..24]),
                "scope": crate::json::get_str(&payload, "authority_scope").unwrap_or_default(),
                "owner_identity": "company-steward",
                "owner_role": "company-steward",
                "status": "open",
                "question": format!("Fact {fact_id} was warranted by a key revoked at authority cursor {authority_cursor}; does an independently admissible support still establish it?"),
                "response_due_at": crate::time::plus_seconds(now, 24 * 3600).unwrap_or_default(),
                "affected_fact_id": fact_id,
                "kind": "apology"
            });
            db.upsert_unknown(&unknown, "apology")
                .map_err(|error| refuse(500, error))?;
        }
    }
    let mut residual = json!({
        "schema": "kinbase-unreachable-clone-residual/1",
        "revoked_key": revoked,
        "cursor": cursor.to_string(),
        "authority_cursor": authority_cursor,
        "affected_fact_count": affected,
        "max_offline_revocation_freshness_seconds": 900,
        "statement": "unknown clones may keep projecting until they sync or their revocation freshness window expires"
    });
    let residual_key = match scope {
        Some(scope) => {
            residual["revoked_scope"] = Value::String(scope.to_owned());
            format!("{revoked}\0{scope}\0{digest}")
        }
        None => format!("{revoked}\0{digest}"),
    };
    db.append_event(
        &format!(
            "residual_{}",
            &crate::hash::sha256_text(&residual_key)[..32]
        ),
        "revocation",
        "unreachable_clone_residual",
        &residual,
        "company-service",
        "verified",
        None,
    )
    .map_err(|error| refuse(500, error))?;
    Ok(())
}

fn issue_token(db: &CompanyDb, auth: &AuthContext, body: Option<Value>, now: &str) -> Handled {
    require_scope(auth, "admin:issue")?;
    let request =
        body.ok_or_else(|| refuse(400, ContractError::invariant("a token request is required")))?;
    let scopes: Vec<String> = crate::json::get_array(&request, "scopes")
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let authority_scopes: Vec<String> = crate::json::get_array(&request, "authority_scopes")
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if scopes
        .iter()
        .chain(authority_scopes.iter())
        .any(|scope| scope.is_empty() || scope.contains('*') || scope.contains('%'))
    {
        return Err(refuse(
            400,
            ContractError::invariant(
                "scopes are exact strings; wildcard and empty entries are refused",
            ),
        ));
    }
    if scopes.iter().any(|scope| scope == "admin:issue") && authority_scopes.iter().any(|_| true) {
        return Err(refuse(
            400,
            ContractError::invariant("administrative issuance cannot carry fact body read scopes"),
        ));
    }
    let token = format!("facts-{}", &crate::crypto::random_token()[..40]);
    let scope_refs: Vec<&str> = scopes.iter().map(String::as_str).collect();
    db.register_token(
        &token,
        "issued",
        &scope_refs,
        &authority_scopes,
        crate::json::get_str(&request, "principal_id").unwrap_or("issued-principal"),
    )
    .map_err(|error| refuse(500, error))?;
    Ok((
        201,
        json!({"status": "issued", "token": token, "scopes": scopes, "authority_scopes": authority_scopes, "issued_at": now}),
    ))
}

/// Usage rows older than `usage_retention_seconds` go once the oldest of them
/// is an hour past due. Rows lapse about as fast as requests arrive, and
/// deleting each one as it lapsed put a write ahead of nearly every response.
fn prune_usage(db: &CompanyDb, state: &ServiceState, now: &str) -> Result<(), ContractError> {
    let ago =
        |seconds: i64| crate::time::plus_seconds(now, -seconds).map_err(ContractError::internal);
    let retention = state.config.usage_retention_seconds;
    db.prune_usage(&ago(retention)?, &ago(retention + 3600)?)?;
    Ok(())
}

/// Periodic obligations executed on request arrival: manifest observation
/// expiry, orphan deadlines, nonce and usage pruning.
fn maintenance(db: &CompanyDb, state: &ServiceState, now: &str) -> Result<(), ContractError> {
    db.prune_nonces(now)?;
    // Like recording, pruning usage rows never changes the answer a caller
    // gets: a failure is reported, not raised.
    if let Err(error) = prune_usage(db, state, now) {
        crate::output::diagnostic("usage-prune-failed", json!({"code": error.code}));
    }
    for expired in db.expire_manifest_observations(now)? {
        let repository = crate::json::get_str(&expired, "repository_uuid").unwrap_or_default();
        let event = json!({
            "schema": crate::model::EVENT_SCHEMA,
            "event_id": format!("evt_obsexp_{}", &crate::hash::sha256_text(&format!("{repository}\0{}", expired.get("observation_id").and_then(Value::as_i64).unwrap_or(0)))[..24]),
            "store_kind": "company",
            "authority_id": "company-service",
            "authority_scope": "company:root",
            "fact_id": format!("fact_obsexp_{}", &crate::hash::sha256_text(repository)[..24]),
            "logical_key": format!("manifest-observation:{repository}"),
            "atom_kind": "observation_expired",
            "scope": "company:root",
            "statement": format!("The maintainer-published manifest observation for repository {repository} lapsed at {} without replacement; it is retired to historical-only status.", crate::json::get_str(&expired, "fresh_until").unwrap_or_default()),
            "evidence_refs": [format!("manifest-observation:{}", expired.get("observation_id").and_then(Value::as_i64).unwrap_or(0))],
            "asserted_at": now,
            "effective_from": now,
            "disposition": "manifest_observation_expired",
            "distortion": {"trigger": "codebase completeness check", "loss_if_absent": 7000, "rationale": "an expired publication cannot accuse a clone"},
            "parents": [],
            "supersedes": [],
            "redundancy_with": [],
            "complements": [],
            "company_refs": [],
            "authority_snapshot_cursor": db.cursor()?.to_string(),
            "confidence": 10000,
            "unresolved_uncertainty": null,
            "observation_status": "historical-only"
        });
        let signed = state.root.sign_document("fact-event", &event)?;
        db.append_event(
            crate::json::get_str(&signed, "event_id").unwrap_or_default(),
            "fact-event",
            "fact-event",
            &signed,
            &state.root.public().to_hex(),
            "verified",
            None,
        )?;
        let unknown = json!({
            "unknown_id": format!("unknown_publication_{}", &crate::hash::sha256_text(repository)[..24]),
            "scope": "company:root",
            "owner_identity": "company-steward",
            "owner_role": "company-steward",
            "status": "open",
            "question": format!("The manifest publication pipeline for repository {repository} lapsed; republish or retire the repository."),
            "response_due_at": crate::time::plus_seconds(now, 24 * 3600).unwrap_or_default(),
            "kind": "publication"
        });
        db.upsert_unknown(&unknown, "publication")?;
    }
    // Orphan deadlines: apology Unknowns past response_due_at become orphan_abandoned.
    for unknown in db.unknowns(Some("open"))? {
        if crate::json::get_str(&unknown, "kind") != Some("apology")
            && crate::json::get_str(&unknown, "kind") != Some("orphan")
        {
            continue;
        }
        let due = crate::json::get_str(&unknown, "response_due_at").unwrap_or_default();
        if due.is_empty() || due > now {
            continue;
        }
        let unknown_id = crate::json::get_str(&unknown, "unknown_id")
            .unwrap_or_default()
            .to_owned();
        let closing = crate::json::get_str(&unknown, "owner_identity")
            .unwrap_or("company-steward")
            .to_owned();
        let event = json!({
            "schema": crate::model::EVENT_SCHEMA,
            "event_id": format!("evt_orphan_{}", &crate::hash::sha256_text(&unknown_id)[..24]),
            "store_kind": "company",
            "authority_id": "company-service",
            "authority_scope": crate::json::get_str(&unknown, "scope").unwrap_or("company:root"),
            "fact_id": format!("fact_orphan_{}", &crate::hash::sha256_text(&unknown_id)[..24]),
            "logical_key": format!("orphan:{unknown_id}"),
            "atom_kind": "orphan_abandoned",
            "scope": crate::json::get_str(&unknown, "scope").unwrap_or("company:root"),
            "statement": format!("Closing authority {closing} did not act on {unknown_id} by {due}; the orphaned claim stays withdrawn and this saga is terminally closed."),
            "evidence_refs": [unknown_id.clone()],
            "asserted_at": now,
            "effective_from": now,
            "disposition": "orphan_abandoned",
            "distortion": {"trigger": "fan-out divergence", "loss_if_absent": 8000, "rationale": "an orphan cannot remain ownerless forever"},
            "parents": [unknown_id.clone()],
            "supersedes": [],
            "redundancy_with": [],
            "complements": [],
            "company_refs": [],
            "authority_snapshot_cursor": db.cursor()?.to_string(),
            "confidence": 10000,
            "unresolved_uncertainty": null,
            "unresponsive_closing_authority": closing
        });
        let signed = state.root.sign_document("fact-event", &event)?;
        db.append_event(
            crate::json::get_str(&signed, "event_id").unwrap_or_default(),
            "fact-event",
            "fact-event",
            &signed,
            &state.root.public().to_hex(),
            "verified",
            None,
        )?;
        let mut closed = unknown.clone();
        closed["status"] = Value::String("abandoned".to_owned());
        db.upsert_unknown(
            &closed,
            crate::json::get_str(&unknown, "kind").unwrap_or("apology"),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod hidden_idea_tests;

#[cfg(test)]
mod packet03_tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn admits_a_registered_architect_fact_event_and_publishes_semantic_digests() {
        let temp = tempfile::tempdir().unwrap();
        let root_key = PrivateKey::generate();
        let architect_key = PrivateKey::generate();
        let token = "facts-packet03";
        let root_path = temp.path().join("company-root.key");
        let token_path = temp.path().join("facts.token");
        let config_path = temp.path().join("kinbased.toml");
        root_key.save_new(&root_path, "Company root key").unwrap();
        crate::crypto::write_0600(&token_path, token.as_bytes(), "facts token").unwrap();
        let config = format!(
            r#"schema_version = "1"
company_id = "company-demo"
sqlite_path = "{db}"
bind = "127.0.0.1:0"
root_key_file = "{root_key}"
facts_token_file = "{token}"
auth_failures_per_minute = 100
default_fact_freshness_seconds = 900
candidate_lifetime_seconds = 900
clock_skew_seconds = 300
nonce_retention_seconds = 1300
"#,
            db = temp.path().join("company.sqlite").display(),
            root_key = root_path.display(),
            token = token_path.display(),
        );
        crate::crypto::write_0600(&config_path, config.as_bytes(), "service config").unwrap();
        let config = crate::config::load_service_config(&config_path).unwrap();
        let db = CompanyDb::open(&config.sqlite_path).unwrap();
        db.set_meta("company_id", &config.company_id).unwrap();
        register_tokens(&db, &config).unwrap();
        let auth = AuthContext {
            token: db.token(token).unwrap().unwrap(),
            client_key: "aa".repeat(32),
        };
        let state = ServiceState {
            config,
            root: root_key.clone(),
            started_at: crate::time::now_rfc3339_millis(),
            views: Default::default(),
            snapshots: Default::default(),
        };
        let now = crate::time::now_rfc3339_millis();
        let trust = trust::load(&db, &root_key.public()).unwrap();
        let registry = root_key
            .sign_document(
                "authority-registry-entry",
                &json!({
                    "schema": crate::model::REGISTRY_SCHEMA,
                    "authority_cursor": "1000",
                    "entries": [
                        {
                            "authority_id": "company-steward",
                            "scope": "company:root",
                            "public_key": root_key.public().to_hex(),
                            "channel": "company:root",
                            "capabilities": ["publish"]
                        },
                        {
                            "authority_id": "chief-architect-1",
                            "scope": "architecture:scheduling",
                            "public_key": architect_key.public().to_hex(),
                            "channel": "process:architecture-answer",
                            "capabilities": ["answer", "supersede"]
                        }
                    ]
                }),
            )
            .unwrap();
        assert_eq!(
            publish_registry(&db, &auth, &trust, Some(registry), &now)
                .unwrap()
                .0,
            201
        );
        let trust = trust::load(&db, &root_key.public()).unwrap();

        let fact = architect_key
            .sign_document(
                "fact-event",
                &json!({
                    "schema": crate::model::EVENT_SCHEMA,
                    "event_id": "evt_000000000001",
                    "store_kind": "company",
                    "authority_id": "chief-architect-1",
                    "authority_scope": "architecture:scheduling",
                    "fact_id": "fact_000000000001",
                    "logical_key": "architecture:scheduling",
                    "atom_kind": "constraint",
                    "scope": "architecture:scheduling",
                    "statement": "The scheduler must bound queue wait time.",
                    "evidence_refs": [],
                    "asserted_at": "2025-01-01T00:00:00.000Z",
                    "effective_from": "2025-01-01T00:00:00.000Z",
                    "disposition": "accepted",
                    "distortion": {
                        "trigger": "deadline",
                        "loss_if_absent": "safety_critical",
                        "rationale": "A missed deadline can strand dependent work."
                    },
                    "parents": [],
                    "supersedes": [],
                    "redundancy_with": [],
                    "complements": [],
                    "company_refs": [],
                    "authority_snapshot_cursor": "1000",
                    "confidence": "high",
                    "unresolved_uncertainty": ""
                }),
            )
            .unwrap();
        let request = Request {
            method: "POST".to_owned(),
            path: "/facts".to_owned(),
            route: "/facts".to_owned(),
            query: BTreeMap::new(),
            headers: Vec::new(),
            body: Vec::new(),
            peer: None,
        };
        let (status, receipt) = admit_fact(&db, &state, &auth, &trust, Some(fact), &now).unwrap();
        assert_eq!(status, 201);
        assert_eq!(receipt["status"], "committed");
        assert_eq!(
            receipt["semantic_digest"],
            crate::model::semantic_digest("The scheduler must bound queue wait time.")
        );
        assert_eq!(
            receipt["digest_alg_version"],
            crate::model::DIGEST_ALG_VERSION
        );

        let (_, listed) = facts(&db, &state, &auth, &trust, &request, &now).unwrap();
        let item = listed["facts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item.get("fact_id").and_then(Value::as_str) == Some("fact_000000000001"))
            .cloned()
            .unwrap();
        assert_eq!(item["semantic_digest"], receipt["semantic_digest"]);
        assert_eq!(item["digest_alg_version"], crate::model::DIGEST_ALG_VERSION);
    }

    #[test]
    fn pre_revocation_replay_projection_withdraws_only_a_sole_support() {
        let temp = tempfile::tempdir().unwrap();
        let root_key = PrivateKey::generate();
        let architect_key = PrivateKey::generate();
        let db = CompanyDb::open(&temp.path().join("company.sqlite")).unwrap();
        let now = crate::time::now_rfc3339_millis();

        let fact_document = architect_key
            .sign_document(
                "fact-event",
                &json!({
                    "schema": crate::model::EVENT_SCHEMA,
                    "event_id": "evt_packet10_replay",
                    "store_kind": "company",
                    "authority_id": "chief-architect-1",
                    "authority_scope": "architecture:scheduling",
                    "fact_id": "fact_packet10_replay",
                    "logical_key": "architecture:scheduling",
                    "atom_kind": "constraint",
                    "scope": "architecture:scheduling",
                    "statement": "The scheduler must bound queue wait time.",
                    "evidence_refs": [],
                    "asserted_at": now,
                    "effective_from": now,
                    "disposition": "accepted",
                    "distortion": {"trigger": "deadline", "loss_if_absent": 8000, "rationale": "test"},
                    "parents": [], "supersedes": [], "redundancy_with": [], "complements": [],
                    "company_refs": [], "authority_snapshot_cursor": "0", "confidence": 8000,
                    "unresolved_uncertainty": null
                }),
            )
            .unwrap();
        let event = FactEvent::parse(&crate::json::canonical_bytes(&fact_document)).unwrap();
        db.append_event(
            &event.event_id,
            "fact-event",
            "fact-event",
            &fact_document,
            &event.signer,
            "verified",
            None,
        )
        .unwrap();
        let trust = trust::load(&db, &root_key.public()).unwrap();
        assert_eq!(
            replay_projection(&db, &trust, &BTreeSet::new(), &event),
            (false, false)
        );

        let revocation = root_key
            .sign_document(
                "revocation",
                &json!({"revoked_key": architect_key.public().to_hex(), "effective_at": now}),
            )
            .unwrap();
        db.append_event(
            "rev_packet10_replay",
            "revocation",
            "revocation",
            &revocation,
            &root_key.public().to_hex(),
            "verified",
            None,
        )
        .unwrap();
        let trust = trust::load(&db, &root_key.public()).unwrap();
        let unread = BTreeSet::new();
        assert_eq!(
            replay_projection(&db, &trust, &unread, &event),
            (true, true)
        );

        // Support in a scope the submitter cannot read leaves its answer as it was.
        let mut elsewhere = fact_document.clone();
        elsewhere["event_id"] = json!("evt_packet10_elsewhere");
        elsewhere["authority_scope"] = json!("company:naming");
        let elsewhere = root_key.sign_document("fact-event", &elsewhere).unwrap();
        db.append_event(
            "evt_packet10_elsewhere",
            "fact-event",
            "fact-event",
            &elsewhere,
            &root_key.public().to_hex(),
            "verified",
            None,
        )
        .unwrap();
        assert_eq!(
            replay_projection(&db, &trust, &unread, &event),
            (true, true)
        );
        assert_eq!(
            replay_projection(
                &db,
                &trust,
                &BTreeSet::from(["company:naming".to_owned()]),
                &event
            ),
            (true, false)
        );

        let second_document = root_key
            .sign_document(
                "fact-event",
                &json!({
                    "schema": crate::model::EVENT_SCHEMA,
                    "event_id": "evt_packet10_second",
                    "store_kind": "company",
                    "authority_id": "company-steward",
                    "authority_scope": "architecture:scheduling",
                    "fact_id": "fact_packet10_second",
                    "logical_key": "architecture:scheduling",
                    "atom_kind": "constraint",
                    "scope": "architecture:scheduling",
                    "statement": "A second independent scheduler bound remains current.",
                    "evidence_refs": [], "asserted_at": now, "effective_from": now,
                    "disposition": "accepted",
                    "distortion": {"trigger": "deadline", "loss_if_absent": 8000, "rationale": "test"},
                    "parents": [], "supersedes": [], "redundancy_with": [], "complements": [],
                    "company_refs": [], "authority_snapshot_cursor": "0", "confidence": 8000,
                    "unresolved_uncertainty": null
                }),
            )
            .unwrap();
        db.append_event(
            "evt_packet10_second",
            "fact-event",
            "fact-event",
            &second_document,
            &root_key.public().to_hex(),
            "verified",
            None,
        )
        .unwrap();
        assert_eq!(
            replay_projection(&db, &trust, &unread, &event),
            (true, false)
        );
    }
}

#[cfg(test)]
mod packet11_tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn signed_request(
        key: &PrivateKey,
        nonce: &str,
        expires_at: &str,
        signature: Option<&str>,
    ) -> Request {
        let body = Vec::new();
        let signed = json!({
            "method": "GET",
            "path": "/status",
            "body_sha256": crate::hash::sha256_bytes(&body),
            "nonce": nonce,
            "expires_at": expires_at
        });
        let signature = signature.map(str::to_owned).unwrap_or_else(|| {
            key.sign("receipt", &crate::json::canonical_bytes(&signed))
                .unwrap()
        });
        Request {
            method: "GET".to_owned(),
            path: "/status".to_owned(),
            route: "/status".to_owned(),
            query: BTreeMap::new(),
            headers: vec![
                (
                    "authorization".to_owned(),
                    "Bearer facts-packet11".to_owned(),
                ),
                ("x-kinbase-nonce".to_owned(), nonce.to_owned()),
                ("x-kinbase-expires-at".to_owned(), expires_at.to_owned()),
                ("x-kinbase-client-key".to_owned(), key.public().to_hex()),
                ("x-kinbase-signature".to_owned(), signature),
            ],
            body,
            peer: None,
        }
    }

    #[test]
    fn r17_allows_two_client_keys_for_one_token_and_throttles_bad_signatures() {
        let temp = tempfile::tempdir().unwrap();
        let root_key = PrivateKey::generate();
        let first = PrivateKey::generate();
        let second = PrivateKey::generate();
        let token_path = temp.path().join("facts.token");
        crate::crypto::write_0600(&token_path, b"facts-packet11", "facts token").unwrap();
        let config = ServiceConfig {
            allow_non_loopback: false,
            path: temp.path().join("kinbased.toml"),
            company_id: "packet11".to_owned(),
            sqlite_path: temp.path().join("company.sqlite"),
            bind: "127.0.0.1:0".parse().unwrap(),
            root_key_file: temp.path().join("root.key"),
            facts_token_file: token_path,
            directory_token_file: None,
            admin_token_file: None,
            authority_token_file: None,
            auth_failures_per_minute: 10,
            default_fact_freshness_seconds: 900,
            candidate_lifetime_seconds: 900,
            clock_skew_seconds: 300,
            nonce_retention_seconds: 1300,
            read_volume_per_hour: 2_000,
            read_bytes_per_hour: 64 * 1024 * 1024,
            requests_per_minute: 600,
            revocation_freshness_seconds: 900,
            directory_retention_seconds: 365 * 24 * 3600,
            record_usage: false,
            usage_retention_seconds: 30 * 24 * 3600,
            facts_token_scopes: Vec::new(),
        };
        let db = CompanyDb::open(&config.sqlite_path).unwrap();
        register_tokens(&db, &config).unwrap();
        let state = ServiceState {
            config,
            root: root_key,
            started_at: crate::time::now_rfc3339_millis(),
            views: Default::default(),
            snapshots: Default::default(),
        };
        let now = crate::time::now_rfc3339_millis();
        let expires_at = crate::time::plus_seconds(&now, 60).unwrap();
        let first_auth = authenticate(
            &db,
            &state,
            &signed_request(&first, "nonce-a", &expires_at, None),
            &now,
        )
        .unwrap();
        let second_auth = authenticate(
            &db,
            &state,
            &signed_request(&second, "nonce-b", &expires_at, None),
            &now,
        )
        .unwrap();
        assert_ne!(first_auth.client_key, second_auth.client_key);
        assert_eq!(
            db.token_client_key_count(&first_auth.token.digest).unwrap(),
            2
        );

        for index in 0..10 {
            let nonce = format!("bad-{index}");
            let request = signed_request(&first, &nonce, &expires_at, Some(&"00".repeat(64)));
            let Err((status, _)) = authenticate(&db, &state, &request, &now) else {
                panic!("bad signature was accepted");
            };
            assert_eq!(status, 401);
        }
        let request = signed_request(&first, "bad-eleventh", &expires_at, Some(&"00".repeat(64)));
        let Err((status, error)) = authenticate(&db, &state, &request, &now) else {
            panic!("failure ceiling was not enforced");
        };
        assert_eq!(status, 429);
        assert_eq!(error.detail.as_ref().unwrap()["omitted_count"], 1);
    }
}

#[cfg(test)]
mod auth_subject_tests {
    use super::*;
    use crate::crypto::PrivateKey;

    fn service(temp: &std::path::Path) -> (CompanyDb, ServiceState) {
        let token_path = temp.join("facts.token");
        crate::crypto::write_0600(&token_path, b"facts-subject", "facts token").unwrap();
        let config = ServiceConfig {
            allow_non_loopback: false,
            path: temp.join("kinbased.toml"),
            company_id: "subject".to_owned(),
            sqlite_path: temp.join("company.sqlite"),
            bind: "127.0.0.1:0".parse().unwrap(),
            root_key_file: temp.join("root.key"),
            facts_token_file: token_path,
            directory_token_file: None,
            admin_token_file: None,
            authority_token_file: None,
            auth_failures_per_minute: 3,
            default_fact_freshness_seconds: 900,
            candidate_lifetime_seconds: 900,
            clock_skew_seconds: 300,
            nonce_retention_seconds: 1300,
            read_volume_per_hour: 2_000,
            read_bytes_per_hour: 64 * 1024 * 1024,
            requests_per_minute: 600,
            revocation_freshness_seconds: 900,
            directory_retention_seconds: 365 * 24 * 3600,
            record_usage: false,
            usage_retention_seconds: 30 * 24 * 3600,
            facts_token_scopes: Vec::new(),
        };
        let db = CompanyDb::open(&config.sqlite_path).unwrap();
        register_tokens(&db, &config).unwrap();
        let state = ServiceState {
            config,
            root: PrivateKey::generate(),
            started_at: crate::time::now_rfc3339_millis(),
            views: Default::default(),
            snapshots: Default::default(),
        };
        (db, state)
    }

    fn request(bearer: &str, key: &PrivateKey, nonce: &str, expires_at: &str) -> Request {
        let signed = json!({
            "method": "GET",
            "path": "/status",
            "body_sha256": crate::hash::sha256_bytes(b""),
            "nonce": nonce,
            "expires_at": expires_at
        });
        let signature = key
            .sign("receipt", &crate::json::canonical_bytes(&signed))
            .unwrap();
        Request {
            method: "GET".to_owned(),
            path: "/status".to_owned(),
            route: "/status".to_owned(),
            query: BTreeMap::new(),
            headers: vec![
                ("authorization".to_owned(), format!("Bearer {bearer}")),
                ("x-kinbase-nonce".to_owned(), nonce.to_owned()),
                ("x-kinbase-expires-at".to_owned(), expires_at.to_owned()),
                ("x-kinbase-client-key".to_owned(), key.public().to_hex()),
                ("x-kinbase-signature".to_owned(), signature),
            ],
            body: Vec::new(),
            peer: None,
        }
    }

    #[test]
    fn failures_without_a_token_never_lock_out_a_valid_one() {
        let temp = tempfile::tempdir().unwrap();
        let (db, state) = service(temp.path());
        let key = PrivateKey::generate();
        let now = crate::time::now_rfc3339_millis();
        let expires_at = crate::time::plus_seconds(&now, 60).unwrap();
        for index in 0..5 {
            let flood = request("guess", &key, &format!("flood-{index}"), &expires_at);
            let Err((status, _)) = authenticate(&db, &state, &flood, &now) else {
                panic!("a guessed token was accepted");
            };
            assert_eq!(status, if index < 3 { 401 } else { 429 });
        }
        let valid = request("facts-subject", &key, "valid", &expires_at);
        assert!(authenticate(&db, &state, &valid, &now).is_ok());
    }

    #[test]
    fn the_facts_token_cannot_post_an_answer() {
        let temp = tempfile::tempdir().unwrap();
        let (db, state) = service(temp.path());
        let key = PrivateKey::generate();
        let now = crate::time::now_rfc3339_millis();
        let expires_at = crate::time::plus_seconds(&now, 60).unwrap();
        let auth = authenticate(&db, &state, &request("facts-subject", &key, "n", &expires_at), &now)
            .expect("facts token");
        assert!(auth.token.has_scope("questions:write"));
        let trust_state = trust::load(&db, &state.root.public()).unwrap();
        let Err((status, _)) = post_answer(
            &db,
            &state,
            &auth,
            &trust_state,
            Some(json!({"question_id": "q-1", "answer": "yes"})),
            &now,
        ) else {
            panic!("the facts token posted an answer");
        };
        assert_eq!(status, 403);
    }
}

#[cfg(test)]
mod scope_and_token_tests {
    use super::*;
    use crate::company::reduction::current_view;
    use serde_json::json;
    use std::collections::BTreeMap;

    struct Service {
        temp: tempfile::TempDir,
        db: CompanyDb,
        state: ServiceState,
        root: PrivateKey,
        config_path: std::path::PathBuf,
    }

    fn write_config(temp: &std::path::Path, extra: &str) -> std::path::PathBuf {
        let config_path = temp.join("kinbased.toml");
        let config = format!(
            r#"schema_version = "1"
company_id = "company-demo"
sqlite_path = "{db}"
bind = "127.0.0.1:0"
root_key_file = "{root_key}"
facts_token_file = "{token}"
auth_failures_per_minute = 100
default_fact_freshness_seconds = 900
candidate_lifetime_seconds = 900
clock_skew_seconds = 300
nonce_retention_seconds = 1300
{extra}
"#,
            db = temp.join("company.sqlite").display(),
            root_key = temp.join("company-root.key").display(),
            token = temp.join("facts.token").display(),
        );
        let _ = std::fs::remove_file(&config_path);
        crate::crypto::write_0600(&config_path, config.as_bytes(), "service config").unwrap();
        config_path
    }

    fn service(extra: &str) -> Service {
        let temp = tempfile::tempdir().unwrap();
        let root = PrivateKey::generate();
        root.save_new(&temp.path().join("company-root.key"), "Company root key")
            .unwrap();
        crate::crypto::write_0600(
            &temp.path().join("facts.token"),
            b"facts-one",
            "facts token",
        )
        .unwrap();
        let config_path = write_config(temp.path(), extra);
        let config = crate::config::load_service_config(&config_path).unwrap();
        let db = CompanyDb::open(&config.sqlite_path).unwrap();
        db.set_meta("company_id", &config.company_id).unwrap();
        register_tokens(&db, &config).unwrap();
        let state = ServiceState {
            config,
            root: root.clone(),
            started_at: crate::time::now_rfc3339_millis(),
            views: Default::default(),
            snapshots: Default::default(),
        };
        Service {
            temp,
            db,
            state,
            root,
            config_path,
        }
    }

    fn auth(service: &Service, token: &str) -> AuthContext {
        AuthContext {
            token: service.db.token(token).unwrap().unwrap(),
            client_key: "cc".repeat(32),
        }
    }

    #[test]
    fn a_rotated_token_file_retires_the_previous_token() {
        let service = service("");
        assert!(service.db.token("facts-one").unwrap().is_some());
        let token_path = service.temp.path().join("facts.token");
        std::fs::remove_file(&token_path).unwrap();
        crate::crypto::write_0600(&token_path, b"facts-two", "facts token").unwrap();
        let summary = register_tokens(&service.db, &service.state.config).unwrap();
        assert!(
            service.db.token("facts-one").unwrap().is_none(),
            "old token still valid"
        );
        assert!(service.db.token("facts-two").unwrap().is_some());
        assert_eq!(summary["retired_token_count"], 1);
    }

    #[test]
    fn a_role_whose_file_is_removed_keeps_no_token() {
        let service = service("");
        let admin_path = service.temp.path().join("admin.token");
        crate::crypto::write_0600(&admin_path, b"admin-one", "administrative token").unwrap();
        let config_path = write_config(
            service.temp.path(),
            &format!("admin_token_file = \"{}\"", admin_path.display()),
        );
        let with_admin = crate::config::load_service_config(&config_path).unwrap();
        register_tokens(&service.db, &with_admin).unwrap();
        assert!(service.db.token("admin-one").unwrap().is_some());
        register_tokens(&service.db, &service.state.config).unwrap();
        assert!(service.db.token("admin-one").unwrap().is_none());
        assert_eq!(config_path, service.config_path);
    }

    fn fact(key: &PrivateKey, id: &str, authority: &str, scope: &str, statement: &str) -> Value {
        key.sign_document(
            "fact-event",
            &json!({
                "schema": crate::model::EVENT_SCHEMA,
                "event_id": format!("evt_{id}"),
                "store_kind": "company",
                "authority_id": authority,
                "authority_scope": scope,
                "fact_id": format!("fact_{id}"),
                "logical_key": scope,
                "atom_kind": "constraint",
                "scope": scope,
                "statement": statement,
                "evidence_refs": [],
                "asserted_at": "2025-01-01T00:00:00.000Z",
                "effective_from": "2025-01-01T00:00:00.000Z",
                "disposition": "accepted",
                "distortion": {"trigger": "deadline", "loss_if_absent": "safety_critical", "rationale": "test"},
                "parents": [], "supersedes": [], "redundancy_with": [], "complements": [],
                "company_refs": [], "authority_snapshot_cursor": "1000",
                "confidence": "high", "unresolved_uncertainty": ""
            }),
        )
        .unwrap()
    }

    #[test]
    fn a_token_sees_only_what_its_scopes_allow() {
        let service = service("facts_token_scopes = [\"architecture:scheduling\"]");
        let steward = auth(&service, "facts-one");
        let scheduling = PrivateKey::generate();
        let payments = PrivateKey::generate();
        let now = crate::time::now_rfc3339_millis();
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        let registry = service
            .root
            .sign_document(
                "authority-registry-entry",
                &json!({
                    "schema": crate::model::REGISTRY_SCHEMA,
                    "authority_cursor": "1000",
                    "entries": [
                        {"authority_id": "scheduling-architect", "scope": "architecture:scheduling",
                         "public_key": scheduling.public().to_hex(), "channel": "process:architecture-answer",
                         "capabilities": ["answer"]},
                        {"authority_id": "payments-architect", "scope": "architecture:payments",
                         "public_key": payments.public().to_hex(), "channel": "process:architecture-answer",
                         "capabilities": ["answer"]}
                    ]
                }),
            )
            .unwrap();
        publish_registry(&service.db, &steward, &trust, Some(registry), &now).unwrap();
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        for document in [
            fact(
                &scheduling,
                "sched",
                "scheduling-architect",
                "architecture:scheduling",
                "The scheduler bounds queue wait time.",
            ),
            fact(
                &payments,
                "pay",
                "payments-architect",
                "architecture:payments",
                "Refunds settle within three days.",
            ),
        ] {
            let event = FactEvent::parse(&crate::json::canonical_bytes(&document)).unwrap();
            service
                .db
                .append_event(
                    &event.event_id,
                    "fact-event",
                    "fact-event",
                    &document,
                    &event.signer,
                    "verified",
                    None,
                )
                .unwrap();
        }
        let reader = auth(&service, "facts-one");
        let mut query = BTreeMap::new();
        query.insert("nonce".to_owned(), "nonce-scope-test".to_owned());
        let request = Request {
            method: "GET".to_owned(),
            path: "/snapshot".to_owned(),
            route: "/snapshot".to_owned(),
            query,
            headers: Vec::new(),
            body: Vec::new(),
            peer: None,
        };
        let (_, snapshot) =
            super::snapshot(&service.db, &service.state, &reader, &trust, &request, &now).unwrap();
        let text = snapshot.to_string();
        assert!(
            snapshot.get("denied").is_none(),
            "denied facts are not described"
        );
        assert!(
            snapshot.get("denied_count").is_none(),
            "denied facts are not counted either"
        );
        assert!(
            !text.contains("fact_pay"),
            "the unreadable fact id leaked: {text}"
        );
        assert!(
            !text.contains("architecture:payments\",\"state"),
            "a trace for the unreadable key leaked"
        );
        assert!(text.contains("fact_sched"));

        let (_, events) =
            super::events(&service.db, &service.state, &reader, &trust, &request).unwrap();
        let rows = events["events"].as_array().unwrap();
        assert!(
            rows.iter().all(|row| row["event_id"] != "evt_pay"),
            "an event in an unreadable scope is absent, not withheld"
        );
        let scheduling_row = rows
            .iter()
            .find(|row| row["event_id"] == "evt_sched")
            .unwrap();
        assert!(scheduling_row.get("payload").is_some());
    }

    #[test]
    fn the_issuance_capability_reads_no_event_bodies() {
        let service = service("");
        let admin_path = service.temp.path().join("admin.token");
        crate::crypto::write_0600(&admin_path, b"admin-two", "administrative token").unwrap();
        let config_path = write_config(
            service.temp.path(),
            &format!("admin_token_file = \"{}\"", admin_path.display()),
        );
        let config = crate::config::load_service_config(&config_path).unwrap();
        register_tokens(&service.db, &config).unwrap();
        let key = PrivateKey::generate();
        let document = fact(
            &key,
            "body",
            "someone",
            "architecture:scheduling",
            "Secret body.",
        );
        let event = FactEvent::parse(&crate::json::canonical_bytes(&document)).unwrap();
        service
            .db
            .append_event(
                &event.event_id,
                "fact-event",
                "fact-event",
                &document,
                &event.signer,
                "verified",
                None,
            )
            .unwrap();
        let admin = auth(&service, "admin-two");
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        let request = Request {
            method: "GET".to_owned(),
            path: "/events".to_owned(),
            route: "/events".to_owned(),
            query: BTreeMap::new(),
            headers: Vec::new(),
            body: Vec::new(),
            peer: None,
        };
        let (_, events) =
            super::events(&service.db, &service.state, &admin, &trust, &request).unwrap();
        assert!(!events.to_string().contains("Secret body."));
        assert_eq!(events["events"][0]["payload_withheld"], true);
    }

    #[test]
    fn an_unreadable_token_file_changes_no_registration() {
        let service = service("");
        let admin_path = service.temp.path().join("admin.token");
        crate::crypto::write_0600(&admin_path, b"admin-one", "administrative token").unwrap();
        let config_path = write_config(
            service.temp.path(),
            &format!("admin_token_file = \"{}\"", admin_path.display()),
        );
        let with_admin = crate::config::load_service_config(&config_path).unwrap();
        register_tokens(&service.db, &with_admin).unwrap();

        let token_path = service.temp.path().join("facts.token");
        std::fs::remove_file(&token_path).unwrap();
        crate::crypto::write_0600(&token_path, b"facts-two", "facts token").unwrap();
        std::fs::remove_file(&admin_path).unwrap();
        assert!(register_tokens(&service.db, &with_admin).is_err());
        assert!(service.db.token("facts-one").unwrap().is_some());
        assert!(service.db.token("facts-two").unwrap().is_none());
        assert!(service.db.token("admin-one").unwrap().is_some());
    }

    fn append(service: &Service, document: &Value) {
        let event = FactEvent::parse(&crate::json::canonical_bytes(document)).unwrap();
        service
            .db
            .append_event(
                &event.event_id,
                "fact-event",
                "fact-event",
                document,
                &event.signer,
                "verified",
                None,
            )
            .unwrap();
    }

    fn get(path: &str, query: &[(&str, &str)]) -> Request {
        Request {
            method: "GET".to_owned(),
            path: path.to_owned(),
            route: path.to_owned(),
            query: query
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
            headers: Vec::new(),
            body: Vec::new(),
            peer: None,
        }
    }

    #[test]
    fn event_reads_are_bounded_and_charged() {
        let service =
            service("facts_token_scopes = [\"architecture:scheduling\"]\nread_volume_per_hour = 3");
        let key = PrivateKey::generate();
        for n in 0..3 {
            append(
                &service,
                &fact(
                    &key,
                    &format!("n{n}"),
                    "scheduling-architect",
                    "architecture:scheduling",
                    &format!("Queue rule {n}."),
                ),
            );
        }
        let reader = auth(&service, "facts-one");
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        let (_, events) = super::events(
            &service.db,
            &service.state,
            &reader,
            &trust,
            &get("/events", &[("limit", "-1")]),
        )
        .unwrap();
        assert_eq!(events["events"].as_array().unwrap().len(), 1);
        let (_, events) = super::events(
            &service.db,
            &service.state,
            &reader,
            &trust,
            &get("/events", &[("limit", "2")]),
        )
        .unwrap();
        assert_eq!(events["events"].as_array().unwrap().len(), 2);
        let (status, error) = super::events(
            &service.db,
            &service.state,
            &reader,
            &trust,
            &get("/events", &[("limit", "2")]),
        )
        .unwrap_err();
        assert_eq!(status, 429);
        assert_eq!(error.code, "LIMIT_EXCEEDED");
    }

    #[test]
    fn a_conflict_unknown_follows_its_authority_scope() {
        let service = service("facts_token_scopes = [\"architecture:scheduling\"]");
        let steward = auth(&service, "facts-one");
        let architect = PrivateKey::generate();
        let now = crate::time::now_rfc3339_millis();
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        let registry = service
            .root
            .sign_document(
                "authority-registry-entry",
                &json!({
                    "schema": crate::model::REGISTRY_SCHEMA,
                    "authority_cursor": "1000",
                    "entries": [
                        {"authority_id": "scheduling-architect", "scope": "architecture:scheduling",
                         "public_key": architect.public().to_hex(), "channel": "process:architecture-answer",
                         "capabilities": ["answer"]}
                    ]
                }),
            )
            .unwrap();
        publish_registry(&service.db, &steward, &trust, Some(registry), &now).unwrap();
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        // Two rulings on one key, about the repository rather than the
        // authority's own scope.
        for (id, statement) in [
            ("left", "Queue wait is bounded at five seconds."),
            ("right", "Queue wait is bounded at thirty seconds."),
        ] {
            let mut document = fact(
                &architect,
                id,
                "scheduling-architect",
                "architecture:scheduling",
                statement,
            );
            let map = document.as_object_mut().unwrap();
            map.insert("scope".to_owned(), json!("repository"));
            map.insert("logical_key".to_owned(), json!("scheduling/queue-wait"));
            let unsigned = Value::Object(map.clone());
            append(
                &service,
                &architect.sign_document("fact-event", &unsigned).unwrap(),
            );
        }
        let readable = BTreeSet::from(["architecture:scheduling".to_owned()]);
        let view = current_view(&service.db, &trust, &readable, &now).unwrap();
        let conflict = view
            .unknowns
            .iter()
            .find(|unknown| unknown.kind == "conflict")
            .expect("the reducer derives a conflict Unknown");
        assert_eq!(conflict.scope, "repository");
        assert_eq!(conflict.authority_scopes, ["architecture:scheduling"]);

        let reader = auth(&service, "facts-one");
        let request = get("/snapshot", &[("nonce", "nonce-conflict-test")]);
        let (_, snapshot) =
            super::snapshot(&service.db, &service.state, &reader, &trust, &request, &now).unwrap();
        let unknowns = snapshot["unknowns"].as_array().unwrap();
        assert!(
            unknowns.iter().any(|unknown| unknown["kind"] == "conflict"),
            "the conflict Unknown was dropped: {unknowns:?}"
        );
        assert!(
            unknowns
                .iter()
                .all(|unknown| unknown.get("authority_scopes").is_none())
        );
        assert!(
            snapshot.to_string().contains("scheduling/queue-wait"),
            "the conflict key's trace was dropped"
        );
    }

    #[test]
    fn a_snapshot_beyond_the_assembly_ceiling_is_refused_not_queued() {
        let service = service("");
        let reader = auth(&service, "facts-one");
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        let now = crate::time::now_rfc3339_millis();
        let ask = || {
            super::snapshot(
                &service.db,
                &service.state,
                &reader,
                &trust,
                &get("/snapshot", &[("nonce", "ceiling")]),
                &now,
            )
        };
        let held: Vec<_> = (0..MAX_CONCURRENT_SNAPSHOTS)
            .map(|_| service.state.snapshots.acquire().expect("a free place"))
            .collect();
        let Err((status, error)) = ask() else {
            panic!("a snapshot past the ceiling was assembled");
        };
        assert_eq!((status, error.code.as_str()), (503, "LIMIT_EXCEEDED"));
        assert!(error.retryable, "a busy ceiling clears on its own");
        drop(held);
        assert_eq!(ask().map(|(status, _)| status).ok(), Some(200));
        // Every place came back: a full set can be claimed again.
        let again: Vec<_> = (0..MAX_CONCURRENT_SNAPSHOTS)
            .filter_map(|_| service.state.snapshots.acquire())
            .collect();
        assert_eq!(again.len(), MAX_CONCURRENT_SNAPSHOTS);
    }

    #[test]
    fn a_cached_view_is_the_reduction_at_every_cursor_and_instant() {
        let service = service("facts_token_scopes = [\"architecture:scheduling\"]");
        let steward = auth(&service, "facts-one");
        let architect = PrivateKey::generate();
        let now = crate::time::now_rfc3339_millis();
        let later = crate::time::plus_seconds(&now, 3600).unwrap();
        let after_later = crate::time::plus_seconds(&now, 7200).unwrap();
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        let registry = service
            .root
            .sign_document(
                "authority-registry-entry",
                &json!({
                    "schema": crate::model::REGISTRY_SCHEMA,
                    "authority_cursor": "1000",
                    "entries": [
                        {"authority_id": "scheduling-architect", "scope": "architecture:scheduling",
                         "public_key": architect.public().to_hex(), "channel": "process:architecture-answer",
                         "capabilities": ["answer"]}
                    ]
                }),
            )
            .unwrap();
        publish_registry(&service.db, &steward, &trust, Some(registry), &now).unwrap();
        // Reads through the cache, and proves each one equals a fresh reduction.
        let readable = BTreeSet::from(["architecture:scheduling".to_owned()]);
        let read = |as_of: &str| {
            let trust = trust::load(&service.db, &service.root.public()).unwrap();
            let cached = service
                .state
                .views
                .read(&service.db, &trust, &readable, as_of, &now)
                .unwrap();
            let mut fresh = current_view(&service.db, &trust, &readable, as_of).unwrap();
            fresh.as_of = cached.view.as_of.clone();
            assert_eq!(
                serde_json::to_value(&cached.view).unwrap(),
                serde_json::to_value(&fresh).unwrap(),
                "the cached view at {as_of} is not the reduction at {as_of}"
            );
            cached
        };
        let statements = |view: &super::super::view_cache::CompanyView| -> Vec<String> {
            view.view
                .facts
                .iter()
                .map(|fact| fact.statement.clone())
                .collect()
        };
        let ruling = |id: &str, key: &str, statement: &str, effective_from: &str| {
            let mut document = fact(
                &architect,
                id,
                "scheduling-architect",
                "architecture:scheduling",
                statement,
            );
            let map = document.as_object_mut().unwrap();
            map.insert("logical_key".to_owned(), json!(key));
            map.insert("effective_from".to_owned(), json!(effective_from));
            let unsigned = Value::Object(map.clone());
            append(
                &service,
                &architect.sign_document("fact-event", &unsigned).unwrap(),
            );
        };

        let empty = read(&now);
        assert!(statements(&empty).is_empty());
        // Inside one validity window a reader shares the reduction.
        assert!(Arc::ptr_eq(&empty, &read(&now)));

        // A new event moves the cursor: the next read reduces again.
        ruling(
            "now",
            "scheduling/queue-wait",
            "Queue wait is bounded at five seconds.",
            "2025-01-01T00:00:00.000Z",
        );
        assert_eq!(
            statements(&read(&now)),
            ["Queue wait is bounded at five seconds."]
        );

        // An event that becomes effective later is a boundary: crossing it in
        // either direction is a different reduction, not the cached one.
        ruling(
            "later",
            "scheduling/retries",
            "Retries back off exponentially.",
            &later,
        );
        assert!(!statements(&read(&now)).contains(&"Retries back off exponentially.".to_owned()));
        assert!(
            statements(&read(&after_later)).contains(&"Retries back off exponentially.".to_owned())
        );
        assert!(!statements(&read(&now)).contains(&"Retries back off exponentially.".to_owned()));
    }

    /// A service with one architect registered for `architecture:scheduling`
    /// and one ruling admitted, for the snapshot receipt tests.
    fn service_with_a_ruling() -> (Service, PrivateKey) {
        let service = service("facts_token_scopes = [\"architecture:scheduling\"]");
        let steward = auth(&service, "facts-one");
        let architect = PrivateKey::generate();
        let now = crate::time::now_rfc3339_millis();
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        let registry = service
            .root
            .sign_document(
                "authority-registry-entry",
                &json!({
                    "schema": crate::model::REGISTRY_SCHEMA,
                    "authority_cursor": "1000",
                    "entries": [
                        {"authority_id": "scheduling-architect", "scope": "architecture:scheduling",
                         "public_key": architect.public().to_hex(), "channel": "process:architecture-answer",
                         "capabilities": ["answer"]}
                    ]
                }),
            )
            .unwrap();
        publish_registry(&service.db, &steward, &trust, Some(registry), &now).unwrap();
        append(
            &service,
            &fact(
                &architect,
                "wait",
                "scheduling-architect",
                "architecture:scheduling",
                "Queue wait is bounded at five seconds.",
            ),
        );
        (service, architect)
    }

    fn snapshot_with(service: &Service, state: &ServiceState, query: &[(&str, &str)]) -> Value {
        let reader = auth(service, "facts-one");
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        let now = crate::time::now_rfc3339_millis();
        let (status, document) = super::snapshot(
            &service.db,
            state,
            &reader,
            &trust,
            &get("/snapshot", query),
            &now,
        )
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            PublicKey::verify_document("receipt", &document),
            Some(service.root.public()),
            "every answer is root-signed"
        );
        document
    }

    #[test]
    fn a_client_holding_the_current_content_gets_a_signed_receipt() {
        let (service, architect) = service_with_a_ruling();
        let full = snapshot_with(&service, &service.state, &[("nonce", "first")]);
        assert_eq!(full["schema"], "kinbase-snapshot/1");
        let digest = full["content_digest"].as_str().unwrap().to_owned();

        // Offered back, the digest is answered with a receipt that signs this
        // request's nonce and the current cursors, and carries no content.
        let receipt = snapshot_with(
            &service,
            &service.state,
            &[("nonce", "second"), ("known", digest.as_str())],
        );
        assert_eq!(receipt["schema"], SNAPSHOT_UNCHANGED_SCHEMA);
        assert_eq!(receipt["client_nonce"], "second");
        assert_eq!(receipt["content_digest"], digest.as_str());
        assert_eq!(receipt["cursor"], full["cursor"]);
        assert_eq!(receipt["facts_scope"], "");
        assert!(receipt.get("facts").is_none());
        assert!(crate::json::canonical_bytes(&receipt).len() < 2048);

        // A restarted service has no memo: it rebuilds the content once and
        // still answers the unchanged client with a receipt.
        let restarted = ServiceState {
            config: service.state.config.clone(),
            root: service.state.root.clone(),
            started_at: crate::time::now_rfc3339_millis(),
            views: Default::default(),
            snapshots: Default::default(),
        };
        let after_restart = snapshot_with(
            &service,
            &restarted,
            &[("nonce", "third"), ("known", digest.as_str())],
        );
        assert_eq!(after_restart["schema"], SNAPSHOT_UNCHANGED_SCHEMA);

        // A digest of other content, or another repository's direction, is
        // answered with the whole snapshot.
        let stranger = snapshot_with(
            &service,
            &service.state,
            &[("nonce", "fourth"), ("known", "0".repeat(64).as_str())],
        );
        assert_eq!(stranger["schema"], "kinbase-snapshot/1");
        let elsewhere = snapshot_with(
            &service,
            &service.state,
            &[
                ("nonce", "fifth"),
                ("known", digest.as_str()),
                ("repository", "booking"),
            ],
        );
        assert_eq!(elsewhere["schema"], "kinbase-snapshot/1");
        assert_eq!(elsewhere["facts_scope"], "repository:booking");

        // New content is never vouched for: the next answer is the whole
        // snapshot, under a new digest.
        append(
            &service,
            &fact(
                &architect,
                "retries",
                "scheduling-architect",
                "architecture:scheduling",
                "Retries back off exponentially.",
            ),
        );
        let changed = snapshot_with(
            &service,
            &service.state,
            &[("nonce", "sixth"), ("known", digest.as_str())],
        );
        assert_eq!(changed["schema"], "kinbase-snapshot/1");
        assert_ne!(changed["content_digest"], digest.as_str());
    }

    #[test]
    fn a_refresh_over_the_wire_renews_the_cached_snapshot_with_a_receipt() {
        use crate::company::client::{Client, SnapshotRefresh};
        let (service, architect) = service_with_a_ruling();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut config = service.state.config.clone();
        config.bind = address;
        let state = Arc::new(ServiceState {
            config,
            root: service.root.clone(),
            started_at: crate::time::now_rfc3339_millis(),
            views: Default::default(),
            snapshots: Default::default(),
        });
        // The connection path `serve` runs, without its liveness watcher,
        // which exits the process once a test's temporary store is gone.
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = Arc::clone(&state);
                std::thread::spawn(move || handle_connection(stream, state));
            }
        });
        let cache_root = service.temp.path().join("client-cache");
        let client = Client::new(
            &format!("http://{address}"),
            crate::config::TokenRecord {
                token: "facts-one".to_owned(),
            },
            PrivateKey::generate(),
            Some(service.root.public()),
            cache_root.clone(),
            false,
        )
        .unwrap();
        let mut cache = crate::company::cache::Cache::open(&cache_root).unwrap();
        let now = crate::time::now_rfc3339_millis();

        // A cold cache offers nothing and receives the whole snapshot.
        assert_eq!(cache.known_content_digest(""), None);
        let SnapshotRefresh::Snapshot(snapshot) = client.refresh_for("", None).unwrap() else {
            panic!("a refresh that offered nothing was answered with a receipt");
        };
        cache
            .store_snapshot(&snapshot, &service.root.public(), &now)
            .unwrap();

        // A warm cache offers its digest and is renewed by a receipt.
        let known = cache
            .known_content_digest("")
            .expect("a signed digest is cached");
        let SnapshotRefresh::Unchanged(receipt) = client.refresh_for("", Some(&known)).unwrap()
        else {
            panic!("an unchanged store answered with the whole snapshot");
        };
        cache
            .store_unchanged(&receipt, &service.root.public(), &now)
            .unwrap();

        // New content is fetched whole, never vouched for.
        append(
            &service,
            &fact(
                &architect,
                "retries",
                "scheduling-architect",
                "architecture:scheduling",
                "Retries back off exponentially.",
            ),
        );
        let SnapshotRefresh::Snapshot(changed) = client.refresh_for("", Some(&known)).unwrap()
        else {
            panic!("changed content was answered with a receipt");
        };
        cache
            .store_snapshot(&changed, &service.root.public(), &now)
            .unwrap();
        assert_ne!(cache.known_content_digest(""), Some(known));
    }

    #[test]
    fn a_receipt_for_content_replaced_meanwhile_is_followed_by_one_full_refresh() {
        use crate::company::client::{Client, SnapshotRefresh};
        let (service, _) = service_with_a_ruling();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut config = service.state.config.clone();
        config.bind = address;
        let state = Arc::new(ServiceState {
            config,
            root: service.root.clone(),
            started_at: crate::time::now_rfc3339_millis(),
            views: Default::default(),
            snapshots: Default::default(),
        });
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = Arc::clone(&state);
                std::thread::spawn(move || handle_connection(stream, state));
            }
        });
        let cache_root = service.temp.path().join("client-cache");
        let client = Client::new(
            &format!("http://{address}"),
            crate::config::TokenRecord {
                token: "facts-one".to_owned(),
            },
            PrivateKey::generate(),
            Some(service.root.public()),
            cache_root.clone(),
            false,
        )
        .unwrap();
        let mut cache = crate::company::cache::Cache::open(&cache_root).unwrap();
        let now = crate::time::now_rfc3339_millis();
        let SnapshotRefresh::Snapshot(snapshot) = client.refresh_for("", None).unwrap() else {
            panic!("a cold refresh was answered with a receipt");
        };
        cache
            .store_snapshot(&snapshot, &service.root.public(), &now)
            .unwrap();
        let known = cache.known_content_digest("").unwrap();
        let receipt = client.refresh_for("", Some(&known)).unwrap();
        assert!(matches!(receipt, SnapshotRefresh::Unchanged(_)));
        // Another refresh replaces the cached content before the receipt lands.
        let replaced = service
            .root
            .sign_document(
                "receipt",
                &json!({
                    "schema": "kinbase-snapshot/1",
                    "company_id": snapshot["company_id"],
                    "cursor": snapshot["cursor"],
                    "facts": [],
                    "facts_scope": "",
                    "certificates": [],
                    "content_digest": "e".repeat(64),
                }),
            )
            .unwrap();
        cache
            .store_snapshot(&replaced, &service.root.public(), &now)
            .unwrap();
        let stored = crate::repository::store_refresh(
            &client,
            &mut cache,
            "",
            receipt,
            &service.root.public(),
            &now,
        )
        .expect("one full refresh follows the refused receipt");
        assert_eq!(stored["schema"], "kinbase-snapshot/1");
        assert_eq!(
            cache.known_content_digest("").as_deref(),
            Some(known.as_str())
        );
    }

    /// The memo answers "unchanged" without building the content, so it is
    /// only as sound as its key: everything the content depends on must be in
    /// the cached reduction or in the key. A field added to the snapshot fails
    /// here until it is classified, and a content field is classified only by
    /// naming what covers it.
    #[test]
    fn every_snapshot_field_is_freshness_or_covered_by_the_memo_key() {
        const CONTENT: [(&str, &str); 23] = [
            ("schema", "constant"),
            ("company_id", "service config"),
            ("facts", "reduction + readable + repository"),
            ("facts_scope", "repository"),
            (
                "facts_governing_elsewhere_count",
                "reduction + readable + repository",
            ),
            ("contributions", "contribution rows in the key"),
            (
                "contributions_omitted_count",
                "contribution rows in the key",
            ),
            ("unknowns", "reduction + readable"),
            ("traces", "reduction + readable + repository"),
            ("fact_parents", "event log (cursor) + reduction"),
            ("fact_versions", "fact_versions mark + reduction"),
            ("events", "event log (cursor) + readable + events_since"),
            (
                "events_omitted_count",
                "event log (cursor) + readable + events_since",
            ),
            ("events_since", "events_since"),
            (
                "events_sealed_cursor",
                "event log (cursor) + readable + events_since",
            ),
            ("registry", "trust digest"),
            ("revocations", "trust digest"),
            ("scope_revocations", "trust digest"),
            ("revocation_history", "event log (cursor) + trust digest"),
            (
                "lifecycle_admissions",
                "event log (cursor) + trust digest + readable + lifecycle-refusal mark",
            ),
            ("relaxations", "relaxations rows in the key"),
            ("certificates", "certificate rows in the key"),
            ("content_digest", "the digest itself"),
        ];
        let (service, _) = service_with_a_ruling();
        let full = snapshot_with(&service, &service.state, &[("nonce", "guard")]);
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        let freshness: BTreeSet<String> = snapshot_freshness(
            &service.db,
            &service.state,
            &trust,
            "guard",
            &crate::time::now_rfc3339_millis(),
        )
        .unwrap()
        .keys()
        .cloned()
        .collect();
        let classified: BTreeSet<String> = CONTENT
            .iter()
            .map(|(field, _)| (*field).to_owned())
            .chain(freshness.iter().cloned())
            .chain(["signer".to_owned(), "signature".to_owned()])
            .collect();
        let fields: BTreeSet<String> = full.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            fields.difference(&classified).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "a snapshot field is neither freshness nor covered by the content memo key; \
             add what it depends on to the key in snapshot(), then classify it here"
        );
        assert_eq!(
            classified.difference(&fields).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "a classified field is no longer in the snapshot; drop it from this list"
        );
    }

    #[test]
    fn an_approved_proposal_waits_for_a_steward_and_is_admitted_once_authorized() {
        let service = service("");
        let steward = auth(&service, "facts-one");
        let proposer = PrivateKey::generate();
        let now = crate::time::now_rfc3339_millis();
        let document = fact(
            &proposer,
            "proposal",
            "repository-maintainer",
            "company:root",
            "Refunds settle within two days.",
        );
        let approval = proposer
            .sign_document(
                "approval-token",
                &json!({"schema": "kinbase-approval/1", "event_id": document["event_id"],
                        "event_digest": crate::json::digest(&document)}),
            )
            .unwrap();
        let submission = json!({"event": document, "approval_token": approval});
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        let (status, receipt) = admit_fact(
            &service.db,
            &service.state,
            &steward,
            &trust,
            Some(submission.clone()),
            &now,
        )
        .unwrap();
        assert_eq!(
            (status, receipt["status"].as_str()),
            (202, Some("pending-steward-review"))
        );
        let (_, replay) = admit_fact(
            &service.db,
            &service.state,
            &steward,
            &trust,
            Some(submission.clone()),
            &now,
        )
        .unwrap();
        assert_eq!(replay["status"], "pending-steward-review");

        // The steward authorizes the proposer for the scope.
        let registry = service
            .root
            .sign_document(
                "authority-registry-entry",
                &json!({
                    "schema": crate::model::REGISTRY_SCHEMA,
                    "authority_cursor": "1000",
                    "entries": [
                        {"authority_id": "repository-maintainer", "scope": "company:root",
                         "public_key": proposer.public().to_hex(), "channel": "process:architecture-answer",
                         "capabilities": ["answer"]}
                    ]
                }),
            )
            .unwrap();
        publish_registry(&service.db, &steward, &trust, Some(registry), &now).unwrap();
        let trust = trust::load(&service.db, &service.root.public()).unwrap();
        let (status, admitted) = admit_fact(
            &service.db,
            &service.state,
            &steward,
            &trust,
            Some(submission.clone()),
            &now,
        )
        .unwrap();
        assert_eq!(
            (status, admitted["status"].as_str()),
            (201, Some("committed")),
            "{admitted}"
        );
        let (_, historical) = admit_fact(
            &service.db,
            &service.state,
            &steward,
            &trust,
            Some(submission),
            &now,
        )
        .unwrap();
        assert_eq!(historical["status"], "committed");
        assert_eq!(historical["historical_receipt"], true);
    }
}

#[cfg(test)]
mod usage_tests {
    use super::*;
    use crate::crypto::PrivateKey;

    const TOKEN: &str = "facts-usage";
    /// Planted in a path identifier and a query value: neither may reach a
    /// usage row.
    const CANARY: &str = "Wilhelmina0xCANARY";

    fn service(temp: &std::path::Path) -> ServiceState {
        let token_path = temp.join("facts.token");
        crate::crypto::write_0600(&token_path, TOKEN.as_bytes(), "facts token").unwrap();
        let config = ServiceConfig {
            allow_non_loopback: false,
            path: temp.join("kinbased.toml"),
            company_id: "usage".to_owned(),
            sqlite_path: temp.join("company.sqlite"),
            bind: "127.0.0.1:0".parse().unwrap(),
            root_key_file: temp.join("root.key"),
            facts_token_file: token_path,
            directory_token_file: None,
            admin_token_file: None,
            authority_token_file: None,
            auth_failures_per_minute: 50,
            default_fact_freshness_seconds: 900,
            candidate_lifetime_seconds: 900,
            clock_skew_seconds: 300,
            nonce_retention_seconds: 1300,
            read_volume_per_hour: 2_000,
            read_bytes_per_hour: 64 * 1024 * 1024,
            requests_per_minute: 600,
            revocation_freshness_seconds: 900,
            directory_retention_seconds: 365 * 24 * 3600,
            record_usage: true,
            usage_retention_seconds: 30 * 24 * 3600,
            facts_token_scopes: Vec::new(),
        };
        let db = CompanyDb::open(&config.sqlite_path).unwrap();
        register_tokens(&db, &config).unwrap();
        ServiceState {
            config,
            root: PrivateKey::generate(),
            started_at: crate::time::now_rfc3339_millis(),
            views: Default::default(),
            snapshots: Default::default(),
        }
    }

    /// A request as `http::read_request` would hand it over, signed by `key`
    /// when `bearer` is given.
    fn request(
        method: &str,
        target: &str,
        body: &[u8],
        bearer: Option<&str>,
        key: &PrivateKey,
    ) -> Request {
        let (route, query_text) = target.split_once('?').unwrap_or((target, ""));
        let query = query_text
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                (key.to_owned(), value.to_owned())
            })
            .collect();
        let mut headers = vec![("host".to_owned(), "127.0.0.1:8421".to_owned())];
        if !body.is_empty() {
            headers.push(("content-type".to_owned(), "application/json".to_owned()));
        }
        if let Some(bearer) = bearer {
            let nonce = crate::crypto::random_token();
            let expires_at =
                crate::time::plus_seconds(&crate::time::now_rfc3339_millis(), 60).unwrap();
            let signed = json!({
                "method": method,
                "path": target,
                "body_sha256": crate::hash::sha256_bytes(body),
                "nonce": nonce,
                "expires_at": expires_at
            });
            let signature = key
                .sign("receipt", &crate::json::canonical_bytes(&signed))
                .unwrap();
            headers.extend([
                ("authorization".to_owned(), format!("Bearer {bearer}")),
                ("x-kinbase-nonce".to_owned(), nonce),
                ("x-kinbase-expires-at".to_owned(), expires_at),
                ("x-kinbase-client-key".to_owned(), key.public().to_hex()),
                ("x-kinbase-signature".to_owned(), signature),
            ]);
        }
        Request {
            method: method.to_owned(),
            path: target.to_owned(),
            route: route.to_owned(),
            query,
            headers,
            body: body.to_vec(),
            peer: None,
        }
    }

    /// `handle_connection` without the socket: the answer, then its row.
    fn served(state: &ServiceState, request: &Request) -> Handled {
        let mut usage = None;
        let answer = handle(state, request, &mut usage);
        if let Some(usage) = usage {
            usage.write();
        }
        answer
    }

    /// Every usage row as (principal, client, role, action, target, status,
    /// error code), oldest first.
    fn rows(
        state: &ServiceState,
    ) -> Vec<(String, String, String, String, String, u16, Option<String>)> {
        let db = CompanyDb::connect(&state.config.sqlite_path).unwrap();
        let mut statement = db
            .connection
            .prepare("SELECT principal_id, client, token_role, action, target, status, error_code FROM usage_events ORDER BY id")
            .unwrap();
        statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn an_authenticated_request_leaves_one_row_naming_its_principal_and_outcome() {
        let temp = tempfile::tempdir().unwrap();
        let state = service(temp.path());
        let key = PrivateKey::generate();
        let (status, _) =
            served(&state, &request("GET", "/status", b"", Some(TOKEN), &key)).unwrap();
        assert_eq!(status, 200);
        let client: String = key.public().to_hex().chars().take(16).collect();
        assert_eq!(
            rows(&state),
            [(
                "facts-principal".to_owned(),
                client,
                "facts".to_owned(),
                "info.status".to_owned(),
                "/status".to_owned(),
                200,
                None
            )]
        );
    }

    #[test]
    fn a_refused_request_is_recorded_with_its_closed_error_code() {
        let temp = tempfile::tempdir().unwrap();
        let state = service(temp.path());
        let key = PrivateKey::generate();
        // The facts token holds no admin:issue scope.
        let body = br#"{"principal_id":"someone","scopes":["facts:read"]}"#;
        let (status, error) =
            served(&state, &request("POST", "/tokens", body, Some(TOKEN), &key)).unwrap_err();
        let recorded = rows(&state);
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].3, "token.issue");
        assert_eq!(recorded[0].5, status);
        assert_eq!(recorded[0].6.as_deref(), Some(error.code.as_str()));

        // A body that does not parse is still the action its route names.
        let (status, _) = served(
            &state,
            &request("POST", "/facts", b"{not json", Some(TOKEN), &key),
        )
        .unwrap_err();
        assert_eq!(status, 400);
        let recorded = rows(&state);
        assert_eq!(
            (recorded[1].3.as_str(), recorded[1].5),
            ("fact.create", 400)
        );
    }

    #[test]
    fn a_request_refused_at_the_rate_ceiling_writes_no_row() {
        let temp = tempfile::tempdir().unwrap();
        let mut state = service(temp.path());
        state.config.requests_per_minute = 1;
        let key = PrivateKey::generate();
        // Both requests land in one minute unless the clock rolls over
        // between them, in which case neither is refused; skip that run.
        let minute = now_minute();
        let first = served(&state, &request("GET", "/status", b"", Some(TOKEN), &key));
        let second = served(&state, &request("GET", "/status", b"", Some(TOKEN), &key));
        if now_minute() != minute {
            return;
        }
        assert!(first.is_ok());
        let (status, _) = second.unwrap_err();
        assert_eq!(status, 429);
        assert_eq!(rows(&state).len(), 1, "a refused request grew the table");
    }

    #[test]
    fn a_service_that_does_not_record_usage_writes_no_row() {
        let temp = tempfile::tempdir().unwrap();
        let mut state = service(temp.path());
        state.config.record_usage = false;
        let key = PrivateKey::generate();
        assert!(served(&state, &request("GET", "/status", b"", Some(TOKEN), &key)).is_ok());
        assert!(rows(&state).is_empty());
    }

    #[test]
    fn a_write_maintenance_refuses_keeps_the_action_its_body_names() {
        let temp = tempfile::tempdir().unwrap();
        let state = service(temp.path());
        let key = PrivateKey::generate();
        let db = CompanyDb::connect(&state.config.sqlite_path).unwrap();
        db.connection.execute_batch("DROP TABLE nonces").unwrap();
        let body = br#"{"supersedes":["fact-1"]}"#;
        let (status, _) =
            served(&state, &request("POST", "/facts", body, Some(TOKEN), &key)).unwrap_err();
        assert_eq!(status, 500);
        assert_eq!(
            rows(&state)
                .iter()
                .map(|row| (row.3.as_str(), row.5))
                .collect::<Vec<_>>(),
            [("fact.update", 500)]
        );
    }

    #[test]
    fn a_usage_row_that_cannot_be_written_changes_nothing_the_caller_sees() {
        let temp = tempfile::tempdir().unwrap();
        let state = service(temp.path());
        let key = PrivateKey::generate();
        let recorded = served(&state, &request("GET", "/status", b"", Some(TOKEN), &key));
        let db = CompanyDb::connect(&state.config.sqlite_path).unwrap();
        db.connection
            .execute_batch("DROP TABLE usage_events")
            .unwrap();
        let unrecorded = served(&state, &request("GET", "/status", b"", Some(TOKEN), &key));
        assert_eq!(unrecorded.unwrap(), recorded.unwrap());
    }

    #[test]
    fn a_row_that_cannot_get_the_write_lock_is_dropped_without_waiting() {
        let temp = tempfile::tempdir().unwrap();
        let state = service(temp.path());
        let key = PrivateKey::generate();
        let mut usage = None;
        let request = request("GET", "/status", b"", Some(TOKEN), &key);
        assert!(handle(&state, &request, &mut usage).is_ok());
        let holder = CompanyDb::connect(&state.config.sqlite_path).unwrap();
        holder.connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        let started = std::time::Instant::now();
        usage
            .expect("an authenticated request leaves a row")
            .write();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the row waited out the store's full busy timeout"
        );
        holder.connection.execute_batch("ROLLBACK").unwrap();
        assert!(rows(&state).is_empty());
    }

    #[test]
    fn a_principal_that_breaks_the_text_rule_is_never_issued() {
        let temp = tempfile::tempdir().unwrap();
        let mut state = service(temp.path());
        let admin = temp.path().join("admin.token");
        crate::crypto::write_0600(&admin, b"admin-usage", "administrative token").unwrap();
        state.config.admin_token_file = Some(admin);
        let db = CompanyDb::connect(&state.config.sqlite_path).unwrap();
        register_tokens(&db, &state.config).unwrap();
        let key = PrivateKey::generate();
        // Every string in a request body meets the text rule before the
        // route reads it, so no issued principal can be one a usage row
        // refuses.
        let newline = br#"{"principal_id":"ana\nbo","scopes":["facts:read"]}"#;
        let request_with =
            |body: &[u8]| request("POST", "/tokens", body, Some("admin-usage"), &key);
        let (status, _) = served(&state, &request_with(newline)).unwrap_err();
        assert_eq!(status, 400);
        let plain = br#"{"principal_id":"ana","scopes":["facts:read"]}"#;
        let (status, _) = served(&state, &request_with(plain)).unwrap();
        assert_eq!(status, 201);
    }

    #[test]
    fn an_unauthenticated_request_leaves_no_row() {
        let temp = tempfile::tempdir().unwrap();
        let state = service(temp.path());
        let key = PrivateKey::generate();
        for (target, bearer) in [
            ("/facts", None),
            ("/status", None),
            ("/facts", Some("guess")),
        ] {
            assert!(served(&state, &request("GET", target, b"", bearer, &key)).is_err());
        }
        assert!(
            rows(&state).is_empty(),
            "a refused peer drove a usage write"
        );
    }

    #[test]
    fn path_identifiers_and_query_text_never_reach_a_row() {
        let temp = tempfile::tempdir().unwrap();
        let state = service(temp.path());
        let key = PrivateKey::generate();
        for target in [
            format!("/facts/{CANARY}?decision={CANARY}"),
            format!("/questions/{CANARY}"),
            format!("/{CANARY}"),
            format!("/facts?authority_scope={CANARY}"),
        ] {
            let _ = served(&state, &request("GET", &target, b"", Some(TOKEN), &key));
        }
        let recorded = rows(&state);
        let actions: Vec<_> = recorded
            .iter()
            .map(|row| (row.3.as_str(), row.4.as_str()))
            .collect();
        assert_eq!(
            actions,
            [
                ("fact.read", "/facts/{fact_id}"),
                ("question.read", "/questions/{question_id}"),
                ("request.unrouted", "unrouted"),
                ("fact.list", "/facts"),
            ]
        );
        let db = CompanyDb::connect(&state.config.sqlite_path).unwrap();
        let leaked: i64 = db
            .connection
            .query_row(
                "SELECT COUNT(*) FROM usage_events WHERE instr(principal_id || client || token_role || action || target || COALESCE(error_code, ''), ?1) > 0",
                rusqlite::params![CANARY],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            leaked, 0,
            "a caller's path or query text reached a usage row"
        );
    }
}
