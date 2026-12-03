//! Company selection for the named form (`[companies.<name>]`, candidate
//! amendment 007). The launcher resolves at most one Company per invocation
//! from the repository the invocation acts on, and derives today's
//! single-Company configuration from it; nothing downstream sees more than
//! one Company. Selection only narrows: whenever the evidence on this machine
//! does not point at exactly one configured Company the answer is a refusal,
//! never a pick, because a wrong pick sends one organization's knowledge into
//! another organization's session.
//!
//! Evidence comes from configured Companies only:
//! - a Company *holds* a repository when its cache keeps a certificate for the
//!   UUID in `.kin/kinbase.toml` that verifies against its own root;
//! - its `discovery_hints` match the repository's normalized `origin`;
//! - its cache already pins that origin.
//!
//! The UUID is worktree bytes and a certificate binds no origin, so a copied
//! `.kin/` must not outvote the origin: every kind of evidence adds a
//! candidate and none overrides another.

use crate::config::{CompanyConfig, NamedCompany, UserConfig};
use crate::crypto::PublicKey;
use crate::error::ContractError;
use rusqlite::OptionalExtension as _;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// What an invocation acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A repository path: `--repo`, the hook envelope `cwd`, or the process
    /// cwd.
    Repo(PathBuf),
    /// `repo issue --company <name>` for a repository.
    Named { name: String, repo: PathBuf },
    /// `repo init`: the certificate being installed is one more holder.
    Install { repo: PathBuf, certificate: Value },
}

/// The outcome the launcher derived its configuration from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The single `[company]` form, or no Company configured at all.
    Single,
    /// The named form selected this Company.
    Selected {
        name: String,
        reason: &'static str,
        enrollment: Option<Enrollment>,
    },
    /// Evidence identified a Company, but cannot authorize its access.
    Withheld {
        name: String,
        reason: &'static str,
        enrollment: &'static str,
    },
    /// The named form found no Company for this target.
    Unselected,
    /// The named form refused to choose.
    Refused(Refusal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrollment {
    pub repository_uuid: String,
    pub company_id: String,
    pub certificate_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// `detail.reason`: company-ambiguous, certified-elsewhere,
    /// company-unverifiable, company-unknown, company-key-migration,
    /// identity-sharing-unconfirmed.
    pub reason: &'static str,
    /// Terminal text: may name Companies and paths. Never reaches a hook.
    pub message: String,
    pub remediation: String,
    pub detail: Value,
}

impl Refusal {
    pub fn error(&self) -> ContractError {
        ContractError::refused(
            "CONFIG_INVARIANT",
            self.message.clone(),
            self.remediation.clone(),
        )
        .with_detail(self.detail.clone())
    }
}

/// The diagnosis `doctor --repo` and `status` show for a repository.
#[derive(Debug, Clone, Default)]
pub struct Evidence {
    pub repository_uuid: Option<String>,
    pub origin: Option<String>,
    legacy_origin: Option<String>,
    pub origin_unreadable: bool,
    pub holders: Vec<String>,
    pub hint_matches: Vec<String>,
    pub pin_claims: Vec<String>,
    pub unreadable: Vec<String>,
}

impl Evidence {
    fn candidates(&self) -> Vec<String> {
        let mut all: Vec<String> = self
            .holders
            .iter()
            .chain(&self.hint_matches)
            .chain(&self.pin_claims)
            .cloned()
            .collect();
        all.sort();
        all.dedup();
        all
    }

    pub fn to_value(&self) -> Value {
        json!({
            "repository_uuid": self.repository_uuid,
            "origin": self.origin,
            "origin_unreadable": self.origin_unreadable,
            "holders": self.holders,
            "hint_matches": self.hint_matches,
            "pin_claims": self.pin_claims,
            "unreadable": self.unreadable,
        })
    }
}

static TARGET: Mutex<Option<Target>> = Mutex::new(None);
static RESOLVED: Mutex<Option<(Target, Vec<NamedCompany>, Outcome)>> = Mutex::new(None);

/// Name what this invocation acts on. Called by the CLI once arguments are
/// parsed and by hook dispatch once the envelope names its `cwd`; until then
/// the process cwd is the target.
pub fn set_target(target: Target) {
    if let Ok(mut slot) = TARGET.lock() {
        *slot = Some(target);
    }
}

pub fn target() -> Target {
    TARGET
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
        .unwrap_or_else(|| {
            Target::Repo(std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
        })
}

/// Narrow `user` to the Company this invocation's target resolves to:
/// `user.company` becomes that Company (or stays empty). The outcome is
/// cached per target, since `store::store_root` reloads the config on every
/// call and the evidence costs a `git` call and a cache read.
pub fn apply(user: &mut UserConfig) -> Outcome {
    if user.companies.is_empty() {
        return Outcome::Single;
    }
    let target = target();
    let cached = RESOLVED.lock().ok().and_then(|slot| {
        let (resolved_for, companies, outcome) = slot.as_ref()?;
        (resolved_for == &target && companies == &user.companies).then(|| outcome.clone())
    });
    let outcome = match cached {
        Some(outcome) => outcome,
        None => {
            let (outcome, _) = resolve(user, &target);
            if let Ok(mut slot) = RESOLVED.lock() {
                *slot = Some((target, user.companies.clone(), outcome.clone()));
            }
            outcome
        }
    };
    user.company = match &outcome {
        Outcome::Selected { name, .. } => user
            .companies
            .iter()
            .find(|company| &company.name == name)
            .map(|company| company.config.clone()),
        _ => None,
    };
    outcome
}

/// Resolve a target against every configured Company. Public for `doctor`,
/// which reports the evidence alongside the outcome.
pub fn resolve(user: &UserConfig, target: &Target) -> (Outcome, Evidence) {
    match target {
        Target::Repo(repo) => {
            let evidence = gather(&user.companies, repo);
            let outcome = match decide(user, &evidence, None) {
                Outcome::Selected { name, reason, .. } => {
                    let company = user.companies.iter().find(|company| company.name == name);
                    match company.and_then(|company| {
                        crate::codebase::Repository::discover(repo)
                            .ok()
                            .map(|repo| {
                                if repo.uuid_hint() != evidence.repository_uuid.as_deref() {
                                    return Err("unverifiable");
                                }
                                verify_enrollment(&company.config, &repo, Some(&evidence))
                            })
                    }) {
                        Some(Ok(enrollment)) => Outcome::Selected {
                            name,
                            reason,
                            enrollment: Some(enrollment),
                        },
                        enrollment => Outcome::Withheld {
                            name,
                            reason,
                            enrollment: enrollment.and_then(Result::err).unwrap_or("unverifiable"),
                        },
                    }
                }
                outcome => outcome,
            };
            (outcome, evidence)
        }
        Target::Named { name, repo } => {
            let evidence = gather(&user.companies, repo);
            if !user.companies.iter().any(|company| &company.name == name) {
                let configured: Vec<&str> = user
                    .companies
                    .iter()
                    .map(|company| company.name.as_str())
                    .collect();
                // `--company` is raw command-line text; only a well-formed
                // name is echoed, never control or bidi characters.
                let message = if crate::config::valid_company_name(name) {
                    format!("no configured Company is named `{name}`")
                } else {
                    "`--company` is not a valid Company name (1-32 characters of a-z, 0-9 and '-')"
                        .to_owned()
                };
                return (
                    Outcome::Refused(Refusal {
                        reason: "company-unknown",
                        message,
                        remediation: format!(
                            "Pass one of the configured names: {}.",
                            configured.join(", ")
                        ),
                        detail: json!({"reason": "company-unknown"}),
                    }),
                    evidence,
                );
            }
            if let Some(refusal) = unreadable(&evidence) {
                return (Outcome::Refused(refusal), evidence);
            }
            let elsewhere: Vec<String> = evidence
                .holders
                .iter()
                .chain(&evidence.pin_claims)
                .filter(|other| *other != name)
                .cloned()
                .collect();
            if !elsewhere.is_empty() {
                return (
                    Outcome::Refused(Refusal {
                        reason: "certified-elsewhere",
                        message: format!(
                            "this repository is already certified or pinned by Company {}",
                            quoted(&elsewhere)
                        ),
                        remediation: new_identity_remediation(name),
                        detail: json!({"reason": "certified-elsewhere", "evidence": evidence.to_value()}),
                    }),
                    evidence,
                );
            }
            // `repo init` counts every hint beside the certificate (S-03), so
            // a certificate issued past another Company's hint would only be
            // refused when installed.
            let hinted: Vec<String> = evidence
                .hint_matches
                .iter()
                .filter(|other| *other != name)
                .cloned()
                .collect();
            if !hinted.is_empty() {
                return (
                    Outcome::Refused(Refusal {
                        reason: "company-ambiguous",
                        message: format!(
                            "the discovery hints of Company {} match this repository's origin",
                            quoted(&hinted)
                        ),
                        remediation: format!(
                            "If this repository belongs to Company `{name}`, narrow the other Company's discovery_hints in the user config so they no longer match its origin, then issue again."
                        ),
                        detail: json!({"reason": "company-ambiguous", "evidence": evidence.to_value()}),
                    }),
                    evidence,
                );
            }
            (checked(user, name, "named"), evidence)
        }
        Target::Install { repo, certificate } => {
            let mut evidence = gather(&user.companies, repo);
            if certificate.is_null() {
                // repo init will report its own file/parse error.
                return (Outcome::Unselected, evidence);
            }
            let signer = PublicKey::verify_document("repo-certificate", certificate);
            let mut signers = Vec::new();
            for company in &user.companies {
                match PublicKey::load(
                    &company.config.root_public_key_file,
                    "Company root public key",
                ) {
                    Ok(root) if Some(&root) == signer.as_ref() => {
                        signers.push(company.name.clone())
                    }
                    Ok(_) => {}
                    Err(_) => evidence.unreadable.push(company.name.clone()),
                }
            }
            // A root that could not be read might be the signer's: say that,
            // not that no Company signed.
            if let Some(refusal) = unreadable(&evidence) {
                return (Outcome::Refused(refusal), evidence);
            }
            if signers.len() != 1 {
                return (
                    Outcome::Refused(Refusal {
                        reason: "company-ambiguous",
                        message: if signers.is_empty() {
                            "no configured Company root verifies this certificate".to_owned()
                        } else {
                            format!("Companies {} share the certificate's root", quoted(&signers))
                        },
                        remediation: "Install a certificate issued by one configured Company (`kinbase repo issue --company <name>`).".to_owned(),
                        detail: json!({"reason": "company-ambiguous"}),
                    }),
                    evidence,
                );
            }
            evidence.holders.push(signers[0].clone());
            evidence.holders.sort();
            evidence.holders.dedup();
            (decide(user, &evidence, Some("certificate")), evidence)
        }
    }
}

fn decide(user: &UserConfig, evidence: &Evidence, reason: Option<&'static str>) -> Outcome {
    if let Some(refusal) = unreadable(evidence) {
        return Outcome::Refused(refusal);
    }
    let candidates = evidence.candidates();
    match candidates.as_slice() {
        [] => Outcome::Unselected,
        [only] => {
            let reason = reason.unwrap_or(if evidence.holders.contains(only) {
                "held-certificate"
            } else if evidence.pin_claims.contains(only) {
                "pinned-origin"
            } else {
                "discovery-hint"
            });
            checked(user, only, reason)
        }
        several => Outcome::Refused(Refusal {
            reason: "company-ambiguous",
            message: format!(
                "Companies {} each have a claim on this repository (holders: {}; discovery hints: {}; pinned origin: {})",
                quoted(several),
                list(&evidence.holders),
                list(&evidence.hint_matches),
                list(&evidence.pin_claims)
            ),
            remediation: "If this worktree was copied or forked from another organization's repository, give it its own identity: delete .kin/kinbase.toml, then run `kinbase repo issue --company <name> --repo .` and `kinbase repo init`. If a discovery hint is too broad, narrow it in the user config.".to_owned(),
            detail: json!({"reason": "company-ambiguous", "evidence": evidence.to_value()}),
        }),
    }
}

/// Selecting a Company also checks the identity it would present: a
/// defaulted per-Company key must not be minted beside the single-form key a
/// converted configuration still has, and a shared maintainer key must be a
/// stated choice.
fn checked(user: &UserConfig, name: &str, reason: &'static str) -> Outcome {
    let Some(company) = user.companies.iter().find(|company| company.name == name) else {
        return Outcome::Unselected;
    };
    if let Some(refusal) = key_migration(user, company) {
        return Outcome::Refused(refusal);
    }
    if let Some(refusal) = identity_sharing(user) {
        return Outcome::Refused(refusal);
    }
    Outcome::Selected {
        name: name.to_owned(),
        reason,
        enrollment: None,
    }
}

fn key_migration(user: &UserConfig, company: &NamedCompany) -> Option<Refusal> {
    let config_dir = user.path.parent()?;
    for (defaulted, path, legacy, field) in [
        (
            company.client_key_defaulted,
            &company.config.client_key_file,
            config_dir.join("client.key"),
            "client_key_file",
        ),
        (
            company.maintainer_key_defaulted,
            &company.config.maintainer_key_file,
            config_dir.join("maintainer.key"),
            "maintainer_key_file",
        ),
    ] {
        if defaulted && !path.exists() && legacy.exists() {
            return Some(Refusal {
                reason: "company-key-migration",
                message: format!(
                    "Company `{}` would mint a new key at {} while the single-form key {} exists",
                    company.name,
                    path.display(),
                    legacy.display()
                ),
                remediation: format!(
                    "If `{}` is the Company that key was registered with, add `{field} = \"{}\"` to [companies.{}]; otherwise name a new path explicitly.",
                    company.name,
                    legacy.display(),
                    company.name
                ),
                detail: json!({"reason": "company-key-migration", "field": field}),
            });
        }
    }
    None
}

fn identity_sharing(user: &UserConfig) -> Option<Refusal> {
    if user.companies.len() < 2 || !user.identity_maintainer_key || user.share_maintainer_key {
        return None;
    }
    Some(Refusal {
        reason: "identity-sharing-unconfirmed",
        message: "[identity] maintainer_key_file would present one maintainer key to every configured Company".to_owned(),
        remediation: "Set `share_maintainer_key = true` under [identity] to present one key to every Company, or move the path to each [companies.<name>] maintainer_key_file.".to_owned(),
        detail: json!({"reason": "identity-sharing-unconfirmed"}),
    })
}

fn unreadable(evidence: &Evidence) -> Option<Refusal> {
    if evidence.origin_unreadable {
        return Some(Refusal {
            reason: "company-unverifiable",
            message: "could not read this repository's Git origin; choosing by certificate alone could pick the wrong organization".to_owned(),
            remediation: "Run `git remote get-url origin` in the worktree and repair its Git configuration before retrying.".to_owned(),
            detail: json!({"reason": "company-unverifiable", "evidence": evidence.to_value()}),
        });
    }
    if evidence.unreadable.is_empty() {
        return None;
    }
    Some(Refusal {
        reason: "company-unverifiable",
        message: format!(
            "could not read the certificate evidence of Company {}; choosing among the rest could pick the wrong organization",
            quoted(&evidence.unreadable)
        ),
        remediation: "Run `kinbase doctor --repo .` to see which root key, cache or certificate is unreadable, and repair it.".to_owned(),
        detail: json!({"reason": "company-unverifiable", "evidence": evidence.to_value()}),
    })
}

fn new_identity_remediation(name: &str) -> String {
    format!(
        "A repository that was copied, forked or moved needs its own identity: delete .kin/kinbase.toml, then run `kinbase repo issue --company {name} --repo .` and `kinbase repo init`."
    )
}

/// Collect evidence for a repository from every configured Company.
pub fn gather(companies: &[NamedCompany], repo: &Path) -> Evidence {
    let mut evidence = Evidence::default();
    let Ok(repository) = crate::codebase::Repository::discover(repo) else {
        return evidence;
    };
    evidence.repository_uuid = repository.uuid_hint().map(str::to_owned);
    match git_origin(&repository.root) {
        Ok(Some((canonical, legacy))) => {
            evidence.origin = Some(canonical);
            evidence.legacy_origin = Some(legacy);
        }
        Ok(None) => {}
        Err(()) => {
            evidence.origin_unreadable = true;
        }
    };
    for company in companies {
        if let Some(origin) = &evidence.origin
            && company
                .discovery_hints
                .iter()
                .any(|pattern| crate::config::hint_matches(pattern, origin))
        {
            evidence.hint_matches.push(company.name.clone());
        }
        match cache_evidence(
            &company.config,
            evidence.repository_uuid.as_deref(),
            evidence
                .origin
                .as_deref()
                .zip(evidence.legacy_origin.as_deref()),
        ) {
            Ok((holds, pins)) => {
                if holds {
                    evidence.holders.push(company.name.clone());
                }
                if pins {
                    evidence.pin_claims.push(company.name.clone());
                }
            }
            Err(()) => evidence.unreadable.push(company.name.clone()),
        }
    }
    evidence
}

pub(crate) fn git_origin(repo: &Path) -> Result<Option<(String, String)>, ()> {
    let output =
        crate::codebase::git_output(repo, &["remote", "get-url", "origin"]).map_err(|_| ())?;
    match output.status.code() {
        // git-remote reserves status 2 for a remote it cannot find.
        Some(2) => Ok(None),
        Some(0) => {
            let url = std::str::from_utf8(&output.stdout).map_err(|_| ())?;
            let origin = crate::repository::normalize_hint(url);
            if origin.is_empty() {
                return Err(());
            }
            Ok(Some((
                origin,
                crate::repository::legacy_normalize_hint(url),
            )))
        }
        _ => Err(()),
    }
}

/// An originless checkout can be enrolled explicitly, but removing an origin
/// or copying its UUID must not pick up an existing authorization.
pub(crate) fn enrollment_pin(
    repo: &crate::codebase::Repository,
) -> Result<(String, String), &'static str> {
    let origin = git_origin(&repo.root).map_err(|_| "unverifiable")?;
    enrollment_pin_for(repo, origin)
}

fn enrollment_pin_for(
    repo: &crate::codebase::Repository,
    origin: Option<(String, String)>,
) -> Result<(String, String), &'static str> {
    use std::os::unix::fs::MetadataExt as _;
    const LOCAL_PIN: &str = "local-originless:";
    if let Some(origin) = origin {
        if origin.0.starts_with(LOCAL_PIN) || origin.1.starts_with(LOCAL_PIN) {
            return Err("unverifiable");
        }
        return Ok(origin);
    }
    let git = repo.common_dir.canonicalize().map_err(|_| "unverifiable")?;
    let metadata = git.metadata().map_err(|_| "unverifiable")?;
    let mut identity = git.as_os_str().as_encoded_bytes().to_vec();
    identity.extend(metadata.dev().to_be_bytes());
    identity.extend(metadata.ino().to_be_bytes());
    let key = format!("{LOCAL_PIN}{}", crate::hash::sha256_bytes(&identity));
    Ok((key.clone(), key))
}

pub(crate) fn verify_enrollment(
    company: &CompanyConfig,
    repo: &crate::codebase::Repository,
    expected: Option<&Evidence>,
) -> Result<Enrollment, &'static str> {
    use crate::company::cache::{Cache, pin_bindings};
    let uuid = repo.uuid_hint().ok_or("certificate-required")?;
    let origin = git_origin(&repo.root).map_err(|_| "unverifiable")?;
    if let Some(expected) = expected
        && expected
            .origin
            .as_deref()
            .zip(expected.legacy_origin.as_deref())
            != origin
                .as_ref()
                .map(|(hint, legacy)| (hint.as_str(), legacy.as_str()))
    {
        return Err("unverifiable");
    }
    let (hint, legacy) = enrollment_pin_for(repo, origin)?;
    let cache = Cache::open_for_enrollment(&company.cache_root).map_err(|_| "unverifiable")?;
    let connection = cache.connection.as_ref().ok_or("pin-required")?;
    let pins = pin_bindings(connection, &hint, &legacy).map_err(|_| "unverifiable")?;
    if pins.is_empty() {
        return Err("pin-required");
    }
    let (certificate, digest) = cache
        .certificate(uuid)
        .map_err(|_| "unverifiable")?
        .ok_or("certificate-required")?;
    crate::company::cache::validate_certificate(&certificate).map_err(|_| "unverifiable")?;
    let root = PublicKey::load(&company.root_public_key_file, "Company root public key")
        .map_err(|_| "unverifiable")?;
    if crate::json::get_str(&certificate, "repository_uuid") != Some(uuid)
        || PublicKey::verify_document("repo-certificate", &certificate).as_ref() != Some(&root)
        || pins
            .iter()
            .any(|(_, bound_uuid, bound_digest)| bound_uuid != uuid || bound_digest != &digest)
        || cache
            .enrollment_conflicts(uuid, &digest)
            .map_err(|_| "unverifiable")?
    {
        return Err("binding-conflict");
    }
    cache.check_enrollment_issuer(&root, &certificate)?;
    Ok(Enrollment {
        repository_uuid: uuid.to_owned(),
        company_id: crate::json::get_str(&certificate, "company_id")
            .unwrap_or_default()
            .to_owned(),
        certificate_digest: digest,
    })
}

/// Whether this Company's cache holds a verifying certificate for `uuid`
/// and whether it pins `origin`. Read-only: another Company's cache is
/// evidence here, never something to repair or create.
fn cache_evidence(
    company: &CompanyConfig,
    uuid: Option<&str>,
    origin: Option<(&str, &str)>,
) -> Result<(bool, bool), ()> {
    if uuid.is_none() && origin.is_none() {
        return Ok((false, false));
    }
    let path = company.cache_root.join(crate::company::cache::CACHE_FILE);
    let connection = present(&path)?
        .then(|| {
            rusqlite::Connection::open_with_flags(
                &path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
        })
        .transpose()
        .map_err(|_| ())?;
    let holds = match uuid {
        Some(uuid) => cache_holds(company, connection.as_ref(), uuid)?,
        None => false,
    };
    let pins = match (connection.as_ref(), origin) {
        (Some(connection), Some((hint, legacy))) => {
            !crate::company::cache::pin_bindings(connection, hint, legacy)
                .map_err(|_| ())?
                .is_empty()
        }
        _ => false,
    };
    Ok((holds, pins))
}

fn cache_holds(
    company: &CompanyConfig,
    connection: Option<&rusqlite::Connection>,
    uuid: &str,
) -> Result<bool, ()> {
    let path = company
        .cache_root
        .join("repositories")
        .join(uuid)
        .join("certificate.json");
    // An absent certificate lets another Company win. Only NotFound is
    // absence, so a permission error must reach the caller.
    let installed = present(&path)?
        .then(|| {
            crate::paths::read_bounded(
                &path,
                crate::repository::CERTIFICATE_CEILING,
                "cached certificate",
            )
            .map_err(|_| ())
        })
        .transpose()?;
    // The index includes signed certificates received in snapshots and can
    // supply selection evidence without an installed file. It grants no trust:
    // build_trust still resolves installed certificates through Cache::certificate.
    let indexed = match connection {
        Some(connection) => connection
            .query_row(
                "SELECT document FROM certificates WHERE repository_uuid = ?1",
                [uuid],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|_| ())?,
        None => None,
    };
    if installed.is_none() && indexed.is_none() {
        return Ok(false);
    }
    let root = PublicKey::load(&company.root_public_key_file, "Company root public key")
        .map_err(|_| ())?;
    for bytes in installed
        .as_deref()
        .into_iter()
        .chain(indexed.as_deref().map(str::as_bytes))
    {
        let document = crate::json::parse_strict_value(bytes).map_err(|_| ())?;
        if crate::json::get_str(&document, "schema") == Some(crate::model::CERTIFICATE_SCHEMA)
            && crate::json::get_str(&document, "repository_uuid") == Some(uuid)
            && PublicKey::verify_document("repo-certificate", &document).as_ref() == Some(&root)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `path` exists, where any answer but yes or NotFound (a
/// permission error, an unreadable parent) is unreadable evidence.
fn present(path: &Path) -> Result<bool, ()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(()),
    }
}

fn cached_snapshot(cache_root: &Path) -> Option<Value> {
    let path = cache_root.join(crate::company::cache::CACHE_FILE);
    let connection = rusqlite::Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let bytes: Vec<u8> = connection
        .query_row("SELECT bytes FROM snapshot WHERE id = 1", [], |row| {
            row.get(0)
        })
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The verified snapshot's company_id in a Company's cache, read-only.
/// `store_snapshot` writes the snapshot row before its meta rows, so a crash
/// between them leaves a verified snapshot with no `company_id` row; the
/// snapshot itself still names its Company.
pub fn cached_company_id(cache_root: &Path) -> Option<String> {
    let path = cache_root.join(crate::company::cache::CACHE_FILE);
    if !path.exists() {
        return None;
    }
    let connection = rusqlite::Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    connection
        .query_row(
            "SELECT value FROM meta WHERE key = 'company_id'",
            [],
            |row| row.get(0),
        )
        .ok()
        .or_else(|| {
            cached_snapshot(cache_root)?
                .get("company_id")?
                .as_str()
                .map(str::to_owned)
        })
        .filter(|value: &String| !value.is_empty())
}

pub(crate) const COMPANY_ISSUER_DESTINATION: &str = "company-issuer:";

pub(crate) fn issuer_company_scope(root: &str, company_id: &str) -> String {
    crate::hash::sha256_text(&format!("{root}\0{company_id}"))
}

fn quoted(names: &[String]) -> String {
    names
        .iter()
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn list(names: &[String]) -> String {
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

/// The text hook output may carry about selection: code constants only.
/// Company names, ids, URLs and paths stay on the user's terminal.
pub const HOOK_REFUSED_NOTICE: &str = "CONFIG_INVARIANT: Kinbase could not choose a Company for this repository, so no Company or trusted Codebase facts were loaded; run `kinbase status` in this repository";
pub const HOOK_UNSELECTED_NOTICE: &str = "Kinbase found no Company for this repository; no Company facts were loaded; run `kinbase doctor --repo .` to see why";
pub const HOOK_ENROLLMENT_NOTICE: &str = "Kinbase withheld Company facts because repository enrollment could not be verified; run `kinbase status` in this repository";

/// Replace every other configured Company's name, URL, cache path and cached
/// company_id in text bound for a hook's output. Hook output reaches the coding session and its
/// model provider; under the named form a Company's existence is itself
/// confidential to the other organizations. Gathered once, so a hook
/// response is scrubbed value by value without reopening every Company's
/// cache for each string.
pub struct Scrubber {
    needles: Vec<String>,
    selected_scope: Option<String>,
}

impl Scrubber {
    pub fn new(user: &UserConfig, selected: Option<&str>, selected_scope: Option<String>) -> Self {
        let mut needles: Vec<String> = Vec::new();
        // The selected Company's own facts may name it; every other Company
        // is what this session must not learn of.
        for company in &user.companies {
            if Some(company.name.as_str()) == selected {
                continue;
            }
            needles.push(company.config.url.trim_end_matches('/').to_owned());
            needles.push(company.config.cache_root.display().to_string());
            if let Some(id) = cached_company_id(&company.config.cache_root) {
                needles.push(id);
            }
            needles.push(company.name.clone());
        }
        // Longest first, so a URL is replaced before a name inside it.
        needles.sort_by_key(|needle| std::cmp::Reverse(needle.len()));
        needles.dedup();
        Self {
            needles,
            selected_scope,
        }
    }

    pub fn scrub(&self, text: &str) -> String {
        let mut text = replace_bound_destinations(text, self.selected_scope.as_deref());
        for needle in &self.needles {
            text = replace_word(&text, needle);
        }
        text
    }

    /// Walk values before encoding so even names like `true` stay in strings.
    pub fn scrub_value(&self, value: &mut Value) {
        match value {
            Value::String(text) => *text = self.scrub(text),
            Value::Array(items) => items.iter_mut().for_each(|item| self.scrub_value(item)),
            Value::Object(map) => map.values_mut().for_each(|item| self.scrub_value(item)),
            _ => {}
        }
    }
}

/// Held candidates may name an issuer absent from the readable caches.
/// Redact by destination tag and reveal only the selected issuer binding.
fn replace_bound_destinations(text: &str, selected_scope: Option<&str>) -> String {
    const LEGACY: &str = "company:";
    let ends_id = |c: char| c.is_whitespace() || "\"'`,;()[]{}<>".contains(c);
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("company") {
        let prefix = if rest[at..].starts_with(COMPANY_ISSUER_DESTINATION) {
            COMPANY_ISSUER_DESTINATION
        } else if rest[at..].starts_with(LEGACY) {
            LEGACY
        } else {
            let end = at + "company".len();
            out.push_str(&rest[..end]);
            rest = &rest[end..];
            continue;
        };
        let before = rest[..at]
            .chars()
            .next_back()
            .or_else(|| out.chars().next_back());
        out.push_str(&rest[..at]);
        rest = &rest[at + prefix.len()..];
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            out.push_str(prefix);
            continue;
        }
        let length = rest.find(ends_id).unwrap_or(rest.len());
        let id = &rest[..length];
        if id.is_empty()
            || (prefix == LEGACY && id == "root")
            || (prefix == COMPANY_ISSUER_DESTINATION && Some(id) == selected_scope)
        {
            out.push_str(prefix);
            continue;
        }
        out.push_str("company:[company]");
        rest = &rest[length..];
    }
    out.push_str(rest);
    out
}

/// Replace `needle` where it stands as a whole token: a Company named `api`
/// must not turn "rapid" into "r[company]d".
fn replace_word(text: &str, needle: &str) -> String {
    if needle.is_empty() {
        return text.to_owned();
    }
    let word = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(needle) {
        let before = rest[..at].chars().next_back();
        let after = rest[at + needle.len()..].chars().next();
        out.push_str(&rest[..at]);
        if before.is_some_and(word) || after.is_some_and(word) {
            out.push_str(needle);
        } else {
            out.push_str("[company]");
        }
        rest = &rest[at + needle.len()..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::{
        COMPANY_ISSUER_DESTINATION, cached_company_id, replace_bound_destinations, replace_word,
    };

    #[test]
    fn a_snapshot_whose_meta_rows_were_lost_still_names_its_company() {
        // `store_snapshot` writes the snapshot row before its meta rows; a
        // crash between them leaves no `company_id` row.
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("cache");
        std::fs::create_dir_all(&root).unwrap();
        let connection =
            rusqlite::Connection::open(root.join(crate::company::cache::CACHE_FILE)).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE snapshot(id INTEGER PRIMARY KEY, bytes BLOB, digest TEXT, stored_at TEXT);
                 CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);",
            )
            .unwrap();
        let bytes = serde_json::to_vec(&serde_json::json!({"company_id": "cid-a"})).unwrap();
        connection
            .execute(
                "INSERT INTO snapshot(id, bytes, digest, stored_at) VALUES (1, ?1, '', '')",
                [bytes],
            )
            .unwrap();
        assert_eq!(cached_company_id(&root).as_deref(), Some("cid-a"));
    }

    #[test]
    fn scrubbing_replaces_every_bound_destination_but_the_selected_one() {
        assert_eq!(
            replace_bound_destinations(
                &format!(
                    "company:cid-a, {COMPANY_ISSUER_DESTINATION}a, {COMPANY_ISSUER_DESTINATION}b"
                ),
                Some("b")
            ),
            format!("company:[company], company:[company], {COMPANY_ISSUER_DESTINATION}b")
        );
        assert_eq!(
            replace_bound_destinations("company:root mycompany:cid-a company:", None),
            "company:root mycompany:cid-a company:"
        );
        assert_eq!(
            replace_bound_destinations("company:cid-a", None),
            "company:[company]"
        );
    }

    #[test]
    fn scrubbing_replaces_whole_tokens_only() {
        assert_eq!(
            replace_word("api serves rapid api-v2 (api)", "api"),
            "[company] serves rapid api-v2 ([company])"
        );
        assert_eq!(
            replace_word("see http://127.0.0.1:8421/x", "http://127.0.0.1:8421"),
            "see [company]/x"
        );
    }
}
