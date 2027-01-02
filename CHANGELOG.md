# Changelog

Notable changes to Kinbase. Dates are UTC.

## Unreleased

### Added

- `kinbase compact-facts` collapses the events that repeat an assertion,
  which stores admitted before held facts are full of, to the earliest of
  each, in the Personal store and in the Codebase store of each `--repo`. It
  points the receipts that named a deleted event at the kept one, gives every
  Personal receipt the `event_digest` a later admission holds its event by,
  and marks Core facts that repeat a current statement `duplicate`. An event
  a published manifest lists is never deleted, a repository with a manifest
  that can't be read keeps all of its events, an event an earlier
  retraction recorded is never the one kept, and two `--repo` paths to one
  repository are refused. Without `--apply` it only reports.
- Retracting the Core fact that made a statement current makes the earliest
  remaining duplicate of it current.
- `kinbase retract` withdraws what selected source prompts became, in every
  store this machine wrote it to. `--harness-turns` selects prompts whose text
  opens with a harness frame, or as a Factory message with its marker at the
  end, which is what earlier versions recorded as the person's words;
  `--message` and `--session` select by id. With `--apply` it appends a record
  per prompt to the Personal store's `retractions.jsonl`, marks the derived
  Personal facts `retracted`, deletes the admitted events from the Personal
  store and from the Codebase store of each `--repo`, and removes the prompt's
  records from the Personal ledgers. The ledgers are rewritten the way a dream
  compacts them, under the dream lease, and each replaced ledger is kept as a
  dated backup for a week. Each `--repo` is also cleaned of the events earlier
  retractions recorded, so other clones and worktrees can be visited later.
  Without `--apply` it only reports. A deleted Codebase event's local receipt
  is removed with it, the retraction record lists the atom ids, and the plan
  lists Company events it leaves in the remote under
  `company_events_not_deleted`. An apply that would delete an event a published
  manifest lists is refused with `MANIFEST_HEAD_REGRESSION` before anything
  changes in any store, because fsck would hold the store INCOMPLETE against
  that manifest for good. A dry run marks such a repository `apply_refused` and
  names the manifests under `manifests_listing_retracted_events`.
- `kinbase auth token` prints the ID token of whoever signed in with
  `kinbase auth login`, renewed first when it is about to end, so another local
  program can check who is asking without opening Kinbase's session file. It fails
  and prints no token when nobody is signed in or the token can't be renewed. The
  output is a secret: read it through a pipe, and keep it out of logs and arguments.
- `--as-of snapshot` on `status`, `fsck`, `explain`, `project` and
  `corpus rebuild` asks the Company for its latest signed snapshot and reads as of
  that one, or as of the recorded proof clock when that is later. With the Company
  out of reach, the last verified snapshot stands. A caller that wants what stands
  now, as Kindex does when it syncs, no longer misses a fact signed after the
  recorded clock. Omitting `--as-of` still uses the recorded clock, and `project`
  still advances from it to the snapshot it holds.
- `kinbase ingest kindex .kin` now reads the notes in a repository's `.kin/`, not
  only its signed events: Kindex's `knowledge.json` and `knowledge.jsonl`, other
  JSONL and Markdown notes beside them, and one observation each for `index.json`
  and `code-map.json`. Before, it left these files out without saying so. It takes
  only files Git tracks and notes marked `team` or `public`, never opens
  `.kin/local/`, and rewrites none of these files. No note is given an author: its
  provenance is `unknown`. Markdown and the two snapshots carry no audience, so they are read only
  when a tracked `.kin/config` says `audience: team` or `public`. A note that leaves
  the files is withdrawn on the next ingest, and nothing is withdrawn while a file Git
  still tracks cannot be read. Of several versions of a note, the latest stands.
- `kinbase session abandon-fanout --destination company:<id>`: settles this
  repository's fan-outs to a Company destination not expected to commit them (an
  event parked in the steward queue) as refused, so recovery stops posting them on
  every admission. A dry run by default; `--apply` writes the refused receipt and
  finishes the saga, and `--candidate` narrows it to named ids. A fan-out with no
  bound event, or with Company's answer already recorded, is skipped and listed, and
  ids that match nothing are listed as `unmatched`. A Company answer that arrives
  after the refusal no longer reopens the fan-out as pending. The refusal is local:
  its receipt carries `company_outcome`, which is `unknown` until a late answer shows
  Company committed the event, and then `committed` with Company's receipt.
- Grok Build as a host: `kinbase hooks plan|install grok` writes
  `hooks/kinbase.json` under `$GROK_HOME` or `~/.grok`, and `[hosts] grok_version`
  bounds its version. A prompt is recorded as Grok Build's also when Grok Build
  runs the hook in Claude Code's settings, and once when it runs both. Grok Build
  drops what a hook says at the start of a session, so that context comes with the
  session's first tool call, kept within the 10,000 characters Grok Build takes from a
  hook. Its own transcripts can't be ingested yet. The spec
  change is a candidate, amendment 009.

- What people say to a Company comes back. A contribution waiting for a steward is
  returned by `GET /facts` and `GET /snapshot` as `contributions`, with status
  `said-not-settled` and who to talk to, for its submitter and for readers of its
  authority scope. `kinbase project` lists up to five that bear on the question under
  `said_not_settled`, apart from trusted facts, with a fixed `when_challenged`
  instruction: report it as something someone said, and send a user who disputes or
  presses to the named authority. They come only from a snapshot the Company root signed
  that is still inside its clocks. `/facts` pages them with `contributions_after`, and
  they count against the hourly read ceiling. (candidate amendment 009)

### Changed

- A Company reader can no longer find an idea it may not read by saying it and asking
  about it. Every answer is worked out only from the scopes the token reads, the public
  registry, and what the same client submitted. Before this, any `facts:read` token
  could read every question and answer in full, and every open Unknown and relaxation;
  counts, event rows, versions and refusals showed the rest existed. A question, answer,
  Unknown, relaxation, version, event or withdrawal in a scope the token cannot read is
  now absent, and asking for one by id answers like one that was never made. Refusals
  carry `talk_to`, the registry's authority for the scope. `denied_count` is gone from
  `/facts` and `/snapshot`; `metrics` moved from `/status` to `GET /steward-queue`, which
  needs `admin:issue`. A question is stored under an id derived from its client key and the id it
  posted; the posted id still finds it for its asker and for the authority answering it.
  Fact versions are numbered among those the reader may read. A relaxation from a scope
  the reader cannot read shows what it does to the fact and not its text. What is kept
  under a scope nobody has registered is hidden from a token without a scope list too;
  `GET /steward-queue` lists those scopes and their Unknowns' ids under `unregistered`.
  The record that counts how many facts a revoked key had signed, in every scope, moved
  from `GET /revocations` and `GET /events` to `residuals` in the steward queue.
  (candidate amendment 009)
- A contribution waits for a steward only when its approval is signed by the
  contribution's own signer over its exact event id and digest, and none of its fields
  carries a secret. Before this, Company queued it without checking either.
- A withdrawal or misextraction notice that names several statements is judged for each
  one by the authority over that statement's scope. Before this, authority over the first
  one named decided for all of them.
- A statement goes to the Company only when it claims organization-wide
  ownership. A phrase such as "company-wide", "organization-wide" or "all
  teams" counts on its own, matched as whole words. A topic word (`policy`,
  `standard`, `governance`, `roadmap`, `steward`) counts only right after an
  organization word ("company policy", "the organization's roadmap").
  "The governance guard blocks the edit" and "incorporate" no longer route to
  the Company. (#43)
- Omitting `--as-of` on `status`, `fsck`, `explain`, `corpus rebuild` and
  `recall` uses the repository's recorded proof clock again
  (`as_of_source=recorded-proof-clock`), not the cached authority snapshot's
  `issued_at`. `project` and SessionStart still advance to the snapshot.
- A profile with no recorded proof clock uses the `issued_at` of the authority
  snapshot it has verified (`as_of_source=authority-snapshot:issued_at`), so an
  installer no longer has to write a clock into the private store. With neither,
  a command that omits `--as-of` still refuses.
- A git commit carrying an agent `Co-authored-by:` trailer is recorded as
  `ai_generated` whoever its author is, so its standing stays capped; existing
  repositories re-record such commits on their next ingest. Ingest output now
  reports each observation's `provenance` and `standing`.
- A contested key with no answering authority opens a question, and a later
  shrug on that key closes it.
- `session observe` admits a message's Personal and Codebase candidates
  before its Company candidate, so a Company failure leaves an apology in every
  destination that already committed.
- Once a Company endpoint has used up its read budget, the rest of that
  command fails further requests to it at once with `COMPANY_UNREACHABLE`;
  they stay pending and a later run retries them.
- Company read-volume and request-rate ceilings are per token, shared by
  every client key presenting it. Before deploying, operators must raise
  `read_volume_per_hour`, `read_bytes_per_hour` and `requests_per_minute` to
  cover all consumers of a shared token. The 401 remediation no longer
  mentions a bound key. (#62)

### Fixed

- A statement the destination already holds is not signed again. Admitting
  the same statement from another prompt used to add one event per prompt, and
  a Codebase store commits each one to the repository: one Personal store held
  61,216 events for 19,260 facts, and one repository 3,655 for 672. Personal
  and Codebase admission now return the event the store holds when it makes
  the same assertion from the same signer (everything but when it was signed
  and which candidate it came from), and the receipt says `"reused": true`.
  A Codebase event is not held once the store names it or withdraws or closes
  its fact afterwards; a fact withdrawn before the held event was asserted
  does not stop it. Two sessions admitting one statement at once sign one
  Codebase event, and a Company failure after a reused admission opens no
  apology against the event it reused.
  Personal receipts now carry `event_digest`, which is how a later admission
  finds the held event; receipts written before this find nothing, so the next
  admission of such a statement signs it once more.
- A Personal candidate is admitted once when the observe worker and a Stop
  admit it at the same moment. Both found no receipt and both signed an event,
  and only one receipt was kept (6,508 events in one store had no receipt).
  Personal admissions now run under a lock in the Personal store and read the
  receipts inside it.
- Core keeps one current Personal fact per statement. Each atom added its own
  current row, so 12,708 current rows held 4,130 statements. A fact whose
  statement is already current is recorded as `duplicate`, which readers skip.
- `kinbase ingest kindex` takes a Kindex export of up to 128 MiB. It refused one
  over 1 MiB, though an export holds a whole graph and cannot be split. One note
  is still held to 1 MiB: a longer one is left out and named.
- A hook that swept the prompt queue just as a worker took a prompt no longer
  counts that worker as dead. It put the prompt back in the queue, where it waited
  two minutes and spent one of its three attempts.
- An observation submitted through Kindex (`kin kinbase submit` or its
  `kinbase_submit` tool) is ingested again. Kindex hands it over in a one-row SQLite
  file made for Kinbase, which Unreleased builds mistook for Kindex's own database
  and refused. Any other file in that shape is still refused.
- A record its source puts back as it was stands again on the next ingest, and the
  version that had replaced it becomes history. The replaced version used to stay
  current.
- `ingest kindex` reads what `kin export --format jsonl` (or `json`) writes and
  refuses Kindex's own database, naming the command to run. It used to open the
  database and guess: any note whose `prov_source` or `prov_who` held other text
  than an agent's name was recorded as written by a person, so an agent's note
  could carry a person's standing, and its supersedes, contradicts and expiry
  data were lost. A Kindex note's `provenance` is now always `unknown`, for rows
  recorded earlier too. Facts already admitted to a store keep the label they
  were signed with. A note is withdrawn when the export says it no longer stands
  or is no longer for the team or the public; one an export leaves out still
  stands, because an export does not say which audience it was made for. An
  export with a note that does not say whether it stands or who it is for is
  refused, and a note whose status Kinbase does not know is left as it was.
  Notes marked for the organization (`org`) are skipped and counted, though a
  team export contains them. Two exports in one source, or one with an
  unreadable record, are refused. The 0.36 SQLite export still works, by the
  same rules: it withdraws nothing by leaving it out.
- A user turn the host's harness wrote is no longer recorded as the person's
  prompt. Claude Code delivers background-task notifications, subagent and
  peer hand-backs (with or without their `<agent-message>` envelope),
  coordinator messages, compaction summaries, interruption
  markers, local command output and bare system reminders through
  UserPromptSubmit and records them as `user` transcript lines. Each sentence
  of a subagent's report became a Personal claim in the person's voice,
  admitted at full confidence. The hook now skips a prompt that opens with one
  of these frames once leading reminder blocks are set aside. A frame is its
  opening and what the harness always writes next, so a sentence that only
  begins like one ("The coordinator sent a message yesterday, but...") is kept. `ingest
  claude_jsonl` skips a line marked `isMeta` or `isCompactSummary`, decides by
  `origin` when the line has one (`human` is kept), judges older lines by
  their frame, and counts what it skipped under `skipped_source_records`.
  A message that Chiron's Factory types into a seat's terminal (queued mail, a
  review, a lane brief) is treated the same way although its `origin` is
  `human`; it is known by how it opens together with the `[factory-message:…]`
  marker it ends with, so a person who quotes a marker is still heard.

- A prompt given to a headless `claude -p` run is no longer recorded as the
  person's. A program that calls Claude Code this way (an interview tool's
  briefing, a health check) had each sentence of its prompt admitted as the
  person's claim. The hook knows such a run by `CLAUDE_CODE_ENTRYPOINT`, and
  `ingest claude_jsonl` by the line's `entrypoint`; both say `sdk-cli`. A
  prompt the person typed after `claude -p` is skipped too, since nothing
  tells the two apart. `kinbase session observe` still records one on purpose.

- `hooks dispatch` no longer exits 4 (`CONFIG_INVARIANT`, "inherited
  descriptor(s) outside the frozen allowlist") when the host leaks an open
  descriptor into the hook. Startup attestation closes such descriptors for a
  hook and names them on stderr; one under the Personal root still fails it.
  Candidate spec amendment 004 records the change.
- `hooks dispatch` no longer exits 4 (`CONFIG_INVARIANT`, "directory mode
  cannot be set to 0700") inside a sandbox that mounts `~/.config` read-only,
  such as Codex's. A private directory already at 0700 and owned by the
  current user is no longer chmodded; any other mode is still tightened or
  refused. (#70)
- A malformed kinbase config at `.kin/config` (one naming `kinbase-repo/`)
  refuses with exit 5 instead of being skipped as Kindex's file.
- GitHub exports are ordered by one clock: when any export has no date of its
  own, all are ordered by file modification time.
- Two concurrent checkpoints no longer fail on adding the quarantine identity
  column, and concurrent retries of one admission commit one event.
- A prompt the `UserPromptSubmit` hook captured and the transcript's copy of
  the same message are one message: the transcript copy takes the hook's id,
  so it mints no second set of candidates and receipts, and a Stop returns
  each receipt once.

### Fixed

- `status` no longer slows down as saga abandonments accumulate. It read the
  whole `orphan-abandonments.jsonl` ledger once per event it reported; it now
  reads it once per report, and not at all when the repository has no Fact
  events. On a repository with about 6,400 events and 2,300 abandonments, one
  report took over 30 seconds.

### Fixed

- Shared admissions no longer slow down as a repository's finished fan-out
  sagas accumulate. Recovery read every saga's `done.json` on every admission;
  a saga seen finished is now listed in `.kin/local/journal/fanout-finished`
  and skipped by name, and `status` skips it too. The first admission after
  upgrade reads each finished saga once more. Journal directories stay where
  they are.

## 0.1.2 - 2026-10-30

### Fixed

- `hooks install codex` writes nested hook groups (`{"hooks": [...]}`), the
  shape Codex runs, into `~/.codex/hooks.json` when the user keeps one. Earlier
  builds wrote flat entries Codex never ran; a reinstall replaces them (and
  takes them out of `config.toml` when the hooks move to `hooks.json`), and
  `doctor` no longer counts them.
- A Nix-store build no longer hooks its own store path, which the next update
  removes: it hooks the first executable `kinbase` on PATH outside the store,
  or refuses and says so.

## 0.1.1 - 2026-10-26

### Added

- `[company] gateway_api_key_file` for callers that cannot sign in through a
  browser (an agent sandbox): Company requests send `Authorization: ApiKey <key>`
  beside `X-Kinbase-Token`, and the https gateway URL is admitted as with OIDC.
  It cannot be combined with OIDC, and a routable `http://` URL is refused.

### Changed

- A `v*` release attaches its binaries to a draft and then publishes it, since
  published releases are immutable; a re-run finishes the draft.

## 0.1.0 - 2026-10-24

### Added

- Unchanged snapshot receipts. A full `/snapshot` now carries a signed `content_digest`;
  a client offers it back as `known`, and when its content is still Company's answer
  for that client's scopes and repository the service replies with a ~600-byte
  root-signed `kinbase-snapshot-unchanged/1` receipt (fresh nonce, cursors and
  validity clocks) instead of the snapshot. The cache keeps the content it verified,
  takes freshness from the receipt in one transaction, and falls back to one full
  refresh if another refresh replaced the content meanwhile. On a 22k-event store an
  unchanged refresh costs ~23 ms and 627 B instead of 443 ms and 12.1 MB, and one read
  against the hourly budget instead of the whole snapshot. `kinbase doctor` reports
  `cache_freshness_record`: which signed document the cache's clocks came from,
  re-verified.
- `kinbase auth login` signs in through a browser with any OIDC provider: it
  prints the sign-in URL, listens for the callback on loopback, and stores the
  session in a mode-0600 `oidc.json` beside `config.toml`. The three optional
  `[company]` keys are `oidc_issuer`, `oidc_client_id`, and
  `oidc_client_secret_file`; the issuer and client ID must be set together, and
  a partial configuration is refused. With OIDC configured, Company requests
  use an `https://` gateway, carry the ID token in `Authorization` and the facts
  token in `X-Kinbase-Token`, and automatically refresh the ID token before it
  expires; a plaintext routable URL is refused. Without OIDC, existing behavior
  is unchanged.

- `[company] snapshot_timeout_seconds` in the user config: how long a snapshot
  read waits for the Company service (integer 1..=600, default 20, the previous
  fixed bound). A snapshot costs what the whole Company log costs, and in
  one deployment at ~12k facts it outgrew 20 s, so every refresh reported
  `COMPANY_UNREACHABLE`; a deployment can now raise the ceiling without a new
  build. Only snapshot reads use it: checkpoint and Unknown posts from host hooks
  keep the 20 s default.

- Known-secret masking. A `[secret_mask]` table in the user config names env files
  (`files`), optional name selectors (`keys`) and a shortest value (`min_length`,
  default 8). Every selected value becomes `$NAME` before Kinbase digests, stores or
  signs it (hook envelopes, session transcripts, ingest scans, the query log, signed
  Fact and Unknown events) and before hook, projection, explain and other command
  output is printed. Off unless configured; a repository's config cannot set or
  weaken it. See README, "Masking known secrets".

- `kinbase dream`: the Personal store's maintenance, off the hook path. It
  compacts `observations`, `session-events`, `atoms`, `candidates` and
  `session-checkpoints` by identity (the first copy stands; an unreadable line is
  kept as it is), puts old checkpoints in the current form (receipts settled by an
  earlier checkpoint of the session are counted, not listed again; checkpoints
  that decided nothing are dropped), swaps each compacted ledger in under its lock
  and brings the ledger index fully up to date. Each replaced ledger is kept as
  `<ledger>.pre-dream-<unix seconds>` for a week. SessionEnd starts a detached
  dream at most once a day; `--force` runs one now. On a copy of a 1.6 GB store
  the first dream took 4.5 s: checkpoints 803 MB to 8.5 MB, observations 276 MB to
  175 MB, every identity and receipt kept.

### Changed

- The Company service reduces its log once per change instead of on every
  `/snapshot`, `/facts` page and `/facts/<id>`, keeping two reductions (the one at
  its own clock is never evicted) and rebuilding one at a time. A snapshot window
  loads only the events it sends. Responses are byte-identical; on a 22k-event store
  a cached `/snapshot` takes 0.44 s instead of 2.81 s and a `/facts` page 0.14 s
  instead of 1.31 s.
- At most two snapshots are assembled at once; a request beyond that gets a 503
  `LIMIT_EXCEEDED` naming the ceiling, and the client keeps its cached snapshot.
  Eight concurrent warm snapshots on that store went from +2 GB to +134 MB.

- A checkpoint that decided nothing (no admission, hold, failure, Personal fact
  or swept state) is no longer recorded; its counters are already in the ledgers.
  A checkpoint's id is now the digest of what it decided, so one that decided what
  an earlier one did (the same candidates held again) is recorded once. The hook
  response is unchanged apart from `checkpoint_recorded`.

### Fixed

- Directories Kinbase creates now take the mode of the directory they are created
  in, and a file keeps group or other access only for a class that can traverse its
  directory. A new Personal store's event shard directories were created 0755 and
  its events 0644 under a 0700 root; they are now 0700 and 0600. An existing store
  keeps the modes it has, and new shards inherit them: its `events/` directories are
  likely 0755 already. Tighten them once by hand, for example
  `find <store> -type d -exec chmod 700 {} + && find <store> -type f -exec chmod 600 {} +`.
- Stop, SessionEnd and PreCompact no longer slow down as the Personal store grows.
  A checkpoint appends without hashing the whole checkpoint ledger first, looks up
  its candidates' receipts in one read of the decision ledger, and counts candidates
  already admitted (`admissions_settled`) instead of admitting and listing them
  again. On an 832 MB checkpoint ledger a SessionEnd went from 2.65 s to 0.04 s,
  and a Stop in a session with 2,776 admitted candidates from 27.8 s to 0.45 s.
- A record seen again is no longer appended again. `observations`, `session-events`,
  `atoms` and `candidates` are deduplicated by identity (`observation_id`,
  `session_id` + `event_id`, `atom_id`, `candidate_id`), not by the bytes of the
  whole line, which differed whenever only a timestamp, nonce or confidence did; the
  first copy stands. A re-ingest after the Personal SQLite was recreated had
  re-appended 61,690 observations this way. The identity check and the session
  lookups at Stop, PreCompact and SessionEnd use `.ledger-index.sqlite3` beside the
  ledgers, a projection that follows the ledger, reads only what was appended since
  it last looked, and is rebuilt from the ledger when missing, stale or of another
  version. On a copy of a 1.6 GB Personal store, a Stop or SessionEnd with nothing
  to do went from 0.16 s to 0.02 s, a Stop in a 3,548-candidate session from 0.41 s
  to 0.29 s, and the per-prompt observe worker from 0.71 s to 0.15 s. A hook reads
  at most 64 MiB of ledger to bring the index up to date; further behind (the
  first run over an existing store), it does without the index and the dream pass
  indexes the ledger.
- Ingest no longer reads the whole Personal store on every run. It derives only
  the cohorts of the observations it reports (those sharing a logical key, or
  `source_kind:native_id`), which `derive` already derived from their own rows
  alone; counts an adapter's receipts in SQL; and looks for rows under a source's
  older identities before reading anything to adopt them. A re-ingest at 130,000
  observations went from 0.90 s and 532 MB to 0.03 s and 12 MB, with the same
  receipt. The two indexes this reads are built by the first ingest or dream, not
  by a hook. A quarantined record is identified by what failed, not when: the same
  bad record re-ingested is quarantined once.
- Masking known secrets no longer asks every value whether it occurs in every
  string: a prefilter on the values' leading bytes passes over text that holds
  none. A Stop masking a 3,548-candidate response went from 0.29 s to 0.22 s.
