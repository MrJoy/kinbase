# Candidate Amendment 009 — `retract`

Status: **candidate; not authority until the founder and a distinct Validator
ratify its exact digest.**

## Why

The ratified `cli.md` has no way to withdraw what a source prompt became once
its facts are admitted, which a store that recorded harness-written turns as the
person's words needs. The command is additive. The ratified file is unchanged.

## Supersessions

### `cli.md`

1. In the synopsis that ends with `kinbase project`, after that line, add:

   ```text
   kinbase retract --harness-turns|--message ID...|--session ID... [--repo PATH...] \
     [--reason TEXT] [--apply]
   ```

2. After the paragraph ending "Ceiling breaches return omitted/refused
   counts.", add:

   > `retract` withdraws what selected source prompts became: a prompt whose
   > text opens with a harness frame (`--harness-turns`), one message, or a
   > whole session. It records each in the Personal store's `retractions.jsonl`
   > (with the atom ids, candidate ids and event ids involved), marks the
   > derived Personal facts `retracted`, deletes the admitted events and their
   > local receipts from the Personal store and from the Codebase store of each
   > `--repo`, and removes the records from the Personal ledgers, keeping each
   > replaced ledger as a dated backup for a week. Without `--apply` it reports
   > and writes nothing. A Codebase store it reached but was not given is listed
   > under `codebases_not_visited`, and events admitted to a Company store,
   > which it never deletes, under `company_events_not_deleted`. Each `--repo`
   > is also cleaned of the events earlier retractions recorded, so a clone or
   > worktree can be visited after the first retraction. A published manifest
   > that lists a deleted event stays in `.kin/manifests`, and `fsck` compares
   > every manifest there, so it classifies the store `INCOMPLETE`
   > (`MANIFEST_INCOMPLETE`) against it. Publishing a newer manifest does not
   > retire the old one, and once the deletion is committed `repo
   > publish-manifest` is refused with `MANIFEST_HEAD_REGRESSION` unless a
   > maintainer-signed rollback exception explains it. Each `--repo` report
   > names the affected manifests under `manifests_listing_retracted_events`;
   > `retract` does not repair them.
