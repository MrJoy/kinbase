# Candidate Amendment 010 — `compact-facts`

Status: **candidate; not authority until the founder and a distinct Validator
ratify its exact digest.**

## Why

Admission no longer signs an event for an assertion its destination already holds,
but a store built before that keeps every repeat, and the ratified `cli.md` has no
way to collapse them. The command is additive. The ratified file is unchanged.

## Supersessions

### `cli.md`

1. In the synopsis that ends with `kinbase project`, after the `kinbase retract`
   entry that candidate amendment 009 adds, add:

   ```text
   kinbase compact-facts [--repo PATH...] [--apply]
   ```

2. After the `retract` paragraph that candidate amendment 009 adds, add:

   > `compact-facts` collapses the events that repeat an assertion (the same
   > signed document but for when it was signed and which candidate it came
   > from) to the earliest, in the Personal store and in the Codebase store of
   > each `--repo`. A group is left whole when its fact has an event of another
   > disposition, when another event names one of its events, or when an
   > unfinished fan-out bound one. An event a published manifest lists is never
   > deleted, and the earliest of those is the one kept; when a manifest can't
   > be read, every group in that repository is left whole; an event an earlier
   > retraction recorded is never the one kept. Receipts that named a deleted
   > event name the kept one, with `"reused": true`; Personal receipts gain
   > `event_digest`; Core marks a Personal fact that repeats a current statement
   > `duplicate`. Two `--repo` paths to one repository are refused. Without
   > `--apply` it reports and writes nothing.
