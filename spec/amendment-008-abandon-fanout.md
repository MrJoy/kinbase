# Candidate Amendment 008 — `session abandon-fanout`

Status: **candidate; not authority until the founder and a distinct Validator
ratify its exact digest.**

## Why

The ratified `cli.md` has no way to settle a Company fan-out the admitting
principal has given up on, so recovery posts its event again on every admission.
The command is additive. The ratified file is unchanged.

## Supersessions

### `cli.md`

1. In the synopsis of "Session, candidates, and approval", after
   `kinbase session end SESSION`, add:

   ```text
   kinbase session abandon-fanout --destination DESTINATION [--candidate CANDIDATE]... \
     [--apply] [--repo PATH]
   ```

2. In the same section, after the paragraph ending "No accept-all command
   exists.", add:

   > `abandon-fanout` settles this repository's unfinished fan-outs to one
   > Company destination (`company` or `company:<id>`) as refused with
   > `FANOUT_ABANDONED`, so recovery stops retrying an event Company is not
   > expected to commit. It is the admitting principal's decision: the event
   > queued at Company stays queued, and a later steward admission does not
   > reopen the fan-out. Without `--apply` it only reports. With it, each
   > journal is read and written under the admission lock; a saga already
   > finished, or whose receipt already holds Company's answer, is left as it
   > is, and a Company answer that arrives after the refusal does not replace
   > it. The refusal is local and does not show that Company holds no such
   > event: the receipt records `company_outcome` as `unknown`, and as
   > `committed` with `company_receipt` if an answer in flight at the time turns
   > out to be a commit. A fan-out with no bound event bytes was never sent and
   > is skipped and listed. `--candidate` narrows the run to those ids, and the
   > report lists any that matched no unfinished fan-out.
