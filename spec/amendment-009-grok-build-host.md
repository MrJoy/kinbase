# Candidate Amendment 009 — Grok Build as a host

Status: **candidate; not authority until the founder and a distinct Validator
ratify its exact digest.**

## Why

The ratified files name two hosts, Codex and Claude. Grok Build reads the hooks in
Claude Code's settings beside its own, so a person who has Kinbase there and starts
Grok Build already runs it: their prompts were recorded as Claude's, and the facts
a session starts with were lost, because Grok Build drops what a SessionStart hook
prints. The change is additive. The ratified files are unchanged.

## Supersessions

### `cli.md`

1. In the `[hosts]` example, after `claude_version`, add `grok_version = ">=0.0.0"`.

2. In the synopses of `doctor`, `session start`, `hooks plan`, `hooks install` and
   `hooks dispatch`, for `codex|claude` read `codex|claude|grok`.

3. In "Hosts and experiments", after the paragraph on `hooks plan`, add:

   > Grok Build's hooks are a file of Kinbase's own, `hooks/kinbase.json` under
   > `$GROK_HOME` or `~/.grok`. `doctor` without `--host` reports Grok Build only
   > where that directory exists.

### `architecture.md`, §9

1. In the first paragraph and in the paragraph on adapters, for "Codex and Claude"
   read "Codex, Claude and Grok Build".

2. After the list of events, add:

   > Grok Build runs the hooks in Claude Code's settings as well as its own. A hook
   > whose envelope has Grok Build's spelling of the event, and whose environment
   > names the envelope's session as the one Grok Build runs, records it as Grok
   > Build's, whichever host it was installed for. A prompt that both hooks bring is
   > queued once: an empty receipt, named by a digest of the session and event ids and
   > kept for 24 hours, stands for one that is already recorded. What Grok Build's agent asks a subagent is not the person's prompt
   > and is not recorded.
   >
   > Grok Build passes on what a PreToolUse hook prints and drops what a
   > SessionStart hook prints. The start context is therefore given once, with the
   > session's first tool call, in the same bounds and with the same label. No fact is
   > kept for it: the start leaves an empty note under the Personal root, named by a
   > digest of the session id, and the facts are read again at the tool call, for the
   > repository, certificate and cache freshness of that moment. The note is renamed
   > when the context is given, and removed at SessionEnd or by a later start after 24
   > hours. A session that calls no tool never sees it.

3. Ingest of Grok Build's own transcripts is not part of this amendment:
   `grok_jsonl` names the host of a prompt, and `ingest` refuses it as unsupported.
