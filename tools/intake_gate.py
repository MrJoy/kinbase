#!/usr/bin/env python3
"""The intake gate: admit, hold or refuse candidate records under a policy file.

One pure decision. `decide` reads two files, prints one JSON line, changes no
store and calls no model and no network. It is a tool beside the product, not a
`kinbase` subcommand, because `spec/cli.md` is ratified with a closed command
and error list.

    python3 tools/intake_gate.py check  --policy FILE
    python3 tools/intake_gate.py decide --policy FILE --records FILE

Output and errors carry record ids and reason codes only. A Slack channel name,
a user id, a submitter or file content never leaves this process (REVIEW.md:
"Signals carry no private bytes"), so every error message is one fixed string
per code and no parser text is passed on.

The cost of a wrong answer is one-sided: a record that should be refused or
held and is admitted is the damaging failure. Wherever a case is unclear the
code therefore refuses rather than admits.

Library use (tests): `validate_policy(policy)` returns None or raises `Invalid`;
`decide(record, policy)` returns {"id", "decision", "reasons"}.
"""

import hashlib
import json
import os
import re
import stat
import sys

POLICY_SCHEMA = "kinbase-intake-policy/1"
CHECK_SCHEMA = "kinbase-intake-policy-check/1"
DECISION_SCHEMA = "kinbase-intake-decision/1"

# Mirrors SOURCE_KINDS in crates/kinbase/src/adapters.rs.
SOURCE_KINDS = (
    "codex_jsonl", "claude_jsonl", "repo_code", "repo_symbols", "repo_tests",
    "git_history", "docs_adr", "github_export", "runtime_evidence", "kindex",
    "authority_answer", "issue_tracker", "pull_request", "chat_thread",
    "document",
)

# Mirrors Taint::as_str in crates/kinbase/src/scanner.rs.
TAINTS = (
    "secret", "credential", "configured-canary", "forbidden-identifier",
    "personal-session", "company-confidential", "codebase", "public",
)
# Named outright, as the Rust methods do, so reordering TAINTS can never move
# a taint out of the hard-block set.
# Taint::hard_block: cannot be approved for any shared destination.
HARD_BLOCK_TAINTS = frozenset(
    ("secret", "credential", "configured-canary", "forbidden-identifier")
)
# Taint::approval_gating: needs a person's approval before it is shared.
APPROVAL_GATING_TAINTS = frozenset(("personal-session", "company-confidential"))

# Lowest to highest. `restricted` and `company-shareable` come from Kindex
# (src/kindex/channel_plan.py); Kinbase itself only has the taints.
CLASSES = ("public", "company-shareable", "restricted")

# The one table of reason codes: its order is the order `reasons` are listed in
# and a code's decision decides the record's. Any refuse code gives refuse,
# otherwise any hold code gives hold, otherwise admit.
REASONS = (
    ("invalid-record", "refuse"),
    ("hard-block-taint", "refuse"),
    ("slack-channel-blocked", "refuse"),
    ("slack-user-blocked", "refuse"),
    ("unknown-channel", "refuse"),
    ("submitter-not-allowed", "refuse"),
    ("source-kind-not-allowed", "refuse"),
    ("class-above-channel", "refuse"),
    ("slack-origin-missing", "hold"),
    ("unclassified", "hold"),
    ("approval-gating-taint", "hold"),
)

POLICY_MAX_BYTES = 262144
RECORDS_MAX_BYTES = 4194304
RECORDS_MAX = 10000
CHANNELS_MAX = 256
TEXT_MAX = 128
# Bound each decoder call because recursion limits differ between Python
# versions. Nothing legal is deeper than level 4.
NEST_MAX = 32

# Exit statuses keep their spec/cli.md meanings: 2 is "a person must act", 4 is
# a refusal. An input error is 64 so it is never mistaken for either.
EXIT_OK, EXIT_HOLD, EXIT_REFUSE, EXIT_INPUT = 0, 2, 4, 64

# One fixed message per code, never an excerpt of input.
MESSAGES = {
    "usage": "usage: intake_gate.py check --policy FILE | "
             "decide --policy FILE --records FILE",
    "unreadable": "a named file is missing, not a regular file, unreadable "
                  "or not UTF-8",
    "too-large": "a file or its record count is over the limit",
    "invalid-policy": "the policy is not valid",
}

# Option names each command accepts; both options take exactly one value.
COMMANDS = {
    "check": ("--policy",),
    "decide": ("--policy", "--records"),
}

# A string or a bracket; strings are consumed whole so brackets inside them
# are not counted. A string with no closing quote (or ending in a lone
# backslash) runs to the end of the text as one token, so this pattern can
# never fail partway and the scan reads each character once; failing there
# made the search restart at every later quote, quadratic in the input.
_TOKEN = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*(?:"|\\?\Z)|[\[\]{}]', re.DOTALL)
_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
# Below U+0020, DEL and surrogates (which a `\ud800` escape can produce and
# which cannot be written as UTF-8) are allowed in no string.
_TEXT_BAD = re.compile("[\x00-\x1f\x7f\ud800-\udfff]")
_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


class Invalid(ValueError):
    """A policy that breaks a rule. The message never repeats policy content."""

    code = "invalid-policy"

    def __init__(self):
        ValueError.__init__(self, MESSAGES["invalid-policy"])


class Failure(Exception):
    """An input error that ends the command with exit 64."""

    def __init__(self, code):
        Exception.__init__(self, code)
        self.code = code


# --- JSON reading, one helper for both files ---------------------------------


class _NotJson(Exception):
    pass


class _Obj(dict):
    """A parsed object that remembers which keys appeared more than once."""

    dups = frozenset()


class _Number(object):
    """Stand-in for any JSON number. No field takes one, so none is converted:
    a 4 MiB digit string would cost seconds to turn into an int and newer
    Pythons refuse it outright."""


_NUMBER = _Number()


def _number(_text):
    return _NUMBER


def _reject_constant(_text):
    raise ValueError("constant")


def _flatten(text, decode):
    """Validate deeper pieces before replacing them in their parent.
    Discarding unchecked syntax could report an id for a non-JSON line."""
    parents = []
    out = []
    kept_from = 0
    depth = 0
    for match in _TOKEN.finditer(text):
        char = match.group()
        if char[0] == '"':
            continue
        if char in "[{":
            if depth and depth % NEST_MAX == 0:
                out.append(text[kept_from:match.start()])
                parents.append(out)
                out = []
                kept_from = match.start()
            depth += 1
        elif depth > 0:
            depth -= 1
            if depth and depth % NEST_MAX == 0:
                out.append(text[kept_from:match.end()])
                decode("".join(out))
                out = parents.pop()
                # Spaces prevent a missing comma from merging adjacent numbers.
                out.append(" 0 ")
                kept_from = match.end()
    if parents:
        raise _NotJson()
    if not out:
        return text
    out.append(text[kept_from:])
    return "".join(out)


def parse_json(text):
    """Return (value, repeated) where `repeated` is True when any object at any
    depth names a key twice. Raises _NotJson for anything that is not JSON,
    including NaN and Infinity."""
    repeated = []

    def pairs(items):
        obj = _Obj()
        dups = set()
        for key, value in items:
            if key in obj:
                dups.add(key)
            obj[key] = value
        if dups:
            repeated.append(True)
            obj.dups = frozenset(dups)
        return obj

    decode = json.JSONDecoder(
        object_pairs_hook=pairs,
        parse_int=_number,
        parse_float=_number,
        parse_constant=_reject_constant,
    ).decode
    try:
        value = decode(_flatten(text, decode))
    except (ValueError, RecursionError):
        raise _NotJson()
    return value, bool(repeated)


# --- file reading, one helper for both files ---------------------------------


def read_file(path, limit):
    """Return (bytes, text), keeping any byte order mark for the JSON reader.
    Check type and size on the opened file because the path can be swapped."""
    try:
        # Even a nonblocking open can wake a writer waiting on a FIFO.
        if not stat.S_ISREG(os.stat(path).st_mode):
            raise Failure("unreadable")
        # A FIFO swapped in after stat must not hang the open.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise Failure("unreadable")
            if info.st_size > limit:
                raise Failure("too-large")
            data = handle.read(limit + 1)
            if data is None:
                raise Failure("unreadable")
    except (OSError, ValueError):
        raise Failure("unreadable")
    if len(data) > limit:
        raise Failure("too-large")
    try:
        return data, data.decode("utf-8")
    except UnicodeDecodeError:
        raise Failure("unreadable")


# --- policy ------------------------------------------------------------------


def _is_text(value):
    return (
        isinstance(value, str)
        and 1 <= len(value) <= TEXT_MAX
        and _TEXT_BAD.search(value) is None
    )


def _exact_keys(value, keys):
    return isinstance(value, dict) and set(value) == set(keys)


def _list_of(value, accept, unique):
    if not isinstance(value, list) or not all(accept(v) for v in value):
        return False
    return not unique or len(set(value)) == len(value)


def _strip_hash(name):
    return name[1:] if name.startswith("#") else name


def _is_pattern(value):
    if not _is_text(value):
        return False
    body = _strip_hash(value)
    stars = body.count("*")
    return stars == 0 or (stars == 1 and body.endswith("*"))


def _is_class(value):
    return isinstance(value, str) and value in CLASSES


def _is_kind(value):
    return isinstance(value, str) and value in SOURCE_KINDS


def _is_channel(channel):
    return (
        _exact_keys(channel, ("id", "max_data_class", "submitters", "source_kinds"))
        and isinstance(channel["id"], str)
        and _ID.fullmatch(channel["id"]) is not None
        and _is_class(channel["max_data_class"])
        and _list_of(channel["submitters"], _is_text, True)
        and _list_of(channel["source_kinds"], _is_kind, True)
    )


def _policy_ok(policy):
    if not _exact_keys(policy, ("schema", "channels", "slack")):
        return False
    if not isinstance(policy["schema"], str) or policy["schema"] != POLICY_SCHEMA:
        return False
    channels = policy["channels"]
    if not isinstance(channels, list) or len(channels) > CHANNELS_MAX:
        return False
    if not all(_is_channel(c) for c in channels):
        return False
    if len(set(c["id"] for c in channels)) != len(channels):
        return False
    slack = policy["slack"]
    return (
        _exact_keys(slack, ("blocked_channels", "blocked_users"))
        and _list_of(slack["blocked_channels"], _is_pattern, True)
        and _list_of(slack["blocked_users"], _is_text, True)
    )


def validate_policy(policy):
    """Return None for a valid policy; raise Invalid for anything else."""
    if not _policy_ok(policy):
        raise Invalid()


# --- decisions ---------------------------------------------------------------


def _record_ok(record):
    if not _exact_keys(record, (
        "id", "source_kind", "channel", "submitter", "data_class", "taints",
        "slack",
    )):
        return False
    slack = record["slack"]
    return (
        _is_text(record["id"])
        and _is_kind(record["source_kind"])
        and _is_text(record["channel"])
        and _is_text(record["submitter"])
        and (record["data_class"] is None or _is_class(record["data_class"]))
        and _list_of(
            record["taints"],
            lambda t: isinstance(t, str) and t in TAINTS,
            True,
        )
        and (
            slack is None
            or (
                _exact_keys(slack, ("channel", "users"))
                and _is_text(slack["channel"])
                and _list_of(slack["users"], _is_text, False)
            )
        )
    )


def _record_id(record):
    """The id of a record that is an object with a valid id, else None."""
    if isinstance(record, dict) and _is_text(record.get("id")):
        return record["id"]
    return None


def _slack_name(name):
    return _strip_hash(name).translate(_ASCII_LOWER)


def _prepare(policy):
    """Index a valid policy once so each record costs set lookups, not scans."""
    names = [_slack_name(p) for p in policy["slack"]["blocked_channels"]]
    return {
        "channels": {c["id"]: c for c in policy["channels"]},
        "users": frozenset(policy["slack"]["blocked_users"]),
        "exact": frozenset(n for n in names if not n.endswith("*")),
        "prefixes": tuple(n[:-1] for n in names if n.endswith("*")),
    }


def _applicable(record, prepared):
    """Every reason code that applies to a valid record. It follows the rows of
    REASONS one by one, which is why it is long and flat."""
    codes = set()
    taints = set(record["taints"])
    if taints & HARD_BLOCK_TAINTS:
        codes.add("hard-block-taint")
    slack = record["slack"]
    if slack is not None:
        name = _slack_name(slack["channel"])
        if name in prepared["exact"] or name.startswith(prepared["prefixes"]):
            codes.add("slack-channel-blocked")
        if any(user in prepared["users"] for user in slack["users"]):
            codes.add("slack-user-blocked")
    channel = prepared["channels"].get(record["channel"])
    if channel is None:
        codes.add("unknown-channel")
    else:
        if record["submitter"] not in channel["submitters"]:
            codes.add("submitter-not-allowed")
        if record["source_kind"] not in channel["source_kinds"]:
            codes.add("source-kind-not-allowed")
        if record["data_class"] is not None and CLASSES.index(
            record["data_class"]
        ) > CLASSES.index(channel["max_data_class"]):
            codes.add("class-above-channel")
    if record["source_kind"] == "chat_thread" and slack is None:
        codes.add("slack-origin-missing")
    if record["data_class"] is None:
        codes.add("unclassified")
    if taints & APPROVAL_GATING_TAINTS:
        codes.add("approval-gating-taint")
    return codes


def _verdict(record_id, codes):
    """Order the codes by REASONS and take the strictest decision among them."""
    reasons = [code for code, _ in REASONS if code in codes]
    decisions = [d for code, d in REASONS if code in codes]
    if "refuse" in decisions:
        decision = "refuse"
    elif "hold" in decisions:
        decision = "hold"
    else:
        decision = "admit"
    return {"id": record_id, "decision": decision, "reasons": reasons}


def _decide_prepared(record, prepared):
    if not _record_ok(record):
        return _verdict(_record_id(record), {"invalid-record"})
    return _verdict(record["id"], _applicable(record, prepared))


def decide(record, policy):
    """Decide one parsed record. A bad policy raises Invalid; a bad record is
    a refusal with `invalid-record`."""
    validate_policy(policy)
    return _decide_prepared(record, _prepare(policy))


# --- output ------------------------------------------------------------------


def dumps(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ) + "\n"


def _emit(stream, text):
    # Bytes, so the locale and PYTHONIOENCODING cannot change the output.
    stream.buffer.write(text.encode("utf-8"))
    stream.buffer.flush()


# --- command layer -----------------------------------------------------------


def _parse_args(argv):
    if not argv or argv[0] not in COMMANDS:
        raise Failure("usage")
    allowed = COMMANDS[argv[0]]
    given = {}
    rest = argv[1:]
    index = 0
    while index < len(rest):
        name = rest[index]
        if (
            name not in allowed
            or name in given
            or index + 1 >= len(rest)
            or rest[index + 1] in ("--policy", "--records")
        ):
            raise Failure("usage")
        given[name] = rest[index + 1]
        index += 2
    if set(given) != set(allowed):
        raise Failure("usage")
    return argv[0], given


def _load_policy(path):
    data, text = read_file(path, POLICY_MAX_BYTES)
    try:
        policy, repeated = parse_json(text)
    except _NotJson:
        raise Failure("invalid-policy")
    if repeated or not _policy_ok(policy):
        raise Failure("invalid-policy")
    return policy, hashlib.sha256(data).hexdigest()


def _check(options):
    policy, digest = _load_policy(options["--policy"])
    return EXIT_OK, {
        "schema": CHECK_SCHEMA,
        "ok": True,
        "policy_sha256": digest,
        "channels": len(policy["channels"]),
        "blocked_slack_channels": len(policy["slack"]["blocked_channels"]),
        "blocked_slack_users": len(policy["slack"]["blocked_users"]),
    }


def _record_lines(text):
    """(line number, line) for every line that is not blank. A line ends at LF
    only: other separators (U+2028, form feed, ...) are ordinary characters."""
    # Splitting first can allocate millions of lines before the count check.
    start = count = 0
    number = 1
    while start < len(text):
        end = text.find("\n", start)
        if end == -1:
            end = len(text)
        line = text[start:end]
        if line.strip(" \t\r"):
            count += 1
            if count > RECORDS_MAX:
                raise Failure("too-large")
            yield number, line
        start = end + 1
        number += 1


def _decide_line(line, prepared):
    try:
        value, repeated = parse_json(line)
    except _NotJson:
        return _verdict(None, {"invalid-record"})
    if repeated:
        # A repeated `id` key is ambiguous, so the id is not reported.
        dups = getattr(value, "dups", frozenset())
        record_id = None if "id" in dups else _record_id(value)
        return _verdict(record_id, {"invalid-record"})
    return _decide_prepared(value, prepared)


def _decide(options):
    policy, digest = _load_policy(options["--policy"])
    _, text = read_file(options["--records"], RECORDS_MAX_BYTES)
    prepared = _prepare(policy)
    counts = {"admit": 0, "hold": 0, "refuse": 0}
    decisions = []
    for number, line in _record_lines(text):
        verdict = _decide_line(line, prepared)
        verdict["line"] = number
        counts[verdict["decision"]] += 1
        decisions.append(verdict)
    status = EXIT_REFUSE if counts["refuse"] else EXIT_HOLD if counts["hold"] else EXIT_OK
    return status, {
        "schema": DECISION_SCHEMA,
        "policy_sha256": digest,
        "counts": counts,
        "decisions": decisions,
    }


def run(argv):
    """Return (status, stdout text). Raises Failure for an input error."""
    command, options = _parse_args(argv)
    status, out = (_check if command == "check" else _decide)(options)
    return status, dumps(out)


def main(argv):
    try:
        status, out = run(argv)
    except Failure as failure:
        _emit(sys.stderr, dumps(
            {"error": {"code": failure.code, "message": MESSAGES[failure.code]}}
        ))
        return EXIT_INPUT
    _emit(sys.stdout, out)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
