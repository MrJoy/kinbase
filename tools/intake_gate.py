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
# Taint::hard_block: cannot be approved for any shared destination.
HARD_BLOCK_TAINTS = frozenset(TAINTS[0:4])
# Taint::approval_gating: needs a person's approval before it is shared.
APPROVAL_GATING_TAINTS = frozenset(TAINTS[4:6])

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


def parse_json(text):
    """Return (value, repeated) where `repeated` is True when any object at any
    depth names a key twice. Raises _NotJson for anything that is not JSON,
    including NaN, Infinity and nesting too deep for the parser."""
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

    try:
        value = json.loads(
            text,
            object_pairs_hook=pairs,
            parse_int=_number,
            parse_float=_number,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        raise _NotJson()
    return value, bool(repeated)


# --- file reading, one helper for both files ---------------------------------


def read_file(path, limit):
    """Return (bytes, text). Size is checked before content, a FIFO or a
    directory is refused without waiting on it, and a byte order mark is kept
    so the JSON reader rejects it."""
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            raise Failure("unreadable")
        if info.st_size > limit:
            raise Failure("too-large")
        # O_NONBLOCK: a FIFO swapped in after the stat must not hang the open.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(limit + 1)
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


def run(argv):
    """Return (status, stdout text). Raises Failure for an input error."""
    command, options = _parse_args(argv)
    if command == "check":
        status, out = _check(options)
    else:
        raise Failure("usage")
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
