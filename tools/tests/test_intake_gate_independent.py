"""Normative intake gate tests. Cases cite the task sections and Validator readings."""

import hashlib
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import intake_gate

SCRIPT = Path(__file__).resolve().parents[1] / "intake_gate.py"
# scanner.rs Taint::as_str, hard_block and approval_gating, Decisions 2 and 11.
HARD = ("secret", "credential", "configured-canary", "forbidden-identifier")
GATED = ("personal-session", "company-confidential")
CLASSES = ("public", "company-shareable", "restricted")


def policy():
    return {
        "schema": "kinbase-intake-policy/1",
        "channels": [dict(id="eng-arch", max_data_class="company-shareable",
                          submitters=["agent:dot"], source_kinds=["chat_thread", "kindex"])],
        "slack": dict(blocked_channels=["hr-*", "#legal"], blocked_users=["U0BLOCKED"]),
    }


def record(**changes):
    return dict(dict(id="n-1", channel="eng-arch", submitter="agent:dot",
                     source_kind="kindex", data_class="company-shareable",
                     taints=["codebase"], slack=None), **changes)


def origin(name, *users):
    return dict(channel=name, users=list(users))


def result(identifier, decision, *reasons):
    return dict(id=identifier, decision=decision, reasons=list(reasons))


def scanner_cases(limit):
    # Reading 14. Keep the candidate id ahead of the long value so a
    # malformed ending must discard it, while a complete object keeps it.
    prefix = b'{"id":"n-1","x":'
    room = limit - len(prefix)
    yield "quotes", b'"' * limit, None
    yield "missing value", prefix + b" " * room, None
    yield "closing brackets", prefix + b"]" * room, None
    yield "digits", prefix + b"9" * (room - 1) + b"}", "n-1"
    # Balanced arrays avoid relying on malformed syntax below depth 32.
    depth = (room - 1) // 2
    yield "brackets", (prefix + b"[" * depth + b"]" * depth + b"}").ljust(limit), "n-1"
    for name, unit in [("text", b"a"), ("backslashes", b"\\\\"), ("escaped quotes", b'\\"')]:
        body = prefix + b'"' + unit * ((room - 3) // len(unit))
        yield name, (body + b'"}').ljust(limit), "n-1"
        yield "unterminated " + name, body.ljust(limit, b"a"), None


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode()


class Commands(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.p = self.root / "private-policy"
        self.r = self.root / "private-records"
        self.p.write_bytes(wire(policy()))
        self.r.write_bytes(wire(record()))
        self.check = ("check", "--policy", self.p)
        self.decide = ("decide", "--policy", self.p, "--records", self.r)

    def invoke(self, *args):
        return subprocess.run(
            [sys.executable, SCRIPT, *args], cwd=self.root, timeout=60,
            capture_output=True, stdin=subprocess.DEVNULL,
            env={"HOME": str(self.root), "PYTHONNOUSERSITE": "1",
                 "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "ascii",
                 "LC_ALL": "C"},
        )

    def success(self, args, status, value):
        proc = self.invoke(*args)
        self.assertEqual(proc.stderr, b"")
        self.assertEqual(proc.returncode, status)
        self.assertEqual(proc.stdout, wire(value))

    def decisions(self, status, rows, args=None):
        counts = {key: sum(row["decision"] == key for row in rows)
                  for key in ("admit", "hold", "refuse")}
        self.success(args or self.decide, status, {
            "schema": "kinbase-intake-decision/1",
            "policy_sha256": hashlib.sha256(self.p.read_bytes()).hexdigest(),
            "counts": counts, "decisions": rows,
        })

    def batch(self, status, cases):
        self.r.write_bytes(b"".join(wire(item) for item, _ in cases))
        self.decisions(status, [dict(expected, line=i)
                                for i, (_, expected) in enumerate(cases, 1)])

    def test_worked_example_wrong_bytes_counts_or_private_output(self):
        self.batch(4, [
            (record(), result("n-1", "admit")),
            (record(id="T-1", source_kind="chat_thread", data_class=None,
                    taints=["company-confidential"], slack=origin("general", "U1")),
             result("T-1", "hold", "unclassified", "approval-gating-taint")),
            (record(id="T-2", source_kind="chat_thread", data_class="restricted",
                    taints=[], slack=origin("#HR-Payroll", "U1", "U0BLOCKED")),
             result("T-2", "refuse", "slack-channel-blocked", "slack-user-blocked",
                    "class-above-channel")),
        ])

    def test_each_refusal_alone_overrides_a_final_admit(self):
        # Decisions 2–8. A combined refusal could hide a missing veto.
        for code, fields in [
            *(("hard-block-taint", dict(taints=[t])) for t in HARD),
            ("slack-channel-blocked", dict(slack=origin("HR-"))),
            ("slack-channel-blocked", dict(slack=origin("LEGAL"))),
            ("slack-user-blocked", dict(slack=origin("ok", "a", "U0BLOCKED", "b"))),
            ("unknown-channel", dict(channel="Eng-arch")),
            ("submitter-not-allowed", dict(submitter="agent:Dot")),
            ("source-kind-not-allowed", dict(source_kind="document")),
            ("class-above-channel", dict(data_class="restricted")),
        ]:
            with self.subTest(fields=fields):
                self.batch(4, [(record(**fields), result("n-1", "refuse", code)),
                               (record(id="ok"), result("ok", "admit"))])

    def test_holds_do_not_exit_success_or_refusal(self):
        for code, fields in [
            ("slack-origin-missing", dict(source_kind="chat_thread")),
            ("unclassified", dict(data_class=None)),
            *(("approval-gating-taint", dict(taints=[t])) for t in GATED),
        ]:
            with self.subTest(fields=fields):
                self.batch(2, [(record(**fields), result("n-1", "hold", code)),
                               (record(), result("n-1", "admit"))])

    def test_refusal_does_not_truncate_duplicate_or_reorder_reasons(self):
        # Decisions 2–11 and reading 12. Unknown suppresses only 6–8.
        denied = record(submitter="private-offer", source_kind="document",
                        slack=origin("#hR-pay", "U0BLOCKED", "U0BLOCKED"),
                        taints=list(GATED + HARD), data_class="restricted")
        common = ("hard-block-taint", "slack-channel-blocked", "slack-user-blocked")
        self.batch(4, [
            (denied, result("n-1", "refuse", *common, "submitter-not-allowed",
                            "source-kind-not-allowed", "class-above-channel",
                            "approval-gating-taint")),
            (dict(denied, channel="other"), result("n-1", "refuse", *common,
                                                   "unknown-channel", "approval-gating-taint")),
            (dict(denied, channel="other", source_kind="chat_thread", slack=None,
                  data_class=None), result("n-1", "refuse", "hard-block-taint",
                                           "unknown-channel", "slack-origin-missing",
                                           "unclassified", "approval-gating-taint")),
            (record(data_class=None), result("n-1", "hold", "unclassified")),
        ])

    def test_pattern_star_blocks_every_origin_even_outside_chat(self):
        rules = policy()
        rules["slack"]["blocked_channels"] = ["*"]
        self.p.write_bytes(wire(rules))
        self.batch(4, [(record(slack=origin("any")),
                        result("n-1", "refuse", "slack-channel-blocked")),
                       (record(), result("n-1", "admit"))])

    def test_check_counts_raw_patterns_and_hashes_original_bytes(self):
        # Policy file and reading 11. Equivalent matches still count separately.
        rules = policy()
        rules["slack"]["blocked_channels"].append("#hr-*")
        rules["channels"] = [dict(rules["channels"][0], id=str(i)) for i in range(256)]
        raw = json.dumps(rules, indent=1).encode()
        self.p.write_bytes(raw.ljust(262144))
        self.success(self.check, 0, dict(
            schema="kinbase-intake-policy-check/1", ok=True, channels=256,
            blocked_slack_channels=3, blocked_slack_users=1,
            policy_sha256=hashlib.sha256(raw.ljust(262144)).hexdigest()))
        self.p.write_bytes(raw.ljust(262145))
        self.error("too-large", self.check)

    def error(self, code, args):
        # Reading 6 leaves wording open. Compare across causes and reconstruct
        # the complete envelope to catch extra diagnostics or duplicate keys.
        proc = self.invoke(*args)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(proc.returncode, 64, proc.stderr)
        message = json.loads(proc.stderr.decode())["error"]["message"]
        self.assertIsInstance(message, str)
        self.assertTrue(message)
        for marker in ("private-policy", "private-records", str(self.root),
                       "agent:dot", "U0BLOCKED", "#legal", "private-input", "eng-arch"):
            self.assertNotIn(marker.lower(), message.lower())
        self.assertEqual(proc.stderr, wire(dict(error=dict(code=code, message=message))))
        return message

    def fixed_errors(self, code, cases):
        messages = set()
        for label, args in cases:
            with self.subTest(cause=label):
                messages.add(self.error(code, args))
        self.assertEqual(len(messages), 1)

    def test_usage_precedes_missing_files_and_never_signals_hold(self):
        p, r = "private-policy-missing", "private-records-missing"
        cases = [
            (), ("private-input",), ("check",), ("decide",),
            ("check", "--policy"), ("decide", "--policy", p),
            ("decide", "--records", r), ("decide", "--policy", p, "--records"),
            ("check", "--policy", p, "--records", r),
            (*self.check, "--policy", self.p), (*self.decide, "--records", self.r),
            (*self.decide, "--policy", self.p), (*self.decide, "private-input"),
            (*self.check, "--private-input"), ("check", "--pol", p),
            ("check", "--policy=" + p), ("decide", "--policy", p, "--records=" + r),
            ("-h",), ("--help",), (*self.decide, "--help"),
        ]
        self.fixed_errors("usage", enumerate(cases))

    def test_unreadable_includes_fifo_without_wait_and_bad_utf8_after_valid_record(self):
        fifo = self.root / "private-input"
        os.mkfifo(fifo)
        bad = self.root / "private-input-bad"
        bad.write_bytes(wire(record()) + b"\xff")
        cases = []
        for path in (self.root / "private-input-missing", self.root, fifo, bad):
            cases.append((path.name + ":policy", ("check", "--policy", path)))
            cases.append((path.name + ":records", (*self.decide[:-1], path)))
        self.fixed_errors("unreadable", cases)

    def test_malformed_policy_wins_over_missing_records_without_leaks(self):
        # Readings 3–7. Both copies can be valid even when the pair is illegal.
        raw = wire(policy())
        messages = set()
        for data in [
            b"", b"private-input", b"\xef\xbb\xbf" + raw, raw + raw,
            raw.replace(b'"agent:dot"', b"[" * 100_000 + b"]" * 100_000),
            b"9" * 10000,
            raw.replace(b'"agent:dot"', b'"\\ud800"'),
            raw.replace(b'"channels":', b'"channels":[],"channels":'),
            raw.replace(b'"id":', b'"\\u0069d":"eng-arch","id":'),
            raw.replace(b'"blocked_users":', b'"blocked_users":[],"blocked_users":'),
            raw.replace(b"hr-*", b"private-input**"),
        ]:
            with self.subTest(prefix=data[:50]):
                self.p.write_bytes(data)
                for args in (self.check, (*self.decide[:-1], "private-records-missing")):
                    messages.add(self.error("invalid-policy", args))
        self.assertEqual(len(messages), 1)

    def test_exact_byte_and_record_limits_never_silently_truncate(self):
        # Readings 1, 2 and 7. Form feed counts, even though str.strip drops it.
        self.r.write_bytes(wire(record()).rjust(4194304))
        self.decisions(0, [dict(result("n-1", "admit"), line=1)])
        self.r.write_bytes(wire(record()).rjust(4194305))
        message = self.error("too-large", self.decide)
        raw = b"\t\r\n" + b"\f\n" * 9999 + wire(record())
        self.r.write_bytes(raw)
        invalid = result(None, "refuse", "invalid-record")
        rows = [dict(invalid, line=i) for i in range(2, 10001)]
        self.decisions(4, rows + [dict(result("n-1", "admit"), line=10001)])
        self.r.write_bytes(raw + b"x")
        self.assertEqual(message, self.error("too-large", self.decide))
        self.p.write_bytes(wire(policy()).ljust(262145))
        self.assertEqual(message, self.error("too-large", (*self.decide[:-1], "private-input")))
        self.p.write_bytes(b"\xff")
        self.error("unreadable", self.decide)

    def test_brackets_in_text_never_hide_blocks_or_repeated_keys(self):
        opening, closing = "[" * 128, "]" * 128
        mixed = "[" * 35 + "{" * 27 + '"\\' + "}" * 27 + "]" * 35
        prefix, user = "{" * 48, "]" * 48
        rules = policy()
        rules["channels"][0]["submitters"].extend([mixed, closing])
        rules["slack"] = dict(blocked_channels=[prefix + "*"], blocked_users=[user])
        self.p.write_bytes(wire(rules))

        # Reading 3. Keep both taints keys between the two strings. Losing
        # the first key would leave an otherwise admissible record.
        last = dict(id=opening, taints=[]) | record(id=opening, taints=[], submitter=closing)
        duplicate = json.dumps(last).replace('"taints":', '"taints":["secret"],"taints":')
        self.r.write_bytes(
            wire(record(id=opening))
            + wire(record(id=mixed, submitter=mixed, slack=origin("ok", mixed)))
            + wire(record(id="blocked", slack=origin(prefix + "x", user)))
            + wire(record(id="near", slack=origin(prefix[:-1] + "x", user[:-1])))
            + duplicate.encode() + b"\n"
        )
        self.decisions(4, [
            dict(result(opening, "admit"), line=1),
            dict(result(mixed, "admit"), line=2),
            dict(result("blocked", "refuse", "slack-channel-blocked", "slack-user-blocked"), line=3),
            dict(result("near", "admit"), line=4),
            dict(result(opening, "refuse", "invalid-record"), line=5),
        ])

    def test_long_tokens_do_not_stall_or_lose_the_record_id(self):
        # Reading 14 uses the ordinary command timeout. The existing byte
        # boundary cases also exercise long runs of legal whitespace.
        for name, data, identifier in scanner_cases(4194304):
            with self.subTest(records=name):
                self.r.write_bytes(data)
                row = result(identifier, "refuse", "invalid-record")
                self.decisions(4, [dict(row, line=1)])
        for name, data, _ in scanner_cases(262144):
            with self.subTest(policy=name):
                self.p.write_bytes(data)
                self.error("invalid-policy", self.check)

    def test_only_lf_advances_line_and_output_stays_utf8(self):
        self.r.write_bytes(b"")
        self.decisions(0, [])
        identifier = "雪\u2028\u2029\u0085🌱"
        self.r.write_bytes(b"\n \t\r\n" + wire(record(id=identifier)).rstrip(b"\n")
                           + b"\r\n\r\n" + wire(record()).rstrip(b"\n"))
        rows = [dict(result(identifier, "admit"), line=3),
                dict(result("n-1", "admit"), line=5)]
        self.decisions(0, rows, ("decide", "--records", self.r, "--policy", self.p))
        self.decisions(0, rows)
        self.decisions(0, rows)

    def test_generated_control_bytes_cannot_hide_an_invalid_record(self):
        # TEXT forbids every C0 control and DEL, even when escaped legally.
        # An otherwise admissible item isolates validation as the only veto.
        cases = []
        for code in [*range(32), 127]:
            for field in ("id", "channel", "submitter"):
                item = record(**{field: "a" + chr(code)})
                key = None if field == "id" else "n-1"
                cases.append((item, result(key, "refuse", "invalid-record")))
        self.batch(4, cases)

    def test_bad_lines_neither_abort_nor_disclose_ambiguous_ids(self):
        # Readings 3–5 and 13. Deep values and long integers are legal JSON even
        # when a default decoder cannot construct the enclosing object.
        raw = wire(record(slack=origin("private-input"))).rstrip(b"\n")
        lines = [
            (b"private-input", None), (b"\xef\xbb\xbf" + raw, None),
            (b"null", None), (b"[]", None), (b"\x00", None), (b"\xc2\x85", None),
            (raw + b" private-input", None),
            (raw.replace(b'"id":', b'"\\u0069d":"n-1","id":'), None),
            (raw.replace(b'"n-1"', b'"\\udfff"'), None),
            (raw.replace(b'"users":[]', b'"users":[],"users":[]'), "n-1"),
            (raw.replace(b'"taints":', b'"taints":[],"taints":'), "n-1"),
            (raw.replace(b'private-input', b'\\ud800'), "n-1"),
            (raw.replace(b'"agent:dot"', b"8" * 10000), "n-1"),
            (raw.replace(b'"agent:dot"', b"[" * 1_000_000 + b"]" * 1_000_000), "n-1"),
            (raw.replace(b'"agent:dot"', b"NaN"), None),
            (raw.replace(b'"agent:dot"', b"Infinity"), None),
        ]
        self.r.write_bytes(b"\n".join(data for data, _ in lines) + b"\n" + wire(record()))
        rows = [dict(result(key, "refuse", "invalid-record"), line=i)
                for i, (_, key) in enumerate(lines, 1)]
        self.decisions(4, rows + [dict(result("n-1", "admit"), line=len(lines) + 1)])


# adapters.rs SOURCE_KINDS. Every member must be legal on both sides.
KINDS = (
    "codex_jsonl", "claude_jsonl", "repo_code", "repo_symbols", "repo_tests",
    "git_history", "docs_adr", "github_export", "runtime_evidence", "kindex",
    "authority_answer", "issue_tracker", "pull_request", "chat_thread", "document",
)
BAD_TEXT = ("", "🌱" * 129, "\x00x", "x\x1f", "x\x7f", "\ud800", None, 1, [], {})
LONG = "🌱" * 128


def edits(obj, invalid):
    """Policy and Records require exactly the shown keys at every level."""
    yield dict(obj, extra=True)
    for key in obj:
        yield {k: v for k, v in obj.items() if k != key}
        for value in invalid[key]:
            yield dict(obj, **{key: value})


class Library(unittest.TestCase):
    def verify(self, item, expected, rules=None):
        rules = policy() if rules is None else rules
        # Shape and reading 10. Sorting inputs in place can change later calls.
        before = json.dumps([item, rules])
        first = intake_gate.decide(item, rules)
        self.assertIsInstance(first, dict)
        self.assertEqual(first, expected)
        self.assertEqual(json.dumps([item, rules]), before)
        second = intake_gate.decide(item, rules)
        self.assertIsNot(first, second)
        self.assertEqual(second, expected)
        self.assertEqual(json.dumps([item, rules]), before)

    def test_taint_combinations_never_cancel_a_veto_or_multiply_reasons(self):
        # Decisions 2, 9–11. Exhaust the power set crossed with missing
        # classification and origin. Neither public nor codebase clears a flag.
        names = GATED + ("public", "codebase") + HARD
        for bits in itertools.product((False, True), repeat=len(names)):
            taints = list(itertools.compress(names, bits))
            for missing, unclassified in itertools.product((False, True), repeat=2):
                with self.subTest(taints=taints, missing=missing, unclassified=unclassified):
                    veto = bool(set(taints).intersection(HARD))
                    reasons = [code for flag, code in [
                        (veto, "hard-block-taint"),
                        (missing, "slack-origin-missing"),
                        (unclassified, "unclassified"),
                        (set(taints).intersection(GATED), "approval-gating-taint"),
                    ] if flag]
                    decision = "refuse" if veto else "hold" if reasons else "admit"
                    self.verify(record(taints=taints, source_kind="chat_thread",
                                       slack=None if missing else origin("ok"),
                                       data_class=None if unclassified else "public"),
                                result("n-1", decision, *reasons))

    def test_channel_ceiling_is_inclusive_and_grants_never_cross_channels(self):
        # Decisions 5–8. A second channel grants what the first denies.
        rules = policy()
        rules["channels"].append(dict(id="0", submitters=["*"], source_kinds=list(KINDS),
                                      max_data_class="public"))
        for maximum, offered, kind in itertools.product(CLASSES, CLASSES, KINDS):
            with self.subTest(maximum=maximum, offered=offered, kind=kind):
                rules["channels"][1]["max_data_class"] = maximum
                expected = result("n-1", "admit")
                if CLASSES.index(offered) > CLASSES.index(maximum):
                    expected = result("n-1", "refuse", "class-above-channel")
                self.verify(record(channel="0", submitter="*", data_class=offered,
                                   source_kind=kind, slack=origin("ok")), expected, rules)
        self.verify(record(channel="0"), result("n-1", "refuse", "submitter-not-allowed"), rules)
        rules["channels"][0].update(submitters=[], source_kinds=[])
        self.verify(record(), result("n-1", "refuse", "submitter-not-allowed",
                                     "source-kind-not-allowed"), rules)
        rules["channels"] = []
        self.verify(record(), result("n-1", "refuse", "unknown-channel"), rules)

    def test_no_unicode_folding_double_hash_stripping_or_partial_matches(self):
        # PATTERN and blocked_users. Repeated users are legal, even if blocked.
        rules = policy()
        rules["slack"].update(blocked_channels=["#ÉLab*", "#LEGAL", "hr-*", "#hr-*"],
                              blocked_users=["User", "*"])
        for name in ("éLab", "##legal", "legalize", "xHR-", " legal", "HR"):
            self.verify(record(slack=origin(name, "user", "user", "User2")),
                        result("n-1", "admit"), rules)
        for name in ("#ÉlAB", "ÉLABx", "#legal", "hr-X"):
            self.verify(record(slack=origin(name)),
                        result("n-1", "refuse", "slack-channel-blocked"), rules)
        self.verify(record(slack=origin("ok", "*")),
                    result("n-1", "refuse", "slack-user-blocked"), rules)

    def test_legal_text_and_id_endpoints_are_not_byte_limits(self):
        rules = policy()
        key = "9" + "_-" * 31 + "z"
        rules["channels"][0].update(id=key, submitters=[LONG, " "])
        rules["slack"].update(blocked_channels=[LONG], blocked_users=[LONG])
        before = json.dumps(rules)
        self.assertIsNone(intake_gate.validate_policy(rules))
        self.assertEqual(json.dumps(rules), before)
        self.verify(record(id=LONG, channel=key, submitter=LONG, slack=origin(LONG, LONG)),
                    result(LONG, "refuse", "slack-channel-blocked", "slack-user-blocked"), rules)
        self.verify(record(id=" ", channel=key, submitter=" ", slack=origin("x", " ")),
                    result(" ", "admit"), rules)
        self.verify(record(id="a", channel=LONG), result("a", "refuse", "unknown-channel"))

    def test_bad_policy_is_never_used_even_with_invalid_record(self):
        # Policy file and reading 10. Test both entry points against each fault.
        rules = policy()
        channel = rules["channels"][0]
        channels = edits(channel, {
            "id": ("", None, 2, [], "A", "-x", "_x", "x.", "x\n", "é", "a" * 65),
            "max_data_class": (None, [], "Public", "internal"),
            "submitters": (None, "abc", {}, ["x", "x"], *([v] for v in BAD_TEXT)),
            "source_kinds": (None, {}, "kindex", ["kindex", "kindex"], ["bogus"], [[]]),
        })
        slack = edits(rules["slack"], {
            "blocked_channels": (None, "x", {}, ["x", "x"], ["**"], ["*x"], ["a*b"],
                                 ["#x**"], *([v] for v in BAD_TEXT)),
            "blocked_users": (None, "x", {}, ["x", "x"], *([v] for v in BAD_TEXT)),
        })
        roots = edits(rules, {
            "schema": ("kinbase-intake-policy/2", None, {}),
            "channels": (None, {}, "x", [None], [[]], [channel, dict(channel, submitters=[])],
                         [dict(channel, id=str(i)) for i in range(257)]),
            "slack": (None, [], "x"),
        })
        for bad in itertools.chain(
            (None, [], 0, True, "x"), roots,
            (dict(rules, channels=[c]) for c in channels),
            (dict(rules, slack=s) for s in slack),
        ):
            with self.subTest(policy=str(bad)[:300]):
                for function, args in [(intake_gate.validate_policy, (bad,)),
                                       (intake_gate.decide, (None, bad)),
                                       (intake_gate.decide, (record(), bad))]:
                    before = json.dumps(args)
                    with self.assertRaises(intake_gate.Invalid) as caught:
                        function(*args)
                    self.assertIsInstance(caught.exception, ValueError)
                    self.assertEqual(caught.exception.code, "invalid-policy")
                    self.assertEqual(json.dumps(args), before)

    def test_invalid_record_keeps_only_valid_id_and_suppresses_other_reasons(self):
        # Decisions 1. A blocked thread would otherwise emit several vetoes.
        item = record(taints=["secret"], slack=origin("legal", "U0BLOCKED"))
        invalid = result("n-1", "refuse", "invalid-record")
        anonymous = result(None, "refuse", "invalid-record")
        for bad in (None, [], "x", False, -0.0, 42):
            self.verify(bad, anonymous)
        for bad in edits(item, {
            "id": BAD_TEXT, "channel": BAD_TEXT, "submitter": BAD_TEXT,
            "source_kind": ("unknown", None, [], {}, 0),
            "data_class": ("", False, {}, [], "PUBLIC"),
            "taints": (None, {}, "secret", ["secret", "secret"], ["other"], [[]], [None]),
            "slack": ([], "x", False, {}),
        }):
            with self.subTest(record=bad):
                self.verify(bad, invalid if bad.get("id") == "n-1" else anonymous)
        for bad in edits(item["slack"], {
            "channel": BAD_TEXT,
            "users": (None, "x", {}, *([v] for v in BAD_TEXT)),
        }):
            with self.subTest(slack=bad):
                self.verify(dict(item, slack=bad), invalid)
