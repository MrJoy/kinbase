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
            [sys.executable, SCRIPT, *args], cwd=self.root, timeout=15,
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
