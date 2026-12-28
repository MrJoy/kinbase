"""Intake gate tests for the review findings on pull request 80.

Expected values come from the task text and the Validator readings 13 to 19,
never from a run of the tool. Authority of every test here: normative.
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import test_intake_gate_independent as base
from test_intake_gate_independent import origin, policy, record, result, wire

SCRIPT = base.SCRIPT
LIMIT = 4194304
MIB = 1024 * 1024


class Harness(unittest.TestCase):
    """Borrow the existing command helpers without re-running their tests."""

    setUp = base.Commands.setUp
    invoke = base.Commands.invoke
    success = base.Commands.success
    decisions = base.Commands.decisions
    batch = base.Commands.batch
    error = base.Commands.error

    def env(self):
        return {"HOME": str(self.root), "PYTHONNOUSERSITE": "1",
                "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "ascii", "LC_ALL": "C"}

    def digest(self):
        return hashlib.sha256(self.p.read_bytes()).hexdigest()

    def decided(self, rows):
        return wire({"schema": "kinbase-intake-decision/1", "policy_sha256": self.digest(),
                     "counts": {k: sum(r["decision"] == k for r in rows)
                                for k in ("admit", "hold", "refuse")},
                     "decisions": rows})


# Reading 15 (finding 1). The child runs the tool as its main program and, when
# the interpreter reports the one open of the target path, replaces the regular
# file by a FIFO. The swap runs once, for that path only, and its own calls are
# ignored by the guard flag. The marker file proves the contested boundary was
# reached; no timing is involved.
SWAP_DRIVER = r'''
import os, runpy, sys
mode, target, marker, payload_path, script = sys.argv[1:6]
argv = sys.argv[6:]
with open(payload_path, "rb") as handle:
    payload = handle.read()
real = os.path.realpath(target)
state = {"done": False, "fd": None}

def hook(event, args):
    if event != "open" or state["done"] or mode == "none":
        return
    name = args[0]
    if name is None or isinstance(name, int):
        return
    try:
        name = os.path.realpath(os.fsdecode(name))
    except TypeError:
        return
    if name != real:
        return
    state["done"] = True
    os.unlink(target)
    os.mkfifo(target)
    if mode != "nowriter":
        state["fd"] = os.open(target, os.O_RDWR)
        if mode == "bytes":
            os.write(state["fd"], payload)
    os.close(os.open(marker, os.O_WRONLY | os.O_CREAT))

sys.addaudithook(hook)
sys.argv = [script] + argv
runpy.run_path(script, run_name="__main__")
'''


@unittest.skipUnless(hasattr(os, "mkfifo"), "needs os.mkfifo")
class FifoAtOpenTime(Harness):
    def reset(self):
        for path, data in ((self.p, wire(policy())), (self.r, wire(record()))):
            if path.exists() or path.is_symlink():
                path.unlink()
            path.write_bytes(data)
        marker = self.root / "swapped"
        if marker.exists():
            marker.unlink()
        return marker

    def drive(self, mode, target, args):
        marker = self.reset()
        driver = self.root / "swap_driver.py"
        driver.write_text(SWAP_DRIVER)
        payload = self.root / "payload.bin"
        payload.write_bytes(target.read_bytes())
        argv = [sys.executable, str(driver), mode, str(target), str(marker), str(payload),
                str(SCRIPT), *map(str, args)]
        try:
            proc = subprocess.run(argv, cwd=self.root, timeout=60, capture_output=True,
                                  stdin=subprocess.DEVNULL, env=self.env())
        except subprocess.TimeoutExpired:
            self.fail("the tool waited on a FIFO that replaced the file it was about to read")
        return proc, marker.exists()

    def targets(self):
        return [("check policy", self.p, self.check),
                ("decide policy", self.p, self.decide),
                ("decide records", self.r, self.decide)]

    def test_positive_control_without_swap_gives_the_ordinary_answer(self):
        # Without it a failure below could be the instrument and not the tool.
        admit = self.decided([dict(result("n-1", "admit"), line=1)])
        for label, target, args in self.targets():
            with self.subTest(target=label):
                proc, swapped = self.drive("none", target, args)
                self.assertFalse(swapped)
                self.assertEqual(proc.stderr, b"")
                self.assertEqual(proc.returncode, 0)
                if args is self.check:
                    self.assertEqual(json.loads(proc.stdout)["ok"], True)
                else:
                    self.assertEqual(proc.stdout, admit)

    def test_file_replaced_by_a_fifo_at_open_is_unreadable_not_a_decision(self):
        # Falsifier: a tool that checks the path before opening it and reads
        # whatever it opens. With bytes waiting it admits a record from a pipe;
        # with an idle writer it crashes; with none it reports zero decisions.
        reference = json.loads(self.invoke("check", "--policy", self.root / "missing")
                               .stderr.decode())["error"]["message"]
        for label, target, args in self.targets():
            for mode in ("nowriter", "idle", "bytes"):
                with self.subTest(target=label, fifo=mode):
                    proc, swapped = self.drive(mode, target, args)
                    self.assertTrue(swapped, "the tool never opened the path under test")
                    self.assertEqual(proc.stdout, b"")
                    self.assertEqual(proc.returncode, 64, proc.stderr[-400:])
                    self.assertEqual(proc.stderr, wire(
                        {"error": {"code": "unreadable", "message": reference}}))


# Reading 16 (finding 2). A line that is not JSON reports id null wherever the
# error lies; a line that is a JSON object keeps a valid, unrepeated top-level
# id at any depth. Either way the decision is refuse, invalid-record (the extra
# key "x" makes even the well formed lines invalid records).
def wrap(kinds, core):
    left = "".join("[" if kind == "a" else '{"k":' for kind in kinds)
    right = "".join("]" if kind == "a" else "}" for kind in reversed(kinds))
    return left, core, right


SHAPES = {
    "arrays": lambda depth: ["a"] * depth,
    "objects": lambda depth: ["o"] * depth,
    "mixed": lambda depth: ["a" if i % 3 else "o" for i in range(depth)],
}
# Just past 32 in either counting, tens, hundreds, thousands.
DEPTHS = (31, 32, 33, 34, 40, 64, 100, 300, 2000)

# Each core is not JSON whatever surrounds it.
BAD_CORES = {
    "bare word": "nope",
    "missing comma in array": "[1 2]",
    "missing comma in object": '{"a":1 "b":2}',
    "missing colon": '{"a" 1}',
    "double colon": '{"a"::1}',
    "missing value": '{"a":}',
    "trailing comma in array": "[1,]",
    "trailing comma in object": '{"a":1,}',
    "leading comma": "[,1]",
    "doubled comma": "[1,,2]",
    "unquoted key": "{a:1}",
    "single quotes": "'a'",
    "truncated literal": "tru",
    "capitalised literal": "True",
    "NaN": "NaN",
    "Infinity": "Infinity",
    "leading zero": "01",
    "lone minus": "-",
    "trailing dot": "1.",
    "bad escape": '"\\q"',
    "short unicode escape": '"\\u12"',
    "raw tab in string": '"a\tb"',
    "unterminated string": '"abc',
}
GOOD_CORES = {
    "number": "1", "string": '"text"', "brackets in a string": '"]}[{"',
    "empty array": "[]", "empty object": "{}", "null": "null", "true": "true",
    "exponent": "-0.5e+3", "spaced": ' {"a" : [ 1 , 2 ] } ',
    "repeated key inside": '{"a":1,"a":2}', "repeated id inside": '[{"id":1,"id":2}]',
}


def envelope(inner, id_first):
    if id_first:
        return ('{"id":"n-1","x":' + inner + "}").encode()
    return ('{"x":' + inner + ',"id":"n-1"}').encode()


def structure_cases():
    """Shapes broken by their brackets, not by a value. The innermost closer is
    the wrong kind, a middle closer is the wrong kind, one closer is missing,
    one closer is extra."""
    def swap(text, index):
        flip = {"]": "}", "}": "]"}
        return text[:index] + flip[text[index]] + text[index + 1:]
    yield "wrong innermost closer", lambda l, c, r: (l, c, swap(r, 0))
    yield "wrong middle closer", lambda l, c, r: (l, c, swap(r, len(r) // 2))
    yield "wrong outermost closer", lambda l, c, r: (l, c, swap(r, len(r) - 1))
    yield "missing closer", lambda l, c, r: (l, c, r[:-1])
    yield "extra closer", lambda l, c, r: (l, c, r + "]")
    yield "extra opener", lambda l, c, r: (l + "[", c, r)


class DeepMalformedJson(Harness):
    def run_lines(self, lines):
        self.r.write_bytes(b"\n".join(lines) + b"\n")
        self.assertLessEqual(self.r.stat().st_size, LIMIT)
        proc = self.invoke(*self.decide)
        self.assertEqual(proc.stderr, b"")
        self.assertEqual(proc.returncode, 4)
        return json.loads(proc.stdout)["decisions"]

    def family(self, build, identifier, depths=DEPTHS):
        lines, labels = [], []
        for shape, kinds in SHAPES.items():
            for depth in depths:
                for id_first in (True, False):
                    lines.append(envelope(build(kinds(depth)), id_first))
                    labels.append((shape, depth, "id first" if id_first else "id last"))
        rows = self.run_lines(lines)
        self.assertEqual(len(rows), len(lines))
        wrong = [label for label, row in zip(labels, rows)
                 if (row["id"], row["decision"], row["reasons"])
                 != (identifier, "refuse", ["invalid-record"])]
        self.assertEqual(wrong, [], "id reported or decision wrong for these shapes")

    def test_malformed_json_below_level_32_never_reports_the_id(self):
        # Falsifier: a tool that stops checking syntax below level 32 and
        # keeps the id it saw before that point.
        for name, core in BAD_CORES.items():
            with self.subTest(malformed=name):
                self.family(lambda kinds, core=core: "".join(wrap(kinds, core)), None)

    def test_bracket_errors_below_level_32_never_report_the_id(self):
        for name, change in structure_cases():
            with self.subTest(malformed=name):
                self.family(lambda kinds, change=change: "".join(change(*wrap(kinds, "1"))), None)

    def test_nested_value_glued_to_a_neighbour_is_not_json_at_any_depth(self):
        # A value written against a number or string with no comma is not JSON
        # whatever encloses it, so the id is null at every depth from 1 to 100.
        # The control, with its comma, is JSON and keeps the id.
        sweep = range(1, 101)
        for name, core in [
            ("minus before a value", "[-[]]"), ("digits before a value", "[1[]]"),
            ("digits after a value", "[[]2]"), ("digits both sides", "[1[]2]"),
            ("dot before a value", "[1.[]]"), ("exponent mark before a value", "[1e[]]"),
            ("string before a value", '["a"[]]'), ("string after a value", '[[]"a"]'),
        ]:
            with self.subTest(malformed=name):
                self.family(lambda kinds, core=core: "".join(wrap(kinds, core)), None, sweep)
        with self.subTest(control="comma between"):
            self.family(lambda kinds: "".join(wrap(kinds, "[1,[]]")), "n-1", sweep)

    def test_trailing_junk_after_a_deep_object_never_reports_the_id(self):
        for junk in ("x", "]", "}", ",", '{"id":"n-1"}'):
            with self.subTest(junk=junk):
                lines = [envelope("".join(wrap(kinds(depth), "1")), True) + junk.encode()
                         for kinds in SHAPES.values() for depth in DEPTHS]
                for row in self.run_lines(lines):
                    self.assertEqual(
                        (row["id"], row["decision"], row["reasons"]),
                        (None, "refuse", ["invalid-record"]))

    def test_well_formed_deep_json_keeps_the_id(self):
        # The counterpart that must not regress (reading 13): a deep object,
        # even one with a repeated key inside, is JSON, so its id is reported.
        for name, core in GOOD_CORES.items():
            with self.subTest(core=name):
                self.family(lambda kinds, core=core: "".join(wrap(kinds, core)), "n-1")

    def near_limit(self, build):
        line = build() + b"\n"
        self.assertLessEqual(len(line), LIMIT)
        self.r.write_bytes(line)
        return self.invoke(*self.decide)

    def check_one(self, proc, identifier):
        self.assertEqual(proc.stderr, b"")
        self.assertEqual(proc.returncode, 4)
        self.assertEqual(proc.stdout, self.decided(
            [dict(result(identifier, "refuse", "invalid-record"), line=1)]))

    def test_malformed_json_at_the_bottom_of_the_byte_limit_is_answered_in_time(self):
        # Reading 14. The subprocess timeout is the only clock.
        head = b'{"id":"n-1","x":'
        room = LIMIT - 1 - len(head) - 1
        depth = (room - len(b"nope")) // 2
        self.check_one(self.near_limit(
            lambda: head + b"[" * depth + b"nope" + b"]" * depth + b"}"), None)
        depth = (room - len(b"{a:1}")) // 6
        self.check_one(self.near_limit(
            lambda: head + b'{"k":' * depth + b"{a:1}" + b"}" * depth + b"}"), None)
        depth = (room - 1) // 2
        self.check_one(self.near_limit(
            lambda: head + b"[" * depth + b"1}" + b"]" * (depth - 1) + b"}"), None)

    def test_well_formed_json_at_the_byte_limit_keeps_the_id(self):
        head = b'{"id":"n-1","x":'
        depth = (LIMIT - 1 - len(head) - 1 - len(b'{"a":1,"a":2}')) // 6
        self.check_one(self.near_limit(
            lambda: head + b'{"k":' * depth + b'{"a":1,"a":2}' + b"}" * depth + b"}"), "n-1")


# Reading 17 (finding 3). The cost of a file made of many short lines must not
# grow with its number of lines. Each measurement runs in its own fresh wrapper
# interpreter, which starts the tool and reports the peak of its only child, so
# no measurement sees what an earlier run used. The unit of ru_maxrss is bytes
# on macOS and KiB elsewhere.
MEASURE = r'''
import resource, subprocess, sys
out, err = sys.argv[1:3]
with open(out, "wb") as o, open(err, "wb") as e:
    status = subprocess.run(sys.argv[3:], stdout=o, stderr=e,
                            stdin=subprocess.DEVNULL).returncode
print(status, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
'''
MARGIN = 64 * MIB


class LineHeavyMemory(Harness):
    def measure(self, data):
        try:
            import resource  # noqa: F401
        except ImportError:
            self.skipTest("the resource module is not available on this platform")
        self.r.write_bytes(data)
        wrapper = self.root / "measure.py"
        wrapper.write_text(MEASURE)
        out, err = self.root / "measured.out", self.root / "measured.err"
        proc = subprocess.run(
            [sys.executable, str(wrapper), str(out), str(err), sys.executable, str(SCRIPT),
             *map(str, self.decide)],
            cwd=self.root, timeout=120, capture_output=True, stdin=subprocess.DEVNULL,
            env=self.env())
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        status, peak = map(int, proc.stdout.split())
        if peak <= 0:
            self.skipTest("this platform reports no peak memory for a child")
        scale = 1 if sys.platform == "darwin" else 1024
        return status, peak * scale, out.read_bytes(), err.read_bytes()

    def bound(self, data, status, stdout, stderr):
        base_status, base_peak, base_out, _ = self.measure(wire(record()).rjust(LIMIT))
        self.assertEqual((base_status, base_out), (0, self.decided(
            [dict(result("n-1", "admit"), line=1)])))
        self.assertEqual(len(data), LIMIT)
        got_status, peak, got_out, got_err = self.measure(data)
        self.assertEqual((got_status, got_out, got_err), (status, stdout, stderr))
        self.assertLessEqual(
            peak, base_peak + MARGIN,
            "peak %.0f MiB against %.0f MiB for one record of the same size"
            % (peak / MIB, base_peak / MIB))

    def test_two_byte_lines_over_the_record_limit_do_not_cost_memory_per_line(self):
        # Falsifier: a tool that builds an object per line before it counts.
        error = wire({"error": {"code": "too-large", "message": self.too_large_message()}})
        self.bound(b"1\n" * (LIMIT // 2), 64, b"", error)

    def test_millions_of_whitespace_only_lines_do_not_cost_memory_per_line(self):
        # Skipped lines (reading 2) are still lines: the answer is no
        # decisions, and the cost must not grow with their number.
        data = b"  \n" * (LIMIT // 3) + b"\n" * (LIMIT % 3)
        self.bound(data, 0, self.decided([]), b"")

    def too_large_message(self):
        self.r.write_bytes(b"1\n" * 10001)
        self.p.write_bytes(wire(policy()))
        proc = self.invoke(*self.decide)
        self.assertEqual(proc.returncode, 64)
        return json.loads(proc.stderr.decode())["error"]["message"]


# Reading 18 (finding 4). A repeated key inside a nested object makes the line
# invalid-record, but the top-level id, once and valid, is still reported. A
# repeated top-level id gives null. Dropping the id whenever any object repeats
# an "id" key would turn the first group red.
TAIL = ('"channel":"eng-arch","data_class":"company-shareable","slack":null,'
        '"source_kind":"kindex","submitter":"agent:dot","taints":["codebase"]')


class RepeatedIdKeys(Harness):
    def lines(self, cases):
        self.r.write_bytes(b"".join(text.encode() + b"\n" for _, text, _ in cases))
        proc = self.invoke(*self.decide)
        self.assertEqual(proc.stderr, b"")
        self.assertEqual(proc.returncode, 4)
        rows = json.loads(proc.stdout)["decisions"]
        self.assertEqual(len(rows), len(cases))
        for (label, _, identifier), row in zip(cases, rows):
            with self.subTest(case=label):
                self.assertEqual((row["id"], row["decision"], row["reasons"]),
                                 (identifier, "refuse", ["invalid-record"]))

    def test_repeated_id_in_a_nested_object_keeps_the_top_level_id(self):
        nested = '{"id":"other","id":"another"}'
        self.lines([
            ("unknown field, id first",
             '{"id":"n-1","x":%s,%s}' % (nested, TAIL), "n-1"),
            ("unknown field, id last",
             '{"x":%s,%s,"id":"n-1"}' % (nested, TAIL), "n-1"),
            ("same value repeated inside",
             '{"id":"n-1","x":{"id":"n-1","id":"n-1"},%s}' % TAIL, "n-1"),
            ("inside the slack object",
             '{"id":"n-1",%s}' % TAIL.replace(
                 '"slack":null', '"slack":{"channel":"ok","id":"a","id":"b","users":[]}'),
             "n-1"),
            ("inside an array of taints",
             '{"id":"n-1",%s}' % TAIL.replace('["codebase"]', '[{"id":"a","id":"b"}]'),
             "n-1"),
            ("three levels down",
             '{"id":"n-1","x":[{"y":[%s]}],%s}' % (nested, TAIL), "n-1"),
            ("a single nested id is not the record's id",
             '{"id":"n-1","x":{"id":"other"},%s}' % TAIL, "n-1"),
        ])

    def test_repeated_top_level_id_stays_null(self):
        self.lines([
            ("same value twice", '{"id":"n-1","id":"n-1",%s}' % TAIL, None),
            ("two values", '{"id":"n-1",%s,"id":"other"}' % TAIL, None),
            ("repeated here and nested",
             '{"id":"n-1","x":{"id":"a","id":"b"},"id":"n-1",%s}' % TAIL, None),
        ])


# Reading 20. A path that is a FIFO when the tool first looks at it is refused
# without being opened, so the other end of the FIFO is not disturbed. The
# child interpreter sees every opening the tool makes: its audit hook only
# records whether any open event names the path. No clock is involved. The
# same child on a regular file shows that the instrument can see an opening.
RECORD_DRIVER = r'''
import os, runpy, sys
target, marker, script = sys.argv[1:4]
real = os.path.realpath(target)
state = {"seen": False}

def hook(event, args):
    if event != "open" or state["seen"]:
        return
    name = args[0]
    if name is None or isinstance(name, int):
        return
    try:
        name = os.path.realpath(os.fsdecode(name))
    except TypeError:
        return
    if name == real:
        state["seen"] = True
        os.close(os.open(marker, os.O_WRONLY | os.O_CREAT))

sys.addaudithook(hook)
sys.argv = [script] + sys.argv[4:]
runpy.run_path(script, run_name="__main__")
'''


class SteadyFifoIsNotOpened(Harness):
    def watch(self, target, args):
        driver = self.root / "record_driver.py"
        driver.write_text(RECORD_DRIVER)
        marker = self.root / "opened"
        if marker.exists():
            marker.unlink()
        proc = subprocess.run(
            [sys.executable, str(driver), str(target), str(marker), str(SCRIPT),
             *map(str, args)],
            cwd=self.root, timeout=60, capture_output=True, stdin=subprocess.DEVNULL,
            env=self.env())
        return proc, marker.exists()

    def cases(self, fifo):
        return [("check policy", fifo, ("check", "--policy", fifo)),
                ("decide records", fifo, ("decide", "--policy", self.p, "--records", fifo))]

    def test_instrument_sees_the_opening_of_a_regular_file(self):
        # Without this, "no opening recorded" below could be a blind hook.
        for label, args in [("check policy", self.check), ("decide records", self.decide)]:
            with self.subTest(target=label):
                target = self.p if args is self.check else self.r
                proc, opened = self.watch(target, args)
                self.assertTrue(opened)
                self.assertEqual(proc.stderr, b"")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs os.mkfifo")
    def test_path_that_is_steadily_a_fifo_is_refused_without_being_opened(self):
        # Falsifier: a tool that opens first and judges the opened file.
        fifo = self.root / "steady-fifo"
        os.mkfifo(fifo)
        for label, target, args in self.cases(fifo):
            with self.subTest(target=label):
                proc, opened = self.watch(target, args)
                self.assertEqual(proc.stdout, b"")
                self.assertEqual(proc.returncode, 64, proc.stderr[-400:])
                self.assertEqual(json.loads(proc.stderr.decode())["error"]["code"],
                                 "unreadable")
                self.assertFalse(opened, "the tool opened a path that was a FIFO")
