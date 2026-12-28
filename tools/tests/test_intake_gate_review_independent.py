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
            proc = subprocess.run(argv, cwd=self.root, timeout=30, capture_output=True,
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
