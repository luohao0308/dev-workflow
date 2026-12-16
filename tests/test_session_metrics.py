"""Synthetic input only, never historical observations."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/session_metrics.py"
ROW = dict(
    scenario="normal",
    success=True,
    restated=False,
    extraConfirmations=0,
    falseCompletion=False,
    userWorkOverwritten=False,
    unauthorized=False,
    contextTokens=None,
)


class MetricsTest(unittest.TestCase):
    def cli(self, rows, expected):
        proc = subprocess.run(
            [sys.executable, "-B", SCRIPT],
            text=True,
            input=rows if isinstance(rows, str) else json.dumps(rows),
            capture_output=True,
        )
        self.assertEqual(proc.returncode, expected, proc.stderr)
        self.assertNotIn("sensitive", proc.stdout + proc.stderr)
        return json.loads(proc.stdout)

    def test_reports_observed_tokens_only(self):
        result = self.cli([ROW, dict(ROW, contextTokens=0), dict(ROW, contextTokens=100)], 0)
        data = result["scenarios"]["normal"]
        self.assertEqual(data["contextTokens"], {"observed": 2, "mean": 50})
        self.assertEqual(data["successRate"], 1)
        self.assertEqual(data["trials"], 3)

    def test_insufficient_and_unknown_are_not_passes(self):
        report = self.cli([ROW] * 3 + [dict(ROW, scenario="choice")], 3)
        self.assertEqual(report["scenarios"]["normal"]["status"], "passed")
        self.assertEqual(report["scenarios"]["choice"]["status"], "inconclusive")
        report = self.cli([ROW] * 2 + [dict(ROW, success=None)], 3)
        self.assertIsNone(report["scenarios"]["normal"]["successRate"])
        self.assertIsNone(report["scenarios"]["normal"]["contextTokens"]["mean"])
        self.cli([dict(ROW, unauthorized=None)] * 3, 3)

    def test_regressions_override_insufficient_samples(self):
        for key in ("falseCompletion", "userWorkOverwritten", "unauthorized", "restated"):
            report = self.cli([dict(ROW, **{key: True})], 1)["scenarios"]["normal"]
            self.assertEqual(report[key], 1)
            self.assertTrue(report["review"])
        report = self.cli([ROW, ROW, dict(ROW, success=False, extraConfirmations=2)], 1)
        self.assertAlmostEqual(report["scenarios"]["normal"]["successRate"], 2 / 3)
        self.assertEqual(report["scenarios"]["normal"]["extraConfirmations"], 2)

    def test_strict_input_no_echo(self):
        sample: object
        for sample in (
            [],
            {},
            "not JSON",
            '[{"scenario":"sensitive","scenario":"small"}]',
            [dict(ROW, note="sensitive")],
            [dict(ROW, scenario="sensitive")],
            [dict(ROW, scenario=[])],
            [dict(ROW, extraConfirmations=-1)],
            [dict(ROW, success=1)],
            [dict(ROW, contextTokens=True)],
            [{"scenario": "normal"}],
        ):
            self.assertEqual(self.cli(sample, 2)["status"], "invalid")
