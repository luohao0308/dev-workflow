"""Cross-project recommendations must not transfer project context or grant permissions."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class LessonsTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        shutil.copytree(Path(__file__).resolve().parents[1] / "core", self.repo, dirs_exist_ok=True)
        (self.repo / ".dev-workflow").mkdir()
        (self.repo / ".dev-workflow/manifest.json").write_text(
            '{"managedBy":"dev-workflow","schemaVersion":5}'
        )
        (self.repo / "docs/project-memory/lesson.json").write_text("LOCAL_ONLY_CANARY")

    def cli(self, *args, data=None, code=0):
        p = subprocess.run(
            [sys.executable, "scripts/workflow_assist.py", *args],
            cwd=self.repo,
            input=data,
            text=True,
            encoding="utf-8",
            capture_output=True,
        )
        self.assertEqual(p.returncode, code, p.stderr)
        self.assertNotIn("LOCAL_ONLY", p.stdout + p.stderr)
        return json.loads(p.stdout) if not code else None

    def test_scope_and_reuse(self):
        def snapshot():
            return {p: p.read_bytes() for p in self.repo.rglob("*") if p.is_file()}

        before = snapshot()
        self.assertEqual(self.cli("lessons", "--touch", "bug")["lessons"], [])
        cards = self.cli("lessons", "--touch", "bug", "--touch", "cross-module")["lessons"]
        self.assertEqual([c["id"] for c in cards], ["zero-is-a-value"])
        for source in ("orders/fee.py", "inventory/stock.ts", "reports/count.go"):
            report = self.cli(
                "plan",
                "--path",
                source,
                "--criterion",
                "valid",
                "--touch",
                "bug",
                "--touch",
                "cross-module",
            )
            self.assertEqual(report["lessons"], cards)
            self.assertEqual(report["nextAction"], "verify")
            self.assertEqual(report["level"], "L1")
        self.assertEqual(self.cli("plan", "--path", "title.py", "--criterion", "title")["lessons"], [])
        self.assertEqual(snapshot(), before)

    def test_proposal_cannot_activate_or_export(self):
        card = {
            "id": "new-case",
            "touches": ["feature"],
            "when": "存在相等边界",
            "symptom": "等值时失败",
            "practice": "保留临界值用例",
            "verify": "分别测试小于、等于和大于",
        }
        result = self.cli("lessons", "--candidate", data=json.dumps(card))
        self.assertEqual(result["status"], "needs_review")
        self.assertNotIn("practice", str(result))
        self.assertNotIn("new-case", str(self.cli("lessons", "--touch", "feature")))
        patches: tuple[dict[str, object], ...] = (
            {"repo": "LOCAL_ONLY"},
            {"id": "zero-is-a-value"},
            {"touches": []},
            {"touches": ["oops"]},
            {"when": "https://LOCAL_ONLY.invalid"},
            {"practice": "/Users/LOCAL_ONLY/code"},
            {"verify": "LOCAL_ONLY@example.org"},
            {"symptom": "token=LOCAL_ONLY"},
            {"practice": "a\nb"},
        )
        for patch in patches:
            self.cli("lessons", "--candidate", data=json.dumps({**card, **patch}), code=2)
        self.cli("lessons", "--candidate", data='{"id":"LOCAL_ONLY","id":"x"}', code=2)
        self.cli("lessons", "--candidate", data=" " * 17000, code=2)

    def test_distribution_cards(self):
        sys.path.insert(0, str(self.repo / "scripts"))
        try:
            from workflow_lessons import LESSONS, select, validate

            self.assertEqual(len({c["id"] for c in LESSONS}), len(LESSONS))
            for card in LESSONS:
                validate(card)
                self.assertIn(card, select(card["touches"]))
                for tag in card["touches"]:
                    self.assertNotIn(card, select([t for t in card["touches"] if t != tag]))
            self.assertLessEqual(len(select(["bug", "feature", "contract", "cross-module"])), 3)
        finally:
            sys.path.pop(0)
