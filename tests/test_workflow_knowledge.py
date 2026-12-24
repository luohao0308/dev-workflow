"""Exercise the installed, offline knowledge lookup and its scope boundaries."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class KnowledgeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        shutil.copytree(Path(__file__).resolve().parents[1] / "core", self.root, dirs_exist_ok=True)
        self.write(".dev-workflow/manifest.json", '{"managedBy":"dev-workflow","schemaVersion":5}')
        self.write("packages/pay/package.json", '{"name":"pay"}')
        self.write("apps/shop/package.json", '{"name":"shop","dependencies":{"pay":"workspace:*"}}')
        self.write("packages/pay/calc.ts", "before")
        self.write(
            "docs/architecture/DECISIONS.md", "| ADR-2 | 计价 | accepted | 2026 | packages/pay | - |"
        )
        self.write("docs/TASKS.md", "## 技术债\n| F-1 | 低 | 计价缺口 |\n| F-10 | 高 | 无关 |")
        self.catalog = "docs/development/ai/feature-catalog.json"
        self.write(
            self.catalog,
            json.dumps(
                {
                    "schema_version": 1,
                    "items": [
                        {
                            "id": "F-1",
                            "name": "计价",
                            "level": "feature",
                            "code_paths": ["packages/pay"],
                            "test_paths": ["tests/pay.ts"],
                            "spec_paths": ["docs/prices.md"],
                            "known_gaps": ["折扣"],
                        },
                        {
                            "id": "F-10",
                            "name": "无关",
                            "level": "feature",
                            "code_paths": ["packages/payment"],
                        },
                    ],
                }
            ),
        )

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(data, encoding="utf-8")

    def lookup(self, *args):
        return json.loads(
            subprocess.check_output(
                [sys.executable, "scripts/workflow_assist.py", "knowledge", *args],
                cwd=self.root,
            )
        )

    def test_scoped_impact_and_read_only(self):
        def snapshot():
            return {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}

        before = snapshot()
        result = self.lookup("--path", "packages/pay/calc.ts")
        self.assertEqual(snapshot(), before)
        self.assertEqual(result["modules"]["consumers"], ["apps/shop"])
        self.assertEqual([f["id"] for f in result["features"]], ["F-1"])
        self.assertEqual(result["features"][0]["known_gaps"], ["折扣"])
        self.assertIn("tests/pay.ts", result["review"])
        self.assertIn("docs/prices.md", result["review"])
        self.assertEqual({r["kind"] for r in result["references"]}, {"decisions", "debt"})
        self.assertNotIn("无关", str(result))
        self.assertEqual(self.lookup("--query", "计价")["modules"]["direct"], ["packages/pay"])

    def test_worktree_and_explicit_scope(self):
        def git(*args):
            subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

        git("init")
        git("add", ".")
        git("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "base")
        self.assertEqual(self.lookup()["paths"], [])
        (self.root / "packages/pay/calc.ts").unlink()
        self.write("new.ts", "x")
        git("add", "new.ts")
        self.write("other.py", "x")
        self.write(".env", "secret")
        self.assertCountEqual(self.lookup()["paths"], ["packages/pay/calc.ts", "new.ts", "other.py"])
        self.assertEqual(self.lookup("--path", "other.py")["features"], [])
        self.assertEqual(self.lookup("--path", "../other.py")["paths"], [])

    def test_reordered_chinese_query_carries_the_same_impact_into_planning(self):
        data = json.loads((self.root / self.catalog).read_bytes())
        data["items"][0].update(name="报告下载", keywords=["报表导出"])
        data["items"][1].update(name="下载发票", keywords=["报告预览"])
        self.write(self.catalog, json.dumps(data))
        for query in ("下载报告", "下载 报告", "导出报表"):
            with self.subTest(query=query):
                result = self.lookup("--query", query)
                self.assertEqual([f["id"] for f in result["features"]], ["F-1"])
                self.assertIn("tests/pay.ts", result["review"])
                self.assertEqual(result["modules"]["consumers"], ["apps/shop"])
        for query in ("下载账单", "报告上传", "告报下载", "下载报告2026"):
            self.assertEqual(self.lookup("--query", query)["features"], [])
        plan = json.loads(
            subprocess.check_output(
                [
                    sys.executable,
                    "scripts/workflow_assist.py",
                    "plan",
                    "--query",
                    "下载报告",
                    "--criterion",
                    "归属准确",
                ],
                cwd=self.root,
            )
        )
        self.assertEqual(plan["nextAction"], "verify")
        self.assertIn("consumer", plan["checks"])
        self.assertEqual([f["id"] for f in plan["impact"]["features"]], ["F-1"])

    def test_word_order_candidates_cannot_displace_a_literal_or_path_match(self):
        items: list[dict] = [dict(level="feature", id=f"f-{i}", name="报告下载") for i in range(20)]
        items.append(dict(level="feature", id="direct", name="下载报告"))
        items.append(dict(level="feature", id="path", name="计价", code_paths=["packages/pay"]))
        self.write(self.catalog, json.dumps({"schema_version": 1, "items": items}))
        result = self.lookup("--query", "下载报告", "--path", "packages/pay/calc.ts")
        self.assertEqual([f["id"] for f in result["features"][:2]], ["direct", "path"])
        self.assertEqual(len(result["features"]), 16)
        self.assertIn("features.truncated", result["issues"])

    def test_configured_authority_and_root_consumer(self):
        self.write("package.json", '{"dependencies":{"pay":"workspace:*"}}')
        self.write("team/backlog.md", "## 技术债\n| F-1 | 仅在自定义任务板 |")
        self.write(
            "workflow.config.json",
            json.dumps(
                {"schemaVersion": 1, "enabledCapabilities": [], "documents": {"tasks": "team/backlog.md"}}
            ),
        )
        self.write(
            ".dev-workflow/manifest.json",
            json.dumps(
                {"managedBy": "dev-workflow", "schemaVersion": 5, "projectConfiguration": {"adopted": True}}
            ),
        )
        result = self.lookup("--query", "F-1")
        self.assertIn(".", result["modules"]["consumers"])
        self.assertIn("team/backlog.md", result["review"])
        self.assertNotIn("docs/TASKS.md", result["review"])
        self.assertNotIn("F-10", str(result))
        (self.root / "workflow.config.json").unlink()
        result = self.lookup("--query", "F-1")
        self.assertIn("config.missing", result["issues"])
        self.assertEqual(result["references"], [])
        self.assertEqual(result["review"], [])

    def test_unavailable_knowledge(self):
        self.write(self.catalog, "not valid")
        self.assertIn("catalog.invalid", self.lookup("--query", "计价")["issues"])
        (self.root / self.catalog).unlink()
        self.assertIn("catalog.missing", self.lookup("--path", "packages/pay/calc.ts")["issues"])
        self.assertIn("git.unavailable", self.lookup()["issues"])

    def test_long_summary_does_not_hide_decisions_or_debt(self):
        self.write("docs/PROJECT-SUMMARY.md", "F-1 old note\n" * 30)
        result = self.lookup("--path", "packages/pay/calc.ts")
        self.assertEqual(len(result["references"]), 24)
        self.assertIn("references.truncated", result["issues"])
        self.assertEqual({row["kind"] for row in result["references"]}, {"summary", "decisions", "debt"})

    def test_unmapped_feature_gets_only_matching_test_candidates(self):
        (self.root / self.catalog).unlink()
        self.write("tests/unit/price.test.ts", "")
        self.write("tests/unit/price-total.test.ts", "")
        self.write("tests/unit/cost.test.ts", "")
        self.write("src/billing/price.ts", "")
        report = self.lookup("--path", "src/billing/price.ts")
        self.assertEqual(report["testCandidates"], ["tests/unit/price.test.ts"])
        self.assertIn("tests/unit/price.test.ts", report["review"])
        self.assertEqual(report["features"], [])

    def test_project_scope_precedes_same_name_test(self):
        self.write(
            "AGENTS.md",
            "<!-- AI-WORKFLOW:PROJECT:START -->\n- `src/` 只用于旧版验证\n"
            "- `src2/` 独立工具\n<!-- AI-WORKFLOW:PROJECT:END -->\n",
        )
        self.write("src/service.ts", "")
        self.write("tests/service.test.ts", "")
        report = self.lookup("--path", "src/service.ts")
        self.assertEqual(
            report["scopeHints"], [{"path": "AGENTS.md", "line": 2, "excerpt": "- `src/` 只用于旧版验证"}]
        )
        self.assertEqual(report["testCandidates"], ["tests/service.test.ts"])
        self.assertNotIn("src2/", str(report))
