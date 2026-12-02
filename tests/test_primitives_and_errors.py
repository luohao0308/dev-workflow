"""Fast hermetic unit tests for `dev_workflow.primitives` and `dev_workflow.errors`."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from dev_workflow.errors import ErrorCode, WorkflowError  # noqa: E402
from dev_workflow.primitives import (  # noqa: E402
    atomic_write_bytes,
    canonical_json_bytes,
    escape_git_exclude_path,
    extract_core_block,
    load_json_object,
    normalize_relpath,
    parse_header_field,
    remove_core_block,
    resolve_safe_path,
    update_managed_exclude_block,
    walk_overlay_files,
)


class PrimitivesAndErrorsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def test_error_preserves_structured_fields(self) -> None:
        err = WorkflowError(
            ErrorCode.POLICY_VIOLATION,
            "push denied",
            field="gitPolicy.pushActor",
            exit_code=2,
            details={"actor": "user"},
        )
        self.assertEqual(err.exit_code, 2)
        self.assertEqual(
            err.to_dict(),
            {
                "code": "workflow.policy_violation",
                "message": "push denied",
                "field": "gitPolicy.pushActor",
                "details": {"actor": "user"},
            },
        )

    def test_safe_relpath_and_symlink_rejection(self) -> None:
        self.assertEqual(normalize_relpath("docs/TASKS.md"), "docs/TASKS.md")
        for bad in ("", "/abs/path", "../escape", "a/../b", "win\\path", "c:drive", "line\nbreak"):
            with self.subTest(bad=bad), self.assertRaises(WorkflowError):
                normalize_relpath(bad)

        outside = self.root.parent / f"outside-{self.root.name}"
        outside.mkdir(exist_ok=True)
        self.addCleanup(lambda: outside.rmdir() if outside.exists() else None)
        (self.root / "linked").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(WorkflowError):
            resolve_safe_path(self.root, "linked/secret.txt")

    def test_json_rejects_duplicate_keys_nan_and_trailing_commas(self) -> None:
        p = self.root / "data.json"
        for bad_json in ('{"a": 1, "a": 2}', '{"a": NaN}', '{"a": 1,}'):
            p.write_text(bad_json, encoding="utf-8")
            with self.subTest(raw=bad_json), self.assertRaises(WorkflowError):
                load_json_object(p)

        self.assertEqual(canonical_json_bytes({"b": 1, "a": [2, 3]}), b'{"a":[2,3],"b":1}')

    def test_core_block_extract_and_remove_preserves_user_rules(self) -> None:
        raw = (
            b"# Team Header\n\n"
            b"<!-- AI-WORKFLOW:CORE:START -->\n"
            b"Core protocol line.\n"
            b"<!-- AI-WORKFLOW:CORE:END -->\n\n"
            b"## Custom Footer\nKeep me.\n"
        )
        block, _, _ = extract_core_block(raw)
        self.assertIn(b"Core protocol line.", block)
        cleaned = remove_core_block(raw)
        self.assertNotIn(b"AI-WORKFLOW:CORE", cleaned)
        self.assertIn(b"# Team Header", cleaned)
        self.assertIn(b"## Custom Footer\nKeep me.", cleaned)

    def test_managed_exclude_block_lifecycle_and_escaping(self) -> None:
        escaped = escape_git_exclude_path("[dir] space#bang!star*q?")
        self.assertEqual(escaped, r"\[dir\]\ space\#bang\!star\*q\?")
        initial = "# user rule\n/my-secret/\n"
        updated = update_managed_exclude_block(initial, ["/.dev-workflow/", "/docs/README.md"])
        self.assertIn("# user rule", updated)
        self.assertIn("/.dev-workflow/", updated)
        restored = update_managed_exclude_block(updated, None)
        self.assertEqual(restored, initial)

    def test_parse_header_field_ignores_markdown_body_examples(self) -> None:
        doc = (
            "---\n"
            "workflow: dev-workflow\n"
            "status: pending\n"
            "---\n\n"
            "# Onboarding\n\n"
            "## Example\n"
            "status: ready\n"
        )
        self.assertEqual(parse_header_field(doc, "status", {"pending", "ready"}), "pending")

        body_only = "# Onboarding\n\n## Section\nstatus: ready\n"
        self.assertIsNone(parse_header_field(body_only, "status", {"pending", "ready"}))

    def test_walk_overlay_ignores_cache_and_ds_store(self) -> None:
        atomic_write_bytes(self.root / "docs/README.md", b"ok")
        atomic_write_bytes(self.root / "docs/.DS_Store", b"junk")
        atomic_write_bytes(self.root / "scripts/__pycache__/mod.cpython-312.pyc", b"pyc")
        atomic_write_bytes(self.root / "scripts/tool.pyo", b"pyo")
        found = [rel for rel, _ in walk_overlay_files(self.root)]
        self.assertEqual(found, ["docs/README.md"])


if __name__ == "__main__":
    unittest.main()
