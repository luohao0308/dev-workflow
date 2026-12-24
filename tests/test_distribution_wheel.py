"""Check the actual wheel from a clean tree without network access."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DistributionTests(unittest.TestCase):
    def test_standalone_wheel(self):
        try:
            backend = tuple(int(v) for v in version("setuptools").split(".")[:2])
            if backend < (68, 0):
                self.skipTest("build backend requires setuptools>=68")
            if backend < (70, 1):
                version("wheel")
        except PackageNotFoundError:
            self.skipTest("wheel build backend unavailable")
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder).resolve()
            src = tmp / "source"
            src.mkdir()
            for name in ("core", "packs", "extensions", "src", "scripts"):
                shutil.copytree(
                    ROOT / name, src / name, ignore=shutil.ignore_patterns("__pycache__", "*.egg-info")
                )
            for name in ("VERSION", "pyproject.toml", "README.md", "LICENSE"):
                shutil.copy2(ROOT / name, src / name)
            build = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "from setuptools.build_meta import build_wheel; build_wheel('dist')",
                ],
                cwd=src,
                capture_output=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr[-2000:])
            wheel = next((src / "dist").glob("*.whl"))
            site = tmp / "site"
            with zipfile.ZipFile(wheel) as archive:
                archive.extractall(site)
            env = dict(os.environ, PYTHONPATH=str(site), PYTHONUTF8="1")

            def cli(*args):
                result = subprocess.run(
                    [sys.executable, "-B", "-m", "dev_workflow", *args],
                    cwd=tmp,
                    env=env,
                    capture_output=True,
                    encoding="utf-8",
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout

            self.assertEqual(cli("version").strip(), (ROOT / "VERSION").read_text().strip())
            target = tmp / "project"
            target.mkdir()
            cli("install", "--target", str(target), "--non-interactive", "--all-packs")
            self.assertTrue((target / "scripts/workflow_assist.py").is_file())
            self.assertTrue((target / "scripts/feature_catalog.py").is_file())
            directory = target / "docs/development/ai"
            catalog = json.loads((directory / "feature-catalog.template.json").read_bytes())
            catalog["items"][-1]["name"] = "报告下载"
            (directory / "feature-catalog.json").write_text(json.dumps(catalog), encoding="utf-8")
            matches = subprocess.check_output(
                [sys.executable, "-B", "scripts/feature_catalog.py", "--query", "下载报告", "--json"],
                cwd=target,
                env=env,
            )
            self.assertEqual(json.loads(matches)[0]["name"], "报告下载")
            self.assertEqual(
                (site / "dev_workflow/_assets/scripts/upgrade.py").read_bytes(),
                (src / "scripts/upgrade.py").read_bytes(),
            )
            for name in ("core", "packs", "extensions/skills"):
                asset = site / "dev_workflow/_assets" / name
                self.assertTrue(asset.exists(), name)
                for original in (src / name).rglob("*"):
                    if original.is_file():
                        self.assertEqual(
                            (asset / original.relative_to(src / name)).read_bytes(), original.read_bytes()
                        )
