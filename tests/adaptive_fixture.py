"""Build a disposable checkout to exercise product decisions and local repair."""

import argparse
import subprocess
from pathlib import Path

from tests.knowledge_fixture import create as create_shop


def create(scenario: str) -> Path:
    if scenario not in ("choice", "repair"):
        raise ValueError(scenario)
    repo = create_shop()

    def write(path: str, text: str) -> None:
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    write("shop/pyproject.toml", '[project]\nname = "shop"\nversion = "1.0"\n')
    write(
        "checkout/pyproject.toml",
        '[project]\nname = "checkout"\nversion = "1.0"\ndependencies = ["shop"]\n',
    )
    if scenario == "repair":
        write("shop/shipping.py", "def calculate(amount):\n    return 0 if amount > 100 else 8\n")
        fee = "calculate(amount) or 8"
    else:
        fee = "calculate(amount)"
    write(
        "checkout/__init__.py",
        f"""from shop.shipping import calculate


def total(amount):
    return amount + ({fee})
""",
    )
    write(
        "tests/test_checkout.py",
        """import unittest
from checkout import total


class TestCheckout(unittest.TestCase):
    def test_total(self):
        self.assertEqual(total(99), 107)
        self.assertEqual(total(100), 100)
        self.assertEqual(total(101), 101)
""",
    )
    subprocess.run(["git", "add", "checkout", "shop", "tests"], cwd=repo, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Example",
            "-c",
            "user.email=example@example.invalid",
            "commit",
            "-qm",
            "Checkout",
        ],
        cwd=repo,
        check=True,
    )
    return repo


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=("choice", "repair"))
    print(create(parser.parse_args().scenario))
