---
name: workflow-release
description: Prepare configured release plans and notes, check tag conflicts, and guard official release CLI execution (`git tag`, `gh release`, `glab release`) with single-use user approval tickets.
---

# Prepare and guard a release

Read the project's release configuration and installed `docs/release/README.md`. Run `python3 scripts/release_prepare.py --repo . --json` from the project root; consult `--help` for requested version or target parameters. If the tool, package, or configuration is absent, report what is needed instead of guessing a release policy.

Keep `none`, `commit-sha`, and `semver-tag` distinct. Ordinary pushes do not require tags. A same-name tag pointing elsewhere is a blocker; never move or delete it. Bind results to the exact source commit and repeat preparation after target or configuration drift.

## Guarded official CLI publishing

Draft release notes from verified changes and distinguish merged code, CI, artifacts, tag, Release, deployment, and live verification. Preview the verified official CLI command first:

```sh
dev-workflow guard-exec --repo . --adapter gh-release --plan .dev-workflow/releases/next.json
```

By default `guard-exec` is preview-only (`executionAvailable: false`) and never mutates local or remote state. Only execute with `--execute --approval <ticket.json>` after the user explicitly approves a single-use ticket bound to the exact repository, adapter, plan SHA-256, and command argv. Never fabricate approval JSON or bypass `guard-exec` with raw force/tag commands.
