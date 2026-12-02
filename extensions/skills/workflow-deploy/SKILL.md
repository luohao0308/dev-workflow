---
name: workflow-deploy
description: Prepare deployment and rollback plans, check drift, compare snapshots, and guard standard official CLI execution (`docker compose`, `kubectl`, `helm`) with single-use user approval tickets.
---

# Deployment planning and guarded standard CLI execution

Read the project's adopted `workflow.config.json` and installed `docs/operations/DEPLOYMENT-PLANNING.md` and `docs/operations/DEPLOYMENT-GOVERNANCE.md`. Use installed `scripts/deployment_prepare.py` for `status`, `plan`, `check-plan`, and `compare` (JSON output). If the pack, adopted configuration, capability, or inputs are missing, report the gap. Skill installation grants no authority and does not install the pack.

Plan for the named environment and explicit target. Retain full source SHAs, immutable artifacts (`@sha256:...` digests rather than `:latest`), configuration digests, and migration versions, including unselected components. Missing, stale, or mismatched state blocks usable rollback; do not substitute HEAD, target values, or guessed evidence.

## Guarded execution over official tools

Never invent bespoke socket/SSH deployment scripts or run raw destructive commands directly. Preview the verified standard CLI command first via:

```sh
dev-workflow guard-exec --repo . --adapter docker-compose --plan .dev-workflow/releases/deployments/plan.json
```

Only when the user has reviewed the exact command and supplied an explicit single-use approval ticket (`approvedBy: "user"`), invoke `--execute --approval <ticket.json>`. Failed or interrupted executions consume the ticket without automatic retry; re-verify live health and create a fresh plan/ticket before retrying or rolling back.
