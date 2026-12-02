"""Zero-dependency stdio MCP Server (`dev-workflow mcp`).

Exposes dev-workflow diagnostics, static repository discovery, context-budget
governance, command safety guardrails, and feature-catalog search over standard
JSON-RPC 2.0 stdio transport (supporting both newline-delimited JSON and
`Content-Length` headers).
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from typing import Any

from dev_workflow import read_distribution_version
from dev_workflow.context_budget import check_context_budget
from dev_workflow.discover import discover_project
from dev_workflow.hooks import evaluate_shell_command

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "workflow_discover",
        "description": "Scan a repository statically in <1s to detect languages, topology, build/test commands, contracts, and capabilities.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Path to repository root (defaults to '.')"},
            },
        },
    },
    {
        "name": "workflow_context_budget",
        "description": "Check AGENTS.md and docs/ for token/line bloat, completed task pileups, expired context, and broken doc links.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Path to repository root (defaults to '.')"},
            },
        },
    },
    {
        "name": "workflow_check_command",
        "description": "Deterministically verify whether a proposed shell command complies with local gitPolicy and branch guardrails.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Shell command string to inspect"},
                "repo": {"type": "string", "description": "Path to repository root (defaults to '.')"},
            },
            "required": ["command"],
        },
    },
    {
        "name": "workflow_doctor",
        "description": "Run read-only dev-workflow doctor diagnostics on an installed target repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Path to repository root (defaults to '.')"},
            },
        },
    },
    {
        "name": "feature_catalog_query",
        "description": "Query the target repository's feature catalog (`docs/development/ai/feature-catalog.json`) with minimal context.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Path to repository root"},
                "query": {"type": "string", "description": "Keywords to match"},
            },
            "required": ["query"],
        },
    },
]


def handle_mcp_request(request: dict[str, Any], *, default_repo: Path | None = None) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request dict and return response dict (or None for notifications)."""
    method = request.get("method")
    req_id = request.get("id")
    params = request.get("params") or {}

    # Notifications carry no `id` and expect no response.
    if req_id is None:
        return None

    def ok(result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def err(code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    try:
        if method == "initialize":
            return ok(
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "dev-workflow",
                        "version": read_distribution_version(),
                    },
                }
            )
        if method == "ping":
            return ok({})
        if method == "tools/list":
            return ok({"tools": TOOLS_SPEC})
        if method == "tools/call":
            tool_name = params.get("name")
            args = params.get("arguments") or {}
            repo_path = Path(args.get("repo") or default_repo or Path.cwd()).resolve()

            if tool_name == "workflow_discover":
                payload = discover_project(repo_path)
            elif tool_name == "workflow_context_budget":
                payload = check_context_budget(repo_path)
            elif tool_name == "workflow_check_command":
                payload = evaluate_shell_command(str(args.get("command", "")), repo=repo_path)
            elif tool_name == "workflow_doctor":
                doctor_script = repo_path / "scripts" / "workflow_check.py"
                if not doctor_script.is_file():
                    payload = {"error": "scripts/workflow_check.py is not installed in target repository"}
                else:
                    proc = subprocess.run(
                        [sys.executable, "-B", str(doctor_script), "--repo", str(repo_path), "--json"],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    payload = json.loads(proc.stdout) if proc.stdout.strip() else {"error": proc.stderr.strip()}
            elif tool_name == "feature_catalog_query":
                fc_script = repo_path / "scripts" / "feature_catalog.py"
                if not fc_script.is_file():
                    payload = {"error": "feature-catalog pack is not installed in target repository"}
                else:
                    proc = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            str(fc_script),
                            "--root",
                            str(repo_path),
                            "--query",
                            str(args.get("query", "")),
                            "--json",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    payload = json.loads(proc.stdout) if proc.stdout.strip() else {"error": proc.stderr.strip()}
            else:
                return err(-32601, f"Unknown tool: {tool_name}")

            is_error = isinstance(payload, dict) and ("error" in payload or payload.get("allowed") is False)
            return ok(
                {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                    "isError": is_error,
                }
            )
        return err(-32601, f"Method not found: {method}")
    except Exception as exc:
        return ok(
            {
                "content": [{"type": "text", "text": json.dumps({"error": str(exc)}, ensure_ascii=False)}],
                "isError": True,
            }
        )


def serve_stdio(*, default_repo: Path | None = None) -> int:
    """Run the MCP JSON-RPC loop over stdin/stdout."""
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer

    while True:
        first_line = stdin_buf.readline()
        if not first_line:
            return 0
        stripped = first_line.strip()
        if not stripped:
            continue

        framed = False
        if stripped.lower().startswith(b"content-length:"):
            framed = True
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stdin_buf.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stdin_buf.read(length)
        else:
            body = stripped

        try:
            req = json.loads(body.decode("utf-8"))
        except Exception:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
        else:
            resp = handle_mcp_request(req, default_repo=default_repo)

        if resp is not None:
            encoded = json.dumps(resp, ensure_ascii=False).encode("utf-8")
            if framed:
                stdout_buf.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded)
            else:
                stdout_buf.write(encoded + b"\n")
            stdout_buf.flush()
