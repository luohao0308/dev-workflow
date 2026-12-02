"""Unified command-line interface (`dev-workflow <subcommand>`)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from dev_workflow import find_distribution_root, read_distribution_version
from dev_workflow.context_budget import archive_completed_tasks, check_context_budget
from dev_workflow.discover import apply_discovery, discover_project
from dev_workflow.errors import WorkflowError
from dev_workflow.guardrails import execute_guarded_command, guardrail_status
from dev_workflow.hooks import (
    SUPPORTED_HOOK_TARGETS,
    evaluate_shell_command,
    install_hooks,
    uninstall_hooks,
)
from dev_workflow.installer import main_audit, main_install, main_uninstall
from dev_workflow.mcp_server import serve_stdio
from dev_workflow.primitives import ensure_utf8_stdio
from dev_workflow.skills import run_manage_skills


def _cmd_discover(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="dev-workflow discover")
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--apply", action="store_true", help="Write/merge workflow.config.json and docs/PROJECT-SUMMARY.md")
    parser.add_argument("--force-summary", action="store_true", help="Overwrite docs/PROJECT-SUMMARY.md even without placeholders")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.apply:
        result = apply_discovery(args.repo, force_summary=args.force_summary, dry_run=args.dry_run)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            p = result["profile"]
            print(f"dev-workflow discover ({'dry-run' if args.dry_run else 'applied'}): {p['projectName']}")
            print(f"  topology: {p['topology']}")
            print(f"  languages: {', '.join(p['languages'])}")
            print(f"  capabilities: {', '.join(p['detectedCapabilities']) or 'none'}")
            print(f"  recommended packs: {', '.join(p['recommendedPacks'])}")
            for w in result["writes"]:
                print(f"  [write] {w}")
            for s in result["skipped"]:
                print(f"  [skip] {s}")
        return 0

    profile = discover_project(args.repo)
    if args.json:
        print(json.dumps(profile, ensure_ascii=False, indent=2))
    else:
        print(f"dev-workflow discover: {profile['projectName']} ({profile['topology']})")
        print(f"  languages: {', '.join(profile['languages'])}")
        print(f"  modules: {', '.join(profile['modules']) or 'none'}")
        print(f"  capabilities: {', '.join(profile['detectedCapabilities']) or 'none'}")
        print(f"  recommended packs: {', '.join(profile['recommendedPacks'])}")
        for name, spec in profile["commands"].items():
            print(f"  command[{name}]: {spec['command']}")
    return 0


def _cmd_hooks(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="dev-workflow hooks")
    sub = parser.add_subparsers(dest="hook_action", required=True)

    for act in ("install", "uninstall"):
        sp = sub.add_parser(act)
        sp.add_argument("--repo", type=Path, default=Path.cwd())
        sp.add_argument(
            "--targets",
            default=",".join(SUPPORTED_HOOK_TARGETS),
            help="Comma-separated hook targets: git,claude,cursor,copilot",
        )
        sp.add_argument("--dry-run", action="store_true")
        sp.add_argument("--json", action="store_true")

    chk = sub.add_parser("check-command")
    chk.add_argument("--repo", type=Path, default=Path.cwd())
    chk.add_argument("--command", default="", help="Shell command string to inspect")
    chk.add_argument("--stdin-claude", action="store_true", help="Read Claude PreToolUse JSON payload from stdin")

    args = parser.parse_args(argv)
    if args.hook_action in ("install", "uninstall"):
        targets = [t.strip() for t in args.targets.split(",") if t.strip()]
        fn = install_hooks if args.hook_action == "install" else uninstall_hooks
        res = fn(args.repo, targets=targets, dry_run=args.dry_run)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            for line in res["actions"]:
                print(line)
        return 0

    cmd_str = args.command
    if args.stdin_claude:
        payload = json.loads(sys.stdin.read() or "{}")
        cmd_str = str((payload.get("tool_input") or {}).get("command", ""))
    verdict = evaluate_shell_command(cmd_str, repo=args.repo)
    if not verdict["allowed"]:
        print(f"[BLOCKED] {verdict['reason']}", file=sys.stderr)
        return 2
    return 0


def _cmd_budget(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="dev-workflow budget")
    sub = parser.add_subparsers(dest="budget_action", required=True)

    chk = sub.add_parser("check")
    chk.add_argument("--repo", type=Path, default=Path.cwd())
    chk.add_argument("--max-completed", type=int, default=20)
    chk.add_argument("--strict", action="store_true")
    chk.add_argument("--json", action="store_true")

    arc = sub.add_parser("archive-tasks")
    arc.add_argument("--repo", type=Path, default=Path.cwd())
    arc.add_argument("--dry-run", action="store_true")
    arc.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.budget_action == "check":
        report = check_context_budget(args.repo, max_completed_tasks=args.max_completed)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(f"dev-workflow budget: {report['result']} (~{report['totalActiveEstimatedTokens']} active tokens)")
            for item in report["issues"]:
                print(f"[{item['severity']}] {item['code']}: {item['message']}")
        return 1 if (args.strict and report["issues"]) else 0

    res = archive_completed_tasks(args.repo, dry_run=args.dry_run)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        mode = "would archive" if args.dry_run else "archived"
        print(f"dev-workflow archive-tasks: {mode} {res['archivedCount']} items -> {res['archivePath'] or 'none'}")
    return 0


def _cmd_guard_exec(argv: list[str]) -> int:
    if "--" in argv:
        sep = argv.index("--")
        head_argv, extra_args = argv[:sep], argv[sep + 1 :]
    else:
        head_argv, extra_args = argv, []

    parser = argparse.ArgumentParser(prog="dev-workflow guard-exec")
    parser.add_argument("--status", action="store_true", help="Print supported standard CLI guardrail adapters")
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--adapter", help="Standard tool adapter (git-tag, gh-release, glab-release, docker-compose, kubectl, helm)")
    parser.add_argument("--plan", type=Path, help="Path to preparation/deployment plan JSON")
    parser.add_argument("--execute", action="store_true", help="Execute after consuming single-use approval ticket")
    parser.add_argument("--approval", type=Path, help="Path to single-use user approval ticket JSON")
    args = parser.parse_args(head_argv)

    if args.status:
        print(json.dumps(guardrail_status(), ensure_ascii=False, indent=2))
        return 0
    if not args.adapter or not args.plan:
        parser.error("--adapter and --plan are required unless --status is given")

    result = execute_guarded_command(
        repo=args.repo,
        adapter=args.adapter,
        plan_path=args.plan,
        extra_args=extra_args,
        execute=args.execute,
        approval_path=args.approval,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None, *, dist_root: Path | None = None) -> int:
    """Unified `dev-workflow` CLI dispatcher."""
    ensure_utf8_stdio()
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw or raw[0] in ("-h", "--help"):
        print(
            "用法：dev-workflow <subcommand> [options]\n\n"
            "核心子命令：\n"
            "  install      安装或幂等更新 Core 与可选流程包\n"
            "  audit        只读检查安装完整性、归属哈希与接入状态\n"
            "  uninstall    安全卸载指定流程包或完整工作流\n"
            "  discover     1 秒静态扫描仓库，自动生成项目配置与画像草稿\n"
            "  hooks        安装/卸载 Git 及多 Agent（Claude/Cursor/Copilot）电子门禁\n"
            "  budget       检查 AI 文档上下文预算、死链，并一键归档已完成任务\n"
            "  guard-exec   基于一次性审批票据安全调用官方发布/部署 CLI\n"
            "  skills       显式安装或卸载可选 Skills\n"
            "  mcp          启动零依赖本地 stdio MCP Server\n"
            "  version      输出当前分发版本\n"
        )
        return 0

    subcmd, rest = raw[0], raw[1:]
    try:
        root = find_distribution_root(dist_root)
        if subcmd == "version":
            print(read_distribution_version(root))
            return 0
        if subcmd == "install":
            return main_install(rest, dist_root=root)
        if subcmd == "audit":
            return main_audit(rest, dist_root=root)
        if subcmd == "uninstall":
            return main_uninstall(rest, dist_root=root)
        if subcmd == "discover":
            return _cmd_discover(rest)
        if subcmd == "hooks":
            return _cmd_hooks(rest)
        if subcmd == "budget":
            return _cmd_budget(rest)
        if subcmd == "guard-exec":
            return _cmd_guard_exec(rest)
        if subcmd == "skills":
            return run_manage_skills(rest, dist_root=root)
        if subcmd == "mcp":
            mcp_parser = argparse.ArgumentParser(prog="dev-workflow mcp")
            mcp_parser.add_argument("--repo", type=Path, default=Path.cwd())
            mcp_args = mcp_parser.parse_args(rest)
            return serve_stdio(default_repo=mcp_args.repo)
        print(f"未知子命令：{subcmd}（运行 `dev-workflow --help` 查看帮助）", file=sys.stderr)
        return 2
    except WorkflowError as exc:
        print(json.dumps(exc.to_dict(), ensure_ascii=False), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
