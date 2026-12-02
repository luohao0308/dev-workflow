# 发布准备与标准 CLI 门禁（可选 release 包）

`release_prepare.py` 提供零依赖的本地离线发布检查与计划生成；真实打 Tag 或创建远端 Release 由 `dev-workflow guard-exec` 在核验计划指纹、准确 Commit SHA 与一次性用户授权票据后，委托给官方标准工具（`git tag`、`gh release`、`glab release`）或受控 CI 平台完成。

## 项目配置

在已采纳的 `workflow.config.json` 中启用 `release` 能力：

```json
{
  "schemaVersion": 1,
  "enabledCapabilities": ["release"],
  "commands": {},
  "documents": {},
  "extensions": {
    "release": {
      "strategy": "semver-tag",
      "tagPrefix": "v",
      "components": ["web", "api"]
    }
  }
}
```

三种策略：
- `none`：不管理版本，不要求版本号，也不提出打 tag。
- `commit-sha`：以准确提交追踪产物，不创建 Git tag。
- `semver-tag`：要求明确的 SemVer 版本号，规范化后附加 `tagPrefix`，检查本地同名 tag 是否冲突。

## 离线准备与漂移检查

安装包后从目标仓库执行：

```sh
python3 scripts/release_prepare.py --repo . --version 1.2.0 --json
python3 scripts/release_prepare.py --repo . --version 1.2.0 --output .dev-workflow/releases/v1.2.0.json
python3 scripts/release_prepare.py --repo . --check-plan .dev-workflow/releases/v1.2.0.json
```

默认只打印 JSON；`--output` 才在 `.dev-workflow/releases/` 内新建记录（不覆盖已有文件）。脏工作树、配置漂移、partial-clone/submodule/filter 工作树或本地 tag 冲突均会阻止准备。

## 受控标准 CLI 执行（`guard-exec`）

```sh
# 预览将要执行的标准 gh release 命令（不执行任何变更）
dev-workflow guard-exec --repo . --adapter gh-release \
  --plan .dev-workflow/releases/v1.2.0.json

# 凭用户批准的一次性票据执行，自动记录回执至 .dev-workflow/releases/receipts/
dev-workflow guard-exec --repo . --adapter gh-release \
  --plan .dev-workflow/releases/v1.2.0.json \
  --execute --approval .dev-workflow/approvals/release-v1.2.0.json
```

门禁自动拒绝 `codex/*` 临时分支、`--force` / `-f` 等危险参数，并在创建 GitHub Release 时默认附加 `--verify-tag` 与 `--latest=false`，防止意外篡改线上 latest 版本。
