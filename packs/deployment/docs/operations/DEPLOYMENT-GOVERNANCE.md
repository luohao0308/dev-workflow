# 部署治理专项

适用能力：`deployment:compose`、`deployment:kubernetes-helm`、`deployment:vm-systemd`、`deployment:serverless`、`deployment:generic`。

## 核心原则

- **复用成熟官方工具，拒绝重复造轮子**：实际变更交由行业标准 CLI（`docker compose`、`kubectl`、`helm` 等）或受控 CI/CD 平台执行，不在工作流内自建私有容器传输协议。
- **计划先行、不可变产物绑定**：使用 `scripts/deployment_prepare.py` 基于显式目标清单与当前快照生成离线计划，禁止使用 `:latest`、`HEAD`、`main` 等可变引用。
- **门禁保安拦截（Guardrail Execution）**：默认仅预览将要执行的标准命令（`executionAvailable=false`）。真实执行须通过 `dev-workflow guard-exec` 核验计划哈希、干净 Git 状态与用户签发的**一次性授权票据（Single-Use Approval Ticket）**，原子核销后再调用官方 CLI（`shell=False`）。
- **验证与回滚独立**：发布前执行 preflight，发布后验证健康与业务冒烟；失败不盲目自动重试，回滚须基于已验证的不可变快照生成新计划并独立确认。

详细发布和 Runbook 模板复用 `operations` pack 的 `RELEASE-CHECKLIST.md` 与 `docs/operations/runbooks/`。

## 标准使用闭环

```bash
# 1. 生成离线部署计划（只读，不连接服务器）
python3 scripts/deployment_prepare.py plan --repo . --environment production \
  --target-manifest target.json --current-snapshot current.json \
  --conditions conditions.json --output .dev-workflow/releases/deployments/plan.json

# 2. 预览受保护的标准 CLI 命令（默认不执行）
dev-workflow guard-exec --repo . --adapter docker-compose \
  --plan .dev-workflow/releases/deployments/plan.json

# 3. 用户确认命令与参数后，凭一次性授权票据调用官方 CLI 并留存回执
dev-workflow guard-exec --repo . --adapter docker-compose \
  --plan .dev-workflow/releases/deployments/plan.json \
  --execute --approval .dev-workflow/approvals/deploy-ticket.json
```

## 停止条件

缺少回滚基线、必需备份/迁移证据、有效用户授权票据或健康验证入口时，立即停止部署。一次性票据一旦核销（无论外部命令退出码如何）均不退还次数，重试必须重新核对现场并签发新票据。
