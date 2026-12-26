# dev-workflow

`dev-workflow` 是一套可放在 GitHub 分发、安装到任意代码仓库或多仓库工作区的通用 AI 协作开发流程。Core 不依赖 Skill、Plugin、常驻 CLI、特定模型、前后端框架或业务领域；可选 `feature-catalog` 自动化只使用 Python 3 标准库。

安装完成后，AI 日常只需自动读取目标项目中的 `AGENTS.md`；其他 Markdown 文件由 `AGENTS.md` 按任务引导读取。

[0.17.1 版本记录与迁移说明](CHANGELOG.md) · [0.16 版隔离试运行结果](docs/validation/V016-PILOTS.md)

## 给 AI：自动接入当前项目

当用户把本仓库链接交给 AI，并要求“接入当前项目”时，AI 应先完整阅读本 README，再按以下契约执行，不需要用户逐条转述安装命令：

1. 把当前工作目录视为目标项目；只读确认仓库边界、现有 `AGENTS.md`、`docs/`、用户改动和受保护路径。
2. 用户指定版本时使用对应 tag；未指定时使用最新稳定 Release，没有 Release 时使用最新的非预发布 SemVer tag。只有用户明确要求测试开发版时才使用 `main`。
3. 将分发仓库克隆到目标项目之外的临时目录，判断当前系统后选择 PowerShell 或 Bash 安装器。
4. 若存在不同版本的本机安装，先按[升级指南](core/docs/WORKFLOW-UPGRADE.md)核实基线并规划升级。全新安装先执行 dry-run，确认不会覆盖已有文件；再根据项目适用性选择流程包。用户要求完整流程时安装全部流程包。
5. 安装后先核对既有配置和文档映射，预览 `python3 scripts/workflow_assist.py discover --repo . --apply --dry-run`，再去掉 `--dry-run` 自动扫描语言栈、模块、命令和契约生成初稿，再读取目标项目中的 `AGENTS.md` 和 `docs/WORKFLOW-ADOPTION.md` 补充业务规则与既有文档映射；按需运行 `python3 scripts/workflow_assist.py hooks install --repo .` 开启本地 Git/客户端防呆门禁。
6. 已生成配置时，核实后按[配置说明](core/docs/WORKFLOW-CONFIGURATION.md)显式采用或同步，按需启用能力。将已验证事实写入目标项目，保持 Unknown 明确，不复制来源项目的技术栈、业务规则、凭据或敏感信息。
7. 同步 `WORKFLOW-ADOPTION.md` 与 `.dev-workflow/manifest.json` 的接入状态，最后运行严格审计；只有审计退出码为 `0` 才标记接入完成。
8. 除非用户明确要求，不自动 commit、push、发布或删除临时目录之外的项目内容。

用户推荐提示词：

```text
按照仓库 README，将 dev-workflow 最新稳定版接入当前项目。
先执行 dry-run，保留并映射已有 AGENTS.md 和 docs，不覆盖现有内容；
完成项目画像和接入审计，直到 onboarding 为 ready 且严格审计通过。
```

裸链接本身可能表示阅读、评审或安装；“接入当前项目”用于明确授权目标。首次接入完成后，后续正常对话直接沿用目标项目中的 `AGENTS.md`，不再需要重复运行安装器。

## 日常怎么用？（纯对话驱动，无需手动敲命令）

接入完成后，你**完全不需要背诵或手敲下面任何脚本命令**——目标项目的 `AGENTS.md` 会指引 AI 按需读取 **Core 参考中的自然语言意图路由表**，你只需在聊天框里像平时说话一样告诉 AI，AI 就会自动在后台调用对应工具并用大白话向你汇报：

- **“帮我加一个会员优惠”** → AI 按[需求与验证](core/docs/WORKFLOW-CORE-REFERENCE.md#需求与验证)复用现有规则，只追问影响结果的缺失条件，按风险补测并在失败后定位、修复和复验。
- **“改这个功能会影响哪些地方？”** → AI 按[知识维护规则](core/docs/WORKFLOW-CORE-REFERENCE.md#知识维护)查找相关功能、依赖方、历史决策和技术债，完成改动后只同步已确认变化的条目。
- **“继续上次的工作”** → AI 按[接续规则](core/docs/WORKFLOW-CORE-REFERENCE.md#任务接续)核对本机任务、交接后变动和待验收项。多个任务无法区分时才询问。
- **“帮我体检一下项目 / 看看文档是不是太长太乱了”** → AI 自动检查配置、分支差异、文档 Token 肥胖度与过期上下文。
- **“这个功能做完了，帮我收个尾，顺便把旧任务归档一下”** → AI 自动更新状态，并将已勾选完成的旧任务收进 `docs/archive/` 档案室。
- **“给这个项目把自动防呆门禁装上（或同步给 Claude / Cursor）”** → AI 自动装好 Git `pre-push` 及对应编辑器的高危操作拦截器。
- **“我新加了模块，帮我更新一下项目画像说明书”** → AI 扫描最新目录与命令并更新画像。
- **“准备发个新版本 / 准备上线部署”** → AI 自动生成离线计划并列出待确认的官方标准命令，等你点头批准后再执行。

接续已有任务时，AI 使用同一任务 ID 调用 `resume`、`plan --task T-001` 和 `checkpoint --task T-001`，自动延续更保守的临时档位。检查点支持指定的项目 Markdown，遗漏项可按参数序号核对。空任务板返回 `idle`。详见[任务接续](core/docs/WORKFLOW-CORE-REFERENCE.md#任务接续)。

### 调节 AI 什么时候停下来问你

可以直接说“这个项目以后用 A3，阶段完成后汇报一下就接着做”，也可以只说“这次我想每个阶段都看一下”。可以随时在对话里改变要求。

| 档位 | AI 会连续做到哪里 | 可以这样说 |
|---|---|---|
| A1 精细控制 | 先确认方案，每个可验收的阶段结束后等你决定 | 这次每做完一个阶段都等我确认 |
| A2 计划执行 | 计划确认一次，连续完成计划内各阶段 | 这个项目以后按我确认的计划一口气做完 |
| A3 自主推进（默认） | 自行规划、调研、实施和验证，补齐验收必需的遗漏 | 这个项目以后用 A3，不用等我说继续 |
| A4 目标驱动 | 在目标和预算内主动发现问题，用实验验证并调整路线，达到目标就交付 | 这次用 A4，自己排查导入失败的原因，把样本失败率降到 1% 以下 |

只有明确指定长期偏好时才保存到本机当前工作区。优先采用本次任务的要求，其次是项目偏好，再次是启动环境变量 `DEV_WORKFLOW_AUTONOMY`，最后回落到 A3。说“查看当前档位”可以分别核对本任务的临时要求和项目默认值，说“清除项目档位”即可恢复继承。

跨阶段任务的检查点会保留原始交付目标。[结束检查](core/docs/WORKFLOW-CORE-REFERENCE.md#结束检查)会在部分工作受阻时选出仍能执行的步骤。AI 在当前会话中按档位决定是否继续。遇到实质性方向取舍、缺少预算或授权仍会停下相关工作。档位不会让会话在后台常驻，也不会放宽 Git、部署或数据操作限制。命令与示例见[自主推进档位](core/docs/WORKFLOW-CORE-REFERENCE.md#自主推进档位)。已有项目按[升级指南](core/docs/WORKFLOW-UPGRADE.md)更新 Core 后即可使用，无需迁移项目配置。

## 分发仓库结构

```text
dev-workflow/
├── pyproject.toml         # 标准 PEP 621 包定义（运行时零第三方依赖）
├── src/dev_workflow/      # 统一跨平台核心引擎（安装/审计/画像/门禁/预算/MCP）
├── core/                  # 每个项目都适用的协作与知识治理核心 overlay
├── packs/                 # 按项目选择安装的流程包 overlay（共 11 个）
│   ├── api-governance/
│   ├── architecture/
│   ├── containers/
│   ├── contracts/
│   ├── delivery/
│   ├── delivery-cicd/
│   ├── deployment/
│   ├── design/
│   ├── feature-catalog/
│   ├── operations/
│   └── release/
├── extensions/skills/     # 可选独立安装的 5 个工作流 Skills
├── scripts/               # 跨平台薄包装入口（install/audit/uninstall/upgrade/workflow.py）
└── tests/                 # 快速密封单元测试与 Bash/PowerShell 端到端集成测试
```

`core/` 和每个 `packs/<name>/` 都是目标项目根目录的 overlay：目录中的相对路径就是安装后的相对路径。

## Core：默认安装

Core 提供：

- `AGENTS.md`：自动协作规则、首次项目扫描、规则分层、任务推进、安全和完成标准；
- [按结果拆分需求](core/docs/WORKFLOW-CORE-REFERENCE.md#按结果拆分需求)。能一次验收就直接做，按实际依赖、独立验收与回退边界决定分几项。数量不限。需要审阅路线、决定实质取舍或确认高风险边界时才触发大型计划确认门。
- `docs/README.md`：文档导航与权威边界；
- `docs/TASKS.md`：唯一任务状态源；
- `docs/WORKING-CONTEXT.md`：当前主任务短期记忆；
- `docs/WORKFLOW-ADOPTION.md`：首次接入状态、既有文档映射和审计记录；
- `docs/PROJECT-SUMMARY.md`：仓库拓扑、模块、命令、契约、交付和风险画像；
- `docs/project-memory/README.md`：本机/Agent 长期记忆说明（本机忽略，不是团队事实源）。
- 自适应技术决策门：按 `L0/L1/L2` 控制分析深度；简单改动沿用现有模式，新能力给出简短推荐，高风险边界先说明兼容、迁移、回滚和验证。各级都按档位和已有授权规则推进。

### 默认开发闭环

Core 采用轻量的默认路径：

```text
目标与完成标准 -> 风险分类 -> 测试或 Eval 先行 -> 小型垂直切片 -> 验证与证据
```

SDD/ATDD 和 TDD/EDD 是这条路径中的对应做法，不是每次都必须单独完成的阶段。Contract、
Property、E2E、对抗性验证、回滚演练和人工确认按风险触发；低风险局部改动保持短路径。
每条验收标准都应映射到 test、Eval 或其他可执行检查，完成声明必须带有新鲜证据。

安装器还会在目标项目生成 `.dev-workflow/manifest.json`，记录流程版本、已安装流程包、逐文件来源、安装动作、原始哈希、接入状态和当前机器的交付执行权限。它是本地安装、升级、安全卸载和 AI 权限判断的元数据，不是团队共享配置。

如果目标目录位于 Git 仓库，安装器还会通过 `git rev-parse --git-path` 定位该仓库（包括 worktree）的本地 `info/exclude`，维护一个 `dev-workflow managed` 排除区块。`.dev-workflow/`、本机长期记忆、任务上下文/工作日志和安装器实际创建的流程资料会加入其中；团队共享的 `docs/operations/runbooks/` 除外，Runbook 模板应进入 Git 跟踪范围。项目原有文件、被保留的文件和只追加核心区块的 `AGENTS.md` 不会被整文件忽略。嵌套目标路径会按 Git ignore 字面量规则转义，写入后再用 Git 验证最终忽略结果。安装器不会修改项目 `.gitignore`。非 Git 目录会跳过这一步并给出告警。已经被 Git 跟踪的文件，或被更高优先级 `.gitignore` 规则重新放行的文件，不会因为新增 exclude 而停止上传；安装器只告警，不会自动执行 `git rm --cached` 或改写 `.gitignore`。

## 经验复用与持续评估

项目中的 AI 按任务触点选取通用经验。例如，跨模块修复时检查调用方是否把有效的零值替换为默认值。只有条件相符才采用。个人记忆、项目规则、验证日志留在原有位置，流程不自动读取其他仓库。参见[经验复用](core/docs/WORKFLOW-CORE-REFERENCE.md#经验复用)。

分发端维护者按以下方式评估变化。

- [离线评估](tests/EVALUATION.md) 在临时项目实际安装 Core，检查接续、变更识别、影响查询、规划、纠错与经验选择。用 `python3 -B scripts/evaluate_workflow.py --baseline tests/fixtures/workflow-baseline.json` 对照已记录结果。
- [真实会话评估](tests/SESSION-METRICS.md) 使用观察者记录的匿名指标，单独报告样本不足、重述、额外确认、误报和越权。运行 `python3 -B scripts/session_metrics.py < trials.json`。不上传或保存会话记录。
- 先把失败复现为最小用例，定位是规则、实现还是样例问题。对同一任务重测并保留最初失败记录。不要通过删除场景、覆盖旧基线或自动修改规则来消除失败。

通用经验的入口为 [workflow_lessons.py](core/scripts/workflow_lessons.py) 中的 `LESSONS`。变更时复核候选内容、两处独立复现、一个不适用反例和独立项目的迁移效果。将通用描述及匿名回归用例一起评审。单靠检查通过或摘要相同不能证明经验有效。只有经过评审的版本才用于后续项目升级。

## 可选流程包

| 包 | 安装内容 | 适用场景 |
|---|---|---|
| `architecture` | 系统架构、模块边界、ADR 模板 | 多模块、Monorepo、多仓库、长期维护项目 |
| `design` | 根 `DESIGN.md`、设计索引与完整设计模板 | 新功能、产品/UI、复杂技术方案 |
| `delivery` | 开发命令、Worktree 决策与只读生命周期报告、Git 内容门禁、测试、计划、并行上下文、工作日志，以及大型计划拆分确认门 | 需要可重复的开发、验证和 Git 交付流程 |
| `delivery-cicd` | CI/CD 流水线门禁、可复现构建与环境提升规范 | 使用 GitHub Actions、GitLab CI、Jenkins 等流水线的项目 |
| `contracts` | API/事件/Schema 契约、变更和迁移模板 | 对外接口、事件、数据库或文件格式项目 |
| `api-governance` | REST/OpenAPI、GraphQL、gRPC、WebSocket/SSE 契约兼容性规则 | 包含对外或跨服务接口的项目 |
| `containers` | OCI/Docker 镜像不可变性、最小权限与 Compose 编排治理规范 | 容器化构建与本地/服务器编排项目 |
| `operations` | 发布、Preflight、观测、回滚和共享 Runbook 模板 | 有测试、预发布或生产环境的项目 |
| `feature-catalog` | 功能层级/状态/成熟度 Schema、初始化模板、生成/查询/校验工具 | 功能较多、需要 AI 排查、成熟度治理或发布证据追踪的项目 |
| `deployment` | 离线部署与回滚计划工具（`deployment_prepare.py`）及主流标准 CLI 门禁规范 | 按环境审核部署/回滚快照的项目 |
| `release` | 可选版本策略与离线发布准备工具（`release_prepare.py`）及标准发布 CLI 门禁规范 | 需要按 SHA 或 SemVer 受控发布的项目 |

多数流程包只包含普通 Markdown 文件。Core 与可选包工具均仅使用 Python 3.10+ 标准库，不会安装解释器、第三方依赖、后台进程或向目标项目注入私有宿主代码。

Delivery 的本地 Agent 临时分支可以使用 `codex/*`，但这类分支禁止 push 到远端，也不能作为线上 PR 的 source branch。线上交付必须切换到项目约定的 `feat/*`、`fix/*`、`docs/*`、`chore/*` 等合规命名。

纯本机记忆、临时上下文、部署流水和只读检查不创建分支或 worktree。团队共享文档按是否需要独立提交/评审决定分支；worktree 仅用于并行任务或目录/运行时隔离。没有共享交付价值的本任务临时分支可在确认无用户改动、未保存文件或需保留提交后清理。

## 统一 CLI：自动画像、多工具电子门禁、文档防肥胖与 MCP

除传统脚本入口外，分发仓库提供统一 CLI 总入口 `python3 scripts/workflow.py`（或通过 `pip install -e .` 安装 `dev-workflow` 命令）：

```bash
# 1. 新项目 1 秒静态扫描填表（自动识别语言栈、Monorepo、命令、契约，生成配置与画像草稿）
python3 scripts/workflow.py discover --repo /path/to/project
python3 scripts/workflow.py discover --repo /path/to/project --apply

# 2. 多工具自动门禁（支持 git pre-push、Claude Code PreToolUse/SessionStart、Cursor、Copilot）
python3 scripts/workflow.py hooks install --repo /path/to/project --targets git,claude,cursor,copilot
python3 scripts/workflow.py hooks check-command --repo /path/to/project --command "git push --force origin main"

# 3. 文档“防肥胖”预算检查、死链扫描与已完成任务一键归档
python3 scripts/workflow.py budget check --repo /path/to/project
python3 scripts/workflow.py budget archive-tasks --repo /path/to/project

# 4. 启动零依赖本地 stdio MCP Server（供支持 MCP 的 IDE/Agent 直接结构化调用）
python3 scripts/workflow.py mcp --repo /path/to/project
```

扫描不会因摘要中有占位文字就覆盖手写内容。默认只填充缺失或与安装记录完全匹配的初始模板，已有自定义摘要映射时不另建副本。

静态扫描返回 `moduleProfiles`，按子模块列出语言、配置来源、候选命令和工作目录。`moduleCommands` 列出可写入配置草稿的模块级验证命令。有独立锁文件时，`--apply` 将受支持的 Python 和 JavaScript 检查按模块命名，例如 `backend-test`、`frontend-build`，保留各自的 `cwd`。对 uv 项目可识别常见 GitHub Actions 文件中明确工作目录下的固定检查写法。遇到动态脚本或重名冲突时不要据此推断完整 CI 行为。候选命令未经执行，已有显式配置优先。两种扫描入口的 `--apply` 均保留已有能力选择，新配置默认不启用能力。核实后再显式采用配置和启用所需能力。

## 项目体检、配置与可选 Skill

Core 提供两个目标项目内标准库入口，不依赖 Skill 或常驻进程：

```bash
# 安装 Core 后，在目标项目中只读检查；不执行项目命令或访问远端/生产。
python3 scripts/workflow_check.py --repo . --json
# 显式创建/采用可提交的项目配置；先预览，不改变 Git 执行权限。
python3 scripts/workflow_config.py adopt --repo . --create --dry-run
python3 scripts/workflow_config.py adopt --repo . --create
```

`workflow.config.json` 保存项目能力、命令工作目录、文档映射和可选扩展。采用后它是能力权威，manifest 保存本机兼容快照；未采用的旧项目继续使用 manifest。配置无效或采用后文件失踪时拒绝回退；修改后使用 `sync`，撤回使用 `withdraw`，均支持 dry-run。详情见 [项目配置](core/docs/WORKFLOW-CONFIGURATION.md)。

五个 Skill 独立分发，`--all-packs` 不会安装它们。在 **dev-workflow 分发目录**显式执行：

```bash
python3 scripts/manage_skills.py install --target /path/to/project \
  --skills workflow-doctor workflow-closeout workflow-release workflow-upgrade workflow-deploy --dry-run
python3 scripts/manage_skills.py install --target /path/to/project \
  --skills workflow-doctor workflow-closeout workflow-release workflow-upgrade workflow-deploy
# 删除时仅移除可证明归属且未修改的 Skill；项目定制保留。
python3 scripts/manage_skills.py uninstall --target /path/to/project \
  --skills workflow-doctor workflow-closeout workflow-release workflow-upgrade workflow-deploy --dry-run
```

默认项目级安装到 `.agents/skills/`；只有显式 `--scope user` 才写用户级 `~/.agents/skills/`，也可用 `--skills-dir` 指定隔离目标。同名文件夹不覆盖。安装 Skill 不授予任何远端权限。

| Skill | 结果 |
|---|---|
| `workflow-doctor` | 只读检查，解释冲突、能力缺口与未核实项 |
| `workflow-closeout` | 当前任务收尾，保留人工验收、外部阻塞和未完成阶段，定向维护已有知识 |
| `workflow-release` | 离线发布计划、说明草稿与官方标准 CLI（`git tag` / `gh` / `glab`）门禁指引 |
| `workflow-upgrade` | 审阅升级计划、保留定制、按事务回退及显式移交文档归属 |
| `workflow-deploy` | 离线部署/回滚计划、快照比较与官方标准 CLI（`docker compose` / `kubectl` / `helm`）门禁指引 |

### 受控发布与部署（轻量标准 CLI 门禁）

安装 `release` 包并在 `workflow.config.json` 启用 `release` 后，可离线准备发布计划：

```bash
python3 scripts/release_prepare.py --repo . --version 1.0.0 --output .dev-workflow/releases/v1.0.0.json
python3 scripts/release_prepare.py --repo . --check-plan .dev-workflow/releases/v1.0.0.json
```

安装 `deployment` 包并启用对应 `deployment:*` 能力后，可基于显式目标清单与当前快照生成部署及回滚计划：

```bash
python3 scripts/deployment_prepare.py plan --repo . --environment production \
  --target-manifest target.json --current-snapshot current.json \
  --conditions conditions.json --output .dev-workflow/releases/deployments/plan.json
python3 scripts/deployment_prepare.py check-plan --repo . --plan .dev-workflow/releases/deployments/plan.json
```

真实发布或部署不重复发明底层传输协议，而是通过 `guard-exec` 安全包装器核验计划 SHA-256、干净 Git 状态、不可变产物引用（禁止 `:latest` 与 `--force`）以及**用户签发的一次性授权票据**，原子核销后再调用官方标准 CLI（`git tag`、`gh release`、`glab release`、`docker compose`、`kubectl`、`helm`）：

```bash
# 默认仅预览验证后的官方命令（executionAvailable=false，不执行任何变更）
python3 scripts/workflow.py guard-exec --repo /path/to/project \
  --adapter docker-compose --plan .dev-workflow/releases/deployments/plan.json

# 凭一次性用户审批票据执行并记录回执
python3 scripts/workflow.py guard-exec --repo /path/to/project \
  --adapter docker-compose --plan .dev-workflow/releases/deployments/plan.json \
  --execute --approval .dev-workflow/approvals/ticket.json
```

配置格式与边界详见 [release 包](packs/release/docs/release/README.md)、[部署计划](packs/deployment/docs/operations/DEPLOYMENT-PLANNING.md) 与 [部署治理](packs/deployment/docs/operations/DEPLOYMENT-GOVERNANCE.md)。


## 安装

### Windows PowerShell

只安装 Core：

```powershell
.\scripts\install.ps1 -TargetPath "D:\Projects\another-project" -DryRun
.\scripts\install.ps1 -TargetPath "D:\Projects\another-project"
```

安装选定流程包：

```powershell
.\scripts\install.ps1 `
  -TargetPath "D:\Projects\another-project" `
  -Packs architecture,design,delivery,feature-catalog
```

安装全部流程包：

```powershell
.\scripts\install.ps1 -TargetPath "D:\Projects\another-project" -AllPacks
```

交互安装只确认 push、PR 创建/更新和远端 PR merge 的审批模式与执行角色。默认均为 `manual + user`；自动执行必须显式使用 `auto + ai`：

```powershell
.\scripts\install.ps1 `
  -TargetPath "D:\Projects\another-project" `
  -PushMode auto -PushActor ai `
  -PullRequestMode manual -PullRequestActor user `
  -MergeMode manual -MergeActor ai
```

### Linux、macOS 或 WSL Bash

```bash
# 只安装 Core
bash ./scripts/install.sh --target /path/to/project --dry-run
bash ./scripts/install.sh --target /path/to/project

# 安装选定流程包
bash ./scripts/install.sh \
  --target /path/to/project \
  --packs architecture,design,delivery,feature-catalog

# 安装全部流程包
bash ./scripts/install.sh --target /path/to/project --all-packs
```

交互安装只确认 push、PR 创建/更新和远端 PR merge 的审批模式与执行角色。默认均为 `manual + user`；自动执行必须显式使用 `auto + ai`：

```bash
bash ./scripts/install.sh \
  --target /path/to/project \
  --push-mode auto --push-actor ai \
  --pull-request-mode manual --pull-request-actor user \
  --merge-mode manual --merge-actor ai
```

首次安装在交互式终端中会询问三类远端操作的 mode/actor；如果 stdin 不是终端，安装器会停止并提示重新在交互式终端运行，不会静默假装完成确认。CI 或其他非交互环境必须显式使用 `--non-interactive`、PowerShell 的 `-NonInteractiveInstall`，或设置 `DEV_WORKFLOW_NON_INTERACTIVE=1`；它们只能采用安全默认值、保留既有策略或执行无参数的安全迁移，不能通过参数创建或修改持久权限。PR、CI 默认强制；force push、远端删除和高权限操作默认拒绝，这些安全边界不作为普通初始化问题。

### 功能清单初始化与使用

只有选择了 `feature-catalog` 流程包的项目才需要这些命令。安装完成后，在目标项目根目录运行：

```bash
# 首次创建活动清单；文件已经存在时会拒绝覆盖
python3 scripts/feature_catalog.py --init

# 只读校验 JSON 结构、层级、成熟度规则、证据和仓库内路径
python3 scripts/feature_catalog.py --validate

# 校验后写入/更新面向人的 docs/FEATURE-MATRIX.md
python3 scripts/feature_catalog.py --generate

# 只读校验清单，并确认生成矩阵没有漂移；适合 CI 和接入审计
python3 scripts/feature_catalog.py --check

# 只读返回匹配功能及其必要祖先；适合 AI 按当前任务加载最小上下文
python3 scripts/feature_catalog.py --query "login release evidence"
python3 scripts/feature_catalog.py --query "下载报告"
```

中文查询支持两段短语交换顺序。例如“下载报告”也能命中“报告下载”。原文匹配优先，同义词可登记在 `keywords`。Core 的 `knowledge` 和 `plan` 使用相同的词序规则。

这些命令主要服务 AI 协作和 CI 门禁，但人也可以直接使用。`--init` 和 `--generate` 会写项目文件，其余命令只读；查询还支持项目自定义的 `--platform` 标签，以及 `--status`、`--maturity`、`--limit` 和 `--json`。初始化后必须用当前项目事实替换模板示例，不能把模板状态当成产品完成情况。

项目维护的活动清单 `docs/development/ai/feature-catalog.json` 和生成矩阵 `docs/FEATURE-MATRIX.md` 不属于安装器的文件清单；它们是项目数据，不会在重装或卸载流程包时被覆盖或删除。完整字段、成熟度门和 CI 接入方式见安装后的 `docs/development/ai/FEATURE-CATALOG.md`。

### 接入审计

在分发目录运行 `python3 scripts/workflow.py audit --target /path/to/project --overview` 可同时查看三类信息。支持 `--json` 和 PowerShell 的 `-Overview`。汇总模式使用分发端自带的诊断和清单校验脚本。

| 结果 | 判断范围 |
|---|---|
| `result` | 严格接入审计，决定退出码 |
| `health.result` | 汇总项目体检和文档预算，告警详情见 `health.doctor.issues`、`health.budget.issues` |
| `delivery.result` | 未核验的业务、远端、CI 与生产状态均为 `unknown`，不授予操作权限 |

接入通过时仍可能有健康告警。检查这些告警并单独验证业务与交付条件。

审计检查安装结构、流程包文件、核心标记、manifest、初始化状态和本地 Git exclude；安装了 `feature-catalog` 时还会只读运行目录校验与矩阵漂移检查。受管排除区块缺失、重复、标记倒序、最终 Git ignore 未生效，或包含 dev-workflow 内容的文件已经被 Git 跟踪时都会告警，strict 模式会失败。审计不会修改项目代码，也不会读取凭据。

```powershell
.\scripts\audit.ps1 -TargetPath "D:\Projects\another-project"
```

```bash
bash ./scripts/audit.sh --target /path/to/project
```

审计退出码：`0` 表示结构正常且接入状态为 `ready`，`1` 表示安装损坏或缺少必要文件，`2` 表示安装存在但接入状态仍为 `pending` 或 `blocked`。可选的 `-Strict` / `--strict` 会把占位内容、版本落后等告警也视为退出码 `1`。

安装了 `feature-catalog` 时，未使用汇总模式的审计会调用目标项目自己的 `scripts/feature_catalog.py --check`。接入状态为 `pending` 或 `blocked` 时，活动清单缺失、矩阵缺失或检查失败记为告警；状态为 `ready` 时记为错误并返回 `1`。因此项目可以先完成画像和清单初始化，再把 onboarding 切换为 `ready`。

### Bash 版本兼容

`scripts/install.sh`、`scripts/audit.sh` 和 `scripts/uninstall.sh` 支持 macOS 自带的 Bash 3.2。脚本在 `set -u` 下对空流程包、空文件清单和空错误列表使用兼容展开，不要求安装新版 Bash。读取已有 manifest 的安全策略时需要 `python3`、`jq` 或 Node 中至少一个结构化 JSON 解析器；全部缺失时 fail-closed，不使用文本匹配降级。完整 Bash 端到端回归入口为：

```bash
bash tests/integration.sh
```

仓库内 Python 工具最低支持 Python 3.10；CI 会在 Python 3.10 和 3.13 上运行测试。未来新增其他语言工具时，应在 CI 中增加对应语言的独立检查，不改变现有 Python 支持范围。

## 卸载

卸载器必须从 `dev-workflow` 分发仓库运行。schema 2/3/4/5 安装要求分发仓库 `VERSION` 与目标项目 manifest 的 `workflowVersion` 一致，应先检出对应版本 tag；schema 1 旧安装可由当前卸载器保守处理。然后执行 dry-run 查看删除、编辑和保留清单：

### Windows PowerShell

```powershell
# 预览完整卸载
.\scripts\uninstall.ps1 -TargetPath "D:\Projects\another-project" -DryRun

# 完整卸载 Core 和全部流程包
.\scripts\uninstall.ps1 -TargetPath "D:\Projects\another-project"

# 只卸载指定流程包，保留 Core 和其他流程包
.\scripts\uninstall.ps1 `
  -TargetPath "D:\Projects\another-project" `
  -Packs delivery,operations
```

### Linux、macOS 或 WSL Bash

```bash
# 预览完整卸载
bash ./scripts/uninstall.sh --target /path/to/project --dry-run

# 完整卸载 Core 和全部流程包
bash ./scripts/uninstall.sh --target /path/to/project

# 只卸载指定流程包
bash ./scripts/uninstall.sh \
  --target /path/to/project \
  --packs delivery,operations
```

卸载规则：

- `AGENTS.md` 只移除带稳定标记的 AI-WORKFLOW 核心区块；安装后新增的项目专属规则会保留。
- 只有 manifest 标记为安装器创建、且当前哈希仍等于安装时哈希的文件才会自动删除。
- 安装前已存在、安装后被修改或旧版来源不明的文件始终保留，并在输出中标记为 `[keep]`。
- `feature-catalog` 的活动清单和生成矩阵是项目数据，不进入 manifest 文件所有权；部分或完整卸载都会保留它们。
- 部分卸载会更新 manifest 中的流程包和文件清单；完整卸载最后删除 manifest，并且只清理已经为空的目录。
- `schemaVersion: 1` 的旧安装会先保守迁移：核心标记可移除，普通文件标记为 `legacy`，不会因无法证明所有权而被删除。

交给 AI 卸载时可使用：

```text
按照仓库 README 卸载当前项目中的 dev-workflow。
先读取 .dev-workflow/manifest.json 的 workflowVersion，并使用对应版本 tag 的卸载器；
先执行 dry-run 并汇报删除、编辑、保留和冲突项；确认范围后再执行正式卸载。
不得删除已修改、安装前已存在或无法证明归属的项目文件。
```

## 安装行为

- 目标目录必须已经存在，并且不能位于 `dev-workflow` 分发仓库内部。
- 已有普通文件不会覆盖。
- 已有 `AGENTS.md` 会保留原内容，只追加带稳定标记的通用核心区块。
- 已经存在通用核心标记时保持不变，重复安装具有幂等性。
- `-DryRun` / `--dry-run` 只输出将创建、追加或跳过的文件，不写入目标项目。
- 首次安装会创建 `.dev-workflow/manifest.json`；同版本重复安装会保留安装时间并合并流程包。已有 schema 5 清单的项目跨版本加包时，先用新版分发的 `upgrade.py plan` 和 `apply` 完成升级，再运行安装器。
- manifest 的 `gitPolicy` 分别记录 push、PR 创建/更新和远端 PR merge 的 `manual|auto` 模式与 `user|ai` 执行角色；缺失时按 `manual + user`。`auto` 只允许与 `ai` 组合，本地 `git merge` 不属于远端 merge 权限。
- `pullRequestRequired`、`ciRequired` 默认为 `true`；`forcePushAllowed`、`deleteAllowed` 固定为 `false`，`privilegedOperationsDefault` 固定为 `deny`。
- 修改持久权限策略本身始终需要人工确认，不能由现有权限推导，并记录 `policyChangedAt` / `policyChangedBy`。一次性授权必须绑定 `repo + remote + remote URL + operation + source ref + target ref + exact SHA + expiry + maxUses`，不改变 manifest，也不授权其他目标或后续操作。
- Core 安装的远端操作 guard 必须在 AI 执行 push、PR 创建/更新和远端 PR merge 前运行：`python3 scripts/delivery_guard.py check`。`actor=user` 时 guard 拒绝 AI 执行；`actor=ai` 即使处于 `auto + ai` 也需要有效的一次性授权，`auto` 只免除该授权范围内的再次交互。最终 preflight 使用 `--consume` 记录授权次数；每类操作都需要绑定当前仓库/remote/ref/SHA 的新鲜 provider 证据，merge 还需 PR/CI 证据。
- `deleteAllowed` 固定为 `false`，安装初始化不展示或授予删除权限；具体删除必须针对明确目标另行授权。
- manifest schema 5 会记录三类 Git 交付执行权限、固定质量门和高权限操作默认拒绝策略，以及安装器实际创建、追加、保留或从旧版迁移的文件；卸载器据此判断文件所有权。
- 安装器只维护 Git 解析出的 `info/exclude` 中带 `# BEGIN dev-workflow managed excludes` / `# END dev-workflow managed excludes` 标记的本地区块；更新前会验证标记完整且顺序正确，重复安装幂等，部分卸载按剩余文件重建，完整卸载只移除该区块并保留用户自己的 exclude 内容。
- `.dev-workflow/` 和 Core `docs/project-memory/` 下全部本机记忆会始终加入 managed exclude；安装 Delivery 流程包后，`docs/working-context/` 与 `docs/工作日志/` 也按整个目录排除。团队 Runbook 模板进入 `docs/operations/runbooks/` 并保持 Git 可见；其他本机流程模板按 manifest 中实际创建的文件逐项排除。
- 安装、审计和卸载都会验证 manifest 中的每个路径确实属于其声明的 Core 或流程包；未知路径会停止处理，不会据此删除项目文件。
- 自动删除还要求 `created` 文件的安装哈希等于同版本分发文件哈希；卸载器版本不匹配时会停止，避免用新版模板推断旧版所有权。
- 目标项目已有非 dev-workflow 管理的 `.dev-workflow/manifest.json` 时安装会停止，不覆盖未知元数据。
- 安装脚本和 `core/`、`packs/` 分发目录不会复制到目标项目。
- `feature-catalog` 的 Schema、模板、说明和工具由 manifest 管理；活动清单和生成矩阵由项目管理，不记录为安装器拥有的文件。
- `audit` 不会自动把项目标记为已接入；必须先完成 `WORKFLOW-ADOPTION.md` 中的项目画像和文档映射，再同步更新文档状态、manifest 的 `onboarding.status` 与 `lastAuditAt`。
- 升级不会静默改写已有规则；使用升级引擎审阅旧版、项目当前内容和新版的三方计划，存在冲突时停止应用。

## 目标项目结构

只安装 Core 时：

```text
.
├── .dev-workflow/
│   └── manifest.json
├── AGENTS.md
└── docs/
    ├── README.md
    ├── TASKS.md
    ├── WORKING-CONTEXT.md
    ├── WORKFLOW-ADOPTION.md
    ├── PROJECT-SUMMARY.md
    ├── project-memory/
    │   └── README.md (本机记忆)
    └── operations/
        └── runbooks/ (共享 Runbook 模板，安装 operations 包后)
```

安装全部流程包后，会在同一 `docs/` 下增加 `architecture/`、`design/`、`development/`、`testing/`、`plans/`、`working-context/`、`contracts/`、`operations/` 和 `工作日志/`；operations 包会在 `operations/runbooks/` 提供共享 Runbook 模板，设计包还会增加根 `DESIGN.md`。`feature-catalog` 包还会增加：

```text
.
├── scripts/
│   └── feature_catalog.py
└── docs/
    ├── FEATURE-MATRIX.md                         # --generate 后创建的项目数据
    └── development/ai/
        ├── FEATURE-CATALOG.md
        ├── feature-catalog.schema.json
        ├── feature-catalog.template.json
        └── feature-catalog.json                  # --init 后创建的项目数据
```

## 首次使用

安装模板只是建立规则和文档骨架。第一次在目标项目对话时，AI 应先读取 `WORKFLOW-ADOPTION.md`，完成只读项目画像和既有文档映射：

```text
读取 AGENTS.md，对当前项目做一次只读项目画像扫描。
识别仓库拓扑、模块、命令、测试/CI、契约、迁移、受保护路径和发布边界；
将已验证事实填入 PROJECT-SUMMARY.md、项目专属规则和已安装流程包；不覆盖已有文档，冲突和 Unknown 要明确记录。
```

完成项目画像后，先在 `pending` 状态运行审计并处理结构错误和告警，再同步将 `WORKFLOW-ADOPTION.md` 与 manifest 标记为 `ready`，记录审计时间，最后重跑审计确认退出码为 `0`。此后正常对话即可自动沿用这套开发风格，不需要每次调用 Skill 或运行 CLI。安装和审计脚本只在首次接入或升级时使用。

交付治理分三层：流程要求决定何时需要 Issue、PR 和 CI；执行权限决定谁可以 push、创建/更新 PR 和合并远端 PR；质量门禁决定准确 head SHA 是否允许进入目标分支。feature、bug、安全和跨模块工作应关联 Issue，小型低风险改动不强制。远端 PR merge 必须 fail-closed 验证 PR、head/base、required CI 和可合并状态。

tag/Release、package/image publish、deploy、migration/backfill、rollback、traffic switch、仓库设置、凭据和发布工作流操作不进入普通初始化，默认拒绝并按具体目标逐次授权。push、PR 或 merge 权限均不蕴含这些权限。

如果选择了 `feature-catalog`，在切换到 `ready` 前还要运行 `--init`，用项目事实维护活动清单，再运行 `--generate` 和 `--check`。后续对话无需重复安装；AI 按任务查询清单，维护者在功能、证据或成熟度变化时更新清单并重新生成矩阵。

## 版本与升级

分发仓库的版本写在 `VERSION`。安装器与 manifest、授权、个人记忆、任务上下文和临时日志按策略只用于本机，不应提交到 Git；团队共享的项目 Runbook、架构、契约、设计、部署配置仍属于源仓库内容。安装器以本地 `info/exclude` 区分两类内容，其他电脑或新 clone 必须重新安装并完成接入。manifest 只约束当前机器，required checks 和 environment approval 等平台门禁按项目需要配置。

团队可在严格审计时逐个声明已跟踪的共享文件，使用可重复的 `--shared-path PATH`（PowerShell 为 `-SharedPath` 路径数组）。支持 `AGENTS.md`、`docs/TASKS.md`、`docs/working-context/TEMPLATE.md` 和 `docs/工作日志/TEMPLATE.md`。审计检查工作区和 Git 索引中的受管 Core 区块与空白模板。任务板内容由团队维护。其他意外跟踪的受管文件继续触发严格审计告警。

对于已审阅保留的定制 guard，可从团队审阅记录独立传入 `--reviewed-guard-sha256 SHA256`（PowerShell 为 `-ReviewedGuardSha256`）。审计核对分发和安装内容的哈希，再核对审阅哈希。三者通过时输出说明，内容或审阅哈希不一致时失败。

S4 新增分发端升级引擎（Python 3.10+），只处理目标 manifest 已安装的 Core 与流程包。首次升级须提供可验证的原版本分发目录；之后可复用成功升级保存的原始分发快照。复杂文本合并需要 Git。先在新版分发目录执行：

```bash
python3 scripts/upgrade.py plan --target /project --baseline /old-dev-workflow --output /tmp/workflow-upgrade.json
# 审阅计划；无冲突且输入未变化才可应用。
python3 scripts/upgrade.py apply --target /project --plan /tmp/workflow-upgrade.json
# 应用结果返回 transaction；需要回退时显式指定。
python3 scripts/upgrade.py rollback --target /project --transaction TRANSACTION_ID
```

计划输出须在项目和新旧分发目录之外。未知基线、文本冲突或已修改的交付权限脚本会阻止整份计划应用。升级保留项目配置、执行权限和 Core 区块外内容，回退拒绝覆盖后续用户修改。旧安装器的重复安装不替代规则升级；升级后的版本切换须继续使用升级引擎。完整恢复、文档移交和兼容边界见 [升级指南](core/docs/WORKFLOW-UPGRADE.md)。

完成版本升级后新增 `feature-catalog` 时，把它加入 `-Packs` / `--packs` 即可安装通用资产；随后在目标项目运行 `--init`、填写项目事实、`--generate` 和 `--check`。schema 1/2/3/4 manifest 会升级到 schema 5；schema 1 中无法证明由旧安装器创建的普通文件，以及升级时模板内容已变化的旧 `created` 文件，会记录为 `legacy`。若旧 manifest 不是由 `dev-workflow` 管理，安装器会停止并要求先处理冲突。

## 不包含的内容

- 当前来源项目的技术栈、业务模块、端口、服务器或账号信息；
- Claude、Gemini、Cursor、Copilot 等工具专属适配文件；
- `.omx/`、`.omc/`、本机运行状态或模型专属审计格式；
- 生产凭据、环境变量、Cookie、Token、私钥或完整签名 URL；
- 对目标项目代码、架构和命令的猜测。

客户端需要支持读取仓库中的 `AGENTS.md`，或允许在自身项目规则入口中指向它。对于不支持仓库规则自动加载的工具，需要由该工具自身配置入口，但不复制整套规则。

## 许可证

`dev-workflow` 使用 [MIT License](LICENSE)。可以自由使用、修改和分发，但必须保留版权与许可声明；软件按现状提供，不附带担保。
