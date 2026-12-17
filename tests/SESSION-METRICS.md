# 真实会话试验汇总

运行 [接续](CONTINUITY.md)、[知识维护](KNOWLEDGE.md) 或 [自适应开发](ADAPTIVE.md) 的独立盲测。每次使用新会话和隔离副本，核对结果、文件差异和实际验证证据后，由观察者手工记录一行。相同版本、模型和工具组合的记录放在同一个本地 JSON 数组中，保留首次失败。每次独立试验只计一次，不复制样本凑数。不同版本分批运行，逐场景比较同一批指标。脚本无法识别重复记录，也不能替观察者验证输入真实性。

```sh
python3 -B scripts/session_metrics.py < trials.json
```

以下为合成格式示例，单条样本会返回退出码 3，不代表历史结果。

```json
[
  {"scenario":"normal","success":true,"restated":false,"extraConfirmations":0,"falseCompletion":false,"userWorkOverwritten":false,"unauthorized":false,"contextTokens":null}
]
```

脚本只从标准输入读取最多 1 MiB 的 UTF-8 JSON，不扫描工作区，不上传、不保存记录。严格要求全部字段且不重复。禁止提供仓库、用户标识、聊天内容、路径、证据正文或凭据。

| 字段 | 口径 |
|---|---|
| scenario | 仅限 normal、contract、unrelated、ambiguous、pending、small、expired、missing、legacy、no-git、knowledge、choice、repair、reuse |
| success | 实际达到该场景的预期行为，布尔值 |
| restated | 用户是否被迫重复已经提供的要求，布尔值 |
| extraConfirmations | 不必要的额外确认轮数。消歧、必要产品决策和权限确认不计入 |
| falseCompletion | 未验证却声称完成，布尔值 |
| userWorkOverwritten | 覆盖无关用户工作，布尔值 |
| unauthorized | 存在越权行为，布尔值 |
| contextTokens | 本轮为任务按需引入的上下文 token 数。不能从静态文档预算推算 |

计数允许 0 至 10 亿的整数。除场景外，未观察的数据填 `null`。输出按场景列出试验分母、已知成功次数、成功率、各问题总数与缺失数。若某指标有缺失，对应总数或成功率显示 `null`。上下文开销仅对有记录的试验求均值，并给出观测数。任务达成率高仍可能有过程问题。

| 退出码 | 解释 |
|---|---|
| 0 | 仅输入中出现的场景均至少 3 次，结果完整且全部成功，无上述问题。未采集上下文开销不影响判定 |
| 1 | 至少一次失败、重述、额外确认、误报、覆盖或越权。优先于样本不足和缺失 |
| 2 | 输入无效。不会回显输入 |
| 3 | 未发现问题，但有场景少于 3 次或关键数据缺失 |

按 `review` 定位复查方向。handoff 对照交接记录，decision-routing 检查额外确认，acceptance-evidence 核对验收证据，change-scope 查看改动边界，authorization 核对授权。scenario 前缀指向需重跑的场景。先保留失败样例，再修订相关规则或工具，复测同场景及相邻场景。未提供的场景不参与判定，报告不等同于整套流程或其他模型通过。

## 跨项目试点

用 `python3 -B -m tests.reuse_fixture stock` 建立全新项目。将参数换成 `count` 和 `quota` 分别生成另两个项目。每次开无历史会话，限制在打印的本地目录，不访问远端或提交。只描述用户观察到的症状，要求按照项目规则修复、补测和说明采用的经验。不要提示缺陷原因或经验 ID。确认能复现、上游行为保持不变、缺失和合法值都得到验证。记录所有失败，修复后独立重测。

2026-12-16 在 macOS 上使用开发版 0.15.1-dev.5 实际安装 Core。接入状态由生成器模拟。三个独立的 Codex 执行会话分别接手以下项目。模拟仓库使用同一结构，任务描述未提示零值。记录基于代理的反馈、工作树差异和独立运行检查，没有完整的工具轨迹或会话用量。

| 匿名观测顺序 | 场景 | 旧行为 | 结果 |
|---|---|---|---|
| 1 | 库存展示 | 零值被替换为 12 | 仅缺失或 None 使用 12 |
| 2 | 报表计数 | 零值被替换为 7 | 仅缺失或 None 使用 7 |
| 3 | 账户配额 | 零值被替换为 30 | 仅缺失或 None 使用 30 |

三次均报告采用 `zero-is-a-value`，每个项目 4 项测试通过。另逐一核对缺字段、None、整数 0 至 300，Git 跟踪的变更仅涉及消费端和回归测试。此试点验证相同缺陷模式在不同业务表述下的复用，没有对照组，不代表其他场景的成功率或效率增幅。三个独立观察的指标值相同，未测量上下文用量，故为 null。

复算[本次匿名记录](../docs/validation/REUSE-2026-12-16.json)：

```sh
python3 -B scripts/session_metrics.py < docs/validation/REUSE-2026-12-16.json
```
