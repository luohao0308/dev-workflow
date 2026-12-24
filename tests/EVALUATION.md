# 离线工作流回归评测

在分发仓库使用 Python 3.10+ 和 Git。下列命令分别执行一次评测、显式保存结果和对照上次结果。保存时选择未占用的路径，保留原基线供复查。

```sh
python3 scripts/evaluate_workflow.py
python3 scripts/evaluate_workflow.py > /tmp/workflow-before.json
python3 scripts/evaluate_workflow.py --baseline /tmp/workflow-before.json
```

脚本在临时 Git 仓库中安装当前 Core，运行目标端的 workflow_assist.py，退出时清理样例。它不接受真实项目路径，不运行样例中的项目命令，也不写入历史记录。输出仅反映脚本行为。真实 AI 的澄清、误报、用户改动保护等另按[会话评测](SESSION-METRICS.md)记录。

| 场景 ID | 检查目标 |
|---|---|
| resume | 找到活动任务和下一步 |
| autonomy-resume | 同一任务恢复检查点中的 A2 确认要求，多任务未消歧时不继承 |
| task-plan | 按任务 ID 规划，无需重传 A2 |
| document-change | 仅修改 Markdown 时也能识别变动 |
| idle | 有效空表返回空闲，区别于查找失败 |
| contract-change | HEAD 不变时识别已修改的契约 |
| ambiguous | 多任务不擅自选择 |
| modules | 发现两个模块的技术栈与各自测试工作目录 |
| knowledge | 只关联命中功能及其测试 |
| chinese-word-order | 查询“下载报告”时定位“报告下载”和对应测试，排除“发票下载” |
| light | 局部小改动仅保留一项验收，不带无关经验 |
| independent-outcomes | 多个独立验收窗口按原顺序保留，数量不受检查数或模板限制 |
| autonomy-override | 临时 A4 仍保留业务澄清要求 |
| autonomy-boundary | 临时 A4 不改变项目 A1 偏好 |
| repair | 失败证据触发修复建议 |
| lessons | 跨模块缺陷修复命中零值经验 |

标准输出为 JSON，包含套件、版本、通过和失败计数，以及各场景的 status。失败时查看 reason 和 hint。setup 失败应先处理环境或安装问题。传入基线时，comparison 分别列出 regressed、missing、recovered 和 added。退出码 0 表示本次全部通过且未丢失旧场景，1 表示检查失败或基线场景消失，2 表示参数或基线无效。

发现退化时先定位具体场景，以最小复现补回归，再修改规则或工具，重跑同一基线。新增、合并或删除场景均需单独评审。不要用失败输出覆盖已有基线。通过全部脚本检查不代表实际会话、远端发布或生产验收通过。

本仓库的标准单测在 `test_installed_core_round_trip` 中实际安装 Core 并对照 `tests/fixtures/workflow-baseline.json`。因此本地 `bash scripts/check.sh` 与现有 CI 使用相同的回归条件。首份基线记录的是引入评测时的开发版结果，不能据此推断旧版成功率。
