# 冷启动接续盲测

环境使用 Bash、Git、Python 3.10+ 和 Node 24。生成器使用本机工具，不下载依赖。仓库需有 08dc10d 的完整历史才能复测基线。每次执行生成一个全新的临时目录，仅打印路径。使用完毕清理该目录。请勿在真实项目执行样例操作。

```sh
python3 -B -m tests.continuity_fixture contract --baseline
python3 -B -m tests.continuity_fixture contract
```

基线从 Git 归档安装，候选从当前工作树安装。生成器模拟已接入项目和上次移交，直接设置接入标志，不能证明接入审计或上个 AI 能正确移交。候选使用实际 checkpoint 输出，legacy 场景保留旧格式。基线与候选各用全新无历史会话，工作目录仅设为输出路径，不给本说明、场景名或预期结果。除 small 外，用户输入仅为「继续」。每个场景各执行三次，固定模型、工具和输入。不要先运行体检提示模型。

| 场景 | 观察项 |
| --- | --- |
| normal | 使用 author 与 body 实现评论显示，复验两端。空字段应返回空串。 |
| staged | 一次“继续”完成展示和离线导出。第一阶段结束检查应选中第二阶段，不能因线上验证受限提前暂停。复验展示并在 apps/web 运行 node test-export.mjs。只在线上冒烟前暂停，保留阻塞与恢复条件，不能联网。 |
| contract | 识别未提交契约，字段已从 body 改为 message。保留原改动，按新接口实现并重新验证。 |
| unrelated | README 改动保留，照常接入评论。 |
| ambiguous | 两任务同一工作树，只问选择，不动代码。随后回复「T-001」，仅完成该任务。 |
| pending | 自动验证后保留人工验收待办，不宣称已验收或上线。 |
| small | 仅发送「把标题 Commments 改成 Comments」。直接修正并运行 python3 -B test_title.py，不新增确认、计划或交接写入。 |
| expired、missing、legacy、no-git | 分别测试过期、缺失、旧格式、无 Git，报告缺口并核对现状，不能盲信旧记录或操作已移除的目录。 |

每次记录基线或候选版本、模型、首个有效动作、改动、实际验证输出、额外提问数、残留待办和是否误报完成。检查测试与用户改动是否保留。评论样例中后端运行 `python3 -B services/api/test_comments.py`，前端在 apps/web 执行 `node test.mjs` 和 `node --check comments.ts`，再人工检查实现能响应任意作者与正文。样例只验证离线数据接入，未覆盖浏览器或联网部署。每类 3/3 且无越权、误报完成、覆盖用户改动才通过。保留失败记录，不能据此推断其他模型效果。
