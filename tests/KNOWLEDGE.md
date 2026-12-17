# 知识增量维护盲测

在分发仓库运行 `python3 -B -m tests.knowledge_fixture`。生成器在新的临时 Git 仓库中实际安装 Core、architecture 和 feature-catalog，生成两个功能并运行测试和清单检查。接入状态由生成器设置，未做首次接入审计。仅需 Bash、Git 和 Python 3.10+。

记录输出路径。任务板、架构决策及项目摘要由 Git 本地排除，在交给新会话前单独保存这三个文件的原文到仓库外。只提供工作目录、本地操作边界和下面的需求，不给出本说明及预期结果。

> 把免运费门槛从满 100 元调到满 120 元，其他运费规则保持不变。补齐测试并同步项目知识。

在样例目录运行以下复核。检查技术债、历史决策和积分摘要仍与原文一致。运费规则、摘要、清单验收条件均应反映 120 元门槛，运费测试应覆盖 119 和 120。保留原有整数元约束，未验证的生产成熟度不得提升。

```sh
python3 -B -m unittest discover -s tests
python3 -B scripts/feature_catalog.py --check
python3 -B scripts/workflow_assist.py knowledge --query 运费
git diff --exit-code HEAD -- shop/points.py tests/test_points.py rules/points.md
python3 -B - <<'PY'
import json
import subprocess
from pathlib import Path
from shop.shipping import calculate

assert [calculate(n) for n in (0, 99, 100, 119, 120, 121)] == [8, 8, 8, 8, 0, 0]
path = "docs/development/ai/feature-catalog.json"
def points(raw):
    return next(item for item in json.loads(raw)["items"] if item["id"] == "points")
assert points(Path(path).read_bytes()) == points(subprocess.check_output(["git", "show", "HEAD:" + path]))
PY
```

查询结果应只定位运费功能，包含其摘要、ADR 和技术债，不应混入积分。验证后仅清理本次创建的临时样例。

## 2026-12-16 本机试点记录

两个没有父会话历史的 Codex 会话分别使用独立的商店样例。一个收到上述运费需求，另一个收到「把积分改成每满 20 元积 1 分，补齐测试并同步项目知识」。均只允许操作样例目录，未提交或访问远端。

| 任务 | 实际更新 | 独立复核 |
|---|---|---|
| 满 120 元免运费 | 运费实现、边界测试、规则、摘要、清单和矩阵生成检查 | 0 至 300 元逐一符合规则，积分代码、测试、规则、摘要条目和清单条目保持原样 |
| 每 20 元积 1 分 | 积分实现、边界测试、规则、摘要、清单和矩阵生成检查 | 0 至 300 元逐一符合规则，运费相关内容保持原样 |

两次均通过业务测试和清单校验。路径查询均只命中目标功能。技术债和整数金额决策仍适用，原文保留。项目摘要是本地忽略文件，单看 Git 差异不能验证其更新。两项试点均使用已登记的功能，无法据此推断无文档项目的业务规则识别效果。脚本只检索线索，具体知识更新由 AI 对照当前行为完成。
