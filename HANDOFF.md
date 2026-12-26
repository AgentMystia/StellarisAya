# 本地接续开发 · Linux 4.6.2 (9281)

[v20 证明与复核](docs/v20.zh-CN.md) · [实机条件](benchmarks/live.zh-CN.md) · [六进程计划](benchmarks/v20-plan.zh-CN.md) · [方法论](docs/methodology.zh-CN.md) · [v17 基线](docs/v17.zh-CN.md)

当前开发分支为 `work`，研究候选 v20，默认安装 v9。目标仍是让原版与候选在任意共同的 DLC 集合、设置、输入和可比较调度下保持可观察行为等价，同时达到默认发布标准。不要把不同 DLC 集合下的两局互相比对。不要为了通过样本增加针对存档、日期或 DLC 的游戏内分支。

## 本地从这里开始

在独立的 Linux 游戏副本中使用 Build 27144646。按 [README](README.zh-CN.md#构建和验证) 安装构建和验证依赖，GAME 指向原版 ELF。交接前 228 项单元测试均已通过。以下命令不会覆盖游戏。

~~~bash
python3 -B -m unittest discover
python3 -B aya.py build "$GAME" --v20
python3 -B -m verification.v17_evidence "$GAME" --version v20
~~~

- 输出 `build/v20/stellaris` 的 SHA-256 为 `98694bdda95f42d21c86b64f93d5ae5988fedfe2de1c470f5ff0cad9efd48c45`。重建回执位于 `build/v20/evidence/`，公开基准为[核验回执](evidence/proof-receipt-v20.json)。游戏、存档、平台数据和原始日志均未入库。
- v18 消除 v17 首项和命中复读，v19 对全局标志恢复有序读取。v20 将其余 17 处宽读取改为四次展开，保留原有 19 处八次展开。36 处查找在约定的读事件模型中保持顺序。[两键移动实验](evidence/v20-move-key.json)与[实际标志写入](evidence/v20-flag-cut.json)均保留原版结果。另需核对 15 处其他改写的调用链、调度、对象释放、间接入口及异常清理。
- [云端内容诊断](evidence/v20-dlc.json)核对了 33 份描述符和两种游戏内查询。原版、[v9](evidence/v9-dlc.json) 和 v20 都对 4 个名称报 unknown，另 29 项均关闭，正好是六份历史存档要求的集合。云端平台客户端没有登录。全 DLC 和部分 DLC 实机历史均未完成。[事件模型](evidence/v20-content-paths.json)和[标志重放](evidence/v20-save-flags.json)只核验已经给定条件和数据的路径。
- 优先在本地原有平台环境下，用原版与 v20 各自核实全 DLC 启用集合、版本、加载后日期、随机流及界面选择。先做相同输入的短期行为对比，再对四起点 2200、2274、2310、2320、晚期历史、默认年度与十年、相对 v9 全部及匹配子集分别验收。对无 DLC 和部分 DLC 使用对应的兼容起点。见[历史验收函数](verification/v11_evidence.py)。
- [云端四轮计时](benchmarks/v18-cloud.json)只对应 v18 本体局，严格匹配零对。v20 的六进程计划已登记，交接前尚未开始。云端使用 llvmpipe 软件渲染和 4 核 CPU 配额，勿将秒数外推到本地。X11 控制器要求专用显示器、英文 1280 × 800 窗口和指定菜单布局。使用现有平台客户端时支持 `--platform`。

The original and v13 each produced multiple outcomes in the 2311 scenario. The two default-thread comparisons of v13 differed in event choices or effects. See the [v13 report](docs/v13.zh-CN.md) and [v17 observations](docs/v17.md). Keep default-scheduler performance, whole-game equivalence and multiplayer compatibility open until the independent release checks pass.
