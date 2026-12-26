# Development handoff · 4.6.2 (9281)

[中文测量报告](docs/v17.zh-CN.md) · [中文开发方法](docs/methodology.zh-CN.md) · [English results](docs/v17.md) · [English method](docs/methodology.md)

The latest research image is v17. Keep v9 as the default. For a source-only review run `python -B -m unittest discover` and `python -B -m benchmarks.v17`. With the original Linux build 27144646, run `python -B aya.py verify "$GAME" --v17 --native-unwind` or reproduce the [offline receipt](evidence/proof-receipt-v17.json) with `python -B -m verification.v17_evidence "$GAME"`. See [setup](README.md#build-and-verify). Supply your own executable and saves.

v17 现在用实际映像复核全部 51 处改写、九组共享调用链、原生展开和历史反例。[查找证明](docs/v17.zh-CN.md#对任意长度的归纳)依赖普通映射、对象存活和读取稳定。下一步优先核实真实调用者在任务调度、回调和对象释放期间如何保证这些前提。实机计时前先核对 DLC 集、游戏校验码和加载后快照。

## 下一轮从哪里开始

1. 从[逐次数据](benchmarks/v17-runs.json)和[查找报告](evidence/v17-scans.json)核对同批对照及候选摘要。默认调度的机制、任意输入下的等价、Mod 与联机仍待验证。旧版十年检查只属于当时的映像。
2. 在不同工作负载上重做年度剖析，记录采样窗口、实际加载的库、线程和分母。v17 已改变主要查找路径的成本分布。优先验证能覆盖足够关键路径时间且有明确契约的单一假设。
3. 用原版作为行为对照。最小反例、边界、调用链和负对照验证通过后，再比较完整候选与上一个基准。保留失败和未匹配记录，避免复用同一对照把两轮当作独立样本。
4. 区分局部证明、受控计时和默认发布。现有默认线程的分叉、跨日调度、活动标志、对象生命周期和间接入口仍需独立证据。历史实机回执依赖独立实验环境，见[发布条件](verification/v11_evidence.py)。

## Evidence limits

The original and v13 each produced more than one outcome in the 2311 scenario. The two default-thread comparisons of v13 differed in event choices or effects. Preserve these uncertainties when assessing v17. See the [v13 report](docs/v13.zh-CN.md) and [v17 paired observations](docs/v17.md). A successful offline check alone does not establish multiplayer compatibility, full equivalence or a speed improvement with ordinary scheduling.
