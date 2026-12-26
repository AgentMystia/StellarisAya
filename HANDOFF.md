# Development handoff · 4.6.2 (9281)

[v19 证明](docs/v19.zh-CN.md) · [v18 实验](docs/v18.zh-CN.md) · [v17 计时](docs/v17.zh-CN.md) · [开发方法](docs/methodology.zh-CN.md) · [English method](docs/methodology.md)

The latest research image is v19. The default is v9. Use `python -B -m unittest discover` for source-only checks. Rebuild the [offline receipt](evidence/proof-receipt-v19.json) with `python -B -m verification.v17_evidence "$GAME" --version v19`. See [setup](README.md#build-and-verify). Supply the original Linux build 27144646 and keep the installation and private saves outside the repository.

v18 消除了 v17 的首项复读和命中复读。v19 只把全局标志查询改回有序标量读取。该查询在[移位后追加实验](evidence/v19-flag-cut.json)的全部截点恢复原版结果。19 处标量查找有逐读取归纳，17 处 SIMD 仍依赖对应的逐项观察。完整的 51 处离线检查和九条共享调用链都不能替代实际调度下的验证。

## 继续开发

1. 先核对[内容诊断](evidence/v19-dlc.json)。安装目录内有 33 份描述符。游戏对其中 4 个名称报 unknown，另外 29 项在本批原版及 v19 中均关闭。六份历史存档均要求这 29 项。新本体局、全 DLC 旧档和部分 DLC 新局必须分开。对同一枚举的不同子集，原版与候选各自从同一兼容输入独立启动。
2. [布尔条件实验](evidence/v19-content-paths.json)覆盖两个固定事件结构的所有短路前缀，包含下一事件的写入与随机流。不要将这些离线条件当成平台实际启用的 DLC，也不要把 v17 的历史收益归给 v19。
3. 对 17 个宽读取站点，优先核对各真实调用者是否允许写入在同一块的两次原版读之间发生。找出足以改变首个匹配或回调的写入，并证明排除或保留其观察。继续核对释放、间接入口、异常及跨日调度。
4. 复核[验收函数](verification/v11_evidence.py)的四个起点、晚期历史、默认线程年度和十年、相对 v9 全部与匹配样本。每轮保留日志顺序、失败和缺测。云端和本地配置分组，使用同机独立进程的配对结果与同版本噪声。

## Evidence limits

The original and v13 each produced multiple outcomes in the 2311 scenario. The two default-thread comparisons of v13 differed in event choices or effects. See the [v13 report](docs/v13.zh-CN.md) and [v17 observations](docs/v17.md). Keep the separate questions of observable equivalence, scheduling, multiplayer compatibility and normal-play speed explicit.
