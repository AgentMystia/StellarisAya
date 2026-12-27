# 恢复 0x179 的原版钳制

[上次实验](capacity-last.zh-CN.md)增加了命中后的真实金额读取，暴露了 P16 的另一项代价。最小有符号值约慢 15%，此时首项就命中，完全没有执行分组体。N16 保留 P16 的奇偶回边和 16 项分组体，恢复原版金额判断。空表和首项命中路径不应执行任何改写过的指令。

[本次预案](../benchmarks/capacity-negative-plan.zh-CN.md)加测 0xdd 的负值路径。该路径在原址取完国家对象和有符号字段后，从 `0x14e7f53` 跳往 `0x14e7b6c` 做同一判断。原来的 TEST、非零跳转和零跳转占 14 字节，跳到共用判断只需 5 字节。其余空间容纳从 0x179 到分组体的转接。这个选择会改变一条实际执行的路径，因此把 0xdd 两种目标单独计入。

## 对照结果

两次[核验回执](../evidence/capacity-negative.json)一致。0x179 的 1,562 个原版对照全部通过，空表和 12 组首项命中的指令地址及字节序列完全相同。另核对 944 组 0xdd，其中 32 组在金额读取时改写国家槽，下一次读取有符号字段时两侧都在原址故障。原版负金额字段为零和非零时，字段读取后分别执行 3 和 2 条指令才到达约定出口。N16 两条路径都执行 3 条。沿用前批已读页保持可读的假设。未启动游戏或验证整程序异步展开。

[100 个进程的记录](../benchmarks/capacity-negative.json)每轮含 139 个任务。337 项相对同轮原版的配对中位数如下。明确快按 11 个已见表长的耗尽组统计，预警同时计入两处的全部任务。

| 版本 | 耗尽 | 首项命中 | 末项命中 | 混合 | 明确快 | 预警 |
|---|---:|---:|---:|---:|---:|---:|
| v9 | −86.82% | +36.98% | −86.93% | −83.81% | 10 | 66 |
| T16 | −59.96% | +0.71% | −59.45% | −61.89% | 8 | 3 |
| P16 | −60.01% | +1.13% | −59.75% | −62.52% | 9 | 6 |
| N16 | −60.47% | +0.82% | −60.12% | −62.18% | 9 | 2 |

N16 的 220 对已见长度耗尽全部快于原版，256 和 288 项未超过原版本身的波动。最小有符号金额在三种长度下相较同批 P16 的配对中位数均减少约 12.3%，三者均未超过各自极差。关闭钳制且金额为 −1 的单项命中仍有 19 对更慢，配对中位数为 +0.79%。该路径的已执行指令与原版相同。

**N16 停止推广。** 0xdd 四项末项命中、国家字段按表编号奇偶混合时，20 对均慢，配对中位数增加 50.55%，单次调用中位数 4.43 ns，最大值 4.61 ns。相同长度的混合字段改为首项命中时则为 −34.40%。这里没有测量分支误判次数，无法把差异归于某一条跳转。

## 本机复核

在父仓库运行。重测用全新目录，计时窗口独占。

~~~bash
./.local-dev/dev run bash -euo pipefail -c '
  cd StellarisAya
  python3 -B -m verification.capacity_negative | cmp - evidence/capacity-negative.json
  python3 -B -m unittest benchmarks.capacity_negative
  python3 -B -m benchmarks.capacity_negative report
'
~~~

重测从同一开发入口执行 `python3 -B -m benchmarks.capacity_negative prepare --folder ../build/negative-repeat`。计时用 `python3 -B -m benchmarks.capacity_negative time --folder ../build/negative-repeat`，最后用 `python3 -B -m benchmarks.capacity_negative report --results ../build/negative-repeat/result.json`。
