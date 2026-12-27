# 有序查找的展开次数与短表回退

Linux x86-64 4.6.2（9281，Build 27144646）。[逐读检查](scan-refinement.zh-CN.md)保留每个 32 位键读取后的条件跳转。这里研究两处经济查询和四处容量查询。每次只读当前元素，遇到匹配立即返回，没有宽读取、回读、预取或跨调用缓存。

**长表实验保留 `r4` 用于归因。** 在四个常见长度中，分类查询未命中比 v21b 少用 14.89% 时间，资源查询的差异不超过 0.51%。容量的独立片段有正向信号，但同时记录到明显的同版波动。短表存在反例，另备 `hybrid` 保留 v21b 的四项展开。本页没有测量游戏内帧时间或年度耗时。

## 真实父调用和样本

- `0xde0a20` 通过 `0x27451f0` 从每行的资源表取键，`0xde1a70` 从行内 `+0x120` 取键。两者命中后才读取定义的 `+0xa8` 标志和对应记录。金额可能钳制到 [0, 100000]。零金额跳过虚函数，非零金额可能调用行的 `+0x18` 虚方法。触发条件、读写及顺序都不能跨查询合并。
- `0x14e72b0` 的四个键是 `0xfc`、`0xdd`、`0xde` 和 `0x179`。键相邻不保证两次读取的对象相同。以 `0xde` 为例，循环使用另一个对象的表，`0x14e7c7f` 还可能递归计算容量。其他经济查询如 `0xde06b0` 在取键后还有 `0x25f` 的短路和定点乘法，无依据把后续调用提前。
- 本机全 DLC、无模组、暂停全选 65 个对象时，`eq02pUI/full.tsv.inputs` 的分类与资源查询整组阶段分别采到 4,691、5,014 个主线程样本。只用长度选测试点，不用其频数估计调用比例。分类的整组样本中，337 项占 2,514 个，211、212、213 项分别占 1,093、576、502 个，另有 6 个 108 项。容量选取 210、238、240、256、266、270、277、283、288、336 和 337。补测四项和十七项。命中分布由夹具构造，不代表实际命中率。

[静态夹具](../benchmarks/ordered_scan.py)保留两段经济父函数入口至普通返回和负值钳制，包括原取键函数。关闭诊断，使用合成对象、定义表、记录及一个检查参数并计数的虚方法。调用成功、虚方法否决、负值和超限钳制、零值不调用均有检查。异常清理没有在此运行。容量只取 `0x14e7c47..0x14e7c74` 和 `0x14e7ce0..0x14e7d28`，在与 R15 相加之前返回 RBP。所测范围不含递归和其余三个容量查询。

## 实验设计

[候选生成器](../verification/ordered_scan.py)在独立目录展开[汇编选项](../patches/ordered_scan.S)。对照 v21b 使用四次展开，处理 16 个连续未命中的键要四组，每组 8 条比较与条件跳转，另有游标增加、比较、回边三条指令。展开 4、8、16 项时，组内及组尾合计分别为 44、38、35 条指令，条件跳转分别为 20、18、17 次。短尾、入口、取指边界和命中还原的成本单独存在。

| 版本 | 分类、资源、容量的展开次数 | 经济循环对齐要求 | 第一次发现的局限 |
|---|---|---|---|
| v21b | 4、4、4 | 16 字节 | `cap_de` 片段四项未命中比原版慢 |
| x8 | 8、8、8 | 16 字节 | 资源未命中中位增加 1.70% |
| x16 | 16、16、16 | 16 字节 | 资源 266 项未命中第一轮增加 6.02% |
| aligned4 | 4、4、16 | 32 字节 | 资源 337 项未命中第二轮增加 30.03% |
| aligned8 | 8、8、16 | 64 字节 | 资源未命中中位增加 1.46% |
| mixed8 | 8、8、16 | 16 字节 | 第三轮资源末项中位增加 9.35% |
| r4 | 8、4、16 | 16 字节 | 分类和容量四项未命中变慢 |

[原生运行器](../benchmarks/ordered_scan.c)在 AMD Ryzen 9 9955HX3D 上绑定单个逻辑处理器，每版每轮八个独立进程，四次轮换并各做一次倒序。每个进程包含所有长度和四种分布。每组按固定种子生成 1,024 个查询，依次核对预期输出、重复测量并核对总和与回调次数。使用线程 CPU 时间。每个长度各取八个配对变化率的中位数，再对该类长度等权取中位。不同轮次不合并，每个进程内的多个长度不当作独立启动。每轮原版、v9 和 v21b 都重新执行。

第一轮对比 x8、x16，第二轮增加重复次数并对比 aligned4、mixed8、aligned8 和 x16。第三轮只对比 mixed8、r4。三轮全部进程的[计时与输出摘要](../benchmarks/ordered_scan_report.json)中，`cases` 是迭代总数、输出合计、回调次数，`ns` 为每个映像按执行轮次记录的八个时间值。

## 第三轮结果

相对 v21b 的耗时变化。负值表示用时缩短。最后一列为同一比较中 v21b 的极差除以中位数，再对长度取中位。

| 输入 | r4 未命中 | r4 首项 | r4 末项 | r4 混合 | v21b 未命中波动 |
|---|---:|---:|---:|---:|---:|
| 分类父调用 | −14.89% | +1.87% | −13.75% | −16.03% | 6.01% |
| 资源父调用 | +0.27% | −0.03% | −0.06% | −0.51% | 0.79% |
| 容量 `0xde` 片段 | −23.51% | +0.38% | −18.94% | −24.44% | 34.28% |

同一轮 v9 的三项未命中相对 v21b 依次为 −72.99%、−67.58%、−77.91%。v9 使用宽读取，不能用作逐读行为对照。容量片段第三轮混合样本的同版波动也达到 29.60%。第二轮和第三轮的 mixed8 容量未命中方向相同，幅度分别是 −39.51%、−25.35%，没有稳定的幅度结论。

**长度 4 的反例。** 每个进程每项 197,632 次。表中的纳秒差为每对进程总差除以迭代数，再取中位，比例也先在各对内计算。r4 比 v21b 的分类和容量未命中多用 38.39% 和 49.32%。

| 四项均未命中 | v21b 相对原版 | r4 相对原版 | r4 每调用相对原版 |
|---|---:|---:|---:|
| 分类 | +0.32% | +35.96% | +1.020 ns |
| 资源 | −4.57% | −4.40% | −0.105 ns |
| 容量片段 | +30.71% | +84.80% | +1.080 ns |

**布局影响。** v21b 和 r4 的分类热循环首读都位于 `0x59101b0`。资源首读从 `0x5910220` 移到 `0x5910260`，容量 `0xde` 从 `0x59104e0` 移到 `0x5910620`，两者地址对 64 取余都保持 32。首读相对 64 字节边界的位置无法单独解释上述差异。第二轮只改变经济循环对齐要求，mixed8 和 aligned8 的分类未命中分别为 −13.70%、−15.75%，资源为 +1.64%、+1.46%。命中支路位置、取指、后续例程偏移等因素依然混在一起。

## 短表保留四项展开

[hybrid](../patches/ordered_scan_hybrid.S)沿用零游标检查。非零游标进入逐项尾循环。分类长度不足八项、容量不足十六项时继续使用 v21b 四项展开，更短输入在同一判断后进入逐项尾。资源不变。短表增加一次比较和一次条件跳转。长表首次进入时先取相同宽度的一项，每项都检查命中，耗尽所有整组后余数仍逐项处理。

[检查器](../verification/ordered_scan_hybrid.py)从最终 ELF 验证两个入口之间只有无读分支，检查共享尾段、各内部分支目标、没有回到分派前缀的边。短表路径去掉额外的长度判断，下一条比较覆盖标志。长表路径仅把进入条件已排除的短表边映射到逐项尾。分别对两份程序执行任意 64 位游标、任意界限的逐读归纳。临时寄存器在读故障时仍不属于相同观察范围。

r4 成品摘要为 `1ce244eb1ab03066cbf8bdafaa4c494d30e833df9199bb1226a5d020e8976c8f`。36 处查找通过 88 项 UNSAT、18 组变异 SAT、144 项指令变异拒绝、14,076 个正常出口、1,224 个读故障、432 组读间更新和 216 对边界验证。hybrid 成品摘要为 `017aee37c26c8ea68a1f8ff1a30824f5893ad87566a9eefb9eab62fee5e6b295`。初次离线汇编通过 10 类程序的 92 项 UNSAT。hybrid 尚未原生计时，额外跳转和布局变化可能抵消短表收益。这些实验没有更改安装器。

## 复核

从本机父仓库执行。重建选用与 v21b 相同的原版、补丁源和前置构建工具。为保护历史样本，新的输出目录必须尚未存在。

~~~bash
./.local-dev/dev run bash -ec '
  cd StellarisAya
  python3 -B -m unittest verification.test_scan_refinement verification.ordered_scan_test
  python3 -B -m benchmarks.ordered_scan_report
  O=../build/aya-ordered-repeat
  S=../../bootstrap/stellaris
  python3 -B -m verification.ordered_scan "$S" "$O/x8"
  python3 -B -m verification.ordered_scan "$S" "$O/x16" --economy 16 --capacity 16
  python3 -B -m verification.ordered_scan "$S" "$O/aligned4" --economy 4 --capacity 16 --align 5
  python3 -B -m verification.ordered_scan "$S" "$O/mixed8" --capacity 16
  python3 -B -m verification.ordered_scan "$S" "$O/aligned8" --capacity 16 --align 6
  python3 -B -m verification.ordered_scan "$S" "$O/r4" --capacity 16 --resource 4
  python3 -B -m verification.ordered_scan_hybrid "$S" "$O/hybrid" --full
'
~~~

以下三轮需要单独的原生计时窗口。先构建再执行，输出为各目录内的 `inputs.json` 和 `results.json`。复算已保存的结果只需上面的 `benchmarks.ordered_scan_report`。

~~~bash
./.local-dev/dev run bash -ec '
  cd StellarisAya
  O=../build/aya-ordered-repeat
  lengths=(4 17 108 210 211 212 213 238 240 256 266 270 277 283 288 336 337)
  python3 -B -m benchmarks.ordered_scan build "$O/series1" --variant "$O/x8" "$O/x16" --lengths "${lengths[@]}"
  python3 -B -m benchmarks.ordered_scan build "$O/series2" --variant "$O/aligned4" "$O/mixed8" "$O/aligned8" "$O/x16" --work 3072 --lengths "${lengths[@]}"
  python3 -B -m benchmarks.ordered_scan build "$O/series3" --variant "$O/mixed8" "$O/r4" --work 3072 --lengths "${lengths[@]}"
  for series in series1 series2 series3
  do
    python3 -B -m benchmarks.ordered_scan time "$O/$series"
  done
  python3 -B -m benchmarks.ordered_scan_report --export "$O" > "$O/summary.json"
'
~~~
