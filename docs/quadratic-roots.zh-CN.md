# 一次乘积恢复 8 至 31 的全部终态

Q 从原版独立构建，在 [Jcb](root-dispatch-cb.zh-CN.md) 的三个辅助块内用一个乘积计算原终止根、和及折半值。适用输入为 8 至 31。完整 SHA-256 为 `b424828b918d932f26caca009e9e6ad38434d67ddfdb953c8519ff947f0fe70f`。

## 终止除法的整数恒等式

设 n ≥ 1，r=⌊√n⌋，n=r²+k。由 n < (r+1)² 得 0 ≤ k ≤ 2r。原版在 y=r 时计算 q=⌊n/r⌋，s=r+q，z=⌊s/2⌋，随后比较 z 和 r。写 q=r+t，则 t=⌊k/r⌋。下表覆盖两处分界及端点。

| 范围 | t | s | z | 与平方根相邻的界 |
|---|---:|---:|---:|---|
| 0 ≤ k < r | 0 | 2r | r | 0 ≤ 4(k+1) ≤ 4r < 4r+1 |
| r ≤ k < 2r | 1 | 2r+1 | r | 4r+1 < 4r+4 ≤ 4(k+1) ≤ 8r < 8r+4 |
| k = 2r | 2 | 2r+2 | r+1 | 4(k+1) = 8r+4 < 12r+9 |

每行满足 4rt+t² ≤ 4(k+1) < 4r(t+1)+(t+1)²。加回 4r² 即得 s² ≤ 4(n+1) < (s+1)²。因此 **s=⌊√(4(n+1))⌋**，且 z=⌊√(n+1)⌋。k=r 时 q 首次增加一，z 仍是 r。k=2r 时 q 增加二，z 变成 r+1。若把平方根 r 同时用作 z，在 k=2r 时会连同最终 CMP 标志一同出错。

[证明程序](../verification/quadratic_roots.py)消去 r² 后对三段分别执行整数反例查询。三项均无解，故意把 k=r 放入第一段可得到反例。公式中的 4(n+1) 在证明中按数学整数计算，实际机器从不执行这次可能溢出的乘法。

## 二次式的有限区间

令 p=n(96−n)。为实现 r=⌊(p+a)/512⌋，每个 n 需要 512r−p ≤ a ≤ 512r+511−p。8 至 31 的 24 个整数区间相交得到 785 ≤ a ≤ 831。对 s 同理可得 836 ≤ b ≤ 840，其中 s=⌊(p+b)/256⌋。取 a=800，b=836。n=35 时后一公式得到 11，原值为 12，故保留原 n<32 的入口限制。

[汇编生成](../patcher/quadratic_roots.py)先用 LEA 与 IMUL 得到 −p 在 32 位上的表示。以 836 减去该值，模 2³² 的结果就是 p+836。从中减 36 得 p+800。两数均小于 4096，右移后恰好得到 RAX=s、RSI=r。随后汇入原有 MOV RDX,RAX、SHR 和 CMP，逐项保留寄存器与标志。由于 z ≥ r，原 JL 回边不可达。机器码符号核验独立使用 r 增量阈值 9、16、25 和 s 增量阈值 12、15、20、24、30，拒绝任意指向 DIV 的意外路径。

原 18 字节初值块变为 24 字节，跳过一次终止除法。A、B 和 C 三站对每个 8 至 31 的输入分别执行 26、26、27 条指令，比 Jcb 各少三条。其余输入保持原指令数和除法数。为了保持三处辅助入口，使用 H−8 与 1518500242 比较，H 是高 32 位。到达这一比较时已有 H≥8，EAX 中正是 H−8，故与原 H≥1518500250 等价。改用 EAX 的立即数比较省下一字节。测试故意保留旧常数，能在选择上界的第一条分支上发现差异。

## 位置、异常与展开

三个辅助块仍位于 0x3829680、0x38297c0、0x3829900，长度分别为 305、320、320，含对齐共 960 字节。每个负数非正分支的 30 字节代码后移五字节。按实际相对目标重算三个跨界位移后，从原比较到原位末尾以及整个负数非正分支均与 Jcb 逐字节相同。所有首次除法异常仍在原始 PC。B 和 C 的 FDE 现在相邻，原生信号探针单独链接 C，使每个临时探针的返回跳转都在待采样范围外。两次均核验全部 FDE 和间隙，合计覆盖 625+320=945 个信号位置。

[完整回执](../verification/quadratic_evidence.json)中，三站各验证 3215 个输入，含 57 个异常，1113 个输入比 v9 少除法。另对 24 个闭式输入和两种初始标志逐一对照原版、Jcb、Q 的寄存器、标志和指令计数。39 个位向量反例查询均为 unsat，三处单比特改动均为 sat。原生故障记录 342 份。把 836 换成 828 在 n=8 时保留 RSI 却改变 RAX、RDX 和标志，此项变异用于防止只比较平方根值。

## 原生耗时

[计划](../benchmarks/quadratic_roots_plan.zh-CN.md)保留 O、V、Jcb 三版的 54 个原控制夹具，另建 Q 的 18 个夹具。在 CPU 31 上完成 [144 个独立进程](../benchmarks/quadratic_roots.json)，共 11664 项原始观察。Q 各前导、各站点的 6212 个输入中有 2088 个落在 8 至 31，包含重复次数后每站每个进程节省 1531392 次短除法。

**在本机这批输入中，消除最后一次除法没有带来明确耗时改善。** 两个观测窗口每版 864 项都低于 5 ns。Jcb 最慢为 2.448 ns，Q 最慢为 2.279 ns。按同一进程内四项先取中位数，再按同轮配对比较，Q 对 Jcb 的中位变化如下。

| 前导 | 主窗口 A / B / C | 次要窗口 A / B / C |
|---|---|---|
| L | −0.156% / −0.066% / −0.184% | −0.116% / −0.125% / −0.144% |
| N | −0.052% / −0.015% / −0.124% | −0.096% / +0.034% / −0.201% |
| P | −0.120% / −0.107% / −0.132% | −0.098% / −0.044% / −0.119% |

下表沿用原判据，依次为明确快、明确慢和未定。Q 对 Jcb 的 243 项全为未定。

| 前导 | Q 对 O | Q 对 V | Q 对 Jcb | Jcb 对 O | Jcb 对 V |
|---|---|---|---|---|---|
| L | 50 / 0 / 31 | 12 / 3 / 66 | 0 / 0 / 81 | 54 / 1 / 26 | 12 / 4 / 65 |
| N | 56 / 1 / 24 | 17 / 1 / 63 | 0 / 0 / 81 | 57 / 1 / 23 | 18 / 1 / 62 |
| P | 56 / 1 / 24 | 28 / 4 / 49 | 0 / 0 / 81 | 57 / 1 / 23 | 28 / 4 / 49 |

### 十六个旧警告与新增项

每个单元为 Jcb 和 Q 各自的慢对数及同轮变化中位数。分母均为 12。L 下 B/negative_min 的 Q 有一次反向，仍有 11 次变慢。N 和 P 下的 B/negative_min 退化均超过 8%，保留为独立问题。

| 前导 | 输入 | 参照 | Jcb | Q |
|---|---|---|---|---|
| L | B/negative_min | O | 12，+8.29% | 11，+8.24% |
| L | B/retrain | O | 9，+0.49% | 6，+0.12% |
| L | B/eleven | V | 12，+22.75% | 12，+22.35% |
| L | B/negative_min | V | 12，+5.85% | 11，+5.73% |
| L | B/thirteen | V | 12，+10.57% | 12，+10.69% |
| L | B/twentysix | V | 12，+22.53% | 12，+22.32% |
| N | B/mix | O | 0，−41.12% | 0，−40.99% |
| N | B/negative_min | O | 12，+8.33% | 12，+8.34% |
| N | B/mix | V | 0，−10.94% | 1，−10.58% |
| N | B/negative_min | V | 12，+5.85% | 12，+5.84% |
| N | B/upper | V | 0，−32.28% | 0，−27.58% |
| P | B/negative_min | O | 12，+8.31% | 12，+8.30% |
| P | B/eleven | V | 12，+10.37% | 12，+10.37% |
| P | B/negative_min | V | 12，+5.87% | 12，+5.80% |
| P | B/thirteen | V | 12，+10.22% | 12，+10.42% |
| P | B/twentysix | V | 12，+10.35% | 12，+10.34% |

本次两版各有 14 项警告。表外 Jcb 在 L 的 B/shuffle 和 B/alternating 对 V 均慢 11 对，中位 +5.24% 和 +5.47%。表外 Q 在 N 的 C/retrain 对 O 与 B/eleven 对 V 分别慢 11 对，中位 +3.50% 和 +0.23%。B/negative_min 的 70 ns 分界在 Jcb 的三组前导各有 12 个进程超出，Q 分别有 11、12、12 个。L、N、P 下 Q 的 B/negative_min 中位数分别为 90.884、90.872、90.873 ns。

## 复核

从父目录执行。第一条复核归档，第二条独立构建，第三条使用现存成品重算完整回执。

~~~bash
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m unittest verification.test_quadratic_roots verification.test_root_dispatch_cb'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m verification.quadratic_roots ../../bootstrap/stellaris ../build/aya-mutation-proof/new-Q'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m verification.quadratic_roots ../../bootstrap/stellaris ../build/aya-mutation-proof/quadratic3 --replay'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m benchmarks.quadratic_roots report benchmarks/quadratic_roots.json'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m benchmarks.quadratic_roots replay ../build/aya-mutation-proof/quadratic-series1'
~~~

后两条分别复核归档和本机逐行日志。计时模块的 `build "$OUT"` 读取同级 dispatch-cb1 和 quadratic3。只有独占时使用 `time "$OUT"`，每个目录仅记录一次。
