# B 的 2 至 7 独立终点

[Rd](direct-root.zh-CN.md)上一批唯一的 11/12 警告出现在 L 前导下 B 的 0 至 7 混合组。Rt 保留 0、1 的原始出口，把 2 至 7 的终止计算移出带符号路径。[独立构建器](../patcher/tiny_exit.py)生成的 SHA-256 为 `aac76e4f7d271d405b34dba985b7027289e4932139c7b46c7b232c8ed0af46fc`。

## 输入域

保留原 CMP RCX,2 和 JB，再保留 Rd 的 MOV RSI,RCX、CMP RCX,8、JGE 和 JAE。从 0x1c2bb77 出发的新 JMP 仅在下列条件同时成立时可达。

* 第一处 JB 未取，故无符号 n≥2。
* JGE 未取，故有符号 n<8。
* JAE 未取，故无符号 n<8。

因此到达新终点的输入恰为 2 至 7。原始 0 和 1 仍在第一处退出。全部 8 至最大正数仍以完整高字进入原有上界计算。全部负数继续在原位置执行首次折半、除法、重试和可能异常。

## 终止寄存器和标志

终点从 0x3829a5b 开始，共 30 字节。按原位两条 LEA 的同一操作数，置 r=(n+4)>>2，s=(3n+24)>>3，z=s>>1。LEA 的结果分别在 [6,11] 和 [30,45] 内，写入低 32 位时清零高半位完全保留数学值。写 R10D 会把 R10 设为 0xb504f333。

| n | RSI=r | RAX=s | RDX=z | CMP 的六个算术标志 |
|---|---:|---:|---:|---|
| 2 | 1 | 3 | 1 | 0x44 |
| 3 | 1 | 4 | 2 | 0x00 |
| 4、5 | 2 | 4 | 2 | 0x44 |
| 6、7 | 2 | 5 | 2 | 0x44 |

z−r 仅为 0 或 1，无借位和溢出，也无低半字节借位。CMP EDX,ESI 与原 CMP RDX,RSI 因此给出相同的 CF、OF、SF、AF、ZF、PF。z≥r 总成立，直接 JMP 到 0x1c2bce9 的原 TEST，省去两条控制指令。2 至 7 从 18 条降为 16 条。其他输入原路径和指令数不变。

## 对照与反例

[核验程序](../verification/tiny_exit.py)用 Rd 的原 LEA、移位、R10 赋值以及 A 的短比较操作数独立重建这 30 字节。原有执行范围只改 B 的五字节跳转和 13 字节无入口旧尾部。从原比较及三个辅助块的全部直接转移核对唯一入口。C 的展开记录延长到新终点尾部，核对 B、C 相同的 CFA=128 与保存槽。两个独立原生夹具共采样 1002 个展开位置。

[回执](../verification/tiny_exit_evidence.json)保留 41 个符号反例无解和三项单比特变异。每站验证 3215 个实码输入，另单列 B 的 82 个输入。除 2 至 7 外，逐指令对照 PC、RSI、RAX、RDX、RCX、R10 和标志，所有终点均比较完整寄存器。额外输入包含每个 2ᵏ+u，其中 k 取 32、33、47、62、63，u 取 0 至 8。负被除数另测 595 个正常入口与 13 个内部切点，342 份自然异常和六份内部异常原生回执保持相同。

| 人为变异 | 输入 | 首个差异 |
|---|---|---|
| JB 改为 JE | 0、1 | 错进独立终点，RSI 分别为 4、5 |
| JB 改为 JBE | 2 | 错进 0、1 旁路 |
| CMP 只用 ECX | 2³²+2、2⁶³+7 | 高位丢失，分别以 RSI=6、11 继续 |
| 负数 JAE 改为 JB | 2⁶³+3 | 负数进入小值终点 |
| JGE 忽略 OF | 2⁶³ | 负数进入正数计算 |
| 只对 ESI 右移 | 2⁶³+9 | 首次除数错为 4 |
| R10 常数最低位翻转 | 3 | 仅 R10 改变 |
| MOV EDX,ESI | 3 | RDX 和比较标志改变 |
| 调换比较操作数 | 3 | 仅标志改变 |

## 计时结论

**保留 Rd，拒绝以 Rt 替代。** [预登记方案](../benchmarks/tiny_exit_plan.zh-CN.md)下 O、V、Rd 三版 54 个控制夹具与 Rd 上一批逐一相同。[全量记录](../benchmarks/tiny_exit.json)包含 144 个进程、11664 项读数。三种前导的 B/retrain 在 Rt 下各有 12 对慢于 O。L、N、P 的同轮中位变化依次为 +8.00%、+10.94%、+8.00%，N 还满足原来的明确方向判据。下表依次为明确快、明确慢、未定。

| 前导 | Rt 对 O | Rt 对 V | Rt 对 Rd | Rd 对 O | Rd 对 V |
|---|---|---|---|---|---|
| L | 53 / 0 / 28 | 13 / 2 / 66 | 0 / 0 / 81 | 52 / 0 / 29 | 14 / 1 / 66 |
| N | 60 / 1 / 20 | 40 / 0 / 41 | 0 / 2 / 79 | 58 / 0 / 23 | 44 / 0 / 37 |
| P | 61 / 0 / 20 | 28 / 0 / 53 | 0 / 1 / 80 | 59 / 0 / 22 | 26 / 0 / 55 |

下表为 B 各组的 Rt 对 Rd 变化中位数。lead0 至 lead7 各含 249 个主值和七个其他值。一起列出 7、8、31、32 的混合，以及 7、8 的交替。

| B 输入 | L | N | P |
|---|---:|---:|---:|
| lead0 | +0.09% | +0.77% | +0.91% |
| lead1 | +0.25% | −0.05% | +1.20% |
| lead2 | +13.02% | +7.00% | +0.66% |
| lead3 | +12.50% | +6.66% | +0.40% |
| lead4 | +12.76% | +9.32% | +0.88% |
| lead5 | +13.88% | +9.92% | +2.12% |
| lead6 | +14.77% | +9.84% | +2.59% |
| lead7 | +12.56% | +6.62% | +0.20% |
| retrain | +5.11% | +8.66% | +4.78% |
| cuts | +1.08% | +2.52% | +1.20% |
| sevens | +5.08% | +5.20% | +5.03% |

N 和 P 的 sevens 以及 N 的第二次注入相对 Rd 均明确慢，后者慢 2.37%。B 的负数两组与 Rd 配对的六个中位变化均在 −0.11% 至 +0.07% 之间，最小负值附近组没有超过 70 ns 的进程。两个 8 至 31 窗口里每版 864 项均低于 5 ns。减少两条指令没有带来对应的 CPU 时间改善。

### 全部十八个旧警告

每项列慢对数和同轮变化中位数，分母为 12。

| 前导 | 输入 | 参照 | Rd | Rt |
|---|---|---|---|---|
| L | B/negative_min | O | 0，−40.30% | 0，−40.30% |
| L | B/retrain | O | 9，+7.74% | 12，+8.00% |
| L | B/eleven | V | 12，+11.22% | 12，+11.25% |
| L | B/negative_min | V | 0，−41.56% | 0，−41.65% |
| L | B/thirteen | V | 7，+0.06% | 6，−0.01% |
| L | B/twentysix | V | 12，+11.17% | 12，+10.96% |
| N | B/mix | O | 0，−43.19% | 0，−41.69% |
| N | B/negative_min | O | 0，−40.32% | 0，−40.31% |
| N | C/retrain | O | 10，+0.80% | 10，+0.54% |
| N | B/eleven | V | 0，−8.64% | 0，−8.84% |
| N | B/mix | V | 0，−16.33% | 0，−14.57% |
| N | B/negative_min | V | 0，−41.67% | 0，−41.63% |
| N | B/upper | V | 0，−34.74% | 0，−34.46% |
| P | B/negative_min | O | 0，−40.25% | 0，−40.27% |
| P | B/eleven | V | 8，+0.19% | 9，+0.20% |
| P | B/negative_min | V | 0，−41.66% | 0，−41.70% |
| P | B/thirteen | V | 5，−0.03% | 5，−0.08% |
| P | B/twentysix | V | 7，+0.10% | 8，+0.27% |

表外警告还有 Rd 的 L 下 A/negative_min 对 O 和 V 分别 11 对、+6.38% 和 +3.91%，以及 Rt 的 N、P 下 B/retrain 两项和 L 下 B/injection2 对 O 的 11 对、+5.16%。两版的其他位宽和历史样本见[独立宽度试验](root-widths.zh-CN.md)。

## 复核

从父仓库执行，以下命令均不计时。

~~~bash
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m unittest verification.test_tiny_exit verification.test_direct_root'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m verification.tiny_exit ../../bootstrap/stellaris ../build/aya-mutation-proof/new-Rt'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m verification.tiny_exit ../../bootstrap/stellaris ../build/aya-mutation-proof/tiny-exit1 --replay'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m benchmarks.tiny_exit report benchmarks/tiny_exit.json'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m benchmarks.tiny_exit replay ../build/aya-mutation-proof/tiny-exit-series1'
~~~

计时模块的 `build "$OUT"` 读取同级 direct-root1 和 tiny-exit1。独占时才执行一次 `time "$OUT"`。
