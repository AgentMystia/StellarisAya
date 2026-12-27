# B 的初始移位与符号选择

[Jc](root-dispatch-c.zh-CN.md)消除了 C 的小值慢尾，另一批 B 输入仍有六项至少 11 对进程变慢。Jcb 从原版独立构建，保留 Jc 的 A 和 C，调整 B 在三个区间内的分派与初始移位。成品 SHA-256 为 `41d2ce00f1af500ca6a2e876fc029a8fe4146c5b361e6dd4dff21fa8a62dc89c`。

## 为什么推迟移位

直接在 Jc 的 B 保留 SHR RSI,1 与 JO，再加 CMP RCX,8、JB 到小值和 JMP 到辅助块，正数入口会多一次跳转。在 n=2⁴⁰−1 时，v9、Jc 的首个估计均为 2²⁰−1，除一次即终止。增加跳转会超过 v9 的指令数。用私有字节副本直接执行该变体，独立比较原版、v9、Jc、Jcb，保留[反例记录](../verification/dispatch_cb_witness.json)。

| B 输入 | 原版 | v9 | Jc | 直接加跳转 | Jcb |
|---|---:|---:|---:|---:|---:|
| 2、3、4、5 | 22 | 35 | 19 | 18 | 18 |
| 6、7 | 38 | 35 | 19 | 18 | 18 |
| 8 | 54 | 51 | 29 | 30 | 29 |
| 2⁴⁰−1 | 366 | 34 | 34 | 35 | 34 |
| 2⁴⁰ | 351 | 79 | 34 | 35 | 34 |
| 2⁶³ | 501 | 505 | 405 | 405 | 405 |
| 2⁶⁴−1 首次除零 | 959 | 963 | 767 | 767 | 767 |

表中为原始比较到终止 TEST 前或首次异常处的动态指令数。所有正常终点和异常均比较完整寄存器、状态标志和 RIP。2²ᵏ−1 在 18 ≤ k ≤ 30 的 13 项全部复现 34 与 35 条的差异。

## 分界与残值

[构建器](../patcher/root_dispatch_cb.py)保留 B 的 CMP RCX,2、JB 和 MOV RSI,RCX。JB 让无符号 0、1 沿用完整原旁路。JB 和 MOV 保持 CMP 的标志，因此在无符号 n ≥ 2 下，有符号小于 2 恰好等价于最高位为 1。JL 看 SF 与 OF 是否相异。n=2⁶³ 时 SF=0、OF=1，n=2⁶³+3 时 SF=1、OF=0。单独使用 JS 或 JO 均有反例。

* 最高位为 1 时，在 0x1c2bb7d 执行 SHR RSI,1。原位 IDIV RSI 仍在 0x1c2bb85，首次 R10 保留任意输入值。后续回边直接进入 0x1c2bb80，跳过首次折半。与 Jc 的首次折半、除数、R10 及标志一致。
* 8 ≤ n < 2⁶³ 时，辅助块入口接收完整 n。B 在 0x38297c6 的移位立即数从 31 变为 32，得到 n>>32，与 Jc 连续逻辑右移 1 和 31 的结果相同。后续 JE 只需要相同的 ZF。新 JMP 与省掉的前置移位抵销。
* 2 至 7 时，RSI=(n+4)>>2，RAX=(3n+24)>>3，RDX=RAX>>1。全程无除法，R10 最终为 0xb504f333。执行最后的比较，除了 n=3 的 RDX 大于 RSI，其余均恰好相等。相对 Jc 减少一条。下表的标志只取 OF、SF、ZF、AF、PF、CF。

| n | RSI | RAX | RDX | 比较标志 |
|---|---:|---:|---:|---|
| 2 | 1 | 3 | 1 | 0x44 |
| 3 | 1 | 4 | 2 | 0x00 |
| 4、5 | 2 | 4 | 2 | 0x44 |
| 6、7 | 2 | 5 | 2 | 0x44 |

[独立核验](../verification/root_dispatch_cb.py)重建 Jc，再计算 B 的两个原位区间 [0x1c2bb6b, 0x1c2bb80)、[0x1c2bbab, 0x1c2bbb8) 和移位立即数这一个字节，逐字节比较整像。原有三个辅助块的地址、大小及展开均保持不变。符号检查在初始分派和辅助入口两侧分别验证 B 传递完整 n。A、C 沿用半值，原来的默认接口保持不变。

[证明回执](../verification/dispatch_cb_evidence.json)包含 39 项 unsat、三项单比特变异 sat。三站各 3215 个实码输入，含 57 个首次异常，保留 342 份原生故障、930 个信号展开位置以及 G 和 Jc 的原变异。新增六个反例分别破坏 JL 的溢出或符号判定、小值 JB、负数逻辑右移、正数高字提取和小值加法常数。

## 原生对照与警告

[独立登记](../benchmarks/root_dispatch_cb_plan.zh-CN.md)保留 Jc 的六个问题及全部输入。O、V、Jc 的 54 份可执行夹具均与上批逐字节一致。每个排列下 Jcb 仅改 B 的三处，72 份夹具都经过无计时校验。[新采集的 144 个进程](../benchmarks/root_dispatch_cb.json)共 11664 项，沿用原来 12 对同向且幅度超过极差的判据，另单列所有至少 11 对严格更慢的警告。每格依次为明确快、明确慢、未定。

| 前导 | Jcb 对 O | Jcb 对 V | Jcb 对 Jc | Jc 对 O | Jc 对 V |
|---|---|---|---|---|---|
| L | 49 / 1 / 31 | 17 / 1 / 63 | 0 / 5 / 76 | 54 / 0 / 27 | 10 / 0 / 71 |
| N | 54 / 0 / 27 | 21 / 0 / 60 | 2 / 10 / 69 | 51 / 1 / 29 | 23 / 2 / 56 |
| P | 58 / 0 / 23 | 13 / 3 / 65 | 0 / 8 / 73 | 59 / 0 / 22 | 17 / 0 / 64 |

原六项逐对统计如下。每项 12 对，百分比为同轮变化中位数。以当前进程复测的 Jc 为基准，旧批次单独留存。

| 前导 | B 输入 | 参照 | Jc 慢对及变化 | Jcb 慢对及变化 |
|---|---|---|---|---|
| L | retrain | O | 9，+0.49% | 7，+0.16% |
| L | eleven | V | 11，+11.18% | 11，+22.20% |
| L | twentysix | V | 11，+11.21% | 11，+22.24% |
| N | mix | O | 12，+59.23% | 0，−40.18% |
| N | mix | V | 12，+135.80% | 0，−10.72% |
| N | upper | V | 12，+35.19% | 0，−30.06% |

**Jcb 改善 N 下 B 的 mix 和 upper，同时增加其他退化。** 两组中位数由 4.800、8.016 降至 1.803、4.149 ns。相对 V 的变化均满足明确快。Jc 与 Jcb 的两个 8 至 31 窗口各 864 项都低于 5 ns，但 B 在 Jcb 的主窗口相对 Jc 分别慢 9.91%、20.19%、10.07%，次要窗口慢 9.91%、19.95%、10.01%。A/C 的同类中位变化在 −0.12% 至 +0.02% 间。

Jc 本批共七项警告，除表中五项外，A 固定 11 在 L、N 相对 O 均为 11 对，分别 +0.79% 和 +0.81%。Jcb 本批共十二项警告，都在 B。除了表中两项，L 的固定 13 对 V 为 11 对 +9.88%，P 的固定 11、26、13 对 V 全为 12 对，分别 +10.38%、+10.42%、+10.13%。其余六项集中在靠近最小负值的 B。

| 前导 | B 最小负值组的 Jc / Jcb 中位 ns | 超过 70 ns 的进程数 | Jcb 对 O 慢对及变化 | Jcb 对 V 慢对及变化 |
|---|---|---|---|---|
| L | 90.024 / 90.847 | 7 / 12 | 12，+8.27% | 12，+5.95% |
| N | 89.930 / 90.778 | 7 / 11 | 11，+8.33% | 11，+5.82% |
| P | 58.512 / 90.880 | 3 / 11 | 11，+8.49% | 11，+5.79% |

接近零的负数组在 B 上仍快于 O 和 V 约 23% 至 24%。保留 Jcb 为机制试验。下一步分别检查 8 至 31 的终止除法和靠近最小负值的循环。

## 复核

在父目录执行。新建 Jcb 和独立重放均使用只读原版。反例脚本另外接收本机 Jc 映像和可选的 `--v9` 路径。

~~~bash
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m unittest verification.test_root_dispatch verification.test_root_dispatch_c verification.test_root_dispatch_cb'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m verification.root_dispatch_cb ../../bootstrap/stellaris ../build/aya-mutation-proof/new-Jcb'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m verification.root_dispatch_cb ../../bootstrap/stellaris ../build/aya-mutation-proof/dispatch-cb1 --replay'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m verification.root_dispatch_cb ../../bootstrap/stellaris ../build/aya-mutation-proof/dispatch-cb1 --witness ../build/aya-mutation-proof/dispatch-c1/stellaris | cmp - verification/dispatch_cb_witness.json'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m benchmarks.root_dispatch_cb report benchmarks/root_dispatch_cb.json'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m benchmarks.root_dispatch_cb replay ../build/aya-mutation-proof/dispatch-cb-series1'
~~~

计时模块的 `build "$OUT"` 读取同级 dispatch-c1 和 dispatch-cb1。独占测量才使用 `time "$OUT"`，每份目录只测一次。
