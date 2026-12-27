# A、B、C 各自的有符号重试

Rd 在 B 的负数输入上已使用独立的正除数循环。[历史位宽对照](root-widths.zh-CN.md)仍观察到 A 和 C 在最小负值附近的慢尾，A 对原版和 v9 有七对更慢。Ra 以 [Rd](direct-root.zh-CN.md) 为基准，扩展 A 和 C 的重试。保留 [Rt](tiny-exit.zh-CN.md) 的不利小值结果，Ra 继续使用 Rd 原来的小值出口。

## 指令入口

[构建器](../patcher/signed_all.py)保留原来三个辅助块的起始地址。A 和 C 分别在原 MOV RSI,RDX 和 JMP 的五字节位置改为单条跳转。三处新的除法只接受严格正除数。每个 27 字节循环都在 32 字节边界开始，A 与 C 的两个循环连同填充共 64 字节。B 沿用 Rd。

| 站点 | 原位重试 | 新循环入口 | 正除数 IDIV | 原非正分支 | 原异常 PC |
|---|---|---|---|---|---|
| A | 0x1c2c72c | 0x3829a60 | 0x3829a68 | 0x3829793 | 0x1c2c715 |
| B | 0x1c2bba6 | 0x3829a40 | 0x3829a48 | 0x38298e2 | 0x1c2bb85 |
| C | 0x1c2cca2 | 0x3829a80 | 0x3829a88 | 0x3829a22 | 0x1c2cc85 |

每次正重试使用之前保存于 RDX 的下一除数。A 从 RDI 恢复被除数，B 和 C 从 RCX 恢复。CQO、IDIV、ADD 之后，以 SAR 计算折半值 h，再以 JG 判断 h>0。和为 0、1 及所有负数时 JMP 原非正分支，保持 SAR 的 ZF 和 CF，执行原有向零修正、比较和潜在异常。负除数只能进入原始 IDIV。详见 [Rb 的有符号递推证明](signed-retry.zh-CN.md)。

A 的 EBX 在初始比较前已是 0xb504f333，R10 保留入口值。C 的 R11 始终指向原有表，首次 IDIV 前 R10 仍为入口值，首次成功后 R10D 为 0xb504f333。原位非正重试与内部正重试使用相同的调用栈。三个重试块均在第三个展开范围中，需核对 A、B、C 三个原始位置和该范围每个位置的 CFA 与保存槽都相同。

## 指令数

令 d 为负数输入的实际 IDIV 次数，含首次异常。沿用 Rd 的递推下界 d≥33。首次和最后一次均使用原始 IDIV，中间 d−2 次进入独立循环。前 d−3 次独立除法结果要求再次用正除数计算，最后一次独立除法后转入原非正分支。

* A 的正重试从 11 条减为 8 条。原来 A 不重复设置 R10，最后一次独立除法后多执行一条转移。因此总共减少 3(d−3)−1 条，至少 89 条。
* B 原本就有该循环，相对 Rd 的动态指令数保持相同。
* C 的正重试从 12 条减为 8 条。最后一次独立除法省下的 R10D 设置抵销新增的转移，因此总共减少 4(d−3) 条，至少 120 条。

三个站点的 0、1、小值以及全部其他非负数都不经过新增入口。正数路径含分支目标在内保持原地址和原始指令。两批耗时试验各自按[独立计划](../benchmarks/signed_all_plan.zh-CN.md)取样。

## 机器码复核

Ra 的 SHA-256 为 `6babeae12cc0e0b54d2327532c7efcc31324498ab842cc87dcb373bb1d61279f`。[实际解码与符号核验](../verification/signed_all.py)用 Rd 各自的 MOV、CQO、IDIV、ADD 和 SAR 操作数独立还原两个循环，重算跳转位移，核对所有 64 个新增字节及两个旧跳转。三处热重试起点相对于 MOV RAX 的偏移分别为 28、38、34 字节。B 使用六字节近 JGE，C 为两字节短 JGE，不能共用同一个偏移。

[完整回执](../verification/signed_all_evidence.json)按实际地址验证三个独立的正重试转移，原始程序每处四项、Ra 每处十一项，合计 45 个反例查询均无解。三个单比特系数变异均有反例。在正常入口下逐站检查 3215 个输入、57 个异常。另取每站 595 个负数和 13 个内部切点，逐次核对被除数、除数、寄存器、SAR 标志和进位修正。

以 2⁶³ 为输入时，三处都执行 33 次 IDIV。A 从 373 条指令降至 284 条，B 保持 287 条，C 从 408 条降至 288 条。每站还检验 71 个非负输入的完整执行地址序列与 Rd 相同，B 额外核对七个负数的执行地址序列。原来的 342 份自然异常记录不变。

内部异常另作原生核对。各站分别从最小负被除数和 3037000498、3037000499、3037000500 三个正除数开始，两种入口标志共 18 份记录，含六个商溢出与十二个零除。A 把未用的 RCX 固定为 0x12345678，C 把未用的 RDI 固定为 0x87654321，使误选寄存器不能被相等的输入掩盖。每个 RSP 相对自己的入口核对，其余 22 个字段逐字节比较。信号展开位置为 625+411=1036 个。

## 对照一，三种前导

[144 个独立进程](../benchmarks/signed_all_leads.json)中，O、V、Rd 共 54 个控制夹具与上一批逐一相同。每版在三个站点、三种前导、27 组输入中各有 243 类比较，同一条件 12 对。三元组为明确快、明确慢、未定。

| 前导 | Ra 对 O | Ra 对 V | Ra 对 Rd | Rd 对 O | Rd 对 V |
|---|---|---|---|---|---|
| L | 64 / 0 / 17 | 14 / 0 / 67 | 0 / 0 / 81 | 59 / 0 / 22 | 9 / 0 / 72 |
| N | 62 / 0 / 19 | 28 / 0 / 53 | 1 / 0 / 80 | 56 / 0 / 25 | 23 / 0 / 58 |
| P | 63 / 0 / 18 | 20 / 0 / 61 | 1 / 0 / 80 | 59 / 0 / 22 | 18 / 0 / 63 |

**Ra 对 O、V 分别有 189、62 项明确快，均无明确慢项或 11/12 警告。** 两个负数组在三个站点、三种前导都明确快于 O 和 V。最小负值附近组在 Ra 的 108 个进程与站点组合中，均低于 70 ns。8 至 31 的两个窗口共 864 项全部低于 5 ns。B 的原位与辅助代码均不变，两个负数组相对 Rd 的配对变化中位数在 +0.02% 至 +0.09% 之间。

下表给出 A 和 C 对每次调用的 CPU 纳秒中位数和最慢进程。变化指同轮时间比减一的中位数。

| 站点 | 区间 | 前导 | Rd | Ra | Ra 对 O | Ra 对 V | Ra 对 Rd |
|---|---|---|---|---|---:|---:|---:|
| A | 最小负数附近 | L | 74.171 / 90.269 | 50.013 / 50.188 | −41.11% | −40.66% | −30.15% |
| A | 最小负数附近 | N | 89.849 / 90.491 | 49.990 / 50.213 | −41.15% | −42.44% | −44.23% |
| A | 最小负数附近 | P | 74.072 / 90.219 | 50.091 / 50.252 | −41.04% | −40.75% | −29.43% |
| A | 负值接近零 | L | 130.193 / 144.822 | 107.881 / 108.191 | −28.77% | −28.97% | −16.12% |
| A | 负值接近零 | N | 116.329 / 144.424 | 107.822 / 109.286 | −28.83% | −29.82% | −7.32% |
| A | 负值接近零 | P | 130.359 / 144.679 | 107.869 / 108.143 | −28.78% | −29.57% | −16.19% |
| C | 最小负数附近 | L | 59.891 / 90.437 | 48.782 / 50.133 | −41.20% | −42.89% | −18.32% |
| C | 最小负数附近 | N | 58.880 / 90.403 | 49.529 / 50.324 | −40.30% | −42.39% | −15.96% |
| C | 最小负数附近 | P | 58.880 / 90.053 | 48.831 / 50.268 | −41.09% | −43.06% | −17.09% |
| C | 负值接近零 | L | 117.014 / 144.114 | 108.020 / 108.767 | −29.71% | −29.29% | −7.52% |
| C | 负值接近零 | N | 116.129 / 144.293 | 108.057 / 108.951 | −29.27% | −29.09% | −6.94% |
| C | 负值接近零 | P | 117.004 / 117.367 | 108.128 / 109.104 | −29.73% | −29.25% | −7.65% |

A、C 的这些组在所有配对中都快于 Rd。Rd 的跨进程极差较大，只有 A 最小负数附近的 N 和 C 接近零的 P 两项达到相对 Rd 的明确方向条件。

### 历史二十三项

每项给出比参照慢的对数和变化中位数。未达到 11 对的项也完整保留。L 的 B 固定 11、26 对 V 及 L、P 的 B/retrain 对 O 仍各有 10 对慢。不能把这些未定项当作改善。

| 前导 | 输入 | 参照 | Rd | Ra |
|---|---|---|---|---|
| L | A/negative_min | O | 6，−12.69% | 0，−41.11% |
| L | B/injection2 | O | 11，+6.00% | 9，+4.35% |
| L | B/negative_min | O | 0，−40.49% | 0，−40.42% |
| L | B/retrain | O | 11，+8.41% | 10，+7.19% |
| L | A/negative_min | V | 6，−13.56% | 0，−40.66% |
| L | B/eleven | V | 10，+10.89% | 10，+10.83% |
| L | B/negative_min | V | 0，−41.81% | 0，−41.69% |
| L | B/thirteen | V | 4，−0.18% | 4，−0.06% |
| L | B/twentysix | V | 10，+10.74% | 10，+10.87% |
| N | B/mix | O | 0，−43.43% | 0，−43.39% |
| N | B/negative_min | O | 0，−40.48% | 0，−40.44% |
| N | B/retrain | O | 9，+6.57% | 9，+5.13% |
| N | C/retrain | O | 5，−0.22% | 4，−0.29% |
| N | B/eleven | V | 0，−8.99% | 0，−8.93% |
| N | B/mix | V | 0，−14.63% | 0，−14.59% |
| N | B/negative_min | V | 0，−41.78% | 0，−41.73% |
| N | B/upper | V | 0，−34.04% | 0，−34.06% |
| P | B/negative_min | O | 0，−40.35% | 0，−40.38% |
| P | B/retrain | O | 12，+6.66% | 10，+6.26% |
| P | B/eleven | V | 7，+0.12% | 7，+0.16% |
| P | B/negative_min | V | 0，−41.65% | 0，−41.67% |
| P | B/thirteen | V | 3，−0.13% | 5，−0.11% |
| P | B/twentysix | V | 7，+0.10% | 6，+0.01% |

## 对照二，完整位宽与历史 norm

[32 个独立进程](../benchmarks/signed_all_widths.json)按原 27 组位宽输入、三处真实指令位置和八轮正反顺序采集，沿用 O、V、Rd 完全相同的夹具。本批单独记账。所有比较均没有明确慢项。

| 比较 | 明确快 | 未定 | 至少七对慢 |
|---|---:|---:|---:|
| Ra 对 O | 60 | 21 | 0 |
| Ra 对 V | 52 | 29 | 1 |
| Ra 对 Rd | 2 | 79 | 3 |
| Rd 对 O | 56 | 25 | 6 |
| Rd 对 V | 52 | 29 | 4 |

在 L 的原十七项和 H 的原二十项中，Ra 对 V 分别 14 和 17 项明确快，Rd 分别 15 和 19 项明确快。两版对 V 在这两个集合中均没有七对慢的项。Ra 对 Rd 的明确快项是 A/signed_min −45.11% 和 A/mixed_bands −15.72%。

| 位宽组 | 站点 | O 中位 / 最慢 ns | V | Rd | Ra | Ra 对 O | Ra 对 V |
|---|---|---|---|---|---|---:|---:|
| norm | A | 39.758 / 39.953 | 4.323 / 4.342 | 3.038 / 3.196 | 3.035 / 3.207 | −92.23% | −29.94% |
| norm | B | 38.270 / 38.306 | 4.283 / 4.298 | 2.912 / 2.918 | 2.909 / 2.925 | −92.40% | −32.05% |
| norm | C | 39.816 / 40.079 | 6.162 / 6.198 | 2.838 / 3.021 | 2.838 / 2.996 | −92.88% | −53.87% |
| signed_min | A | 84.937 / 85.093 | 83.291 / 83.356 | 89.505 / 90.225 | 49.071 / 50.044 | −42.26% | −41.11% |
| signed_min | B | 83.860 / 83.960 | 85.440 / 85.531 | 49.641 / 50.597 | 48.751 / 52.392 | −41.87% | −42.92% |
| signed_min | C | 82.930 / 83.696 | 85.989 / 86.401 | 59.797 / 89.865 | 48.322 / 49.912 | −41.76% | −43.73% |
| unsigned_max | A | 162.532 / 164.542 | 162.169 / 162.403 | 141.413 / 151.335 | 135.060 / 135.602 | −17.17% | −16.65% |
| unsigned_max | B | 163.715 / 163.908 | 163.191 / 163.595 | 137.578 / 137.854 | 137.526 / 139.140 | −15.92% | −15.78% |
| unsigned_max | C | 163.170 / 164.725 | 167.520 / 168.315 | 143.054 / 152.473 | 137.594 / 138.436 | −15.69% | −17.68% |

表中 Ra 对 O 和 V 的九个组都达到明确快。历史 norm 只来自 A，按原 CPU 采样点停留时间加权。B、C 仅重放同一组输入。本批 B 的 threshold、long、norm 没有重现上一批在同一轮的三个慢尾，最慢值分别为 1.885、4.405、2.925 ns。B/sum33 在第八轮达到 6.541 ns，相对 V 该轮 +39.48%，八轮配对中位 −47.68%，未定。

### 全部弱警告

Ra 对 V 唯一七对慢的项是 C 固定 0，变化 +0.14%。[逐指令复核](../verification/signed_all_warnings.py)确认 O、V、Rd、Ra 的这条旁路都只执行相同地址和字节的五条指令。Ra 对 Rd 在 B 固定 7 八对慢 +5.65%，B/small_mixed 和 A/gate32 各七对慢 +4.75% 和 +0.96%。这些输入以及 B/sum33、B/threshold、B/norm、B/long 在 Rd 与 Ra 之间的实际指令序列、字节和出口状态完全相同。时间变化仍保留，无法据此归因于具体的执行资源。

Rd 对 O 的六个七对慢项分别为 C 固定 0 +0.15%、A 固定 1 +0.53%、B 固定 1 +0.29%、C 固定 4 +0.43%、C 固定 5 +0.74%、A/signed_min +5.70%。对 V 的四项分别为 C 固定 0 +0.20%、A 固定 1 +0.10%、B 固定 1 +0.08%、A/signed_min +7.45%。

## 复核

从父目录运行，以下命令只做核验。

~~~bash
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m unittest verification.test_signed_all verification.test_signed_retry verification.test_direct_root verification.test_tiny_exit'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m verification.signed_all ../../bootstrap/stellaris ../build/aya-mutation-proof/new-Ra'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m verification.signed_all ../../bootstrap/stellaris ../build/aya-mutation-proof/signed-all2 --replay'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m benchmarks.signed_all leads check ../build/aya-mutation-proof/signed-all-leads1'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m benchmarks.signed_all widths check ../build/aya-mutation-proof/signed-all-widths1'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m benchmarks.signed_all leads report benchmarks/signed_all_leads.json'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m benchmarks.signed_all widths report benchmarks/signed_all_widths.json'
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m verification.signed_all_warnings ../build/aya-mutation-proof/signed-all-widths1'
~~~

新建夹具将计时模块中的 `check` 改为 `build` 并指定新的目录，读取同级 direct-root1 和 signed-all2。两个矩阵分别用独占窗口执行一次 `time`。

### 旧回执回归

三站共用的内部切点核验新增了 A、C 的入口与保存寄存器选择。B 原来的重试地址为 0x1c2bba6，仍等于 0x1c2bb80 加 38。在本次变更后，已从原版逐一重新构建 Rb、Rd、Rt、Ra，逐字节比较本机原有可执行文件、构建清单和证明回执，再核对各自仓内回执。四版的三份文件都相同。以下命令只在独立临时目录中写入新文件，依赖之前生成的本机四份成品。

~~~bash
./.local-dev/dev run python3 -B - <<'PY'
from filecmp import cmp
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
sys.path.insert(0,"StellarisAya")
from verification import signed_retry, direct_root, tiny_exit, signed_all
base=Path("build/aya-mutation-proof")
for module,previous in ((signed_retry,"signed-retry2"),(direct_root,"direct-root1"),
                        (tiny_exit,"tiny-exit1"),(signed_all,"signed-all2")):
    with TemporaryDirectory(dir=base) as temp:
        root=Path(temp).resolve()/"fresh"
        tag=module.__name__.split(".")[-1]
        report,data=module.checked_build(Path("../bootstrap/stellaris"),root)
        assert data==(Path("StellarisAya/verification")/(tag+"_evidence.json")).read_bytes()
        for name in ("stellaris","manifest.json","proof.json"):
            assert cmp(root/name,base/previous/name,shallow=False)
        print(tag,report["candidate"])
PY
~~~
