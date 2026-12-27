# 两条独立时钟记录的可观测响应

[paired_clock.py](../verification/paired_clock.py)比较共用整数起点 t 的两条请求记录。A 和 B 各自有逐项偏移闭区间，各自的实际偏移必须非降。A 已知逐项读到的秒数 qᵢ。B 允许按自己的窗口取值，不要求 B 的耗时是 A 耗时的统一倍率。每项有一张部分定义的秒值到响应标签的表，逐项比较 A 与 B 的标签。

给定同一个起点，可能既有相等轨迹，也有不同轨迹。**逐项各自都能相等，不能推出整条记录能相等。** 例如每秒 1 个单位，起点为 0，A 两次都读到 0。B 两次偏移都在 [1,2]。第一项只有 B 读到 2 才与基准同类，第二项只有 B 读到 1 才同类。组合 (2,1) 倒退，所有合法轨迹都会有已知差异，首次差异却可能在任一项。

```python
from verification.paired_clock import paired_clock, validate, witness

args = (1, (0,1), [(0,0)]*2, [(1,2)]*2, [0,0],
        [{0:1,1:2,2:1}, {0:1,1:1,2:2}])
result = paired_clock(*args)
assert not result["possible_equal"]
assert result["guaranteed_different"] == [[0,1]]
assert result["first_different"] == {0:[[0,1]], 1:[[0,1]]}
proof = witness(*args, 0, kind="different", first=1)
assert proof["right"] == [2,2]
assert validate(*args, proof)
```

## 输入与三种判定

`paired_clock(period, domain, left, right, reference, tables, *, jitter=0)` 的参数依次是每秒正整数单位数 T、起点域、A 与 B 的非负偏移闭区间序列、A 的整数秒序列和每项的标签字典。起点域为半开整数区间、区间列表，或由非空 A 记录推导的 `None`。允许负起点、负秒数、重复秒数和重叠窗口。所有返回的起点集合都是排序且合并相邻部分的半开整数区间列表，保留绝对起点，不对 T 取余。所有请求下标从 0 开始。可行域为空时，所有存在性和保证集合都为空。

只有两个秒键都在该项字典中，才比较它们的标签是否相等。任一缺键都返回 `unknown`，包括两个秒数相同但基准键缺失的情况。若调用方确知某秒的标签，应显式填表。标签可以是布尔值、整数或具有稳定相等关系的其他值。直接观察秒数时，将覆盖的每个秒键映到自身。

**保留已知相同的前缀。** 对每条可行轨迹，先取首个没有证实相同的请求，其结果决定整条轨迹的第一种分类。没有这样的请求时，整条轨迹已知相等。

| 字段 | 固定起点上的含义 |
| --- | --- |
| `domain` | 至少存在一对符合窗口、次序和 A 秒值的轨迹 |
| `possible_equal` | 存在逐项已知相等的完整轨迹 |
| `possible_different`、`possible_unknown` | 存在首个未证相同项分别为已知差异、未知的轨迹 |
| `guaranteed_equal`、`guaranteed_different`、`guaranteed_unknown` | 所有轨迹都落入相应分类 |
| `first_different[i]`、`first_unknown[i]` | 存在此前全部已知相等、第 i 项首次出现相应结果的轨迹 |
| `guaranteed_first_different[i]`、`guaranteed_first_unknown[i]` | 所有轨迹都在同一项首次出现该结果 |

**继续检查完整后缀。** 若后续请求即使在未知或分叉之后仍有独立意义，可使用下列第二种分类。否则应以已知相同前缀为界。

| 字段 | 固定起点上的含义 |
| --- | --- |
| `any_different`、`any_unknown` | 存在某项已知不同、某项未知的轨迹，不限制前面另一种状态 |
| `first_any_different[i]`、`first_any_unknown[i]` | 存在第 i 项第一次出现该状态的轨迹，此前允许另一种状态 |
| `unknown_only` | 存在有未知且全程没有已知差异的轨迹 |
| `unknown_then_different` | 存在先遇未知、随后有已知差异的同一条轨迹 |
| `guaranteed_any_different`、`guaranteed_any_unknown`、`guaranteed_unknown_only` | 所有轨迹都满足对应条件 |

例如一条轨迹的两个状态依次为未知、不同。该轨迹属于 `possible_unknown`、`any_different` 和 `unknown_then_different`。它不属于 `possible_different`，因为已有更早的未知项。各存在集合可以在同一起点上重叠，不能凭两个集合的交集推断两次事件同时出现在某条轨迹中。

`witness(*args, start, kind="equal", first=None, jitter=0)` 为指定起点构造完整轨迹，无解时返回 `None`。`kind` 取 `equal`、`different`、`unknown`、`any_different`、`any_unknown`、`unknown_only` 或 `unknown_then_different`。有对应首次下标映射的四种状态可传 `first`。返回字段 `left` 是 A 偏移，`original_right` 是原窗口中的 B 偏移，`right` 是施加允许扰动后用于读秒的 B 偏移，`reference` 和 `seconds` 是两侧秒数，`statuses` 是逐项结果。`validate(*args, proof)` 用原窗口和见证中声明的扰动上限复算。用于验收时还需核对见证的 `jitter` 等于指定上限。

## 可行窗口与联合轨迹

沿用 [clock_bounds.py](../verification/clock_bounds.py) 的前缀最大下界和后缀最小上界收紧。任一侧收紧后有空窗，或 q 序列倒退，都没有合法基准。记 A 收紧窗口为 [Lᵢ,Hᵢ]。起点域再与各项的下列半开区间取交。

```text
[qᵢ T − Hᵢ, (qᵢ+1) T − Lᵢ)
```

在交集中，取 A 偏移 max(Lᵢ, qᵢT−t) 即可得到合法轨迹。记 B 收紧窗口为 [Cᵢ,Dᵢ]。固定 t，每个 B 秒数 zᵢ 可取

```text
lᵢ(t) = ⌊(t+Cᵢ)/T⌋ ≤ zᵢ ≤ ⌊(t+Dᵢ)/T⌋ = hᵢ(t)
```

两端按 i 非降。完整 B 秒序列可行的充要条件是逐项在上述区间中且非降。必要性来自时钟单调。充分性可取偏移 yᵢ = max(Cᵢ, zᵢT−t)，它不超过 Dᵢ，仍在目标秒内，且两项取最大值时各自非降。任何可行前缀也都能延伸，在后续项取 max(lᵢ, 上一秒数) 即可。

## 动态规划与区间切分

对每类允许继续的前缀只保留末次秒数最小的一条。若前缀末次秒数为 p，则下一项只能在 [max(lᵢ,p), hᵢ] 中选择。较小的 p 能覆盖较大 p 的所有继续方式。分别跟踪此前全相等、此前无差异、此前无未知、此前已有未知但无差异的最小前缀。最后一类有两个来源，可从全相等前缀读到未知，也可从原类继续读到相等或未知。两者取更小的可行末秒。由此能区分同一轨迹的先未知后不同与分属两条轨迹的两个事件。每个起点的三种首事件分类对所有可行轨迹构成划分，由另两种都不可能即可判断某类必然成立。要保证首个下标，还必须该类别只剩一个可能下标。

无需枚举纳秒。每项只在该项已知键 k 的进入和离开处切分起点域，即 kT−Cᵢ、(k+1)T−Cᵢ、kT−Dᵢ 和 (k+1)T−Dᵢ。各切片左端属于新状态。已知相同、已知不同和可判定的秒数用有序键表查找。未知秒或尚无差异的下一秒通过跳过连续的禁用键段得到，时间与缺失键跨度无关。

切片内归纳可知，每类前缀的最小末秒要么始终不存在，要么能写成 max(lᵢ(t),常量)。若上一项保留 max(lᵢ₋₁(t),p)，这一步的下界就是 max(lᵢ(t),p)，因为 lᵢ ≥ lᵢ₋₁。这个下界不会超过 hᵢ，且它与每个已知键的大小关系在切片内不变。查找已知键时，选中的键及它是否越过 hᵢ 都不变。查找禁用集合的补集时，若下界落在禁用键上，就跳到某个禁用键的下一秒，是否越过 hᵢ 的切点也已包含。若不在禁用键上，直接取下界。两条可行分支取小仍保持 max(lᵢ(t),常量) 这一形式。故所有可达性判断在切片内不变。对 K 个已知秒键及 d 段起点域，最多检查 4K+d 个非空切片，逐片顺序处理请求。

## 独立扰动的最小半径

令每个 B 偏移可独立改变至多 J 个整数单位，原序列和变换后序列都要非负且非降。先对原窗口收紧，再将 B 窗口扩为 [max(0,Cᵢ−J), Dᵢ+J]。扩展区间中的任何非降轨迹都能逐项夹回 [Cᵢ,Dᵢ]，得到与它距离不超过 J 的合法原轨迹。夹回操作保序，因为两端都按下标非降。原窗口本来无解时不会通过扩大窗口产生虚假的原轨迹。

`minimum_jitter(*args)` 求使某起点出现已知差异且此前全部已知相等的最小 J，返回 `jitter`、这一 J 下的全部见证起点集合 `domain` 和一条 `witness`，无解返回 `None`。这个存在性随 J 单调。设 k 为各表已知异类秒中的最大值，t₀ 为最早可行起点。若存在这样的差异，直到差异项的所有 B 偏移都不超过 U = (k+1)T−1−t₀。若 U < 0 则无解。否则取 max(U, max Cᵢ) 已足以允许任意这样的前缀及合法后缀。先验这个有限上限，再用整数二分确定最小值。

J 只是对输入窗口的数学扰动界，不修改时钟或实测记录。起点区间宽度不是调度概率，独立窗口也不刻画未提供的跨请求依赖。

## 复核

[测试](../verification/test_paired_clock.py)直接枚举小域的两个完整偏移序列，在原 B 序列上独立施加逐项扰动并再次过滤顺序。另测稀疏键、负起点、超大整数、见证篡改、最小 J 的独立搜索，以及完整恒等标签下与 `replay_bounds` 的对应。在父目录运行

```sh
./.local-dev/dev run bash -ec 'cd StellarisAya && python3 -B -m unittest verification.test_paired_clock'
```
