# Day-boundary observations

The day, tick and global RNG count in a sampled row can come from different instants. Suppose each field records a real value observed during that call, calls finish in order, the world stays the same and days advance monotonically. Let k mark the first row with day at least D. The counter in row k−2 was read before D and that in row k+1 after D, even when either inner call spans a transition. Require both outer rows.

When the counter is monotone, those values bracket the counter at D. Disjoint intervals imply a difference by that boundary. Reset, wraparound, torn reads or concurrent writeback can invalidate the argument. A gap between two disjoint intervals also bounds the combined decrease required to allow the same value at the boundary. The gap does not identify the first differing call or the number of draws.

## 跨日观察的条件

同一条采样记录的日序、刻号和全局随机计数可能来自不同瞬间。假设各字段分别取自本次读取中的真实值，各次调用有序完成，世界对象没有替换且日序不倒退。对日序 D，设第 k 条为首个日序至少为 D 的记录。第 k−2 条的计数在边界之前，第 k+1 条的计数在边界之后。缺少任一侧时不推断。

若计数单调，这两个值限定边界上的计数范围。区间不相交说明在该边界已经出现差异。重置、回绕、撕裂读取或未协调的并发写入可能破坏前提。若允许计数下降，两个不相交区间的间隔给出允许边界值相同所需的最小累计下降量。这个间隔无法定位最早的分歧调用或确定取数次数。
