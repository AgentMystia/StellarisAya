# 舰队的下一编号与已提交编号

[两次原版年度](route2311.zh-CN.md)在 3,598 个同步点均相同，次年一月的两份 gamestate 却有三个命令编号数字不同。这里先判断哪些操作能维持这个差异，再核对读回和新命令。Linux x86-64 4.6.2，构建 27144646，全 DLC。

## 为什么同样次数的分配通常不会消除差异

令 M = 2³²−1。原版在 0x1a8ad35 读取舰队的 32 位字段。如果是 M，本次分配 0，否则分配原值。随后先把分配值加一写进舰队，再把分配值写进命令。原版和 Ra 这段指令相同。[检查器](../verification/fleet_sequence.py)核对了每个操作数，以及两次写入的地址、宽度和次序。

| 含义 | 32 位字段 |
|---|---|
| 舰队下一个编号 | 舰队起点加 0x1254 |
| 已经分给命令的编号 | 命令起点加 0x12 |

设开始时保留值为 x。以 k 从 0 计数，第 k 次分配得到 (x + k) mod M，刚写回的保留值为该数加一。起始 x 可以取 0 至 M 的任意整数。第一次分配等于 x mod M，写回后落在 1 至 M。随后再次读取该值，只有 M 会被映到 0。因此归纳关系在回绕处也成立。

若两条轨迹起点是 x、y，期间分别分配 m、n 次，下一个可分给命令的编号相同，当且仅当 x + m ≡ y + n (mod M)。比较尚未被分配过的原始存储值时，0 和 M 仍然是不同状态。计数按实际执行写入的次数计算，不能改用成功返回的命令数。两次写入后仍有拒绝路径。

在原版两份周年档里，舰队 268436558 取 5、6，舰队 117441763 取 3、5。对每个舰队，如果后面同样多次分配，没有其他写入且对象世代不变，下一编号差在模 M 意义下分别保留 1、2。若前一份额外发生 1、2 次分配，下一编号就能对齐。这只约束计数器，不能从中推出命令内容或执行顺序相同。

## 复核范围

[实测记录](../evidence/fleet-sequence.json)保留两端指令、查询及执行摘要。每端对 1,070 个初值各做三个对齐位置的独立指令执行，包括 0 和 M 附近各 512 个连续值。共 3,210 次逐项核验，含寄存器、标志及两次写入。五项位向量反例查询不可满足，改成普通 32 位自增的反例可满足。

[读回实验](../benchmarks/fleet-ids-plan.zh-CN.md)中逐刻使用完整舰队编号，再按调用进入顺序核对每一次分配与下一次观察。嵌套返回只影响返回顺序。对象生灭、其他世代及最后一次无后继的观察另列。原始存档与观测记录保留在本地。

~~~sh
./.local-dev/dev run bash -euo pipefail -c '
  cd StellarisAya
  python3 -B -m verification.fleet_sequence ../../bootstrap/stellaris \
    ../build/static-recompile/candidates/v25ra/stellaris | cmp - evidence/fleet-sequence.json
  python3 -B -m unittest verification.test_fleet_sequence'
~~~

## 命令接收者可以读到这个差异

在同一 Linux 构建中，调用位置 0x1ad6f07 执行提交例程 0x1a8acf0，紧接着把 EAX 写进另一对象的 32 位字段。为分清“分配了几个编号”和“调用方收到哪个编号”，[隔离夹具](../verification/fleet_delivery.py)从准备参数起，执行实际的调用、入队、返回和后继写入。使用预留足够空间的私有队列。虚方法由固定真假、空操作或一次编号改写的测试回调提供。这里核实该消费者在指定回调下的行为。前述整年追踪点不记录直接调用者，不能把这一消费者指定为五次实机分配的实际去向。

| 条件 | 编号计数器 | 提交对象 | 调用者收到的值 |
|---|---|---|---|
| 当前命令有效，另有 99 个排队命令 | 不动 | 进入释放回调 | M |
| 分配后受限或测试返回假 | 已加一 | 进入释放回调 | M |
| 通过且回调不改编号 | 已加一 | 入队 | 新分配编号 |
| 通过且测试回调把编号最低位取反 | 已加一 | 入队 | 改写后的编号 |

[原版和 Ra 各 272 组](../evidence/fleet-delivery.json)的指令序列、事件顺序、栈与调用后结果一致。16 个初始编号，每个都有 4 个可用队列长度乘 4 种操作，另有 1 个满队列。旧值为 M−1 且允许的测试回调把低位取反时，队列增长而返回值为 M。因此实际观测中的 M 应先记作返回标记。若将它解释为失败，必须另外排除回调改写。

~~~sh
./.local-dev/dev run bash -euo pipefail -c '
  cd StellarisAya
  python3 -B -m verification.fleet_delivery ../../bootstrap/stellaris \
    ../build/static-recompile/candidates/v25ra/stellaris | cmp - evidence/fleet-delivery.json
  python3 -B -m unittest verification.test_fleet_delivery'
~~~
