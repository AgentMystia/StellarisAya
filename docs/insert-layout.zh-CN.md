# 连续两次插入，完整保留栈读写

[事前安排](../benchmarks/insert-layout-plan.zh-CN.md) · [原版差分](../evidence/insert-layout.json) · [独立进程记录](../benchmarks/insert-layout.json)

K、T、B 从本机 27144646 的 M 出发，分别将键、记录、两种助手的有容量尾插排成直线。保持原 CALL 的位置与返回字，所有 PUSH 和 POP 依旧按同一次序执行。只在隔离的完整复制程序中测试。未改动其它各处的调用目标。

[逐块核验](../verification/insert_layout.py)逐条拒绝未预期的分支、调用、相对 PC 的数据访问和编码变化。对于入口的任意状态，第一段依次保存、读取长度和容量。原版在不等时跳到插入，试验在相等时跳到原分配入口，不等时落入相同插入。两种走法到达的机器操作及其读取状态一致。第二次比较后，原先相等时跳到返回段，现在不等时跳到原非尾插入口。其它指令逐字节相同。故在相同的外部输入、访问间写入与异常下，任一相应数据访问所用的寄存器与内存相同。原版对 M 那四处单独用[原址恒等式](insert-exact.zh-CN.md)衔接。新片段内的 PC 通过映射核对，绝对 RIP 不同。隔离程序不含新展开项。

每版的完整复制重放覆盖 204 组普通输入与 24 组读间更改，9,936 次插入、428,592 个内存事件。直接从相邻插入进入的测试每版记录 27,892 次访问、608 次模拟回调、76 次故障。比较点包括前一批改变第二次调用前保存槽的反例。两次独立重建输出相同。对三个版本分别破坏 16、16、32 个操作数或指令，检查全部拒绝。

| 203 行，单位倍率 | 原版 | M | K | T | B | v9 |
|---|---:|---:|---:|---:|---:|---:|
| 全接受，纳秒 | 691.38 | 687.51 | 688.32 | 686.29 | 688.77 | 87.25 |
| 混合，纳秒 | 269.41 | 269.25 | 258.43 | 257.91 | 258.58 | 109.88 |
| 混合对原版的配对耗时变化 | — | — | −4.158% | −4.370% | −4.030% | — |

12 轮 72 个进程，对原版和 M 均没有明确慢的组。全接受这一主项的变化都在波动内，三版停止推广。原有[外部描述符反例](insert-exact.zh-CN.md)仍然适用于归并发布的旧路径。

~~~bash
./.local-dev/dev run bash -eo pipefail -c '
  cd StellarisAya
  python3 -B -m verification.insert_layout ../../bootstrap/stellaris \
    ../build/static-recompile/candidates/v28m/stellaris | cmp - evidence/insert-layout.json
  python3 -B -m benchmarks.insert_layout report benchmarks/insert-layout.json
  python3 -B -m unittest verification.test_insert_layout'
~~~
