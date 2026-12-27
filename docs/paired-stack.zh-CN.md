# 第二次保存六个寄存器的代价

[入口核验](../evidence/paired-stack.json) · [性能预案](../benchmarks/paired-stack-time-plan.zh-CN.md) · [完整计时](../benchmarks/paired-stack.json) · [脚本](../verification/paired_stack.py)

本机 Linux 27144646。在原版和 M 上，0xa2b3b0 记录插入有两处直接调用。两次均紧接一次键插入，中间只有三条指令，读记录长度、数组描述符并计算来源地址。没有写回非易失寄存器。对键插入的同一返回路径，令恢复后的栈顶为 S。按 POP 顺序，六次恢复从 S−56 到 S−16 顺序读到 RBX、R12、R13、R14、R15、RBP。若在此后到下一次相应 PUSH 之间该槽内容没有改变，新旧八字节必相等。这是从实际读回的值推出的，第一次调用中即使键数组与槽别名仍成立。另一个合并助手的 16 个直接调用都在两次调用间有存储，其中三个可能更改非易失寄存器。没有推广到那个入口。

L、S 分别以两条、一条地址计算上移到相同栈帧深度。G 比较六个槽，若有不符就重新保存。原有 SUB 在重新汇合时覆盖所有算术标志。三份隔离程序分别与原版比较，保留原有 23,256 个其余访存事件、76 次故障和 608 个回调入口。两种调用各有六个单槽改写用例，L、S 分别在 12 例都改变了寄存器和栈，G 全部修复。G 新增的比较本身要求槽位可读、检查期间无外部写入。完整游戏不使用这些临时片段。

| 单位倍率，203 行 | 原版 | M | L | S | G | v9 |
|---|---:|---:|---:|---:|---:|---:|
| 全部通过，纳秒 | 691.59 | 690.92 | 684.38 | 673.93 | 732.65 | 83.89 |
| 混合，纳秒 | 268.82 | 268.93 | 292.25 | 289.46 | 309.42 | 115.18 |

12 轮 72 个独立进程。每版 204 种输入，另核对 30 项宽乘。混合场景对原版的同轮耗时变化中位数为 +8.87%、+7.88%、+14.20%。L、G 各有四组明确变慢，S 没有明确方向，三版均停止。下一步[保留全部栈操作，重排尾插分支](../benchmarks/insert-layout-plan.zh-CN.md)。

~~~bash
./.local-dev/dev run bash -ec '
  cd StellarisAya
  python3 -B -m verification.paired_stack ../../bootstrap/stellaris \
    ../build/static-recompile/candidates/v28m/stellaris | cmp - evidence/paired-stack.json
  python3 -B -m benchmarks.paired_stack report benchmarks/paired-stack.json
  python3 -B -m unittest verification.test_paired_stack'
~~~
