# 短表分派的两种取舍

[预先登记](../benchmarks/flag-threshold-plan.zh-CN.md) · [核验回执](../evidence/flag-threshold.json) · [原始计时](../benchmarks/flag-threshold.json)

Linux 27144646 本机全 DLC。复用[国家作用域测试](flag-country.zh-CN.md)的完整调用，每组至少 524,288 次。只在隔离程序中替换判定函数的片段。组内逐一读取 16 位键，原来的读地址与两处 POP 均保持。按正数入口、普通内存和稳定读权限验证。尾部填充与辅助段的异步展开仍未在游戏成品上核对。

HC 以表长第 8 至 15 位非零为条件进入完整比较，再转 Z8。表长不超过 255 时始终逐项扫描，表长 65,536 也会如此。LC 保留有符号低字节直接回边及跨页尾部规则。没有直接回边时令 EAX 减 ECX，耗尽时恰好清零。非零才加回 ECX、重新比较、转入辅助段。这样免去旧 J 短表耗尽时的尾部跳转。

两次独立核验一致。每版对照原版 1,299 次正常执行、272 次模拟故障、68 次尾部命中、582 次读间写入、10,720 次 Linux 原生信号和 20,510 个清零出口。只读得到一项时，HC 在长度 9 把 LEA 错改为 ADD，下一次故障标志从 0x602 变成 0x606。LC 在长度 255 把有符号大于错改为无符号高于，得到 0x682。

| 版本 | 六组实机输入对原版耗时变化 | 对 v9 | 72 组合成明确快 | 明确慢 | 慢向预警 |
|---|---|---|---:|---:|---:|
| HC | −59.94% 至 −59.48% | +97.01% 至 +107.35% | 6 | 18 | 34 |
| LC | −55.12% 至 −46.20% | +128.63% 至 +177.44% | 8 | 0 | 3 |

六组实际表长为 296、297 或 298，每组每版 12 轮均快于同轮原版。337 项合成表未命中时，偏移 0 和 4094 下 HC 分别变化 −61.11%、−49.21%，LC 为 −48.28%、−37.78%。后一组 LC 的变化没有越过双方自身波动。HC 在长度 60、偏移 4094 的末项命中时增加 47.78%。

LC 有三组 11/12 轮变慢。长度 7、偏移 0 的首项命中增加 0.293%，未命中增加 4.268%，长度 337、偏移 4094 的首项命中增加 1.136%。两个首项命中都不执行新的未命中路径，前面的空表跳转目的地有变化。这些预警不足以把耗时变化归因给新循环。两版均按登记规则停止晋级。

## 用减法借位判断尚未耗尽

[CB 计划](../benchmarks/flag-threshold-carry-plan.zh-CN.md)把游标递增加宽为 64 位，去掉 LC 在 0x2d7f300 的 NOP。因为 1≤q≤e≤2³¹−1，32 位 q−e 借位恰好表示 q<e，直接使用 JB 转接。若错用 JA，e=257 且仅第一项可读时，低字节相同，实际仍有 256 项。原版在 0x2d7f2f0 读第二项失败，错误版带着 EAX=0xffffff00 提前到达 POP。

[逐步记录](../evidence/flag-threshold-carry.json)从读取长度到原 POP 或命中出口之前。两条首项命中均为 8 条指令，LC 与 CB 的实际指令完全相同，相对原版只在 0x2d7f2e5 的未取跳转位移不同。7 项未命中时原版、LC、CB 分别为 42、44、43 条。对偏移 3680、长度 296、297、298 的未命中，LC 和 CB 都分别在原读取位置先扫 40、41、42 项，跨页后再扫 88、89、90 项。两份独立验证和两次独立准备的对应摘要相同。

[独立一批 72 个进程](../benchmarks/flag-threshold-carry.json)按同轮比较。CB 在六组实机输入的 72 个原版对照中全部更快。72 组合成中 11 组明确快、61 组混合、0 组明确慢，慢向预警为 0。337 项未命中在偏移 0、4094 时分别为 −44.920%、−43.418%，均明确快。CB 通过本次隔离调用的筛选。它在实机输入上仍比 v9 慢 128.586% 至 145.077%，没有完整游戏加速结论。

| 实机输入 | CB 对同轮原版 | CB 对同轮 LC |
|---|---:|---:|
| O 31 | −47.481% | −1.060% |
| O 1801 | −51.387% | −0.692% |
| O 3451 | −54.693% | +0.088% |
| Ra 31 | −51.642% | −0.187% |
| Ra 1801 | −51.968% | −3.377% |
| Ra 3451 | −54.977% | +0.323% |

重看原来的三条预警。长度 7 偏移 0 首项、未中对同轮原版分别为 −2.484%、−5.115%，12 轮中偏慢 6、1 轮。337 项偏移 4094 首项为 +1.288%，9 轮偏慢。长度 7 未中对同轮 LC 的中位数为 −4.251%，2 轮偏慢。CB 对同轮 LC 的六组实机和全部合成均未满足明确方向判据，因此没有证据把上批预警消失归因于删去 NOP。

从父目录复算，不启动游戏或再次计时。

~~~bash
./.local-dev/dev run bash -euo pipefail -c '
  cd StellarisAya
  out=$(mktemp -d ../build/flag-threshold.XXXXXXXX)
  python3 -B -m verification.flag_threshold "$out/check.json"
  cmp "$out/check.json" evidence/flag-threshold.json
  python3 -B -m benchmarks.flag_threshold report > "$out/report.json"
  python3 -B -m verification.flag_threshold_tests
  python3 -B -m verification.flag_threshold_carry "$out/carry.json"
  cmp "$out/carry.json" evidence/flag-threshold-carry.json
  python3 -B -m benchmarks.flag_threshold_carry report
  python3 -B -m unittest verification.flag_threshold_tests benchmarks.flag_threshold_carry'
~~~
