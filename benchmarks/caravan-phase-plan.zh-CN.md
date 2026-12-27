# 商队 2310 年中途存档的事前登记

目的为取得默认任务池下 08.24 第一次随机改道之后、下一次改道之前的真实目的地，
并检查其后继。先前[离线记录](../docs/caravan-history.zh-CN.md)中，
原版十年首年只有 08.24 的一次改道，M 另有 09.23。原版的 96 条记录没有同日重现后者。
本次是两次分段快进诊断，既不计时也不更换既有年度门槛。

## 次序和输入

按 `carA1` 原版、`carM1` M 顺序，各一个独立进程，不重试、不追加，不丢弃异常和非命中。
使用已核对的 `eq25dA` 隔离起档和 `benchmarks/v28m-m2310.json` 约束的原版与 v28m 映像。
父目录 `./.local-dev/dev live` 接受新标签、原版的 `-` 或 M 已核对的 ELF 路径、
`--test-save` 与下列档案路径。保留默认 `-loadrandomseed`、自然布局、完整 DLC、AI 与默认任务池。
不挂观察器，不调时钟，不装新探针，不变更自动存档选项。两个阶段必须在同一进程。

```sh
save=(build/static-recompile/live/eq25dA/home/.local/share/Paradox\ Interactive/Stellaris/save\ games/*/2310.03.25.sav)
test "${#save[@]}" -eq 1
./.local-dev/dev live carA1 - --test-save "${save[0]}"
# 上个进程停止后，M_ELF 指向已按 v28m 摘要核对的成品。
./.local-dev/dev live carM1 "${M_ELF:?}" --test-save "${save[0]}"
```

两个 live 入口使用相同交互步骤。任一步失败立即结束本进程、保留已有记录和错误。
不得在失败后自行跳步或输入额外决策。

```python
load_manual(); sleep(1); galaxy(); listen()
assert not selected()
move(628,242)
checkpoint(0,False)
assert ptr(base+0x47e9de8,'B')==1
fast_run(1,150)
assert state()['date']=='2310.08.25'
checkpoint(1)
fast_run(2,30)
assert state()['date']=='2310.09.25'
checkpoint(2)
stop()
```

## 判据

1. 映像、存档、参数、初态全字段与历史输入相符。三个暂停点均为第 6 刻，AI 与任务池均为 1。
   03.25、08.25、09.25 分别对应 831684、831834、831864 日。初态舰队 123 目的地为 566，
   外层与活动命令号为 44、43。核对两段记录和返回日期，禁止从年度结束标记或独立进程拼接。
2. 逐个核对 `fleet1_continue_journey` 的 1822、1825、1853 三行同日且顺序完整。
   第一个存档前恰有一次，发生在 08.24。读取 08.25 的舰队条目摘要、路径日期、自动目标和活动轨道，
   核实同一到达回调、同一目标及递增后的命令号 45、44。若同日前已有第二次触发，
   该档不可解释成中间目标。路径日期仅作记录，不据此认定实际到达日。
3. 09.25 重读相同字段，按真实三联数核对。仅一次时预期 45、44 与原目标持续；
   两次时预期 46、45 并记录新目标，即使两次随机选择相同也保留。
   若第二次正好在保存日，单列新目标已出现而旧轨道尚未解除的过渡状态。
   其他命令号、目标不符、异常日期、丢失行、不可读存档或缺失后继，全部作为独立异常保留。
4. 分开报告两进程有无恰好 08.24、09.23 两次的历史命中，有无其他日期的后继，
   以及两边首个不同的已记录字段。比较存档两成员、舰队原始条目与目标，保留同目标但其他字段不同的情况。
   先前周年 M 的 3251 是第二次目标，不能拿它预测 08.25。两版未绑定真实秒序列或线程调度，
   对照不能由目标不同直接归因于优化，也不能由两次命中相同推定年度等价。

两个进程都退出后，从父目录对每个标签单独复核。未完成的输入保留失败阶段和错误，
不将失败当作零触发，不将分段快进的时间计入性能样本。

```sh
./.local-dev/dev run bash -ec 'cd StellarisAya; python3 -B -m verification.caravan_history --probe carA1'
./.local-dev/dev run bash -ec 'cd StellarisAya; python3 -B -m verification.caravan_history --probe carM1'
```
