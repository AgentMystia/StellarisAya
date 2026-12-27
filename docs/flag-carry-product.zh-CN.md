# v29cb 的国家标志和移动计算

[核验计划](../benchmarks/flag-carry-product-plan.zh-CN.md) · [M 的原有结论](v28m.zh-CN.md) · [CB 完整调用计时](flag-threshold.zh-CN.md)

Linux x86-64 Stellaris 4.6.2（9281，Build 27144646），本机全 DLC。v29cb 是独立实验成品。编译和离线核验都不改安装目录。它占用 0x3829c00 起的原映像空间，不能与占用同处的经济查询候选直接叠加。

两次从原版独立构建的文件和清单逐字节相同。程序共 75,410,520 字节，SHA-256 为 `e66f201625692109bdfc388f864927c4ea5d2853f1474b8aa0958ac4900fe0e2`。详见[完整回执](../evidence/proof-v29cb.json)。

## 布局与观察点

[构建器](../patcher/flag_carry_product.py)先从原版重建 v28m，再链接[逐项查询和页尾处理](../patches/flag_carry_product.S)。沿用 CB 夹具的原入口、读地址、命中位置和两处弹栈序列。计数来自有符号 32 位字段，非正时跳过表读取。其它情况从零开始，依次读取 16 位键。相邻两次读取可以得到变化后的值。分组只在普通内存和查找期间映射及读权限稳定的条件下沿用已访问页。对任意内部跳入、异步检查每条指令的临时值或改变页权限没有等价结论。

旧的分组程序只在 0x2d7f313 添加五字节转接。CB 的恢复、转接和清零共占 13 字节，终止于 0x2d7f320 之前。此处和辅助段都在第一次 POP 之前执行。栈帧基准为 RSP+32，RBX、R14、R15 和返回地址分别在基准的 −32、−24、−16、−8 处。保留原有两处 POP 的恢复变化。用原来普通帧末尾的 DW_CFA_nop 腾出一项索引、尾部规则与一条辅助段描述，带异常处理的帧保持原处。

[帧检查器](../verification/flag_carry_frames.py)将 M 和实验文件按实际段、节和字节分别比较。对变更后的程序，独立用 readelf 读取恢复行，核对新增部分后将旧行与 M 对原版核验过的摘要比较。Linux 系统展开器读入实际元数据，使用独立探针代码检查恢复。这个检查覆盖栈展开，不要求新旧程序在相同墙钟时刻处于相同指令。

[调用检查器](../verification/flag_carry_calls.py)保留原版的命中、耗尽记录。0x2d7f2ff 在 CB 中仍可能继续查找，因此两版共同的未命中观察位置改在 0x2d7f301 第一条 POP 执行前。国家表达式查询在取键完成后开始，表达式本身的求值与副作用没有另行重建。实际取表历史与按表名次序构造的全局查询分别核对。局部计时只适用于先前的国家测试程序，年度游戏仍需独立对照。

| 检查 | 原版与成品对照 |
|---|---|
| 目录和规则 | 装载页与权限相同。147,533 项索引、141,627 个间隙，原有 147,531 项的 1,271,416 行解释结果相同 |
| Linux 展开 | 1,636 个信号位置，含原入口段 33、尾部 13、辅助段 385、继承的整数根段 1,205。布局、指令和 CFA 的 8 个负例均被拒绝 |
| 国家历史 | 33 个共享此入口的虚表。4,747 个调用、1,364,629 次读取、1,485,621 个有序访存事件，另有 108 个控制，均一致 |
| 国家测试程序 | 重新链接后的校验与计时程序各自匹配先前摘要。重跑 78 组的 76,381 个查询输入，不再计时 |
| 边界与全局标志 | 10,720 个 Linux 读故障、20,510 个清零出口、1,116 次全局标志查询及 60 个读写交错均一致 |
| 移动 | 重新链接的程序与 M 逐字节相同，1,806 个完整调用再验通过 |

## 完整程序与原版四个固定年度

[实机计划](../benchmarks/v29cb-plan.zh-CN.md)中 J 对应上面的两次独立重建。按 [四档回执](../evidence/v29cb-control.json)，J 与原版各自从 2310.03.25 暂停状态检查 33 个描述符。存档要求的 29 个 DLC 全部启用，禁用为零，另外 4 个描述符两边均报告未知。启用的模组为空。68 个控制器的暂停状态一致。

| 起点 | 同步点 | 控制器记录 | 年末全局计数 | 年末控制器 |
|---|---:|---:|---:|---:|
| 2200.01.01 | 3,600 | 221,504 | 8,534,975 | 61 |
| 2274.03.07 | 3,594 | 218,864 | 1,069,321,608 | 60 |
| 2310.03.25 | 3,594 | 243,142 | 670,358,565 | 68 |
| 2320.03.25 | 3,594 | 248,560 | 972,239,057 | 68 |

全部 14,382 个同步点和 932,070 条控制器记录与原版相同。两个自动档、周年档、操作、选项、效果、规范化日志逐档核对相同。2310 年采用原版的 53 次外交时钟输入，核对请求、决定与后继历史也相同。四组均以固定加载布局开启 AI 和单线程，关闭任务池。每月等待 125 毫秒。带观察的运行只检验行为。

## 2310.03.25 暂停选择

[六次独立启动](../benchmarks/v29cb-u.json)按原版 A、v9 R、J、J、R、A 运行。每次三轮，选择的 65 个对象及其顺序、清空情况、暂停状态与 M 实验一致。表格为毫秒，列出两个进程各自的统计值。

| 观察量 | A | J | R | J 对 A 的同轮耗时变化 |
|---|---:|---:|---:|---:|
| 全选帧间隔均值 | 208.83 / 208.60 | 207.80 / 207.05 | 51.71 / 52.91 | −0.619% |
| 全选第 95 百分位 | 212.95 / 214 | 213 / 211 | 55.8 / 57 | −0.689% |
| 拖选峰值中位数 | 472 / 468 | 462 / 463 | 165 / 165 | −1.594% |
| 拖选峰值最大值 | 475 / 480 | 472 / 469 | 170 / 167 | −1.462% |
| 空选帧间隔均值 | 11.14 / 11.16 | 11.15 / 11.16 | 11.15 / 11.16 | +0.025% |

平均帧间隔和两项拖选指标对原版的方向通过本批阈值。全选第 95 百分位第一对略高，空选也处于波动内。与 v9 的平均帧间隔仍差 +296.58%。每版只有两个独立进程。未把每轮中的单帧当作独立试验。

## 2307.03.17 受控年度

采用 AI 开、任务池关、单线程的[六个独立进程](../benchmarks/v29cb-y2307.json)。[全部历史](../evidence/v29cb-y2307-forks.json)归为同一组。各有七次输入和七条选择，两个自动档、周年档、末态、决策、效果和规范化日志相同。结束为 2308.03.17 第零刻，计数 155,193,703，56 个控制器均一致。

| 顺序 | 原版 A，秒 | v29cb J，秒 | v9 R，秒 | J 对 A 耗时 | J 对 R 耗时 |
|---|---:|---:|---:|---:|---:|
| A1 R1 J1 | 137.842 | 135.439 | 122.893 | −1.743% | +10.209% |
| J2 R2 A2 | 136.972 | 134.919 | 122.908 | −1.499% | +9.772% |

[两个场景的联合判定](../evidence/v29cb-screen.json)中，年度配对耗时对原版下降 1.621%，对 v9 增加 9.991%。两项均超过本批各自的相对极差。基于相同工作量的首轮筛选通过，v9 对照在年度及四项选择指标上明确更快。J 留作后续局部修改的对照。未经时钟和任务池分叉验证的输入仍单独核对。

## 另外两个固定年度

[新增对照](../benchmarks/v29cb-sync-plan.zh-CN.md)从 2307、2311 两份实际计时使用的存档重新启动 A 与 J。固定加载、单线程、任务池关闭，逐刻观察，月初第 1 刻等待 125 毫秒。四个进程只用于核对行为，不与计时进程混用。

| 起点 | 首刻 | 实测同步点 | 控制器记录 | 年末控制器 | 年末计数 |
|---|---:|---:|---:|---:|---:|
| [2307.03.17](../evidence/v29cb-sync-2307.json) | 4 | 3,596 | 203,191 | 56 | 155,193,703 |
| [2311.01.01](../evidence/v29cb-sync-2311.json) | 2 | 3,598 | 250,762 | 68 | 50,475,419 |

两组的原始同步记录分别逐字节一致。按[六档联合复核](../evidence/v29cb-six.json)，每边合计 21,576 个同步点和 1,386,023 条控制器记录。六对的输入、选项、效果、暂停状态、存档及规范化日志分别相同。另把 2307 年的 5,357 条被动采样和 2311 年的 8,577 条分别与同组的同步记录放在一起，两年各自都存在无需计数下降的共同解释。此处使用同一日刻内可以先后读取的[计数模型](annual-counter-path.zh-CN.md)。

### 旧计时中的七月档

在相同原版程序上，额外施加的观测条件也可能影响保存时点。两组七月档都在 gamestate 偏移 800 的 tick 字段首次与各自旧对照分开。2307 年原版和 J 都保存于第 2 刻，计数 140,162,764。旧计时原版 A1 则在第 4 刻保存，计数 140,174,271。2311 年两份新记录都进入预测的正分支，实际保存于第 2 刻，计数 35,856,466，推翻了旧第 4 刻的 35,871,873 也适用于本次七月档的预测。两年的一月档和周年档分别与旧原版成员相同。

因此新增记录各自只与这次相同设置的原版配对。针对 2307 的[独立诊断](../benchmarks/phase-2307-plan.zh-CN.md)只取消额外等待。[原版和 J](../evidence/phase2307.json)均回到第 4 刻、140,174,271，且实际档案成员与先前无探针计时相同。四次逐刻记录两两一致。八份被动记录都读到了第 2 刻的 140,162,764 和第 4 刻的 140,174,271。第 4 刻同步点读到的却是 140,174,273，原版 A1 同一刻也先后读到这两个值。刻号无法唯一确定保存时的计数。先前计时进程的中间刻仍然沿用当时的观测范围。

## 离线复核

从父目录执行。需要本机保留的原版、M、Z8、存档和观察文件。下面的命令不启动游戏。

~~~bash
./.local-dev/dev run bash -euo pipefail -c '
  python3 -I -B static-recompile/verification/arithmetic_trials.py control --profile v29cb |
    cmp - StellarisAya/evidence/v29cb-control.json
  for year in 2307 2311; do
    python3 -I -B static-recompile/verification/carry_sync.py "$year" |
      cmp - StellarisAya/evidence/v29cb-sync-"$year".json
  done
  python3 -I -B static-recompile/verification/phase2307.py | cmp - StellarisAya/evidence/phase2307.json
  python3 -I -B static-recompile/verification/guarded_trials.py u --version v29cb |
    cmp - StellarisAya/benchmarks/v29cb-u.json
  python3 -I -B static-recompile/verification/guarded_trials.py y2307 --version v29cb |
    cmp - StellarisAya/benchmarks/v29cb-y2307.json
  python3 -I -B static-recompile/verification/guarded_forks.py y2307 --version v29cb |
    cmp - StellarisAya/evidence/v29cb-y2307-forks.json
  cd StellarisAya
  python3 -B -m benchmarks.carry_game | cmp - evidence/v29cb-screen.json
  python3 -B -m benchmarks.six_histories | cmp - evidence/v29cb-six.json
  python3 -B -m unittest verification.test_six_histories
  d=$(mktemp -d ../build/flag-carry.XXXXXXXX)
  for i in 1 2; do
    python3 -B -m patcher.flag_carry_product ../../bootstrap/stellaris "$d/$i"
  done
  cmp "$d/1/stellaris" "$d/2/stellaris"
  cmp "$d/1/manifest.json" "$d/2/manifest.json"
  python3 -B -m verification.flag_carry_product "$d/1" --jobs 3 --check
  python3 -B -m unittest verification.flag_carry_product benchmarks.flag_threshold_carry \
    verification.test_arithmetic_histories verification.test_carry_game'
~~~
