# 六处独立查询的同一份程序

[预登记](../benchmarks/joint-scan-plan.zh-CN.md) · [接合检查](../verification/joint_scan.py) · [8 项](../evidence/joint-scan-8.json) · [16 项](../evidence/joint-scan-16.json)

Linux 27144646 的 M 依旧占用原末页前 1,205 个辅助字节。两个[经济查询](economy-dual.zh-CN.md)从 0x3829b40 和 0x3829da0 起放在余下的区域。[合并、倍率与舰船查询](year-hot.zh-CN.md)各用一段，放在 0x5910000 起的独立执行页，保留原程序的所有数据页。两个版本各自重建两次，完整字节和回执一致。均未安装或用于游戏计时。

| 每组项数 | 原程序正文中相对 M 的不同字节 | 六段查询总字节 | 七个辅助段逐字节恢复检查 | 进入或落在六段内的直接边 |
|---|---:|---:|---:|---:|
| 8 | 51 | 1,939 | 3,144 | 160 |
| 16 | 51 | 2,877 | 4,082 | 256 |

在原程序正文只允许四个修正回边、两个经济回边及其两处空表入口与 M 不同。四处来自独立 Y 成品，另两处分别绑定已核对的 B 片段。每一个落入辅助段的直接转移，都要从所属查询的入口或已解码的段内指令到达。初查有两个疑似转移。按实际帧起点解码，0x38299d4 在 SHR 内部，0x2829f92 在 MOV 内部。检查器核对两条完整指令所属范围及外来分支，仍拒绝跳进指令中间的路径。

复查原有 147,531 项展开索引和完整 .eh_frame 数据，再逐字节对照七个新增区间的栈恢复规则。每个版本的五次错误改动分别作用于经济回边、相邻指令、经济辅助、移动辅助和修正辅助，均由独立的对应检查拒绝。两组父调用已分别发现空表和短表反例，保留这两份组合用来核查布局，不将其它查询的快项抵扣已观察到的退化。

~~~bash
./.local-dev/dev run bash -ec '
  cd StellarisAya
  dest=$(mktemp -d ../build/joint.XXXXXXXX)
  for n in 8 16; do
    python3 -B -m verification.joint_scan ../../bootstrap/stellaris \
      ../build/static-recompile/candidates/v28m/stellaris "$dest/$n" --width "$n"
    cmp "$dest/$n/receipt.json" evidence/joint-scan-"$n".json
  done
  python3 -B -m unittest verification.test_joint_scan'
~~~
