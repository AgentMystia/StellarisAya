# v25i 保留页映射的整数根组合

Linux x86-64 4.6.2（9281，Build 27144646）。[H 的整数证明与测量](bridge-roots.zh-CN.md) · [I 的完整回执](../evidence/proof-v25i.json) · [独立帧解释](../evidence/v25i-frames.json)

H 与 I 的可执行段从 `0x800000` 到 `0x38297ec` 逐字节相同。H 新增独立的只读展开索引，I 将这部分放进原来的只读区域。I 的文件大小为 75,410,520 字节，四段 PT_LOAD 在 4 KiB 页上的起止、文件页来源和权限都与原版相同。I 的程序摘要为 `760b0628d0ed175307266887dfba916713786c2d7cf073c8e6da2e4edc6c5528`。

## 空间从哪里来

原版可执行段结束于 `0x3829661`。三个整数根的辅助计算和对齐填充共 364 字节，使用同一页尾部原本全零的 `[0x3829680,0x38297ec)`。增长的段长度仍在下一个 4 KiB 边界之前。没有把任何原只读页变成可执行页。

原版 A、B、C 三个站点的栈规则相同。CFA 为 RSP+128，RIP 位于 CFA−8，RBP 位于 CFA−16，R15 到 R12 依次位于 CFA−24 到 CFA−48，RBX 位于 CFA−56。新增代码不更改这些位置。覆盖整个区域的一条 32 字节帧描述记录就能表达这条规则，索引只增加 8 字节。

[构建器](../patcher/page_roots.py)先重新构建已绑定摘要的 H，再以原版为底，仅取 H 的可执行段。重新组织展开信息时有三项变化。

1. 原始展开记录区从 `0x3c75f20` 后移 8 字节开始，终点不动。保持原对齐。开头的公共记录内容不变，紧随其后的两条记录各省四个真正的 DW_CFA_nop。索引使用腾出的 8 字节。所有引用第一条公共记录的 110,536 项都重算相对指针。第二条公共记录和引用它的 36,995 项逐字节保留原位，包括原异常处理入口。
2. 在 `[0x4259d08,0x425a5a0)` 内选出 8 条以至少四个 DW_CFA_nop 结尾的记录，分别去掉末尾四条。其间只移动引用第一条公共记录、没有语言异常表指针的帧。重算每条相对位置。两次压缩合计有 50 条旧记录改变地址，10 条改变编码长度。原有覆盖范围全部不变。
3. 新的共享记录在 `0x425a580`，查找表以代码起点为键在末尾追加一项。原版的全部 14 个程序头保留原顺序。只有可执行段和 GNU 展开头的文件及内存字节数改变。两个展开节的位置或大小随之调整。其他文件位置逐区间核对。

这一选择增加了改写的元数据数量。相比 H，I 的索引没有副本，加载页面集合不变。读取 ELF 节表、程序头、恢复记录地址或文件散列的观察者仍能区分原版、H 和 I。

## 三重核对

* [逐记录核验](../verification/page_roots.py)对每一条旧记录分别计算函数起点、范围、公共恢复指令来源和剩余编码。所有缩短都要由原始指令解析确认末尾至少四个完整 NOP，仅检查四个零字节会误删有效字段。全体新旧记录按物理位置排序，要求连续、无重叠，最后恰跟原结束标记。
* [GNU readelf 独立解释](../verification/frame_interpretation.py)按程序起点匹配全部 147,531 条旧记录，并比较各自继承的公共规则和位置变化。两侧的解释结果完全相等，含继承部分共计 1,271,416 行。该比较另外核对索引指向正确记录及新记录的每个保存槽。它独立于构建器使用的 Python 库。
* 系统展开器在独立测试映像上核对 147,532 条记录和 141,627 个空隙的端点，在新增区每个字节对应的位置逐个做信号恢复，共 364 个位置，包含对齐区。更改权限、代码、原只读数据、公共记录、旧函数范围、恢复规则、新覆盖宽度或 CFA 的八个负对照均被相应检查拒绝。

在 I 的指令上重新推导三个根的入口、除法前后、异常和退出义务，查询与 H 相同。独立比较每站 716 组输入，含每站 57 个故障输入，两个标志掩码合计 342 份原生异常现场对照。五个继承的[纯寄存器区间](register-paths.zh-CN.md)在 I 中重新核验。H 的计时只归于 H，映射相同与整局性能要分别验证。

## 在更长的三段计算上复用规则

[测试用构建参数](../patcher/packed_roots.py)分别绑定已验证的[分宽度版本](split-roots.zh-CN.md)、[小值原址处理版本](inline-small-roots.zh-CN.md)和[三个站点小值都不需要除法的 G](../verification/guarded_seed.py)。每次都从原版新建父映像，再要求三个入口和整个可执行段与对应父映像相同。装载段长度、解码所得结束地址、展开记录和实测信号位置数由四处独立检查。以下标签只在隔离实验中使用。

| 回执 | 新增区字节 | 每站重算的输入 | 各站比 v9 除法更少的输入 | 正数样本的最大除法次数 |
|---|---:|---:|---:|---:|
| [v25s](../evidence/proof-v25s.json) | 759 | 1,094 | 313、307、307 | 6 |
| [v25f](../evidence/proof-v25f.json) | 802 | 1,094 | 363、363、363 | 5 |
| [v25g](../evidence/proof-v25g.json) | 955 | 1,094 | 367、367、367 | 5 |

每份紧凑成品都独立复现相应的路径公式、变异结果、指令计数、来边与继承的五处寄存器计算。三份都通过全部 342 个原生异常现场、147,532 条展开记录及 141,627 个间隔的端点检查。所有新增位置逐个通过系统信号恢复，包含辅助计算之间的填充。原版的 1,271,416 行解释结果在三版上均完整相同。每版两次构建的成品、清单及报告都逐字节相同。

插入辅助函数的旧校验要求整个展开节原字节保留。该要求在旧布局仍生效。[紧凑布局校验](../verification/packed_roots.py)另从实际帧计算各位置的恢复和异常清理关系，核对插入前提、保护区、控制流、每个发布点、原版结果及全部变异，不套用整节原样保留的结论。父版速度数据仍归原测量。G 的[实机计划](../benchmarks/v25g-plan.zh-CN.md)只统计自身的启动。

## 对改写元数据的直接引用

[引用检查](../verification/metadata_reads.py)覆盖程序头中两个改写的长度对及整个展开索引和展开记录。对原版、I 和上述三份紧凑成品，分别检查唯一可执行段中所有可能的 RIP 相对 ModR/M 字节及其 32 位位移。候选范围向前放宽 73 字节，计入位移后的至多十字节指令尾和至多 64 字节的普通内存操作。对命中该范围的位置，从所属函数起点沿指令边界重新解码。测试包含位移后带立即数的写入、恰好跨界一个字节的读写范围和立即数中出现伪 ModR/M。

五份[结果](../evidence/metadata-reads.json)均为 970 个函数有 1,149 个候选位置。只有三条实际 RIP 相对操作数，均为 LEA，目标在展开索引之前。三条都只计算地址。765 个动态符号和 347,639 项重定位没有直接引用或写进检查区域。最近一项重定位给出的地址在索引前 31 字节，指向只读节最后一段 30 个可打印字节及一个零。直接地址检查不追踪调用者拿到地址后的任意指针运算、外部读取器或自读文件。

## C 的局部分支

G 的 B、C 小值分派在连续输入中有[顺序效应](root-dispatch-c.zh-CN.md)。[紧凑 Jc](../evidence/proof-v25jc.json)独立重建后，与紧凑 G 仅在 C 的两个区间不同，共 31 字节。三段辅助代码、A、B、原有五处计算、展开解释、旧函数查找及全部故障现场一致。每站另比较 1,095 个输入。两次重建的证明与成品相同，[直接引用结果](../evidence/v25jc-metadata.json)也与 G 相同。Jc 的父版在 C 的局部试验中改善了慢尾。B 仍有 12 轮里 11 次变慢的输入，未用这份结果替代 G 的原计划测量。

## 再改变 B 的一次移位

[紧凑 Jcb](../evidence/proof-v25jcb.json)在 Jc 中只改变 B 的入口、尾部和对应辅助块的一处移位常数。允许的三区间宽度依次为 21、13、1 字节，实际有 33 个不同字节。负值先独立右移一位，在原址开始有符号除法。正数向辅助块传完整的 n，从右移 31 改为右移 32 以得到同一高位域。对 2 至 7，缩写为 (n+4) 右移两位的结果在对应位置完全一致。在一批特殊输入上，直接加一次跳转会使指令数从 34 增到 35，该版本排除了这种布局。

每站点检查 1,097 个输入，含 57 个有符号故障。另有 342 个原生故障现场。核验整个映像的投影、三段入口和命中前的实际寄存器及标志、955 个信号位置、[展开元数据的直接引用](../evidence/v25jcb-metadata.json)和完整帧解释。两次构建均相同。[Jcb 的独立测量](root-dispatch-cb.zh-CN.md)改善了 B 的混合组和较大输入，但在靠近最小负数的一组出现回退。

## 小正数直接求末次迭代状态

[紧凑 Q](../evidence/proof-v25q.json)由原版独立构建。对 8 至 31，直接由乘积 `p = n × (96 − n)` 求出 `r = (p + 800) >> 9` 和 `s = (p + 836) >> 8`。在这个区间，逐个整数验证 `r = floor(sqrt(n))` 和 `s = r + floor(n/r)`。回到原来的末段得到第三个寄存器和比较标志。对每个 n、每个站点及两组入口标志，原版、紧凑 Jcb 与紧凑 Q 比较全部终态。相对 Jcb 少三条指令和一次除法。

三个辅助块分别有 305、320、320 字节，计入第一块后的 15 字节填充，总宽 960。同紧凑 Jcb 比较，辅助区内改变 652 字节。辅助区外只允许可执行段的文件长度和内存长度、共享展开条目的覆盖长度以及三个有符号路径跳转的相对位移各加五。三个跳转的操作数位置从各自的指令读取，B、C 与 A 的相对位置不同。继续逐个核对平移五字节的三段负数路径，每段 30 字节，回跳落点保持原址。

两次重建的成品、证明与[直接引用检查](../evidence/v25q-metadata.json)相同。每站 1,097 个输入，另测 342 个原生故障现场。系统展开器在同一共享区逐一核对全部 960 个位置，也覆盖对齐填充。辅助区直接相邻的 B、C 在这里用同一段展开记录。各自单独有展开记录的父版仍保留独立检查。

## B 的有符号重试

[紧凑 Rb](../evidence/proof-v25rb.json)保留 Q 的三个入口和全部正数路径。B 对负被除数的重试只在除数为正时进入[独立的计算段](signed-retry.zh-CN.md)，遇到非正后继仍回到原有处理。相对紧凑 Q，五个字节的转移、尾部 27 字节、三个长度字段各一字节发生变化，共 35 字节。辅助区共 987 字节，新增代码与前段使用相同的栈恢复规则。

原版和紧凑 Rb 的 342 个原生故障现场匹配。另从内部给定最小有符号 64 位被除数和 3,037,000,498、3,037,000,499、3,037,000,500 三个正除数，各试两组标志。前一个导致后继商溢出，后两个导致后继零除，均在原版位置 `0x1c2bb85` 捕获。每次核验栈指针相对夹具入口的位置，再核对信号记录中的寄存器和标志。这些内部状态单独测试边界，不计作正常游戏调用。

两次构建的成品、清单、证明和[元数据引用结果](../evidence/v25rb-metadata.json)相同，987 个位置逐个检验展开。局部计时数据仍归具有独立展开记录的父版。

## B 的入口顺序

[紧凑 Rd](../evidence/proof-v25rd.json)与紧凑 Rb 的全部文件差异集中在 `[0x1c2bb6b, 0x1c2bb80)`，共 18 个不同字节。0、1 提前退出。对其余值，先用有符号比较把 8 至最大正数送进原辅助入口。保留同一比较的标志，再用无符号大于等于判断。此时所有负数的无符号值都不小于 8，剩下的 2 至 7 进入小值计算。与 Rb 相比，B 的正数 8 以上少两条指令，负数入口多两条。

对新成品重新执行位向量检查、全域入口切分和两个独立重建。在 987 个位置的展开、342 个正常入口故障与 6 个内部切点故障以及[元数据引用](../evidence/v25rd-metadata.json)方面，结果与紧凑 Rb 一致。

## B 的小值终点

[紧凑 Rt](../evidence/proof-v25rt.json)从 Rd 再分开 2 至 7 的[末次计算](tiny-exit.zh-CN.md)。B 原分派中的五个字节变为直接转移，13 字节原小值尾部改填空操作，其中 12 个字节发生变化。新增的 30 字节末段只接收这六种值。其余文件只有可执行段和展开覆盖的三处长度字段变化，共 50 字节不同。负数不经过新段。

对每个小值，除了终态还要核对被命中的分支。检查中各站仍执行 1,097 个不同输入。紧凑版逐个核实 1,017 个展开位置以及原有 342 个故障现场、六个内部故障和[元数据引用](../evidence/v25rt-metadata.json)。新成品两次构建的全部回执相同，复用同一检查器重建的 Rd 回执也保持相同。

## A 与 C 的独立有符号重试

[紧凑 Ra](../evidence/proof-v25ra.json)以 Rd 为起点，保留 B 的入口和重试。A 与 C 各改变一处五字节转移，辅助区末尾补入两个独立的 27 字节循环及合计 10 字节的对齐填充，覆盖长度从 987 增至 1,051。逐项检查三个长度字段的增量和两个转移目标，整个文件有 78 个不同字节。B 的原始记录同 Rd 逐项匹配。

[三个站点](signed-all.zh-CN.md)均使用正除数时才可到达新段的证明。每个站点额外验证两个内部商溢出和四个内部零除，触发位置各为 `0x1c2c715`、`0x1c2bb85`、`0x1c2cc85`。18 个内部故障在 342 个正常入口故障以外计数。两个独立构建的成品、清单、证明和[元数据引用报告](../evidence/v25ra-metadata.json)相同。系统逐一核查了 1,051 个信号恢复位置。

## 同一原版输入上的 H 与 I

按照[预先登记的顺序](../benchmarks/v25-plan.zh-CN.md)，两个版本各完成一次独立内容探测，再从四个起点各推进一年。主机和本地均为 29 项启用、零禁用，另有与原版相同的四个未知描述符。无模组，原始暂停状态的 68 个 AI 控制器均匹配。固定布局、AI 开、关闭任务池、指定一个线程、月初观察等待 125 ms。2310 年两版均消费原版的全部 53 个外交秒值。

| 起点 | 每版同步刻 | 每版控制器记录 | 年末控制器数 | 年末全局计数 |
|---|---:|---:|---:|---:|
| 2200.01.01 | 3,600 | 221,504 | 61 | 8,534,975 |
| 2274.03.07 | 3,594 | 218,864 | 60 | 1,069,321,608 |
| 2310.03.25 | 3,594 | 243,142 | 68 | 670,358,565 |
| 2320.03.25 | 3,594 | 248,560 | 68 | 972,239,057 |

[八次成品运行](../evidence/v25-control.json)分别与相同条件的四个原版进程逐一比较。每版合计 14,382 个同步刻、932,070 条控制器记录，所有全局与私人计数、输入、决策、效果、周年档、自动档和规范化日志都一致。两个版本共享原版对照，各自按独立进程记录。该项检验原文件内的元数据重排在这些轨迹上的表现，不包含正式性能测量。

## 紧凑 G 的固定布局对照

[另四次 G 进程](../evidence/v25g-control.json)使用同一批原版记录，顺序、每档刻数、控制器记录数与年末结果均同上表。独立的暂停内容探测匹配 29 个启用、零禁用、四个未知和初始 68 个控制器。2310 年按顺序核对原版的 53 个外交秒值。2320 年曾出现两种后继的游戏日 835524，第 3、4、5 刻的全局计数均为 961,356,022、961,365,365、961,374,882。四份完整记录都匹配，未只比较这三个位置。自然加载时各自观察到的地址相关分支由[独立的成组检查](../benchmarks/v25g-plan.zh-CN.md)负责。

## 本机重建

从父仓库执行。新建输出目录，不触碰安装。

~~~bash
./.local-dev/dev run bash -ec '
  cd StellarisAya
  python3 -B -m unittest verification.test_page_roots
  python3 -B aya.py research ../../bootstrap/stellaris v25i ../build/rebuild-25i
  cmp ../build/rebuild-25i/proof-v25i.json evidence/proof-v25i.json
  python3 -B -m verification.frame_interpretation ../../bootstrap/stellaris ../build/rebuild-25i/stellaris |
    cmp - evidence/v25i-frames.json
  python3 -B -m unittest verification.test_packed_roots
  for v in v25s v25f; do
    python3 -B -m verification.packed_roots ../../bootstrap/stellaris "$v" "../build/rebuild-$v"
    cmp "../build/rebuild-$v/proof.json" "evidence/proof-$v.json"
  done
  python3 -B aya.py research ../../bootstrap/stellaris v25g ../build/rebuild-v25g
  cmp ../build/rebuild-v25g/proof-v25g.json evidence/proof-v25g.json
  python3 -B -m verification.metadata_reads ../../bootstrap/stellaris ../build/rebuild-25i/stellaris \
    ../build/rebuild-v25s/stellaris ../build/rebuild-v25f/stellaris ../build/rebuild-v25g/stellaris |
    cmp - evidence/metadata-reads.json
  python3 -B -m verification.packed_roots ../../bootstrap/stellaris v25jc ../build/rebuild-v25jc
  cmp ../build/rebuild-v25jc/proof.json evidence/proof-v25jc.json
  python3 -B -m verification.metadata_reads ../build/rebuild-v25jc/stellaris |
    cmp - evidence/v25jc-metadata.json
  python3 -B -m verification.packed_roots ../../bootstrap/stellaris v25jcb ../build/rebuild-v25jcb
  cmp ../build/rebuild-v25jcb/proof.json evidence/proof-v25jcb.json
  python3 -B -m verification.metadata_reads ../build/rebuild-v25jcb/stellaris |
    cmp - evidence/v25jcb-metadata.json
  python3 -B -m verification.packed_roots ../../bootstrap/stellaris v25q ../build/rebuild-v25q
  cmp ../build/rebuild-v25q/proof.json evidence/proof-v25q.json
  python3 -B -m verification.metadata_reads ../build/rebuild-v25q/stellaris |
    cmp - evidence/v25q-metadata.json
  python3 -B -m verification.packed_roots ../../bootstrap/stellaris v25rb ../build/rebuild-v25rb
  cmp ../build/rebuild-v25rb/proof.json evidence/proof-v25rb.json
  python3 -B -m verification.metadata_reads ../build/rebuild-v25rb/stellaris |
    cmp - evidence/v25rb-metadata.json
  python3 -B -m verification.packed_roots ../../bootstrap/stellaris v25rd ../build/rebuild-v25rd
  cmp ../build/rebuild-v25rd/proof.json evidence/proof-v25rd.json
  python3 -B -m verification.metadata_reads ../build/rebuild-v25rd/stellaris |
    cmp - evidence/v25rd-metadata.json
  python3 -B -m verification.packed_roots ../../bootstrap/stellaris v25rt ../build/rebuild-v25rt
  cmp ../build/rebuild-v25rt/proof.json evidence/proof-v25rt.json
  python3 -B -m verification.metadata_reads ../build/rebuild-v25rt/stellaris |
    cmp - evidence/v25rt-metadata.json
  python3 -B -m verification.packed_roots ../../bootstrap/stellaris v25ra ../build/rebuild-v25ra
  cmp ../build/rebuild-v25ra/proof.json evidence/proof-v25ra.json
  python3 -B -m verification.metadata_reads ../build/rebuild-v25ra/stellaris |
    cmp - evidence/v25ra-metadata.json
  cd ..
  python3 -I -B static-recompile/verification/arithmetic_trials.py --profile v25 control |
    cmp - StellarisAya/evidence/v25-control.json
  python3 -I -B static-recompile/verification/arithmetic_trials.py --profile v25g control |
    cmp - StellarisAya/evidence/v25g-control.json
'
~~~
