# Linux 4.6.2 云端本体局复核

[开发方法](../docs/methodology.zh-CN.md) · [v19 局部证明](../docs/v19.zh-CN.md) · [内容诊断结果](../evidence/v19-dlc.json)

## 先确定实际内容

输入包有 33 个 DLC 描述符和对应 ZIP。六份原始存档在 `meta` 和 `gamestate` 中的要求均为同一组 29 项。启动器的禁用列表为空，两个原版启动环境的存档界面仍对这些存档提示缺少 29 项 DLC。平台客户端处于待登录状态。没有更改存档要求、内容包或平台授权。

为核实实际使用的内容，在不计时的独立进程中用游戏控制台执行 `run ayadlc.txt`。脚本逐项记录 `host_has_dlc` 和 `local_has_dlc`，同时检查错误日志。原版和 v19 的年初快照、两种查询的 66 个结果分类全部一致。已识别的 29 项均返回否，名称与六份存档要求的集合完全相同。另外四个名称在返回真时同时产生 unknown DLC 诊断，分别是 Arachnoid Portrait Pack、Utopia、Synthetic Dawn Story Pack 和 Humanoids Species Pack。保留为未知，不能据此判断其内容是否并入本体。此批测量仅代表当前本体局。

## 复核条件

- 需要单独的 Linux X11 显示器，启用 XTEST，无窗口管理器。使用真实屏幕尺寸 1364 × 1024，游戏为 1280 × 800 窗口，英语，界面比例 1，帧率上限 24，垂直同步开启。需要 ImageMagick 的 import、convert，Tesseract 英文识别以及可读的 cgroup v2 CPU 统计。用 `python -m pip install -r requirements-live.txt` 准备可选的 X11 客户端依赖。
- 为测试准备独立的游戏副本。候选在运行期间临时放入该副本的可执行文件所在目录，不覆盖原版。每一次启动都使用全新的私有用户目录。游戏可能在工作目录写入自己的控制台历史记录。禁止使用正在游玩的安装或档案目录。
- 私有输入目录 `FIXTURE` 含有由游戏生成的 `settings.txt`、`continue_game.json` 和 `ayabase.sav`。继续游戏的 title 应为 `save games/<本地目录名>/ayabase`。可选的 `dlc_load.json` 只描述请求的配置。全 DLC 及部分 DLC 测量需要平台实际启用相应内容，并为该组使用兼容的起点。使用现有客户端时可加 `--platform`，仍将游戏用户目录指向新建的私有目录。
- 在本体局中从 2200.01.01 第 0 刻载入地球联合国，中型 600 星，椭圆星系，最高难度，关闭教程。保持太阳系视图，无对象选中。每次记录年初、七月自动存档、次年一月自动存档与手动存档。没有修改 AI、任务线程或游戏随机种子。使用 `-loadrandomseed -nointro -nosound -debug_mode -continuelastsave`，本构建在主菜单手动或由 X11 控制器选择最近存档。
- 云端可见 5 个逻辑处理器，AMD EPYC 9V74，cgroup 每 100 ms 有 400 ms CPU 配额，内存限额 16 GiB。Mesa llvmpipe 使用 2 个线程，LLVM 19.1.7，256 位。软件渲染与模拟共享 CPU。记录游戏内唯一一条年度计时，cgroup 增量包含同一组内其他进程，时间边界为发出命令至检测到日志。它只用于观察配额压力。

从仓库根目录依次执行。变量 LAB 指向不含其他测试数据的新目录，GAME 为 Linux 原版可执行文件的绝对路径。原版与候选都需要能从同一个本地起点加载。诊断脚本只打印启用状态，在专门的非计时进程中运行。

~~~bash
python3 -B aya.py build "$GAME" --v18
python3 -B aya.py build "$GAME" --v19
python3 -B -m benchmarks.annual "$GAME" stock "$FIXTURE" "$LAB/dlc1" --diagnose
python3 -B -m benchmarks.annual "$GAME" v19 "$FIXTURE" "$LAB/dlc19" --diagnose
python3 -B -m benchmarks.dlc "$GAME" "$AYA_SAVES" "$LAB/dlc1" "$LAB/dlc19"
python3 -B -m benchmarks.annual "$GAME" stock "$FIXTURE" "$LAB/stock1"
python3 -B -m benchmarks.annual "$GAME" v18 "$FIXTURE" "$LAB/v18a"
python3 -B -m benchmarks.annual "$GAME" v18 "$FIXTURE" "$LAB/v18b"
python3 -B -m benchmarks.annual "$GAME" stock "$FIXTURE" "$LAB/stock2"
python3 -B -m benchmarks.paired "$LAB/stock1" "$LAB/v18a" "$LAB/v18b" "$LAB/stock2"
~~~

## 计时解释

首对在计时前使用了人工菜单操作。v18 第一次绑定了尚未完成初始化的临时窗口，控制器随后在同一进程的暂停状态重新接管，未重复执行年度命令。后续控制器等待游戏的启动完成记录。年初载入的实际状态、校验码、图形设置、对象选择和输入文件分别核对。

按预定的原版、v18、v18、原版次序保留全部四次独立进程。每对耗时变化取候选秒数除以原版秒数再减一。同版本的极差除以其中位数用来描述本机波动。比较日志时只剔除行首的实时时钟、换行符差异和单独记录的性能行，保留其他内容和顺序。日志中的启动警告也参与严格匹配。即使日志和存档都相同，空的 ai 和 event_data 日志也无法证明中间所有决策和效果相同。两对数据不能决定默认发布或推测本地 PC 的绝对耗时。

## v18 的观测结果

[逐次数据](v18-cloud.json)对应四个进程，配对顺序和全部原值如下。耗时变化按候选除以原版再减一计算。

| 顺序 | 原版秒数 | v18 秒数 | 耗时变化 | 严格匹配 |
|---|---:|---:|---:|---|
| 原版先 | 710.095 | 612.014 | −13.812% | 否 |
| v18 先 | 639.842 | 554.743 | −13.300% | 否 |

两对的耗时变化中位数为 −13.556%。同版本的极差占中位数，原版为 10.408%，v18 为 9.817%。原版最慢 710.095 秒，v18 最慢 612.014 秒。四次计时内每秒消耗约 2.10 至 2.11 个 CPU 秒，发生配额限流的周期各占 0.17% 至 0.28%。这些数值不能量化软件渲染和模拟各自占用的比例。

四个进程的每个对应检查点都进行了独立解压比较。同一检查点的 meta 和 gamestate 逐字节相同。年初随机计数为 2,524,738，七月为 5,670,221，次年一月为 8,845,625。年末手动存档也与该年末自动存档的这两个成员一致。

四份错误日志各有 95 行。剔除墙钟前缀后的行多重集相等，区别在于 30 行缺音频提示的排列。单独取出这 30 行后，另外 65 行的顺序和内容一致，包括同一处脚本事件目标警告。严格日志匹配为零对，匹配子集中位数无定义。该解释仅定位差异，不改变预先约定的匹配标准。

## v20 的复核入口

[六进程计划](v20-plan.zh-CN.md)在首次启动该批计时前固定。与前一批的区别是增加 v9，并在每次命令前后记录四份日志的完整前缀。只有确认日志在两边界之间只追加时才提取年度部分。完整日志仍保留并单独比较。原始日志留在私有目录。

~~~bash
python3 -B -m benchmarks.annual "$GAME" v20 "$FIXTURE" "$LAB/dlc20" --diagnose
python3 -B -m benchmarks.dlc "$GAME" "$AYA_SAVES" "$LAB/dlc1" "$LAB/dlc20" --version v20
python3 -B -m benchmarks.series "$LAB/series20" --execute "$GAME" "$FIXTURE"
python3 -B -m benchmarks.series "$LAB/series20"
~~~
