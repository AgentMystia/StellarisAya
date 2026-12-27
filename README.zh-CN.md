# StellarisAya

[English](README.md) · [v17 实测](docs/v17.zh-CN.md) · [开发方法](docs/methodology.zh-CN.md) · [v9 技术报告](docs/engineering.zh-CN.md) · [v9 逐轮数据](benchmarks/README.zh-CN.md)

**当前研究使用本机全 DLC 环境，默认安装仍选 v9。** [开发记录](docs/optimization.zh-CN.md)区分了函数等价、同一外部输入的逐刻历史及实机计时。[K、E](docs/register-paths.zh-CN.md)只改变原址寄存器计算，[T](docs/word-steps.zh-CN.md)还保留每条指令的位置和长度。[H](docs/bridge-roots.zh-CN.md)与 [I](docs/page-roots.zh-CN.md)具有相同可执行代码，分别核验两种展开布局。使用 `aya.py research` 构建到新目录，不改安装。具体复核命令见各份记录。

[v29cb 实测](docs/flag-carry-product.zh-CN.md)覆盖六个固定条件的全 DLC 年度。两对 2307 年受控计时中，相对原版少用 1.62% 的时间，相对 v9 多用 9.99%。可在本仓库根目录运行 `python3 -B -m benchmarks.six_histories` 和 `python3 -B -m benchmarks.carry_game` 复算[六档对照](evidence/v29cb-six.json)和[计时汇总](evidence/v29cb-screen.json)。本地采集工具 `.local-dev/`、`static-recompile/` 及原始存档不在本仓库内。

[v23 的同批对照](docs/v23.zh-CN.md)保留了相对原版和 v9 的耗时变化及退化。[时钟记录](docs/clock-observations.zh-CN.md)给出两条原版年度历史的差异和相同响应重放结果。下面的 v20 命令仅用于历史版本复核。

按[构建和验证](#构建和验证)准备环境，在含有 `aya.py` 的目录执行。第一条命令只用公开的测量数据。后两条命令读取你提供的原版 Linux 程序，不安装也不启动游戏。

```bash
python -m benchmarks.v17
python aya.py verify "$GAME" --v20
python aya.py build "$GAME" --v20
```

v20 核验覆盖全部 51 处改写。加上 `--native-unwind` 可检查系统异常展开。[离线回执](evidence/proof-receipt-v20.json)汇总了查找证明、原版差分、调用链和历史反例。[v17 技术报告](docs/v17.zh-CN.md#对任意长度的归纳)说明查找的原始契约。

早期工作见[有序写入](docs/ordered.zh-CN.md)、[重叠检查](docs/v11.zh-CN.md)、[栈别名](docs/v11s.zh-CN.md)和 [v13 函数契约](docs/v13.zh-CN.md)。下面的性能图表、成品摘要和无版本参数的命令均对应 v9。

## 默认版本 v9

StellarisAya 是面向 **Linux x86-64 版《群星》4.6.2** 的开源静态重编译补丁。v9 优化模拟速度，保留 v8 的舰队框选优化。

在 2310.03.25 的存档上，`one_year` 相对原版提速 **13.07%**。相对 v8，直接读档的四对测试从 52.0330 秒降至 49.5355 秒，提速 **5.04%**。按上一版的流程先框选再清空，十二对测试从 51.3065 秒降至 48.9210 秒，提速 **4.88%**。这些耗时均为中位数。暂停并选中 65 个对象时，窗口更新间隔相对 v8 缩短 9.92%。[逐轮数据和测试方法](benchmarks/README.zh-CN.md)列出了不同年份和正常游玩的结果。

![2310 存档上三种程序各运行六次的年度耗时](benchmarks/simulation-year.svg)

## 哪些操作变快了

经济结算、脚本判断和舰队面板会反复调用一些共同的底层操作。补丁用 C++20 和 x86-64 汇编重写其中最耗时的小段代码，在本地编译并写入游戏程序的独立副本。补丁中不判断当前存档、日期或帝国。

- **查修正 ID**。一次比较一组，再从比较结果中取最早命中的位置。即使同一个 ID 出现两次，取到的还是第一项。
- **判断舰船稀有度**。舰船没有定时修正时可以直接排除。只有一到四个时，先看登记表中是否有长度符合的候选。可能匹配时继续按原顺序查名字、核对是否禁用和是否属于该船。
- **复制修正**。满足空表、容量充足等条件时，每组检查四条记录的实际类别标志，保留原始顺序、填充字节和所有权规则。合并时若定义已标为使用，省去同值回写。
- **脚本判断**。只有标准验证器的作用域掩码恒为零时，才能直接确定验证成功。触发器本身依旧由游戏按原顺序执行。
- **计算距离**。用最高置位挑选更接近整数平方根的迭代初值，保留原版的整数除法和舍入规则。

[技术报告](docs/engineering.zh-CN.md)逐组列出 35 处改写的位置、等价依据和回退条件。补丁保留原版的 AI、任务调度、随机数生成器、事件处理和窗口刷新频率。

## 支持范围

| 项目 | 要求 |
|---|---|
| 游戏 | 《群星》4.6.2，校验码 `9281`，构建 `27144646` |
| 平台 | Linux x86-64 原生 ELF，SSE2 |
| 原版 SHA-256 | `b9ff7e827915ac048ed02a2837980c1b04df959a773563e71fbf9c564688efb1` |
| 补丁版 SHA-256 | `da7ea1a6d57ea4445460715e658d37223ba274bb50411cc158884547ebde5975` |

**仅支持 Linux。本次发布不包含 Windows 实现，也未在 Windows 上测试。** 如需 Windows 版本，使用者须自行移植，并负责测试和验证。

请自备对应版本的原版程序。仓库只提供补丁源码、配套检查、文档和测试数据。输入哈希不符时工具会停止，生成的文件也必须与验收版哈希一致才能输出。联机、其他版本和任意模组组合均未验证。

## 构建和验证

参考环境为 Debian 13 x86-64、GCC/G++ 14.2.0、GNU binutils 2.44、Python 3.13 和 `libz3-4` 4.13.3。请使用 Python 3.11 或更高版本并保留断言。即使源码相同，编译器差异也可能导致哈希不一致。

从含有 `aya.py` 的目录运行以下独立源码包命令。将 `GAME` 设为本机原版程序的路径。

```bash
sudo apt install gcc g++ binutils python3-venv libz3-4
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

GAME="$HOME/.local/share/Steam/steamapps/common/Stellaris/stellaris"
python aya.py status "$GAME"
python aya.py build "$GAME"
python aya.py verify "$GAME"
```

`build` 在校验哈希和 ELF 布局后生成 `build/v9/stellaris`。`verify` 在临时目录重新构建，检查固定位宽运算，并用 Unicorn 对照两版真实指令。两条命令都不会启动游戏或改动安装目录。

可选的 `python aya.py verify "$GAME" --native-unwind` 还会用临时编译的 C++ 程序检查系统异常展开和信号回溯。需要可执行的临时目录。详见[系统展开实验](docs/engineering.zh-CN.md)。

从已知的 v8 升级时，仍将 `GAME` 指向安装文件。构建器读取校验通过的原版备份，保留旧的 `build/stellaris`。若备份丢失，请先找回对应版本的原版程序。不同安装工具使用各自的备份目录。

## 安装和还原

先关闭游戏，另行备份重要存档。用普通用户运行安装命令。

```bash
python aya.py install "$GAME"
python aya.py status "$GAME"
```

安装工具会在 `~/.local/state/StellarisAya/<原版 SHA-256>/stellaris` 保存并校验独立的只读备份，再以原子替换方式更新游戏程序。存档、资产和配置保持不变。需要还原时，关闭游戏并执行

```bash
python aya.py restore "$GAME"
```

游戏更新后请先用 `status` 检查版本。若哈希未知，请保留更新后的游戏程序，等待与之匹配的补丁。安装和还原命令都会拒绝覆盖未知版本。

## 验证结果

**仍有一个条件反例。** 在延迟发布模型中，原版的同值标记写回跨过另一线程的清位时，两版格式化函数可以返回不同文本。离线核验会重现该结果。真实游戏能否出现这种交错仍未证明。详见[反例和证明边界](docs/structural.zh-CN.md)。

[写入地址和对象池复验](docs/engineering.zh-CN.md#写入地址和对象池复用)在 104,741,774 次候选写入中未观察到与定义表重叠。原版复跑的分配次数也会变化。默认线程下三个起点的原版与 v9 均发生分叉。此前的原版记录都能匹配 v9 到首次分叉所在刻，调度及未走到的路径仍有待验证。

- **定义标志**。[重建和硬件观测](docs/engineering.zh-CN.md#从启动到保存的标志写入)覆盖三个起点读档后的全部 47,443 行。[2310 追加原版对照](evidence/writer-controls.json)保留了一次重复清位的时点差异。其他位的并发变化仍需满足证明所列的条件。
- **2274 年存档复核**。关闭 AI 和任务线程后，35,994 个同步刻和十份年度手动存档全部一致。开启 AI 后出现两种舰队位置，原版和 v9 都能复现。包含自动存档的严格比较保留了所有差异。详见[实验边界与未解释的样本](docs/engineering.zh-CN.md)、[逐轮证据](evidence/quality.json)和[补充自动存档对照](evidence/observer.json)。
- **十年逐刻对照**。从 2310.03.25 到 2320.03.25，原版和 v9 的 36,000 个游戏刻、2,509,980 条国家控制器记录及十次年度存档解压后的 `gamestate` 和 `meta` 逐字节相同。为固定执行顺序，这项测试关闭了 AI 和任务线程。
- **开启 AI，关闭任务线程**。2200 年新局连续十年，六个独立进程出现[两条轨迹](evidence/serial-ai.json)。原版两条都出现过。两次 v9 均与一份原版逐刻及逐年存档完全一致，核对版与另两份原版完全一致。这些样本不足以判断分叉概率是否改变。
- **正常 AI 和任务线程**。原版和 v9 都连续运行十年，并成功互读终局存档。另一个带核对逻辑的版本在同一进程内使用相同输入，覆盖全部 35 处改写，十年中完成 51,783,481,014 次检查，未发现不一致。核对版不参加性能测试。

正常 AI 下，即使分别运行两次原版，终局也可能不同。[技术报告](docs/engineering.zh-CN.md)分别说明受控对照和同进程核对的适用范围。

以下命令使用临时文件测试安装与还原，并从公开的测量数据重算性能结果，无需安装游戏。

```bash
python -m unittest discover -v
python benchmarks/simulation.py
```

## 许可

原创补丁代码及配套材料采用 [MIT 许可证](LICENSE)。《群星》及游戏内容归各自权利人所有。StellarisAya 是独立的非官方项目。
