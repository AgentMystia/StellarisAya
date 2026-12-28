# StellarisAya

[English](README.md) · **[逐函数代码 diff](docs/v30d-diff.zh-CN.md)** · [原版性能对照](benchmarks/v30d-stock.zh-CN.md) · [等价性证明](docs/v30d.zh-CN.md) · [版本选择](docs/v30d-release.zh-CN.md)

StellarisAya 是《群星》**原生 Linux x86-64 4.6.2** 的静态性能补丁，适用校验码 `9281`、构建 `27144646`。默认版 **v30d** 从你提供的原版程序生成，只改动两个函数内的 **341 个字节**。游戏仍从原来的入口运行，无需后台进程。

## 改了哪个函数？

| 原版入口 | v30d 的变化 | 改动字节 |
|---|---|---:|
| [`0x1c2b850` · 舰队移动](patcher/motion_local.S) | 改写四处整数开方的初值与迭代。保留坐标差的第五处开方 | 254 |
| [`0x34920b0` · 定点角度计算](benchmarks/trig_wave.S) | 加速正弦、余弦和正切共用的多项式，保留每步取整 | 87 |

以向量长度为例，`n` 是两个分量的平方和。`n ≥ 2` 时，第一步这样选择开方初值。

~~~diff
-y = n >> 1
+y = ((21 * n) >> 22) + 49933 if 199729 <= n <= 439208192231179800 else n >> 1
~~~

两次读取的角度均为零时，原版做 20 次除法，v30d 做 2 次，结果都是 100453。[逐函数对照](docs/v30d-diff.zh-CN.md)列出六段指令地址、两份算法、实际汇编差异和本机生成完整 diff 的命令。

文件长度、装载段、调用和返回地址、数据读写与异常展开位置保持不变。v30d 保留原版的经济、名称查询和界面逻辑。[旧版 v9](docs/v30d-release.zh-CN.md) 在暂停全选 65 个对象时更快，平均更新间隔约 56 毫秒，原版与 v30d 均约 203 毫秒。两组受控线程交错暴露了 v9 的名称查询和标记回写差异，因此默认选用 v30d。

## 玩家能看到多大变化？

实测采用全 DLC、无模组环境。函数计时与整年等待时间分别测量。

| 场景 | v30d 相对原版的实测结果 |
|---|---|
| 三批真实参数，完整移动调用 | 线程 CPU 时间减少 **69.34% 至 69.73%** |
| 23 对年度中，历史一致的 7 对 | 7 对都更快，合计 604.146 秒降至 597.145 秒，**减少 1.16%** |
| 六个起点，默认线程的 12 对年度 | 合计 665.930 秒降至 661.912 秒，减少 0.60%。各对历史均有分叉 |

全部 23 对年度中，19 对更快，4 对更慢。两次原版运行也可能读到不同的时钟值，或由不同线程先取得随机数。默认线程的计时只描述这些进程的等待时间。[完整报告](benchmarks/v30d-stock.zh-CN.md)保留分叉、慢项及原版自比结果。可下载[逐对计时](benchmarks/v30d-stock.csv)和[函数计时](benchmarks/v30d-motion.csv)。

在相同初始机器状态、输入、外部应答和线程可见顺序下，[局部等价性](docs/v30d-release.zh-CN.md)可以推广到任意时长的正常游戏交互。另有[六档受控年度对照](evidence/v30d/extended.json)，共 21,576 个同步点、1,386,023 条控制器记录全部相同，18 份压缩存档逐字节相同。实际耗时、程序字节和运算中途的调试器采样可以区分两版。Windows、其它构建、联机和模组组合未经验证。

## 构建和验证

在含 `aya.py` 的目录中运行，将 `GAME` 改成原版可执行文件的路径。参考环境为 Debian 13、GCC/G++ 14.2、binutils 2.44、Python 3.13 和 `libz3-4` 4.13.3。使用 Python 3.11 或更高版本，开启断言，允许执行临时目录中的程序。

~~~bash
sudo apt install gcc g++ binutils python3-venv libz3-4
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

GAME=/path/to/stellaris
python aya.py status "$GAME"
python aya.py build "$GAME"
python aya.py verify "$GAME"
python -m verification.v30d_diff "$GAME" build/v30d/stellaris --summary
~~~

`build` 生成 `build/v30d/stellaris`。`verify` 在临时目录独立重建，并给每处开方增加 8,192 个随机样例。两条命令均检查整数证明、原版指令、异常展开、4,398,398 对完整移动调用和 2,513,276 个角度输入。整个过程无需启动游戏，也不会修改安装。最后一条只读命令列出六段改动，去掉 `--summary` 可查看逐条指令。

## 安装与还原

关闭游戏，备份重要存档，以普通用户运行。

~~~bash
python aya.py install "$GAME"
python aya.py status "$GAME"
~~~

`aya.py` 将只读原版备份保存在 `~/.local/state/StellarisAya/<原版 SHA-256>/stellaris`。校验通过后只原子替换 `stellaris`，存档和配置保持原样。遇到未知程序或缺少所需备份时会停止。

* **还原原版**用 `python aya.py restore "$GAME"`。
* **从本工具安装的 v9 升级**时，保持 `GAME` 指向已安装程序，依次执行默认的 `build`、`verify` 和 `install`。如需对比指令，请将对比命令的第一个参数改为原版备份。其它工具的备份路径可能不同。
* **选择 v9** 时，依次执行 `python aya.py build "$GAME" --v9` 和 `python aya.py install "$GAME" --v9`。两个版本的产物分开保存。

## 核对版本与结果

| 文件 | SHA-256 |
|---|---|
| `4.6.2` · `9281` · `27144646` | `b9ff7e827915ac048ed02a2837980c1b04df959a773563e71fbf9c564688efb1` |
| `v30d` | `e7b433908371c028d6359438e69cfcc7c34709a94abaa5de57e12e536faab75b` |
| `v9` | `da7ea1a6d57ea4445460715e658d37223ba274bb50411cc158884547ebde5975` |

* `python -m benchmarks.release30` 复算公开计时，加 `--csv` 或 `--motion` 导出两份表格。
* `python -m unittest discover` 运行测试。需要私人记录或原版程序的项目会按可用条件执行。
* `python aya.py research "$GAME" v30d /path/to/new-directory` 用原版在新目录保留程序、改动清单和验证结果。

更多资料见[验证方法](docs/methodology.zh-CN.md)、[默认线程复跑](docs/v30d-workers.zh-CN.md)和[开发记录](docs/optimization.zh-CN.md)。

原创补丁代码与配套材料采用 [MIT 许可证](LICENSE)。这是独立的非官方项目。仓库不提供原版程序、游戏资产或存档。《群星》及游戏内容归各自权利人所有。
