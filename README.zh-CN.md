# StellarisAya

[English](README.md) · [技术报告](docs/engineering.zh-CN.md) · [性能测试与原始数据](benchmarks/README.zh-CN.md)

StellarisAya 是面向 **Linux x86-64 版《群星》4.6.2** 的开源静态重编译补丁，主要解决框选大量舰队后，即使暂停游戏也会持续卡顿的问题。

在一份有 1,358 艘军舰的存档中，银河系视图保持全选并暂停时，窗口更新率从约 **5.0 提升到 18.4 帧/秒**。保持全选、以最快速度推进 30 天，耗时从 **80.04 秒降至 24.61 秒**。取消选择后执行一次 `one_year`，耗时从 55.27 秒降至 51.33 秒。以上是同一台机器上每个版本各五次测试的中位数。

![原版与补丁版的窗口更新间隔，单位为毫秒，越短越好](benchmarks/frame-times.svg)

## 为什么暂停了还会卡

暂停后游戏日期停住了，舰队面板仍在逐行检查哪些舰船可以升级、能否增援，以及各项合计是多少。测试存档里，界面刷新一次就可能触发几十万次修正查询。补丁用 C++20 和 x86-64 汇编重写其中最耗时的小段代码，在本地编译并写入游戏程序的独立副本。

- **查修正 ID**。原本从头逐个找。现在一次比较一组，整组都不同才跳过。只要可能命中，仍从这一组的第一项开始找。即使同一个 ID 出现两次，取到的还是第一项。
- **判断舰船稀有度**。如果船上只有一个定时修正，且确认它在登记表里的名称长度与目标不同，就能断定本次不匹配。其他情况继续按原顺序查名字、核对是否禁用和是否属于该船。
- **复制修正**。原版分别调用两次通用插入函数。往表尾添加元素且两张表都还有空间时，已有元素一个都不用挪。补丁按原顺序写入同样的 ID 和记录。只要有一张表已满，就交还原函数处理扩容。

[技术报告](docs/engineering.zh-CN.md)逐组列出 19 处改写的位置、开销来源、结果为何相同，以及哪些情况必须回到原版逻辑。

## 支持范围

| 项目 | 要求 |
|---|---|
| 游戏 | 《群星》4.6.2，校验码 `9281`，构建 `27144646` |
| 平台 | Linux x86-64 原生 ELF，SSE2 |
| 原版 SHA-256 | `b9ff7e827915ac048ed02a2837980c1b04df959a773563e71fbf9c564688efb1` |
| 补丁版 SHA-256 | `07628dd1c4abbec8f35a196a5d96ff3116126f3123a6ca5b827c686a6f5c223b` |

**仅支持 Linux。本次发布不包含 Windows 实现，也未在 Windows 上测试。** 如需 Windows 版本，使用者须自行移植，并负责测试和验证。

请自备对应版本的原版程序。仓库只提供补丁源码、配套检查、文档和测试数据。输入哈希不符时工具会停止，生成的文件也必须与验收版哈希一致才能输出。联机、其他版本和任意模组组合均未验证。

## 构建和验证

参考环境为 Debian 13 x86-64、GCC/G++ 14.2.0、GNU binutils 2.44、Python 3.13 和 `libz3-4` 4.13.3。请使用 Python 3.11 或更高版本并保留断言。即使源码相同，编译器差异也可能导致哈希不一致。

在仓库根目录运行，将 `GAME` 设为本机原版程序的路径。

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

`build` 在校验哈希和 ELF 布局后生成 `build/stellaris`。`verify` 在临时目录重新构建，检查固定位宽运算，并用 Unicorn 对照两版真实指令。两条命令都不会启动游戏或改动安装目录。

## 安装和还原

先关闭游戏，另行备份重要存档。用普通用户运行安装命令。

```bash
python aya.py install "$GAME"
python aya.py status "$GAME"
```

安装工具会在 `~/.local/state/StellarisAya/original/<原版 SHA-256>/stellaris` 保存并校验独立的只读备份，再以原子替换方式更新游戏程序。存档、资产和配置保持不变。需要还原时，关闭游戏并执行

```bash
python aya.py restore "$GAME"
```

游戏更新后请先用 `status` 检查版本。若哈希未知，请保留更新后的游戏程序，等待与之匹配的补丁。安装和还原命令都会拒绝覆盖未知版本。

## 验证结果

受控十年模拟中，两个同步采样进程的 **36,000 个游戏刻和 2,509,980 条国家控制器记录**完全一致。五轮受控运行的十份年度存档逐年比较，`gamestate` 和 `meta` 的完整内容都逐字节相同。开启正常 AI 与任务线程后，另一个核对版本记录了 **48,138,138,357 次改写位置检查，发现 0 次差异**。正常 AI 下，即使分别运行两次原版，终局也可能不同。[技术报告](docs/engineering.zh-CN.md)解释了这些结果的适用范围。

以下命令使用临时文件测试安装与还原，并从公开的测量数据重算性能结果，无需安装游戏。

```bash
python -m unittest discover -v
python benchmarks/report.py
```

## 许可

原创补丁代码及配套材料采用 [MIT 许可证](LICENSE)。《群星》及游戏内容归各自权利人所有。StellarisAya 是独立的非官方项目。
