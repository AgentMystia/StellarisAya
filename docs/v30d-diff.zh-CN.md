# v30d 替换了哪个函数？

[English](v30d-diff.md) · [项目首页](../README.zh-CN.md) · [整数证明](v30d.zh-CN.md) · [实测](../benchmarks/v30d-stock.zh-CN.md)

**v30d 在两个原版函数内部改写了六段指令。** 两个函数的入口、栈帧、调用和返回地址都保留。下文的名称来自本项目的地址标记和行为分析。原版一侧的伪代码按 Linux 4.6.2 构建 `27144646` 的指令整理，项目没有使用游戏厂商的 C++ 源码。

| 原版函数及范围 | 改动 | 实际改变的字节 | 编入成品的源码 |
|---|---|---:|---|
| `region_1c2b850` · Motion · `[0x1c2b850, 0x1c2d38c)` | 舰队移动中的四处内联整数平方根，以及 D 的初值计算 | 254 | [local_root 宏和 D 的对齐区](../patcher/motion_local.S) |
| `region_34920b0` · Wave · `[0x34920b0, 0x3492312)` | 正弦、余弦、正切共用的定点数多项式 | 87 | [wave](../benchmarks/trig_wave.S) |

[构建器](../patcher/motion_local.py)直接从原版生成 v30d。它保留原版的国家和名称查询、标记回写、经济计算、界面、存档与随机数逻辑。[v9 的改动和取舍](v30d-release.zh-CN.md)另有记录。

## 逐段地址

地址为该 ELF 的相对虚拟地址，区间左闭右开。各行列出实际不同的字节数和写入区间的总长度。[六段共覆盖 437 字节，其中 341 字节改变](../evidence/v30d/proof.json)。区间外字节逐一核对相同。

| 区间名 | 地址范围 | 变化/长度 | 输入寄存器 | 原址 IDIV | 退出观察点或跳转目标 |
|---|---|---:|---|---|---|
| `root_d` | `[0x1c2b9fa, 0x1c2ba44)` | 46/74 | `RDI` | `0x1c2ba15` | `0x1c2ba9b` |
| `root_d_seed` | `[0x1c2ba56, 0x1c2ba60)` | 8/10 | `RAX` | — | `0x1c2ba10` |
| `root_b` | `[0x1c2bb5e, 0x1c2bbb8)` | 66/90 | `RCX` | `0x1c2bb85` | `0x1c2bce9` |
| `root_a` | `[0x1c2c6fd, 0x1c2c74c)` | 65/79 | `RDI` | `0x1c2c715` | `0x1c2c74c` |
| `root_c` | `[0x1c2cc5b, 0x1c2ccb4)` | 69/89 | `RCX` | `0x1c2cc85` | `0x1c2ccc4` |
| `wave` | `[0x34920d8, 0x3492137)` | 87/95 | `R8` | — | `0x349217a` / `0x34921d0` / `0x34922ca` |

## 1. Motion 的四处整数平方根

A、C 读取角度参数，B 从对象的 `+0xb10` 字段取角度，D 使用源自 `+0xb20` 的归约角度。每处用两个分量的平方和 `n` 求向量长度。两次读取各自保留，即使它们恰好读到不同的值。[相邻的 E](../benchmarks/trig_routes.zh-CN.md)计算坐标差的平方和，保留原有循环。

下面用 64 位字表示 `n`、`y`、`s` 和 `z`。`>>` 为逻辑右移，`sar64` 为算术右移，`idiv_i64` 按有符号整数向零取整。`-` 表示原版，`+` 表示 v30d。省略了各处不同的寄存器准备和跳转布局。

~~~diff
 if n < 2:
     goto stock_small
-y = n >> 1
+if 199729 <= n <= 439208192231179800:
+    y = ((21 * n) >> 22) + 49933
+else:
+    y = n >> 1
 while True:
-    q = div_u32(n, y) if (n | y) >> 32 == 0 else idiv_i64(n, y)
+    q = idiv_i64(n, y)
     s = wrap64(y + q)
-    z = sar64(s + (s >> 63), 1)
+    z = sar64(s + (1 if signed(s) < 0 else 0), 1)
     if signed(z) >= signed(y):
         break
     y = z
 # RSI = y, RAX = s, RDX = z, flags = CMP(z, y)
~~~

**为什么能少做除法？** 新初值满足 `⌊√n⌋ ≤ y ≤ ⌊n/2⌋`。它离答案更近，仍从上方收敛。区间两端分别对应右移后的商非零、乘以 21 后仍可用有符号 64 位表示的边界。超出区间时沿用旧初值。两种除法在原窄分支的输入上给出同一个商。高位为 1 的输入保留有符号运算和可能发生除法异常的原指令地址。

**例如两次角度都为 0。** 两个分量为 0 和 100453，`n = 10090805209`。原版从 5045402604 开始，v30d 从 100455 开始。前者做 20 次除法，后者做 2 次，最终都得到 100453。退出时取当前的 `y`。例如 `n = 8` 时末轮 `y = 2`、`z = 3`，这也说明要核对末次比较的两个操作数和标志。

### D 使用的十字节对齐区

以下为 `--site root_d_seed` 的完整输出。`0xc30d` 即 49933。D 在商为正且乘法未溢出时才会进入这里。相邻 E 的 `0x1c2ba54` 仍直接跳到 `0x1c2ba81`，越过整个区间。

~~~diff
--- stock/region_1c2b850/root_d_seed
+++ v30d/region_1c2b850/root_d_seed
@@ -1 +1,3 @@
-0x1c2ba56  nop word ptr cs:[rax + rax]
+0x1c2ba56  lea rsi, [rax + 0xc30d]
+0x1c2ba5d  jmp 0x1c2ba10
+0x1c2ba5f  nop
~~~

## 2. Wave 的定点角度计算

原版五个三角函数入口共用这个助手。它们的[六个调用点](../benchmarks/trig_compatibility.py)均保留，正弦和余弦各两处，正切计算分子和分母各一处。角度折叠和正切分母为零时返回的 `0xffffffff` 也都保留。

下面把乘法高半部和移位写成等价的整数运算。`x` 为有符号输入，`trunc0` 表示精确有理数向零取整。省略了由入口范围保证结果的重复检查。

~~~diff
 if x < -3037000499 or x > 3037000499:
     goto stock_large_input       # 0x3492137
 p = x * x
-b = (p >> 5) // 3125
-if p > 303700049999999:
+b = p // 100000
+if b > 3037000499:
     goto stock_large_square      # 0x349217a
 c = trunc0((b * x) / 100000)
-goto stock_fourth                # 0x34921d0
+if x < 0 or x > 157080:
+    goto stock_fourth            # 0x34921d0
+d = (c * x) // 100000
+e = (d * x) // 100000
+goto stock_finish                # 0x34922ca
~~~

* `p` 非负，且 `32 × 3125 = 100000`。两种写法算出的 `b` 相同。`p` 达到 303700050000000 时，两种判定都会转到原有大数路径。
* `c` 保留负数修正。两版都用有符号乘积的高 64 位作算术右移，再加上该高半部的符号位。新代码复用原有的 `R10 = 0x29f16b11c6d1e109`。
* 当 `0 ≤ x ≤ 157080` 时，直接计算四次项与五次项，每次乘法后分别截断。原版尾部在这个区间返回 `x − ⌊c/6⌋ + ⌊e/120⌋`。例如 `x = 157080`，依次得到 `b = 246741`、`c = 387580`、`d = 608810`、`e = 956318`，返回 100453。其余输入走原有通用分支。

以下摘自 `--site wave`，展示平方项的缩放。新代码使用乘积高半部和右移，省去一次额外的预移位和一次常量装载。

~~~diff
-0x34920d8  mov rcx, r8
-0x34920db  imul rcx, r8
-0x34920df  mov rax, rcx
-0x34920e2  shr rax, 5
-0x34920e6  movabs rdx, 0xa7c5ac471b47843
-0x34920f0  mul rdx
-0x34920f3  mov rsi, rdx
-0x34920f6  shr rsi, 7
+0x34920d8  mov rax, r8
+0x34920db  imul r8
+0x34920de  imul r10
+0x34920e1  shr rdx, 0xe
+0x34920e5  mov rsi, rdx
~~~

[整数乘法与分支检查](../benchmarks/trig_proof.py)核对完整输入域。[寄存器检查](../verification/motion_review.py)追踪可能不同的暂存值，直到它们在下次数据访问前被覆盖。

## 在本机生成完整指令 diff

按[首页](../README.zh-CN.md)准备环境，在仓库根目录运行。`STOCK` 必须指向原版。若已用 `aya.py install` 安装，可使用 `~/.local/state/StellarisAya/<原版 SHA-256>/stellaris` 中的备份。

~~~bash
STOCK=/path/to/original/stellaris
python aya.py build "$STOCK"
TRIAL=build/v30d/stellaris
python -m verification.v30d_diff "$STOCK" "$TRIAL" --summary
python -m verification.v30d_diff "$STOCK" "$TRIAL" --site root_d_seed
python -m verification.v30d_diff "$STOCK" "$TRIAL" --site wave
python -m verification.v30d_diff "$STOCK" "$TRIAL" > build/v30d/instructions.diff
~~~

[对比程序](../verification/v30d_diff.py)只读两份 ELF，核对两端 SHA-256、文件长度、各段边界与区间外字节。指定 `--site` 也会检查两份完整文件。省略 `--site` 可查看全部六段。程序不会启动游戏。`instructions.diff` 保留在本机。

指令差异说明改了哪里。等价性还要核对除法异常、寄存器、标志、内存和外部调用。[验证记录](../evidence/v30d/period.json)包含 4,398,398 对完整移动调用和 2,513,276 个角度输入。[适用条件](v30d-release.zh-CN.md)说明了相同外部应答和线程可见顺序下的结论，以及为何独立启动的两局可能有不同历史。
