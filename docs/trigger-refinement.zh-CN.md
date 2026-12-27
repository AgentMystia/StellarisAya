# AND 子项的上下文选择

Linux x86-64 4.6.2（9281，Build 27144646）。本地全 DLC 研究分支。该变体只替换 v21b 的 9 个字节，保留 [v20 曾经跳过的包装和校验调用](dispatch-refinement.zh-CN.md)。它没有变更 v21b 或安装目录。

## 选择依据

[既有晚期星系剖析](optimization.zh-CN.md)中，原版 `0x124ae10` 占主线程主程序样本 3.64%。这只是整段自耗的量级。一次连续成功的普通迭代从 `0x124ae61` 走到 `0x124ae95` 再回到起点，略去被调体，退休指令数从 17 降至 15。即使将该函数全部自耗按这两条指令的比例分摊，也只有约 0.43% 的主程序样本。分支预测、指令融合及访存依赖都会改变实际结果。本轮没有原生或游戏计时。

另评估了在 `0x1249a68` 提前检查作用域掩码。原版 getter 已返回，零掩码可以跳过 `0x1038ee0`。若要保留所有栈写入，快路径仍须依次保存返回地址及 RBX。非零路径须回到同一原生 CALL，另外引入分支与跳转。旧剖析中 `0x1249a50` 整个函数只占 1.60%，因此先试可原位完成且不改变调用记录的 AND 分支。

## 原生入口与两条出口

`0x124ae76` 从 `[rbp+8]` 读一字节，将其零扩展到 ECX，从而清零 RCX 的高 56 位。随后从 `[rbp+0x28]` 读完整 64 位到 RAX。称这两个值为 c 与 p。二者可以来自独立的读响应，任何一次循环都可以改变。

| 位置 | 原版 | [独立变体](../patches/exact_trigger.S) |
|---|---|---|
| 0x124ae7e 至 0x124ae86 | 对 CL 和 RAX 分别 TEST，只要有一个非零就跳往 0x124aea0 | `or rax,rcx` 后一条 6 字节的 `jne 0x124aea0` |
| 0x124ae87 | 普通子项，在 0x124ae90 调用 | 原指令 |
| 0x124aea0 | `test cl,cl` 后 `cmovne rax,[rsp+0x10]`，再写入子项上下文并在 0x124aeb5 调用 | 原指令 |

因为 `(p | c) == 0` 当且仅当 p 与 c 均为零，分支一致。直通时 RAX 为零，OR 与 TEST 的 CF、OF、ZF、SF 和 PF 相同，AF 在两条指令后均无定义。下一条读取子项虚表之前已经恢复现场。

慢路径再次 TEST 同一 CL，覆盖先前标志。若 c 为零，OR 未改动 RAX。若 c 非零，原版 CMOVNE 以同一私有栈槽覆盖整个 RAX。此槽的地址由 `0x124ae3a` 的写入确认。允许该槽内容任意，要求它在读取时仍可访问。两条路径在随后写入子项、读取虚表、进入回调或发生同步异常前都具有相同的寄存器与栈。真实调用地址、退出与清理分支均未移动，可以在下一次循环重新使用同一结论。

**边界。** 当 p 为 0 且 c 为 1 时，跳往慢路径后、执行 CMOVNE 前，原版 RAX 为 0，变体为 1。该处异步观察寄存器或使活动栈页被解映射的模型可以区分两者。扫描未发现外部直接跳进这段读及判断的内部，也没有指向内部的动态重定位加数。任意间接跳转、外部计时或未经证明的线程调度不在这个局部结论内。

## 实测与反例

[核验器](../verification/trigger_refinement.py)检查原版 SHA、整个 AND 函数范围、真实指令、栈恢复规则与两个调用点的清理目标。Z3 对所有 8 位 c、64 位 p 和任意 64 位保存槽完成四项 UNSAT。另四项 SAT 给出窄化、错误的 XOR、写错寄存器以及中间观察的反例。

隔离执行从真实父函数 `0x124ae10` 到返回指令。使用两项 `CAlwaysTrigger`，执行原生包装、掩码读取器、校验器、作用域与条件体。256 种标志分别配四种上下文，合计 1,024 例、1,792 次子项。另有 8 例在标志读取后、上下文读取前更新指针。两侧的有序内存记录、CALL 和条件体入口状态、返回寄存器及 1 KiB 栈残留无差异。四个机器码变异分别反转分支、截断 OR、误作 XOR 或写入 RCX，全部被实际差分检出。样本包含超出常规 C++ 对象取值域的输入，未声称其在游戏中可达。

## 复现

在父仓库根目录，以下命令第一次生成独立变体。原版以 `b9ff7e82…` 开头，v21b 为 `f93568d0…`，构建结果为 `0c9f8821b1e0728771a5e5b89ae81d67938f47d59a5c0d71f1418525b054700d`。

```bash
./.local-dev/dev run bash -ec '
  cd StellarisAya
  out=../build/aya-dispatch-proof/and-v21b
  python3 -B -m verification.trigger_refinement ../../bootstrap/stellaris \
    ../build/static-recompile/candidates/v21b/stellaris --build-on-image "$out"
'
```

已有本地产物时单独复核，无需重新构建。

```bash
./.local-dev/dev run bash -ec '
  cd StellarisAya
  out=../build/aya-dispatch-proof/and-v21b
  python3 -B -m verification.trigger_refinement ../../bootstrap/stellaris "$out/stellaris"
  python3 -B -m verification.dispatch_refinement ../../bootstrap/stellaris "$out/stellaris"
'
```
