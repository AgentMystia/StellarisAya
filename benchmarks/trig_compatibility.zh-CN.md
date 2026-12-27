# Wave 组合前提

[核验器](trig_compatibility.py)读取原版、紧凑 v25ra 和增加第四处整数根的 v27d，分别固定成品 SHA-256。[回执](trig_compatibility_proof.json)绑定[原算术与原生证据](trig_wave_proof.json)。检查只在内存中拼出一个 610 字节的函数。没有写入游戏或生成整幅组合映像。

## 地址与后继

三个基底在 [0x34920b0,0x3492312) 的原函数一致。位于同一可读可执行页的 [0x34920d8,0x3492137) 共 95 字节，原区间 SHA-256 为 `d168c2674dee36af3cb4ba38e5c61895adb515ef294894bb8eaceb5293989ff9`，替换为 `1fc6ba7d84eabec0c77613db43d9442d71f1716a64678ee1aed4758bdd3af394`。重汇编后的函数 SHA-256 为 `73e8a17a4c4c211e0c857b865b90ca29d2bd2e39225babfddfc17a2b91e90b7b`。

在各基底重做已知直接入口、符号、重定位、异常落点、地址引用与后继活性扫描。原区间由同一入口检查控制。枚举所有可执行段的直接近 CALL 和 JMP 字节模式，六个指向函数入口的目标来源都是 CALL。0x349239a 和 0x34924de 两个调用者另各有一份仅改变了相对调用位移的副本。0x3492624 和 0x34926a5 属于同一上层函数，分别从已准备的栈上地址传入值。Wave 的算术证明覆盖所有 64 位值，对这组直接调用者没有额外的角度区间前提。

局部替换后完整解码 175 条指令。新片段仅有三个直接边，目标为 0x349217a、0x34921d0 和 0x34922ca。核对所有与 95 字节相交的 rel32 模式，包括跨界与嵌在其他指令内的字节。另三处嵌入模式都不指向 Motion、原位改写、末页代码或 Wave 前缀。函数及其后继没有与这些区间相交。重放的六项位向量检查与原回执逐项相同。

## 展开和观察

三版的原 FDE 地址均为 0x4285058。两次压栈结束到首个 POP 指令所在字节，含两端共 604 个 PC，均有 CFA=RSP+24、RBX 在 CFA−24、R14 在 CFA−16、返回地址在 CFA−8。按三版真实展开表分别链接隔离的信号夹具。系统展开器完成 1812 个位置的信号恢复核对，三版表项数分别为 147531、147532、147532。信号夹具在对应位置合成中断并验证调用者恢复。原助手和新助手的真实算术指令与汇合前状态另由[位向量及原生比较](trig_wave.zh-CN.md)覆盖。

这些检查适用于普通 ABI 调用、私有调用栈、执行期间代码和展开元数据固定的原本地契约。新成品接入时仍需独立检查其实际差分、入口、展开及所有构件身份。若组合基底不在这三项中，需在该基底重做检查。

## 复核

第四处整数根的成品如位于其他目录，可用 `--fourth` 传入相同散列的只读文件。从 StellarisRE 父目录运行以下命令。

```bash
./.local-dev/dev run bash -ec '
  cd StellarisAya
  python3 -B -m unittest benchmarks.trig_compatibility_tests
  python3 -B -m benchmarks.trig_compatibility ../build/aya-mutation-proof/compat-fresh \
    --receipt benchmarks/trig_compatibility_proof.json
'
```
