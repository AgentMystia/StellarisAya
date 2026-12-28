# Which functions does v30d change?

[简体中文](v30d-diff.zh-CN.md) · [README](../README.md) · [Integer proof](v30d.zh-CN.md) · [Measurements](../benchmarks/v30d-stock.zh-CN.md)

**v30d edits six instruction ranges inside two original functions.** Both entry points, stack frames, calls and return addresses stay in place. The names below are project labels based on the addresses and observed behavior. The stock pseudocode describes the instructions in Linux 4.6.2 build `27144646`. The project has no access to the game's original C++ source.

| Original function and range | Edited computation | Changed bytes | Source used in the build |
|---|---|---:|---|
| `region_1c2b850` · Motion · `[0x1c2b850, 0x1c2d38c)` | Four inlined integer square roots in fleet movement, including the initial estimate for D | 254 | [local_root macro and D alignment slot](../patcher/motion_local.S) |
| `region_34920b0` · Wave · `[0x34920b0, 0x3492312)` | Fixed-point polynomial shared by sine, cosine and tangent | 87 | [wave](../benchmarks/trig_wave.S) |

The [builder](../patcher/motion_local.py) starts from the original game. It retains the stock code for country and name lookup, flag writes, the economy, UI, saves and random draws. The [release notes](v30d-release.zh-CN.md) explain the decision to leave out the broader v9 edits.

## Address map

These are relative virtual addresses in the supported ELF. Each interval includes its start and excludes its end. The byte column gives the number of differences over the interval length. [Of 437 bytes covered, 341 differ](../evidence/v30d/proof.json). All bytes outside these intervals match.

| Site | Address range | Changed/size | Input | Original IDIV | Exit observation or jump target |
|---|---|---:|---|---|---|
| `root_d` | `[0x1c2b9fa, 0x1c2ba44)` | 46/74 | `RDI` | `0x1c2ba15` | `0x1c2ba9b` |
| `root_d_seed` | `[0x1c2ba56, 0x1c2ba60)` | 8/10 | `RAX` | — | `0x1c2ba10` |
| `root_b` | `[0x1c2bb5e, 0x1c2bbb8)` | 66/90 | `RCX` | `0x1c2bb85` | `0x1c2bce9` |
| `root_a` | `[0x1c2c6fd, 0x1c2c74c)` | 65/79 | `RDI` | `0x1c2c715` | `0x1c2c74c` |
| `root_c` | `[0x1c2cc5b, 0x1c2ccb4)` | 69/89 | `RCX` | `0x1c2cc85` | `0x1c2ccc4` |
| `wave` | `[0x34920d8, 0x3492137)` | 87/95 | `R8` | — | `0x349217a` / `0x34921d0` / `0x34922ca` |

## 1. Four integer square roots in Motion

A and C read the angle parameter. B reads the field at `+0xb10`. D uses an angle normalized from the field at `+0xb20`. Each computes a vector length from the sum `n` of two squared components. The two reads remain independent and can yield different angles. [Site E](../benchmarks/trig_routes.zh-CN.md) takes a sum of squared coordinate differences and keeps its original loop.

Here `n`, `y`, `s` and `z` are 64-bit words. `>>` is a logical shift, `sar64` an arithmetic shift, and `idiv_i64` signed division toward zero. Removed lines show stock behavior and added lines show v30d. The pseudocode omits the register setup and branch layout specific to each site.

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

**Why does this save divisions?** The new estimate satisfies `⌊√n⌋ ≤ y ≤ ⌊n/2⌋`. It can start closer to the answer while still converging from above. The lower threshold makes the shifted quotient positive. The upper threshold keeps the product within signed 64-bit range. Outside that interval the old estimate applies. Both division forms give the same quotient wherever the old narrow path applies. Inputs with the top bit set retain signed arithmetic and the original instruction address for a possible division fault.

**Example with both angles zero.** The components are 0 and 100453, giving `n = 10090805209`. Stock starts at 5045402604 and v30d at 100455. They perform 20 and 2 divisions respectively, both reaching 100453. The result is the current `y` when the loop terminates. For `n = 8` the final pair is `y = 2` and `z = 3`, which illustrates why the checks cover both compare operands and the resulting flags.

### D's ten-byte alignment slot

This is the complete output of `--site root_d_seed`. The constant `0xc30d` is 49933. Only a positive shifted quotient from a product without overflow takes this path. At `0x1c2ba54`, E still jumps directly to `0x1c2ba81`, skipping the entire slot.

~~~diff
--- stock/region_1c2b850/root_d_seed
+++ v30d/region_1c2b850/root_d_seed
@@ -1 +1,3 @@
-0x1c2ba56  nop word ptr cs:[rax + rax]
+0x1c2ba56  lea rsi, [rax + 0xc30d]
+0x1c2ba5d  jmp 0x1c2ba10
+0x1c2ba5f  nop
~~~

## 2. Fixed-point arithmetic in Wave

Five trigonometric entry points share this helper. All [six calls](../benchmarks/trig_compatibility.py) remain in place, two each for sine and cosine and two for the numerator and denominator of tangent. Angle folding and the tangent result of `0xffffffff` for a zero denominator are unchanged.

The pseudocode expresses high-half multiplication and shifts as exact integer operations. The argument `x` is signed and `trunc0` rounds an exact fraction toward zero. Repeated checks whose outcomes follow from the entry range are omitted.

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

* Since `p` is nonnegative and `32 × 3125 = 100000`, both expressions yield the same `b`. Both checks select the original large-square path starting at `p = 303700050000000`.
* Both versions correct the sign of the cubic term. They shift the signed high 64 bits of the product arithmetically and add the sign bit of that high half. The patch reuses `R10 = 0x29f16b11c6d1e109`.
* For `0 ≤ x ≤ 157080`, v30d computes the fourth and fifth terms directly, truncating after each multiplication. On this interval the stock tail returns `x − ⌊c/6⌋ + ⌊e/120⌋`. For `x = 157080` the intermediate values are `b = 246741`, `c = 387580`, `d = 608810` and `e = 956318`. The result is 100453. Other inputs retain the original general paths.

This excerpt from `--site wave` shows how the square is scaled. Using the high half of the product and a shift saves a preliminary shift and a constant load.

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

The [arithmetic checks](../benchmarks/trig_proof.py) cover the full input domain. The [register checks](../verification/motion_review.py) follow differing temporary values until they are overwritten before the next data access.

## Generate the complete instruction diff locally

Follow the [setup instructions](../README.md) and run these commands at the repository root. Set `STOCK` to an unmodified original. After using `aya.py install` you can use its backup at `~/.local/state/StellarisAya/<original SHA-256>/stellaris`.

~~~bash
STOCK=/path/to/original/stellaris
python aya.py build "$STOCK"
TRIAL=build/v30d/stellaris
python -m verification.v30d_diff "$STOCK" "$TRIAL" --summary
python -m verification.v30d_diff "$STOCK" "$TRIAL" --site root_d_seed
python -m verification.v30d_diff "$STOCK" "$TRIAL" --site wave
python -m verification.v30d_diff "$STOCK" "$TRIAL" > build/v30d/instructions.diff
~~~

The [comparison tool](../verification/v30d_diff.py) reads both files without executing them. It checks both SHA-256 digests, the file size, edit boundaries and bytes outside the edits, even when filtering by `--site`. Omit the filter for all six ranges. The generated `instructions.diff` stays on your machine.

The diff locates the changes. The equivalence checks also cover division faults, registers, flags, memory and external calls. The [native comparison](../evidence/v30d/period.json) covers 4,398,398 pairs of complete movement calls and 2,513,276 angle inputs. The [scope of the argument](v30d-release.zh-CN.md) explains how matching external responses and visible thread ordering affect results across independent runs.
