# StellarisAya

[简体中文](README.zh-CN.md) · **[Function-by-function diff](docs/v30d-diff.md)** · [Stock benchmarks](benchmarks/v30d-stock.zh-CN.md) · [Integer proof](docs/v30d.zh-CN.md) · [Release decision](docs/v30d-release.zh-CN.md)

StellarisAya is a static performance patch for **Stellaris 4.6.2 on native Linux x86-64**, checksum `9281`, build `27144646`. The default build, **v30d**, changes **341 bytes in two functions** of your own executable. The game keeps its original entry point and needs no background process.

## Which functions change?

| Original entry | What v30d changes | Changed bytes |
|---|---|---:|
| [`0x1c2b850` · Fleet movement](patcher/motion_local.S) | Improves the initial estimate and iteration for four integer square roots. The fifth root for coordinate differences stays intact. | 254 |
| [`0x34920b0` · Fixed-point angle calculation](benchmarks/trig_wave.S) | Speeds up the polynomial shared by sine, cosine and tangent while retaining rounding at each step. | 87 |

For example, let `n` be the sum of the two squared vector components. When `n ≥ 2`, the first step picks an initial estimate for the square root.

~~~diff
-y = n >> 1
+y = ((21 * n) >> 22) + 49933 if 199729 <= n <= 439208192231179800 else n >> 1
~~~

With both angles zero, stock needs 20 divisions and v30d needs 2. Both return 100453. The [function comparison](docs/v30d-diff.md) gives all six address ranges, both algorithms, disassembly excerpts and a command to generate the full instruction diff locally.

File size, load segments, calls, return addresses, data accesses and unwind locations remain intact. v30d retains stock economy, name lookup and UI logic. [The older v9 build](docs/v30d-release.zh-CN.md) was faster with 65 objects selected while paused, averaging about 56 ms between updates versus 203 ms for stock and v30d. Two controlled thread interleavings exposed differences in how v9 handles name lookup and flag writes. That led to the choice of v30d as the default.

## What does this save in play?

The live trials used all DLC and no mods. We measured time inside the movement function separately from elapsed time over a game year.

| Measurement | v30d compared with stock |
|---|---|
| Complete movement calls on three batches of recorded inputs | **69.34% to 69.73% less** thread CPU time |
| 7 of 23 paired years with matching histories | All 7 were faster. Total elapsed time fell from 604.146 s to 597.145 s, **down 1.16%** |
| 12 paired years on default threads across six starting dates | Total elapsed time fell from 665.930 s to 661.912 s, down 0.60%. Histories diverged in every pair |

Across all 23 paired years, 19 ran faster and 4 ran slower. Independent stock runs can read different clocks or assign a random draw to different threads. The default-thread totals describe the wait in those particular runs. The [full report](benchmarks/v30d-stock.zh-CN.md) retains slower samples, divergences and stock reruns. Download the [paired timings](benchmarks/v30d-stock.csv) or [function measurements](benchmarks/v30d-motion.csv).

Given matching initial machine state, inputs, external responses and ordering of visible thread events, the [local equivalence argument](docs/v30d-release.zh-CN.md) extends to normal game interactions of any duration. In [six controlled one-year comparisons](evidence/v30d/extended.json), all 21,576 synchronization points and 1,386,023 controller records matched, and 18 compressed saves were byte-identical. Elapsed time, program bytes and debugger samples during arithmetic can distinguish the builds. Windows, other builds, multiplayer and mod combinations are untested.

## Build and verify

Run these commands in the directory containing `aya.py`. Set `GAME` to your original executable. The reference environment uses Debian 13, GCC/G++ 14.2, binutils 2.44, Python 3.13 and `libz3-4` 4.13.3. Use Python 3.11 or newer with assertions enabled and an executable temporary directory.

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

`build` writes `build/v30d/stellaris`. `verify` rebuilds independently in a temporary directory and adds 8,192 randomized cases per root site. Both check integer proofs, original instructions, native unwinding, 4,398,398 pairs of complete movement calls and 2,513,276 angle inputs. They leave the installation untouched and do not launch the game. The last command lists the six edits. Omit `--summary` for the instruction diff.

## Install and restore

Close the game, back up important saves and run as a regular user.

~~~bash
python aya.py install "$GAME"
python aya.py status "$GAME"
~~~

`aya.py` keeps a read-only backup at `~/.local/state/StellarisAya/<original SHA-256>/stellaris`. After checking the backup, it atomically replaces only `stellaris`. Saves and configuration stay intact. Unknown images and missing required backups stop the operation.

* **Restore stock** with `python aya.py restore "$GAME"`.
* **Upgrade from v9 installed by this tool** by running the default `build`, `verify` and `install` commands with `GAME` pointing to the installed file. For the instruction diff, pass the stock backup as the first argument. Other installers may store their backups elsewhere.
* **Select v9** with `python aya.py build "$GAME" --v9` followed by `python aya.py install "$GAME" --v9`. The two builds use separate directories.

## Verify the release and measurements

| Image | SHA-256 |
|---|---|
| `4.6.2` · `9281` · `27144646` | `b9ff7e827915ac048ed02a2837980c1b04df959a773563e71fbf9c564688efb1` |
| `v30d` | `e7b433908371c028d6359438e69cfcc7c34709a94abaa5de57e12e536faab75b` |
| `v9` | `da7ea1a6d57ea4445460715e658d37223ba274bb50411cc158884547ebde5975` |

* `python -m benchmarks.release30` recalculates the published timings. Use `--csv` or `--motion` for the two tables.
* `python -m unittest discover` runs the tests. Some checks require local game files or private records.
* `python aya.py research "$GAME" v30d /path/to/new-directory` takes an unmodified original and saves the executable, edit map and verification results in a new directory.

See the [methodology](docs/methodology.md), [stock thread replays](docs/v30d-workers.zh-CN.md) and [development history](docs/optimization.zh-CN.md) for further detail.

Original patch code and supporting materials use the [MIT license](LICENSE). This is an independent, unofficial project. The repository contains no game executable, assets or saves. Stellaris and its content belong to their respective owners.
