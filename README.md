# StellarisAya

[简体中文](README.zh-CN.md) · [How the patch works](docs/engineering.md) · [Benchmark and raw data](benchmarks/README.md)

StellarisAya is a source-only performance patch for **Stellaris 4.6.2 on Linux x86-64**. It targets the slowdown that persists after selecting a large group of fleets, even while the game is paused.

In a save with 1,358 military ships, the galaxy view updated at approximately **5.0 → 18.4 FPS** with the selection held and the clock paused. At fastest speed with the same selection, 30 game days took **80.04 → 24.61 seconds**. With the selection cleared, `one_year` went from 55.27 to 51.33 seconds. These are medians from five runs per build on one machine.

![Window update intervals for the original and patched builds, in milliseconds](benchmarks/frame-times.svg)

## Why a paused game can be slow

Pausing stops the simulation clock. The fleet view still checks whether ships can be upgraded or reinforced and recalculates totals. On the test save, a single update could trigger hundreds of thousands of searches for modifiers. Aya compiles small replacements in C++20 and x86-64 assembly and links them into a local copy of your executable.

- **Looking up a modifier** works like searching a list from the top. Aya compares several IDs at once. It skips a group only when every ID differs. If two rows match, the first still wins.
- **Checking ship rarity** can often stop early. If a ship has one timed modifier and its registered name has the wrong length, that name cannot be the one requested. Ambiguous cases retain the original ordering and validity checks.
- **Copying modifiers** normally calls two general insertion routines. When both lists have space, adding to the end moves no existing elements. Aya writes the same ID and record in the same order. If either list is full, the original routines handle growth.

The [engineering report](docs/engineering.md) maps all 19 edits to their functions. It explains why the changes preserve gameplay results under the stated assumptions, including the cases where an optimization must give way to the original logic.

## Compatibility

| Requirement | Supported configuration |
|---|---|
| Game | Stellaris 4.6.2, checksum `9281`, build `27144646` |
| Platform | Linux x86-64, native ELF, SSE2 |
| Original SHA-256 | `b9ff7e827915ac048ed02a2837980c1b04df959a773563e71fbf9c564688efb1` |
| Patched SHA-256 | `07628dd1c4abbec8f35a196a5d96ff3116126f3123a6ca5b827c686a6f5c223b` |

**Linux only.** This release includes no Windows implementation and has not been tested on Windows. Anyone porting it to Windows is responsible for implementing and validating that port.

You must supply your own original executable. This repository contains only patch source, its checks, and supporting documentation and measurements. The tools reject other input hashes and only publish an output that matches the tested build. Multiplayer, other game versions and arbitrary mod combinations are unverified.

## Build and verify

The reference environment was Debian 13 x86-64, GCC/G++ 14.2.0, GNU binutils 2.44, Python 3.13 and `libz3-4` 4.13.3. Use Python 3.11 or newer with assertions enabled. A different compiler can produce a different binary even when the source is identical.

Run from the repository root. Set `GAME` to the original executable on your system.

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

`build` writes `build/stellaris` after checking its digest and ELF layout. `verify` rebuilds in a temporary directory, runs fixed-width proofs and compares the original and patched instructions in Unicorn. Both commands leave the game installation untouched. Neither starts the game.

## Install or restore

Close the game. Keep a separate copy of important saves. Run installation as your normal user.

```bash
python aya.py install "$GAME"
python aya.py status "$GAME"
```

The installer verifies an independent read-only backup at `~/.local/state/StellarisAya/original/<original SHA-256>/stellaris`, then atomically replaces the executable. It leaves saves, assets and configuration alone. To switch back while the game is closed, run

```bash
python aya.py restore "$GAME"
```

After a game update, check `status` again. If the hash is unknown, keep the updated executable and wait for a matching patch. A build or restoration refusal protects against replacing an unrelated version.

## What was verified

Two controlled ten-year runs matched at **36,000 simulation ticks** and **2,509,980 country-controller records**. The complete `gamestate` and `meta` contents matched at all ten annual checkpoints across five controlled runs. With normal AI and task threads, a separate comparison build recorded **48,138,138,357 checks and zero mismatches** at the edited sites. Independent games with AI enabled can diverge even between two original runs. See [evidence and limitations](docs/engineering.md#what-the-tests-establish).

To check the installer on disposable fixtures or regenerate the benchmark summary without a game installation, run

```bash
python -m unittest discover -v
python benchmarks/report.py
```

## License

[MIT](LICENSE) covers the original patch code and accompanying materials. Stellaris and its game content belong to their respective owners. StellarisAya is an independent, unofficial project.
