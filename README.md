# StellarisAya

[简体中文](README.zh-CN.md) · [v17 results](docs/v17.md) · [Development method](docs/methodology.md) · [v9 engineering](docs/engineering.md) · [v9 benchmarks](benchmarks/README.md)

**Current research uses the local full-DLC setup. The installer still defaults to v9.** The [local research log](docs/optimization.zh-CN.md) separates function proofs, replay of external responses and native timings. [K and E](docs/register-paths.zh-CN.md) change only register computations. [T](docs/word-steps.zh-CN.md) also preserves individual instruction addresses and lengths. [H](docs/bridge-roots.zh-CN.md) and [I](docs/page-roots.zh-CN.md) have identical executable code with different unwind metadata. Each report includes commands for a fresh, isolated output directory via `aya.py research`.

[v29cb results](docs/flag-carry-product.zh-CN.md) cover six fixed full-DLC histories. The two paired 2307 trials took 1.62% less time than stock and 9.99% more than v9. Recompute the [six comparisons](evidence/v29cb-six.json) and [timing summary](evidence/v29cb-screen.json) with `python3 -B -m benchmarks.six_histories` and `python3 -B -m benchmarks.carry_game`. The local capture tools under `.local-dev/` and `static-recompile/` and the original saves are outside this repository.

The [v23 comparison](docs/v23.zh-CN.md) retains both improvements over stock and regressions against v9. The [clock experiment](docs/clock-observations.zh-CN.md) distinguishes two stock histories and tests replay with common responses. The v20 commands below reproduce earlier work.

After [setup](#build-and-verify), run these commands from the directory containing `aya.py`. The first recomputes the published measurements. The others use your own Linux executable without installing or launching it.

```bash
python -m benchmarks.v17
python aya.py verify "$GAME" --v20
python aya.py build "$GAME" --v20
```

Verification covers all 51 v20 edits. Add `--native-unwind` to the verify command to test the system unwinder. The [offline receipt](evidence/proof-receipt-v20.json) summarizes search proofs, comparisons with stock, caller checks and historical counterexamples. The [technical report](docs/v17.md#induction-for-arbitrary-lengths) explains the original memory and lifetime assumptions.

Earlier work covers [ordered writes](docs/ordered.md), [overlap checks](docs/v11.md), [stack aliasing](docs/v11s.md) and [v13 function contracts](docs/v13.zh-CN.md). The following charts, output digest and default commands describe v9.

## Default version (v9)

StellarisAya is a source-only performance patch for **Stellaris 4.6.2 on Linux x86-64**. Version 9 speeds up the simulation and keeps the fleet selection improvements from v8.

On a save from 2310.03.25, `one_year` was **13.07% faster** than the original game. Against Aya v8, four direct pairs went from 52.0330 to 49.5355 seconds, a **5.04% gain**. Over twelve pairs using the earlier procedure of selecting fleets and then clearing the selection, times fell from 51.3065 to 48.9210 seconds, a **4.88% gain**. All times are medians. Paused with 65 objects selected, window updates took 9.92% less time than on v8. See the [measurements and methods](benchmarks/README.md) for other campaign dates and ordinary play.

![Time per year on the 2310 save across six launches of each build](benchmarks/simulation-year.svg)

## What changes

Computing an economy, checking script conditions and drawing a fleet panel repeatedly touch the same low-level operations. Aya compiles small replacements in C++20 and x86-64 assembly and links them into a local copy of your executable. The patch contains no tests for specific saves, dates or empires.

- **Looking up a modifier** works like searching a list from the top. Aya compares several IDs at once. It skips a group only when every ID differs. If two rows match, the first still wins.
- **Checking ship rarity** can stop early on an empty list of timed modifiers. For up to four modifiers, Aya first checks whether any registered name could have the requested length. Possible matches retain the original order and validity checks.
- **Copying modifiers** can process four records together when the destination is empty and has room. Aya checks the actual category flags and preserves the original order, padding and ownership rules. Merging skips redundant writes of a usage bit that is already set.
- **Script conditions** still run in the same order. When the standard validator receives a constant zero scope mask, its result is known. The game still executes the trigger itself.
- **Distance calculations** start integer square root iterations closer to the result using the highest set bit. The original integer division and rounding rules are preserved.

The [engineering report](docs/engineering.md) maps all 35 edits to their functions, explains the assumptions and shows when the original code handles a case. The patch keeps the game's AI, task scheduling, RNG, event processing and window refresh frequency intact.

## Compatibility

| Requirement | Supported configuration |
|---|---|
| Game | Stellaris 4.6.2, checksum `9281`, build `27144646` |
| Platform | Linux x86-64, native ELF, SSE2 |
| Original SHA-256 | `b9ff7e827915ac048ed02a2837980c1b04df959a773563e71fbf9c564688efb1` |
| Patched SHA-256 | `da7ea1a6d57ea4445460715e658d37223ba274bb50411cc158884547ebde5975` |

**Linux only.** This release includes no Windows implementation and has not been tested on Windows. Anyone porting it to Windows is responsible for implementing and validating that port.

You must supply your own original executable. This repository contains only patch source, its checks, and supporting documentation and measurements. The tools reject other input hashes and only publish an output that matches the tested build. Multiplayer, other game versions and arbitrary mod combinations are unverified.

## Build and verify

The reference environment was Debian 13 x86-64, GCC/G++ 14.2.0, GNU binutils 2.44, Python 3.13 and `libz3-4` 4.13.3. Use Python 3.11 or newer with assertions enabled. A different compiler can produce a different binary even when the source is identical.

Run the standalone commands below from the directory containing `aya.py`. Set `GAME` to the original executable on your system.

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

`build` writes `build/v9/stellaris` after checking its digest and ELF layout. `verify` rebuilds in a temporary directory, runs fixed-width proofs and compares the original and patched instructions in Unicorn. Both commands leave the game installation untouched. Neither starts the game.

Optionally run `python aya.py verify "$GAME" --native-unwind` to test system exception handling and signal unwinding in a temporary C++ program. The temporary directory must permit execution. See the [native test notes](docs/engineering.md#system-unwinding-and-cleanup).

When upgrading from a recognized v8 installation, use the same commands and the installed executable path. Aya reads its verified original backup and leaves the previous `build/stellaris` intact. If the backup is missing, recover the exact original before upgrading. Each installer uses its own backup directory.

## Install or restore

Close the game. Keep a separate copy of important saves. Run installation as your normal user.

```bash
python aya.py install "$GAME"
python aya.py status "$GAME"
```

The installer verifies an independent read-only backup at `~/.local/state/StellarisAya/<original SHA-256>/stellaris`, then atomically replaces the executable. It leaves saves, assets and configuration alone. To switch back while the game is closed, run

```bash
python aya.py restore "$GAME"
```

After a game update, check `status` again. If the hash is unknown, keep the updated executable and wait for a matching patch. A build or restoration refusal protects against replacing an unrelated version.

## What was verified

**A conditional counterexample remains.** Delaying an original same-value marker store past a bit clear can change the text returned by the game's formatter. The offline verifier reproduces this result using modeled publication order. Whether a live game permits that overlap remains open. See [the example and the proof boundaries](docs/structural.md).

The [address and pool checks](docs/engineering.md#store-destinations-and-pool-reuse) found no overlap in 104,741,774 observed candidate writes. Allocation counts varied even between original runs. With normal workers, all three original/v9 pairs diverged. Earlier original runs matched v9 through each first difference. These observations leave scheduling and untested paths open.

- **Definition flags.** [Reconstruction and hardware observations](docs/engineering.md#flag-writes-from-startup-through-saving) cover all 47,443 rows at load in three campaigns. The [2310 control runs](evidence/writer-controls.json) retain a difference in the timing of a repeated clear. Concurrent changes to another bit remain a condition on the proof.
- **Additional campaign from 2274.** With AI and workers off, 35,994 ticks and ten annual manual saves matched. With AI on, two fleet positions occurred on both the original and v9. Strict comparison retains differences in autosaves. See the [limits and unresolved observations](docs/engineering.md), [run records](evidence/quality.json) and [additional autosave comparisons](evidence/observer.json).
- **Ten years, tick by tick.** From 2310.03.25 to 2320.03.25 the original and v9 matched byte for byte on 36,000 ticks, 2,509,980 country controller records and the decompressed `gamestate` and `meta` of all ten annual saves. This test disabled AI and task workers to control execution order.
- **AI on, task workers off.** Six independent ten-year runs from 2200 produced [two histories](evidence/serial-ai.json). Both occurred on the original. Both v9 runs matched one original on every tick and annual save. The instrumented build matched two other originals. This sample cannot establish whether branching probabilities changed.
- **Normal AI and task workers.** Both builds completed ten continuous years and loaded each other's final save. A separate instrumented build checked all 35 edits on identical inputs within a single process. It reported no mismatches in 51,783,481,014 checks over ten years. This build was excluded from timing.

The [engineering report](docs/engineering.md#what-the-tests-establish) distinguishes matching controlled simulations from checks on individual operations in a running game with normal AI. Two independent sessions can diverge even on the original build.

To check the installer on disposable fixtures or regenerate the benchmark summary without a game installation, run

```bash
python -m unittest discover -v
python benchmarks/simulation.py
```

## License

[MIT](LICENSE) covers the original patch code and accompanying materials. Stellaris and its game content belong to their respective owners. StellarisAya is an independent, unofficial project.
