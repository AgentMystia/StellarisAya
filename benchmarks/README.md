# StellarisAya v9 performance

These measurements belong to v9. See [v30d vs stock](v30d-stock.zh-CN.md) for the current default and [paired readings](v30d-stock.csv).

[Project](../README.md) · [简体中文](README.zh-CN.md) · [Recalculate](simulation.py) · [Historical v8 results](v8.md)

On the 2310.03.25 save, v9 was **13.07% faster** than the original. Compared with v8, running `one_year` directly after loading the game yielded a **5.04% gain** across four pairs. The original benchmark procedure with the selection made and then cleared gave **4.88%** across twelve pairs. The results fall on both sides of 5%.

![All 18 independent launches in the three-build rotation, in seconds](simulation-year.svg)

## Annual simulation

Times are medians across fresh game processes for each build. The initial rotation covered all six launch orders. The repeat alternated which of v8 and v9 started first. The first two rows use the same v9 processes with different baselines. The combined row counts each v8 and v9 process once. Direct runs omitted the paused box selections and are listed separately. Each trial name links to its individual measurements.

| Trial | Baseline | Baseline s | v9 s | Speed gain | Median paired gain | Faster | ≥5% |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [2310 rotation](simulation-year.tsv) | Original | 55.5135 | 49.0975 | +13.07% | +12.71% | 6/6 | 6/6 |
| [2310 rotation](simulation-year.tsv) | v8 | 51.1760 | 49.0975 | +4.23% | +3.94% | 6/6 | 1/6 |
| [2310 repeat](simulation-repeat.tsv) | v8 | 51.6420 | 48.7980 | +5.83% | +5.99% | 5/6 | 4/6 |
| **2310 after selection** | v8 | 51.3065 | 48.9210 | +4.88% | +4.71% | 11/12 | 5/12 |
| [2310 direct](simulation-direct.tsv) | v8 | 52.0330 | 49.5355 | +5.04% | +5.50% | 4/4 | 2/4 |
| [2200 opening](simulation-early.tsv) | v8 | 4.9940 | 4.9190 | +1.52% | +1.52% | 2/2 | 0/2 |
| [2320 later save](simulation-late.tsv) | v8 | 56.6330 | 53.9285 | +5.01% | +4.47% | 4/4 | 2/4 |

In the twelve pairs, v8 took 50.685–52.369 seconds and v9 took 47.984–51.169 seconds. The median time fell by 4.65%. The paired median gain was 4.71%. The third and tenth observations in sorted order give a 96.14% interval of **3.68% to 6.35%** for that median. The interval includes 5%, so these trials do not establish a consistent gain of at least 5% over v8.

Two v9 processes in the rotation and repeat had two event prompts each. Every other process had one. The first repeat pair was the only one in which v9 took longer, 50.823 seconds versus 50.701 seconds on v8. In the fifth three-build round v9 encountered `syndaw.1025` twice and ended with 69 country controllers. An earlier original-game trial also encountered both prompts on days 831905 and 832025 at tick 2, with the same event IDs (2387 and 2388), option 0 and 69 controllers. Its global random count differed. The measurements include all prompt handling. The earlier trial is excluded from the release timings.

**Direct launches and all 2310 commands.** With no prior selection, v9 was faster than v8 in all four pairs, with a 5.04% gain from median times. Two v8 launches and one v9 launch had two prompts each. Two additional launches between the first two direct rounds used an experimental build. Neither contributed to the release measurements.

As a sensitivity check, we also pooled every v8 and v9 `one_year` measurement on the 2310 save across both protocols. We kept every prompt count. Of 16 pairs, v9 was faster in 15 and gained at least 5% in seven. Median time went from 51.3960 to 48.9525 seconds, a **4.9916%** speed gain. The median paired gain was 4.92%. This post hoc summary weights the protocols by their different numbers of rounds. The primary twelve-pair comparison stands separately. These trials cannot isolate the effect of prior selection on speed.

The 2200 opening campaign was faster in both pairs, with a 1.52% gain from median times. The 2320 save came from ten continuous years in the original game. Across 4 pairs, v9 was 5.01% faster by median times and faster in 4 of those pairs. Both sets used `one_year` directly in galaxy view. These few campaign dates and small samples cannot predict the gains in every situation.

![Performance relative to v8 with one point per pair and a vertical mark based on median times](simulation-gains.svg)

## Fleet panels and ordinary play

Each annual trial in the rotation and repeat included three paused selections, for twelve pairs of process-level measurements. Holding 65 objects selected on v9 gave a 48.78 ms update interval, about 20.5 updates per second. There is still visible lag. In the three-build rotation alone, the original measured 201.12 ms and v9 measured 48.68 ms. The system view and [30 days at fastest speed](simulation-play.tsv) used separate processes. Values are in milliseconds except for the final row in seconds.

| Scene | v8 | v9 | Time saved | Faster |
| --- | ---: | ---: | ---: | ---: |
| Galaxy, empty selection | 11.1160 | 11.1113 | +0.04% | 7/12 |
| Peak during drag | 162.0000 | 150.5000 | +7.10% | 12/12 |
| Galaxy, 65 selected | 54.1505 | 48.7771 | +9.92% | 12/12 |
| Galaxy, 65 selected, p95 | 56.0000 | 51.0000 | +8.93% | 12/12 |
| Galaxy, 65 selected, p99 | 57.0000 | 52.0000 | +8.77% | 12/12 |
| System, one fleet | 14.8851 | 14.0169 | +5.83% | 4/4 |
| System, empty selection | 12.5443 | 12.3226 | +1.77% | 3/4 |
| System, 51 fleets | 58.2118 | 52.9043 | +9.12% | 4/4 |
| Fastest, 65 selected | 66.8305 | 61.3537 | +8.20% | 4/4 |
| Fastest, 65 selected, p95 | 77.0000 | 71.0000 | +7.79% | 4/4 |
| 30 days, 65 selected (s) | 24.6338 | 22.1529 | +10.07% | 4/4 |

With all 65 objects selected, 30 days took 24.542–24.859 seconds on v8 and 22.102–22.267 on v9. The median time fell by 10.07%, a speed gain of 11.20%. Each timer stopped at 300 tick increments. The pause took effect at tick 0 or 2 of the following day. The empty galaxy view was close to the 90 Hz limit. The empty system view was slightly slower in one v9 pair.

## How the runs were measured

* Native Linux x86-64 build 27144646 of Stellaris 4.6.2 on a Ryzen 9 9955HX3D with a GeForce RTX 5090 Laptop GPU. The isolated gamescope desktop ran at 2560 × 1440 with VSync and a 90 Hz limit.
* Each measurement started a fresh process with a private user directory. The game restored the saved random seed with `-loadrandomseed` and ran with normal AI and default task threads. The timing runs used one game at a time with no debugger, sampler or comparison counters.
* The main save starts on 2310.03.25 at tick 6. The initial date, switches, global random stream and 68 country controllers were checked after loading. The UI trials selected the same 65 objects in the same order while paused. Many ships in this save shared one rarity modifier. Different fleets can benefit by different amounts.
* Each primary and repeat trial first measured the idle view, then repeated a box drag three times. The per-process drag peak was the median of the three worst update gaps. Three six-second selection windows were pooled for that process's mean and percentiles. XDamage intervals include UI work and presentation waits. A mean of about 11.11 ms is close to the 90 Hz limit.
* After clearing the selection, each process in those two sets executed `one_year` once. The elapsed time came from that command's single game log entry and includes event prompt handling. The 2310 save took 3,594 tick increments to reach tick 0 of the following anniversary. Normal AI can produce different campaigns, even across independent launches of the original.
* The direct trials in 2200, 2310 and 2320 ran `one_year` in galaxy view without a box selection. The 2200 input came from a new United Nations of Earth campaign started in the original game. The 2320 input came from the original game's continuous ten-year run on the main save. Year 2200 starts at tick 0 and the two later campaigns start at tick 6. Each ends at tick 0 on the next anniversary. The input hashes match the [verification record](../evidence/linux.json).
* The separate play sessions measured a single fleet, an empty system view and a 51-fleet selection. In the galaxy view they kept all 65 objects selected and ran at fastest speed for 30 days. The wall clock started on unpause and stopped when the observer saw 2310.04.25 at tick 6. This timed endpoint was recorded before sending the pause request. The game could advance further while handling that request. Both simulation and UI costs contribute.

## Recalculate

```bash
python benchmarks/simulation.py
python benchmarks/simulation.py --json
```

Run these commands in the directory containing `aya.py` with the Python standard library. The script checks image and input hashes, final ticks, unique process records, complete rounds, launch orders and the plotted measurements. The public data lets you recompute the statistics. Repeating the game sessions requires the same private saves and UI actions. This distribution contains no game assets, saves or original executable.

Speed gain is `100 × (baseline median time / v9 median time − 1)`. Time saved is `100 × (1 − v9 median time / baseline median time)`. The paired median takes the ratio within each round first. The paired interval uses order statistics. Its coverage assumes independent rounds from continuous distributions sharing a median. The results describe this machine and these inputs.
