# Fleet selection benchmark

[StellarisAya](../README.md) · [简体中文](README.zh-CN.md) · [Measurements](measurements.tsv) · [Calculation](report.py)

The clearest difference was in a crowded fleet view. With the clock paused, the original took 201.414 ms per window update and Aya took 54.304 ms. With the selection cleared the difference was 0.025 ms, at a 90 Hz presentation ceiling. The patch still leaves visible stalls.

![Frame intervals measured on Linux, lower is better](frame-times.svg)

## Results

Each entry is the median of five process-level results. Savings are `100 × (1 − patched median / original median)`. The last column counts pairs in which the patch took less time.

| Scene or operation | Unit | Original | Aya | Less time | Faster pairs |
|---|---|---:|---:|---:|---:|
| Galaxy, no selection | ms | 11.136 | 11.111 | 0.22% | 4/5 |
| Box selection, peak frame | ms | 451 | 159 | 64.75% | 5/5 |
| Galaxy, 65 selected, paused | ms | 201.414 | 54.304 | 73.04% | 5/5 |
| Same, p95 | ms | 205 | 56 | 72.68% | 5/5 |
| Same, p99 | ms | 207 | 58 | 71.98% | 5/5 |
| System, one fleet | ms | 19.377 | 14.556 | 24.88% | 5/5 |
| System, no selection | ms | 12.621 | 12.173 | 3.55% | 5/5 |
| System, 51 fleets | ms | 205.522 | 57.767 | 71.89% | 5/5 |
| Galaxy, 65 selected, fastest speed | ms | 214.418 | 66.707 | 68.89% | 5/5 |
| Same, p95 | ms | 225 | 77 | 65.78% | 5/5 |
| Fastest speed, 30 days with selection held | s | 80.039 | 24.606 | 69.26% | 5/5 |
| `one_year` with selection cleared | s | 55.270 | 51.328 | 7.13% | 5/5 |

## Test conditions

- Native Linux x86-64, Stellaris 4.6.2 build 27144646. Ryzen 9 9955HX3D, GeForce RTX 5090 Laptop GPU, isolated gamescope desktop, 2560 × 1440, VSync and a 90 Hz limit.
- Same manual save at 2310.03.25, tick 6, in separate sessions. See [file fingerprints](../evidence/linux.json). Default task threads and normal AI were enabled for timing. Only one game process ran at a time, without a debugger, sampler or comparison counters.
- The galaxy selection contained 52 military fleets, 7 science fleets, 1 construction fleet, 1 transport fleet and 4 starbases. The military fleets contained 1,358 ships. The dense system held 51 military fleets with 1,357 ships. The save was unusually heavy on one rarity modifier, so other fleets may see smaller gains.
- Five pairs used alternating order AB, BA, AB, BA, AB, with A original and B patched. Each row of the [TSV](measurements.tsv) combines a year session and a play session. The ten rows represent 20 independent launches. Both builds used matching selections and ordering.

## Measurement protocol

1. For each year session, pause at galaxy scale. Measure the cleared view, then repeat a box drag three times. For each drag, record the longest window update interval in its gesture window. Take the median of those three maxima. Combine the three six-second post-selection windows to calculate the mean, p95 and p99 intervals for that session.
2. Clear the selection. Use the game log's reported duration for `one_year`. Each run had one event choice. The original ranged from 54.695 to 55.800 seconds and the patched game from 51.121 to 51.880 seconds.
3. For each play session, measure a single fleet, an idle system and the 51-fleet selection. Return to the galaxy view and retain all 65 objects while advancing at fastest speed until 2310.04.25, tick 6. Elapsed times ranged from 79.412 to 80.140 seconds and 24.573 to 24.664 seconds respectively.
4. Reduce each metric across the five processes for each build. For approximate FPS, divide 1,000 by the mean interval in milliseconds for the corresponding session. Compare time saved using the medians in the table.

The window-update signal came from XDamage notifications. It includes UI work and presentation waits and cannot isolate mouse-to-display latency. The 30-day test includes the continuing cost of the selected fleet view. The cleared `one_year` run uses a different workload. Neither result predicts a universal simulation speedup. Five pairs and one save provide descriptive evidence only.

## Check the numbers

From the repository root, `python3 benchmarks/report.py` recalculates the table, checks the SVG against the TSV and totals the per-site comparison counts. Use `--write-chart` to regenerate the figure. These commands use only the Python standard library. The TSV records process-level summaries. Individual frame events and the original save are outside the published dataset.
