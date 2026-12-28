# How we evaluate an optimization

[简体中文](methodology.zh-CN.md) · [v17 results](v17.md) · [Earlier benchmarks](../benchmarks/README.md)

The player should spend less time doing the same work under the same rules. A change needs separate answers about observable behavior, end-to-end performance and readiness to become the default.

The [v30d decision](v30d-release.zh-CN.md) gives priority to equivalence with stock. Two imposed interleavings produce the original behavior on v30d and different results on v9. This is the reason for changing the default. Report elapsed time against both references separately. The performance criteria following v17 below describe the earlier evaluation.

## Establish the reference

Record the platform, game build, input and executable hashes, starting date and tick, AI and worker settings, selected objects, command sequence and timing boundary. Use a new process and an isolated copy of the save. The unmodified build supplies reference behavior. Compare with v13 to measure the v17 increment and with v9 to check for a release regression.

Find the earliest call where outcomes differ. Keep a small reproducer, the stock observation, any substituted calls and unresolved assumptions. Check arithmetic order, RNG stream and draw count, the next draw, short-circuit order, callback-visible writes, lifetime, faults and cleanup. Two matching end saves can conceal a different value read inside a callback.

Write down each fast path's preconditions and prove them at real callers. Preserve original behavior elsewhere. Inspect the final linked branches, tables, memory accesses, live registers and unwind metadata. Deliberately break guards, first-hit handling and flags to make sure the checks catch those errors.

A proof for arbitrary play needs corresponding initial states and a step argument. The same external inputs must yield identical observable results and corresponding successor states. Include save/load, mod callbacks, synchronization, failure and termination. Time and scheduling matter when they affect decisions. Preserve alternative histories and account for their probabilities. One observed matching schedule gives evidence only for that schedule.

## Select one experiment

1. Choose a reversible change. State a falsifiable hypothesis, benefit target, sample cap and stopping rule up front.
2. Profile the same player task. Restrict samples to the annual window. Report the thread, module, denominator and lost samples. Keep diagnostic runs apart from timing runs. Follow worker dependencies on the critical path without double-counting waits. Check debugging symbols against the build ID of the library actually loaded at collection time.
3. With a critical-path fraction f and a local speed factor s, the estimated overall time ratio is `1 − f + f/s` if the rest stays fixed. Account for guards, fallback, code placement and dependency stalls. A sampled instruction share alone cannot establish removable cost.
4. Measure the full caller against repeat runs of the same build. Try mixed inputs, misses, duplicate keys, tails, page crossings and fallback. Stop when the benefit disappears at the caller. Emulator time measures the cost of verification.

## Measure comparable work

Start with an empty selection. Take one in-game `Performance run took` value per uninstrumented process. Balance the launch order within a save, for example A C C A. Fix pairs in advance. Each control may serve once within a comparison. Verify input, mode, start and end snapshots, decisions and effects. Report missing runs and mismatches. Keep natural scheduling results separate from the matched subset.

- `serialtime` keeps AI on and disables workers in the game in addition to setting `-threads=1`.
- `tasktime` disables AI and keeps workers on with the default thread count.
- Ordinary play keeps both enabled. Paused selection tests measure frame intervals separately.

Report raw times, paired changes, medians, slow tails and within-build range divided by the median. Elapsed change is `C/A − 1`, throughput change is `A/C − 1`. The process pair is the independent unit. Days and frames within a process do not increase the pair count. Specify whether an interval estimates a mean or a median. One pair merits raw values only. With two pairs, percentile bootstrap endpoints repeat the observations.

Previous small-change trials capped sampling at eight pairs. Changes with mixed signs, intervals spanning zero or effects within repeat noise were dropped. Do not add rounds to obtain significance. Retain raw observations and predefine any exclusions. A short host-load sample at launch only provides context.

## Decisions after v17

Keep v17 as a candidate. The [offline receipt](../evidence/proof-receipt-v17.json) covers a base matrix of 35,266 normal and 1,724 fault cases at SIMD sites and 7,038 normal and 612 fault cases at scalar sites. Additional tests include 4,608 block masks and page boundaries. The decoder rejected 327 mutations, with 90 differences also demonstrated in emulation.

Using **all main-thread samples in the annual window**, libc accounts for 8,316 of 250,120 samples (3.32%) in the first save. Its largest symbol, memmove, has 1,092 (0.44%). In the second save, 337,813 samples include 59,997 in patch code (17.76%), 7,393 in the trigger loop (2.19%), 5,411 in scope dispatch (1.60%) and 10,265 in libc (3.04%).

Defer next-child prefetch. The worker-enabled sample had 1,186 of 2,844 observations with a next child, or 431 of 935 on the main thread alone. This time-weighted sample cannot bound the serial benefit. A common-type shortcut slowed mixed inputs. A coordinate transformation saved about 27% locally but showed opposite signs across yearly runs. Merge prefetch also changed sign. Eight exploratory window read-ahead comparisons shared seven distinct controls.

Profile a fresh workload before selecting another site. Replacing v9 requires reviewing four starts (2200, 2274, 2310, 2320), late histories, default-thread years and a decade, and both all-run and matched-run performance against v9. Missing evidence leaves a check open. See the [historical gate](../verification/v11_evidence.py).

## Public records

Each annual row in [the data](../benchmarks/v17-runs.json) represents one launch. File hashes cover the original bytes. Snapshot and ordered decision/effect list digests are SHA-256 over the UTF-8 encoding of Python `json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)`. The [report](../benchmarks/v17.py) checks pairing and arithmetic. Private saves and logs remain local, so the public summaries alone cannot reproduce complete game histories.
