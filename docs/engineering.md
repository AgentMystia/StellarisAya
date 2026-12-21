# Why the patch preserves gameplay results

[StellarisAya](../README.md) · [简体中文](engineering.zh-CN.md) · [Benchmark](../benchmarks/README.md) · [Validation data](../evidence/linux.json)

**Engineering conclusion.** For the identified Linux 4.6.2 executable, valid game objects and identical inputs at the edited sites, the evidence supports treating the patch as behavior-preserving. The critical results are which row wins, whether a lookup succeeds, what bytes are appended, which fallback executes, and which state the rest of the game receives. The checks below cover those results at three scales, from individual instructions to ten years of saved game state.

## Why fleet selection stays expensive

The test selection contained 65 objects, including all 52 military fleets and 1,358 military ships. On each refresh the fleet view checked upgrade and reinforcement actions and recomputed totals. Pausing the clock left this work active.

In 520 sampled main-thread stacks, 484 included the fleet view, 345 included action buttons, 209 passed through the rarity query, 158 included reinforcement handling and 122 included a summary row. A stack can appear in several groups. In a separate nine-second profile with 17,851 samples, the two economy routines accounted for 25.80%, the rarity routine itself for 9.16% and the naval capacity routine for 7.89%. An additional 30.59% landed in libc, much of it in byte comparisons.

The following counts are medians per window update across 24 paused intervals in a separate instrumented run. A query can inspect thousands of rows.

| Selection | Rarity queries | Category ID queries | Resource ID queries |
|---|---:|---:|---:|
| Galaxy, cleared | 0 | 0 | 0 |
| One military fleet | 2,645.5 | 16,795 | 16,795.5 |
| 51 military fleets in one system | 26,910 | 450,088 | 403,202.5 |
| Galaxy, 65 objects | 26,957 | 451,147 | 404,261 |

The last row represents roughly 58 million name-table visits per update using just the first 2,167 positions of each original rarity search. The patch reduces work inside a lookup. The game continues to decide when to refresh each row.

## Exactly what changed

These are descriptive function names. Addresses are hexadecimal offsets relative to the executable's load base. The first column gives the enclosing function entry. The [site table](../patcher/build.py) also records the exclusive end of each edit and both continuation addresses.

| Function entry | Patch site(s) | Work the player triggers | Why the result survives |
|---|---|---|---|
| `1076110` | `10761b7` | Determine a ship's rarity | Reject impossible names early. Keep the first exact name, then use the game's own validity and membership tests. |
| `de0a20` | `de0a90` | Look up an economic category modifier | Skip 16 or 8 absent IDs at a time. Keep the first matching index. |
| `de1a70` | `de1ae0` | Look up a resource modifier | Same search rule. The game still fetches and clamps the value. |
| `a37c90` | `a37dd0` | Combine a modifier with an existing one | Find the same destination row. Addition and missing-row insertion remain intact. |
| `a37fc0` | `a38010` | Find the row for a scaled modifier | Skip groups of eight misses. Scaling, rounding and storage stay in the original code. |
| `1ca2ae0` | `1ca2b00`, `1ca2c00` | Resolve two successive ship modifier keys | Both searches keep their own keys, exits and order. |
| `14e72b0` | `14e78d0`, `14e7ae0`, `14e7c60`, `14e7ef0` | Account for naval capacity | Search the same IDs `FC`, `DD`, `DE`, `179`. All capacity arithmetic is unchanged. |
| `1528d50` | `1528dd0`, `15290b0` | Resolve cost modifiers | Preserve the index or the missing-key path. |
| `12c1ae0` | `12c1b10` | Look up a cost adjustment | Return to the existing cost calculation with the same row. |
| `12e85d0` | `12e8930` | Find a modifier while evaluating costs | Skip only proven misses. The caller still computes the amount. |
| `12e8050` | `12e8370` | Find another cost modifier | Preserve the first hit, including repeated IDs. |
| `2d7f290` | `2d7f2f0` | Check a 16-bit flag | Compare eight words, retaining the original element index and success test. |
| `a2acb0` | `a2ae16`, `a2ae3b` | Copy selected modifier records at unit scale | Read the ID directly from the loaded record. Append in place only when both arrays have room. |

Together these are 19 edits in 13 enclosing functions. The benchmark measures their combined effect. Sample percentages do not identify the exact speedup contributed by any individual edit.

## Three local correctness arguments

### 1. The first match still wins

Suppose two rows have ID 7, with values 10 and 90. Returning the second row would change the result even though the ID looks correct. The [SSE2 scanners](../patches/loops.S) keep an invariant at every block boundary. Every earlier element is known to differ from the requested key.

`PCMPEQD` or `PCMPEQW` produces one all-ones or all-zero lane per element. OR and a byte mask distinguish an entirely empty block from a possible match. Only an empty block advances the cursor. A possible hit restarts scalar comparison at the **beginning of that block**. The first matching row wins, regardless of duplicates or lane order. Only complete blocks are read. A short tail stays scalar. The 32-bit searches use byte offsets while the flag search uses element counts.

### 2. A ship can rule out a name without choosing a different row

The save had 3,320 registered modifiers and just 3,305 distinct names. Choosing an arbitrary row from a name index would be unsafe. For example, a disabled first row and a valid duplicate must still produce the original first-row outcome.

[The name lookup](../patches/rarity.cpp) uses a necessary condition for success. If a ship has exactly one applied timed modifier, the first valid result must be that very object. An absent pointer or different byte length rules it out. Before reading the object's length the patch establishes its identity in the registry. An address probe can prove presence even in an unordered table. A failed probe falls back to a scan. A match of the low 32 bits only requests a full pointer comparison.

When a match remains possible, the search proceeds in table order, checks equal length and compares every byte, including embedded zeroes. The game retains its disabled flag check, null object, membership test and string cleanup. Only the final membership result is observable on an early negative path. This relies on the built-in validity queries having no side effects. Nothing is cached across ships, frames or saves.

### 3. Appending has no elements to shift

The unit-scale copy loop already holds the 16-byte source record. The ID occupies bytes 8 through 11. Moving those bits directly into an integer register gives the same signed key as spilling the record to the stack and reading it back. The original include and exclude masks still decide whether it is copied.

For a list of length `n`, appending at index `n` leaves zero later elements to shift. With spare capacity in **both** arrays, the replacement stores the 4-byte key, increments its length, stores the 16-byte record and increments its length. Each list keeps its own length. When either array needs growth, the patch reconstructs the stack copy and enters the original two insertion calls. Allocation, non-unit multipliers and overflow handling are unchanged.

## Binary integration

[The builder](../patcher/build.py) checks the input SHA-256, compiles the patches and resolves their branches at fixed relative addresses. It places 2,366 bytes of new code in unused space on the last executable page. No additional executable page, writable code, new import or persistent state is needed.

The loops run inside existing stack frames. [The unwind builder](../patcher/unwind.py) derives their frame rules from the original entry PCs. It preserves the contents of two adjacent NOTE ranges under one program header, uses the freed slot for a read-only load segment, and redirects the unwind index. All 147,531 original index entries remain, plus 18 for the new code. [Layout checks](../verification/layout.py) compare bytes outside allowed ranges and track scratch-register uses along both outgoing branches up to a definition or ABI boundary. The final SHA-256 must match the tested file before it is offered for installation.

## What the tests establish

| Layer | Evidence | Scope |
|---|---|---|
| Fixed-width arithmetic | [14 Z3 checks](../verification/proofs.py) found no counterexample. An intentionally omitted vector group did produce one. | Properties of the algorithms and widths modeled |
| Executable instructions | [241,581 original vs. release cases](../verification/blocks.py) and 118,701 extra cases on the comparison image | Real instruction intervals in Unicorn, with a byte-equality model at the external libc `bcmp` boundary |
| Sensitivity | [Four injected errors](../verification/negative.py) were detected in emulator memory | Missed ID, missed name, corrupted append and wrong extracted key |
| Controlled simulation | 36,000 matched ticks and 2,509,980 country-controller records | Same sampling point in the original and patched game |
| Saved state | Ten annual checkpoints matched across all five controlled runs | Entire decompressed `gamestate` and `meta` entries |
| Normal AI and default task threads | 48,138,138,357 site checks, zero mismatches | Identical inputs within one [comparison build](../verification/shadow.py) |

### Controlling time and randomness

The baseline began at 2310.03.25, tick 6. Runs restored the saved random seed using `-loadrandomseed`. With AI and task threads disabled for this control and `-threads=1`, two original sessions and a patched session each advanced continuously for ten years. Reloading every year could reset scheduling state. Each year the game saved a checkpoint without restarting. The ten `gamestate` entries totaled 672,098,333 bytes and the ten `meta` entries 10,480 bytes. No fields were discarded.

One asynchronous daily sample appeared to differ. The random counter advanced twice within the same tick, so tick number alone did not fix the observation point. Two additional runs sampled immediately before the same tick increment at `0xb996f0`. The global random state, full country IDs, private and synchronized streams and weekly, monthly and yearly countdowns matched on every tick. Their annual checkpoints also matched the first three runs. Both tick traces had SHA-256 `9e788e22c69dabf1e84f0b0718f3707e8dd814bcf91584ef5b20b98d732a742f`.

### Normal AI and player orders

Two unmodified AI runs began to diverge on day 26. Requiring independent AI games to end identically would fail the original against itself. Instead, the separate comparison image executed both versions of the changed operations on the same inputs and committed each game-side effect once. For append verification the original routines worked on temporary storage. The public performance build contains no comparison counters.

All 19 sites ran. Key extraction and append each accounted for 20,566,880,199 checks. These counts include repeated operations on the same data. Two sites (`cap_179` and `cost_3`) saw only misses in the live comparison, and no live append needed growth. The offline cases explicitly cover hits, growth, duplicate keys, unaligned data, guard-page boundaries, name collisions and disabled entries.

A move order to the same screen pixel once produced slightly different world coordinates, also reproducible between original runs. With matching world coordinates, the immediate and one-year saves matched. A return order for 51 fleets consumed 102 global random draws on each build and matched at 360 daily checkpoints and at one year. Faster frames can affect camera timing and the world position selected by a click.

### Reproduction and limits

`python aya.py verify "$GAME"` reproduces the local proofs, two instruction suites and error injection with the original ELF. The full simulation and performance results are recorded observations on a private save. [The evidence file](../evidence/linux.json) contains checkpoint digests, the save fingerprint and per-site counts. The three counts per site are hit or fast path, miss or fallback, and mismatch. Only the aggregate data are published.

The argument assumes well-formed arrays and stable, readable records, valid capacities, ordinary built-in object behavior and the exact supported binary. It does not cover invalid memory, concurrent mutation, different executables, every possible save, multiplayer synchronization or every mod. Timing, instruction counts and unused temporary registers can change. The patch leaves scheduling, RNG routines and gameplay formulas in their original locations.
