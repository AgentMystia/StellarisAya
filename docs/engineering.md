# StellarisAya v9 engineering notes

[Project](../README.md) · [简体中文](engineering.zh-CN.md) · [Benchmarks](../benchmarks/README.md) · [Evidence](../evidence/linux.json)

v9 targets the cost of the running simulation. It keeps the fleet selection improvements from v8. The release has no save-specific constants, tunables, background process or state carried from one lookup to the next. The game still decides what to evaluate and when.

## What depends on the save

The 2310 save helped identify expensive operations and measure their cost. For a separate build we kept just 13 files covering the CLI, builder, patch sources and layout checks. With no measurement tables, evidence or campaign files in the source directory, the original ELF produced the same executable byte for byte as the ten-year trial. The running code branches on the current lengths, masks, capacities, method addresses and keys.

For example, the naval capacity keys `0xfc`, `0xdd`, `0xde` and `0x179` are immediate operands in the original comparisons, checked by disassembling those instructions. The trigger index comes from ELF relocations. The bulk copy checks live flags and can resume scalar processing when the observed workload changes. Dates, controller counts and selections belong to the benchmarking tools.

## Where the time went

On the 2310.03.25 save, a 49-second sample of v8 taken around `one_year` covered 456,988 user-mode instruction samples across all threads. Combining modifiers accounted for 4.24%, the main AND trigger for 3.14%, releasing modifiers for 2.73%, filtering copies for 2.72% and the earlier paired append for another 1.10%. The window traversal routine alone accounted for 4.31% of main-thread samples. Each percentage describes time at a sampled instruction. Parallel work and waiting overlap.

Two details guided the changes.

* In a second profile, all 9,056 observations at the copy mask check allowed every category and excluded none. The median observed array length was 203. A definition with zero flags would still fail the check. The new loop checks each definition and leaves the first uncertain group to the existing path.
* The game repeatedly marks a definition as used, even if that bit is already set. Of 5,991 samples immediately following 49 matching OR instructions, 5,971 belonged to just two sites. Testing the bit first at those two sites avoids writing identical data to shared cache lines. It also benefits other threads reading flags on those lines.

The original version and hardware matter. The worker queue had substantial activity but the patch leaves scheduling, atomic operations and random number generators intact.

### What changed in the profile

[Two more profiles](../evidence/profile.json) covered one full year each on v8 and v9. Both ran with normal AI, task workers and one event prompt. The sampler used a 503 μs period and lost no samples. Each group counts the executing instruction, including relocated code and related helpers.

| Location | v8 all threads | v9 all threads | v8 main | v9 main |
|---|---:|---:|---:|---:|
| Total samples | 509,832 | 467,253 | 95,023 | 89,323 |
| Merge modifiers | 25,170 | 11,777 | 1,157 | 564 |
| Filter, copy and append | 22,276 | 10,906 | 1,037 | 450 |
| Copy, drop and count references | 49,037 | 43,606 | 2,347 | 1,531 |
| Logic, validation and scopes | 57,842 | 53,452 | 7,228 | 6,470 |
| Distance calculations | 4,477 | 1,544 | 285 | 103 |
| Window traversal and updates | 6,061 | 5,346 | 6,061 | 5,346 |
| Waiting and the task queue | 33,400 | 31,480 | 5,419 | 5,604 |

Merging and filtering accounted for the largest absolute reductions. Waiting on the main thread rose by 185 samples. The table lists selected groups and some helpers have other callers. Simulation speed is measured in separate runs without a sampler.

## Map of the edits

Offsets are hexadecimal relative to the Linux executable's load base. The [builder](../patcher/build.py) records each exclusive end and the continuation addresses. The table covers all 35 sites.

| Enclosing routine | Edited offsets | Operation |
|---|---|---|
| `1076110` | `10761b7` | Find the first eligible name in the static modifier registry |
| `de0a20`, `de1a70` | `de0a90`, `de1ae0` | Search for category and resource IDs |
| `a37c90` | `a37dd0`, `a37d20`, `a37d66` | Search, append a missing pair and mark the definition |
| `a37fc0` | `a38010`, `a380f9` | Search and mark on the scaled path |
| `1ca2ae0` | `1ca2b00`, `1ca2c00` | Resolve two successive ship modifier IDs |
| `14e72b0` | `14e78d0`, `14e7ae0`, `14e7c60`, `14e7ef0` | Find naval capacity inputs |
| `1528d50`, `12c1ae0`, `12e85d0`, `12e8050` | `1528dd0`, `15290b0`, `12c1b10`, `12e8930`, `12e8370` | Find cost inputs |
| `2d7f290` | `2d7f2f0` | Search 16-bit flags |
| `a2acb0` | `a2adf6`, `a2ae16`, `a2ae3b` | Filter unit-scale records, extract IDs and append the pairs |
| `a2afc0` | `a2b0d9`, `a2b113` | Copy modifier references and transfer name ownership |
| `e9d740` | `e9d770` | Prefetch upcoming references and recognize a no-op release |
| `1248f30` | `1248f82` | Recognize a constant zero scope mask in the standard validator |
| `124ae10`, `2d753c0` | `124ae87`, `2d753da`, `2d75408` | Dispatch child conditions of AND and OR |
| `36136c0` | `3613730` | Read the visibility byte for the standard getter |
| `360d570` | `360da39` | Prefetch a later object within the window update array |
| `1c2b850` | `1c2bb68`, `1c2c703`, `1c2cc61` | Choose an initial estimate for three integer square roots |

## Why the results agree

### Search order and bounds

Two [economy lookups](../patches/loops.S) keep the v8 approach. They OR the results of 16 or 8 simultaneous comparisons, then resume scalar search from the start of the first possible match group. This was faster in the crowded fleet view than packing every comparison result. The remaining 32-bit searches compare eight or sixteen IDs with SSE2. Each 32-bit result is zero or −1. Packing those signed values into words and optionally bytes preserves both values and lane order. The first set bit in the byte mask gives the lowest matching index. For eight IDs there are two bits per ID, so multiplying the bit index by two gives the original byte offset. With sixteen IDs there is one bit per ID and the scale is four. The bit scan runs only for nonzero masks.

After a full miss, a partial tail can be read by sliding the final block back to end exactly at the last element. Every overlapping lane has already missed. Inputs shorter than eight elements stay scalar. The 16-bit flag path keeps v8's scalar replay of a possible hit. Duplicate IDs always select the first row.

The [rarity lookup](../patches/rarity.cpp) checks lengths and full byte strings in order. The measured registry had 3,320 entries but only 3,305 distinct names. A disabled first match must still win over a valid duplicate. The loop tests up to four lengths per iteration. It compares all bytes on the first plausible length before accessing another object.

The original membership check at `1a3d020` compares only the pointer at offset 8 of each 40-byte timed record. An empty list cannot match. For one to four records, the patch verifies each pointer's presence in the registry before checking its name length. Failed address probes fall back to a scan. A low-half match still needs full pointer equality. If none of the registered members have the required length, the lookup takes the original miss branch. On any possible match, the ordered search starts from the beginning. Longer lists go straight to this search. The observed validity methods only read a disabled flag or return false for the null object. The game still constructs the key and cleans up the string.

Early rejection can skip a validity call. The layout checks verify the primary virtual table relocations and method bodies for static modifiers and the null object. One reads the disabled flag and the other returns false. In an emulator experiment we substituted a method that returned true and incremented a counter. With a matching name but no attached modifier, both versions returned the same answer and only the original incremented the counter. Equivalence requires the actual pure methods. Changing the vtables at runtime falls outside the tested configuration.

### Copying and combining modifiers

The [unit multiplier path](../patches/year.S) requires empty destination arrays with enough space, unrestricted masks and nonoverlapping input and output ranges. It checks four signed keys against their live definition flags, then extracts four keys at byte offset eight and copies the complete records. A failed group resumes at its first uncommitted row. No callback runs between the grouped stores. The scalar path handles short arrays, arbitrary masks and capacity boundaries. Allocation and non-unit fixed-point arithmetic stay in the game.

On a missing merge the insert positions are both at the end. The new 16-byte record has the original value, ID and four zero padding bytes. A copied record retains all 16 source bytes. The flag update at definition offset `a8` is an ordinary 32-bit OR with `0x20000000`. If the bit is clear the patch performs the OR. Otherwise the word already equals its post-update value. The localization diagnostic at `e9ced0` still sees the marker. This assumes stable definitions during evaluation, apart from concurrent settings of that same bit.

For a 32-byte reference row, the two direct-copy guards check the exact empty-name and static modifier methods, `a28530` and `a35020`. Both return the supplied pointer. The transfer preserves all five field widths, the empty-name sentinel and three untouched trailing bytes. A run of identity returns keeps the insertion position in a register and updates the length after every record. All other methods still execute, including the native locked increment. The fast release guard accepts only `a35030`, a bare return. The real decrement and recursive cleanup are unchanged. Prefetch hints do not replace the subsequent pointer or virtual method reads.

### Concurrent writes to the usage bit

[Instruction checks](../verification/contracts.py) bind the two edits to the actual base, sign extension, 176-byte stride, operand width, mask, conditional branch and rejoin point. Let `x` be the initial aligned word and `M(x) = x | 0x20000000`. If all competing writers set just this bit, the word remains in `{x, M(x)}` after any number of writes. Even if an ordinary OR reads before another update and writes afterwards, either input produces the same pending value `M(x)`. Once set, no delayed writer of this kind can clear the bit. A miss retains the original OR after a read-only test. On a hit the omitted store would leave the word unchanged. Three [fixed-width checks](../verification/year_proofs.py) verify the local steps of this induction.

Other bits must remain stable. For example, suppose the original reads `0x20000000` and another thread then sets bit 6. A delayed store of the old word could lose this update. Skipping that store would preserve it. A solver control admits this interleaving. This establishes a limit on the argument without claiming a race occurs in the game. The model concerns observed word values and excludes bus traffic, timing and unmodeled synchronization.

The [local observations](../evidence/definitions.json) start in 2200, 2274 and 2310. Each campaign ran three one-year pairs with default AI and task workers. Each tick compared 16 bytes at offsets `9c` through `ab` in 47,443 modifier definitions, including category, minimum multiplier and the full flags word. Rotating hardware breakpoints observed two word assignments, five operations setting additional bits and one table-pointer assignment. Each candidate was observed in each third of a year across three launches.

These eight locations came from 1,014 functions with direct references to the table pointer in the local database. Besides 49 ordinary ORs setting just bit 29, the scan selected explicit base-plus-index stores with displacements overlapping the word and the table-pointer assignment. Passed pointers, rebased accesses and other addressing modes may escape this scan. No inference of universal race freedom follows from a lack of breakpoint hits or agreement at tick boundaries.

The 18 independent launches produced 32,364 paired ticks. The selected fields matched byte for byte at every comparison. In each run one transition of bit 29 from zero to one was visible between successive snapshots. We observed no clearing, no other bit changes and no table-pointer replacement. None of the eight monitored locations was hit during its window. A positive control on the instruction following the tick increment produced all 21,576 expected hits. Arbitrary writes reversed between observations can escape detection. The broader simulation streams diverged in all nine pairs. Timing statistics exclude all runs with breakpoints.

### Flag writes from startup through saving

The rotating test above began after loading. A [second scan](../evidence/fixed-scan.json) found 17 more fixed-displacement stores in the same functions. Five ORs set other bits during registration. Four groups of three ANDs clear bit 2 of definitions 597–599. Fifteen additional instructions have compatible offsets. These row numbers follow from the executable. They are used only in tests.

A [backward analysis](../evidence/writer-origin.json) followed these 15 addresses in both executables. Two writes fit inside newly allocated 696-byte objects. The other 13 use the first argument. Of 30 direct calls found in the local database, eight pass addresses within the caller's own stack frame and one passes a pointer to a fresh 728-byte allocation. This excludes the live definition array for those paths under the ABI, valid allocation lifetimes and intact private stack slots. The remaining 21 calls and any indirect entry still need separate alias checks.

[Seven groups of hardware breakpoints](../evidence/writers.json) covered startup, loading, one year and saving in 21 original/v9 pairs. Each group observed three instruction addresses. The two frequent marker sites were retired on first entry. All other sites in the group stayed armed. The records include pre-instruction operands and calculated results. We checked 19 sampled call chains and 101 distinct caller/target pairs. Indirect calls describe observed targets only.

The [reconstruction](../evidence/writer-replay.json) preserved each group's order and used the observed old values as constraints. One compatible merge produced all 47,443 flags from an independent process for each build and campaign. Excluding fixed offsets leaves five unexplained input values in each run and three additional final mismatches in the two later campaigns. Separate processes cannot establish an actual global order.

Twenty pairs agreed on the ordered observations including tick offsets. In 2310 a repeated clear at `d4f4f6` followed 2,164 ticks on the original and 2,464 on v9. All three words already held `0x20000103`. [Two further original runs](../evidence/writer-controls.json) reproduced the two offsets. In the six pairwise comparisons of these four runs the simulation streams first differed at index 8 or 38. All 21 main pairs agreed on the sampled definition fields at load and year end. All 21 differed in the broader tick stream and annual save.

[Address watchpoints](../evidence/access.json) followed the three words independently of the addressing mode after the first scale marker. Across six processes they recorded 1,116,313 accesses. In 2274 and 2310 a loading thread completed 11 and 17 sets of clears before any observed marker touched those rows during loading. Each build then had 3,757 and 15,063 marker accesses during loading, respectively. The 2310 simulation also reached later, already satisfied clears. The two builds reproduced the previous two offsets in reverse order. A debugger changes scheduling and cannot show every pending store.

In a [separate command test](../evidence/ideology.json) the native `ideology` handler ran with AI and workers disabled for simulation. The opening campaign changed the three words from `0x20000107` to `0x20000103` in order. Both later campaigns already had bit 2 clear. For each pair the post-command year matched on every sampled tick, the annual save and both autosaves. The first attempt on the opening campaign never reached the handler and is recorded separately.

The [word model](../verification/year_proofs.py) admits repeated byte and word clears on an already marked row when all other bits are stable. It requires that no marker read the old set bit 2 and publish it after the first effective clear. A solver witness demonstrates how that could restore the bit. A [separate FIFO model](../verification/marker_litmus.py) gives [counterexamples](../evidence/marker-litmus.json) with a competing bit 6 writer and synthetic shared variables. Neither model proves that such races occur or that the game excludes them.

[Restoring the two original ORs](../evidence/marker-ablation.json) retained the other 33 sites. Each scene used two uninstrumented pairs in reversed order. Relative to v9 the experimental throughput changed by −0.49% in 2200, −10.53% in 2274 and −0.60% in 2310. The 2274 experiment handled three choices per run against one on v9. Both other scenes split their pairwise results. These short tests do not isolate the cost of the stores. The distributed v9 code is unchanged.

### Store destinations and pool reuse

The [address record](../evidence/addresses.json) covers 15 stores whose displacement could reach a flags word. A diagnostic variant of each executable classified the entire store against the current allocation, including unused capacity. The 12 diagnostic runs observed 104,741,774 candidate writes outside the array and 1,016,508 positive controls inside it. None saw an absent table. Of 21 direct calls left open by the allocation and stack checks, 13 were observed. A return address alone cannot identify every caller.

The [pool record](../evidence/pool.json) adds 15 launches. The uninstrumented reference pair in each group is shared with the address study. The object constructor requests 192 bytes aligned to 64. Its first virtual table pointer ends in `4d0` for a page-aligned image base. At the two pauses in each of 42 distinct runs, no aligned live definition row had that suffix. This check works on the last row even where the reference count would fall outside the captured rows. Its use on recycled objects assumes the same type at handoff. Across the pool runs, 4,334,192 fresh and 59,418,147 reused nodes reached 63,752,339 handoffs. The expected type, alignment, reference count and empty lists were observed there. The counters aggregate events. They do not track each object's lifetime or prove a global lock order.

With AI and task workers off, all seven runs per input agreed on the tick stream and annual save. Pool allocations varied. On 2275.01.01 one instrumented original and the instrumented v9 saved at tick 2. The other pool original and both unchanged executables saved at tick 4. Only same-tick archives matched. On the 2310 input the extra pool original received one additional Return key. Both discrepancies are retained.

With AI and workers on, the first original/v9 differences at zero-based indices 234, 78 and 8 were changes in one controller counter while the global counter still matched. Of ten earlier original runs per input under different breakpoint schedules, six, one and one respectively matched every v9 packet through that index. The longest matching prefixes were 244, 178 and 28 ticks. The [prefix comparison](../evidence/prefixes.json) retains shorter matches too. No pair here matched the full year. This establishes a shared observed prefix only. Relative branch frequencies and effects of timing remain unknown.

### Trigger checks and visibility

The linked verifier follows the validation and three logical redirects past their profiler guards. It checks the 64-bit distance, unsigned range test, multiplier, bucket address, complete key comparison, object adjustment and both exits. All 256 bucket values must agree with a fresh selection from the original ELF. This connects the fixed-width proof to the actual operands in each redirect.

The native code constructs and cleans up profiling objects. An active profiler always gets the full check. When profiling is off, the patch recognizes the standard validator `1249a50` and a scope mask getter consisting of `xor eax, eax` followed by `ret`. For a zero mask, `1038ee0` returns true without inspecting the scope. Other masks and custom validators retain their calls. The actual trigger still executes once.

The [builder](../patcher/trigger_slots.py) examines 1,197 standard entry tables in the original ELF. It requires relative relocations and RELRO protection for the relevant slots. Of the 137 tables with constant zero masks, 122 fit in a 256-entry index. The runtime checks the full 64-bit distance from the start of the read-only region before comparing the complete offset at the selected index. The 15 collisions, external tables and any mismatched address take the normal call. This needs no cache of game objects or previous script results. An isolated process also verified memory permissions and relocated methods for all 122 tables.

Under the same conditions, the ordinary AND branch and both OR call sites can call the child condition directly. Adding 16 to the temporary base register makes the original call at displacement `+0x10` fetch the method at `+0x20`. The object and its virtual table stay unchanged. With profiling disabled and validation guaranteed, the wrapper would call that method once. Its exceptional cleanup with a null profiler would only clear a local slot. The original code still handles AND context propagation, side effects in child conditions, short-circuit order and boolean normalization. Test callbacks record visited children and contexts, including returns of 2 or 255.

[Entry comparisons](../verification/trigger_entry.py) use the actual relocated callback targets. For each of 122 tables, execution starts at validation, AND and two OR sites. All 488 comparisons reached the same native method with the same child and scope and preserved all 16 XMM registers. With script profiling enabled the 366 logical calls reached the same state before profiler setup. A game command can toggle this flag. The comparison assumes the same observed flag at logical dispatch. Once the wrapper owns an object, validation uses its lifetime in R15. The experiment does not cover concurrent toggling.

[Control flow checks](../verification/trigger_flow.py) cover the 85 distinct condition bodies referenced by these tables. Frame checks visited 8,453 instruction addresses on the original and 8,551 on v9, checking stack depth, alignment and saved registers. Following possible input differences into direct callees covers 133 entries and 35 alignment pushes. The checks track the low byte of boolean results through the AND and OR consumers. The exception table directs both calls in the native wrapper to a shared cleanup. Starting from this landing pad, emulation of the native destructor with a null pointer clears only the local slot and passes the original exception to the unwind resumption call. A nonempty slot reaches the object cleanup path.

These checks assume the System V AMD64 calling convention, valid object tags, sufficient stack and the reviewed argument counts. Seven imported entry points and 26 indirect transfer sites still rely on their signatures. Callees must ignore the return address, unspecified register contents and stack padding. This work did not inject real exceptions into the game process or prove all external implementations.

The drawing loop inlines the single-byte getter only when the virtual target is `1e9bd00`. It rejoins before the child test. The window update loop reads a pointer sixteen elements ahead for a prefetch hint only when it is in bounds. It reloads the pointer and flags when that entry is due. Refresh frequency, traversal order, clipping and the remaining callbacks stay unchanged.

### Integer square roots

For a positive squared length `n ≥ 2`, let `s = floor(log₂ n) / 2 + 1` with integer division. The square of `y = 1 << s` exceeds `n`. Two shifts give one exact Newton step `(y + (n >> s)) >> 1`, then the native loop handles subsequent divisions. This value and the native seed `n / 2` are both at least the floor of the root. The iteration decreases strictly while above that floor, never goes below it, and stops there. Inputs with bit 63 set retain the native seed. The patch introduces no floating-point approximation or changes to floating-point flags.

## Binary integration and verification

The input must match the supported SHA-256. The patch uses 2,176 bytes at the end of the original executable mapping, including the 1,024-byte constant index. A new read-execute page holds 3,937 bytes. The larger program header table fits in zero padding after `.rela.plt`. No loaded section moves. The two adjacent notes retain their bytes. The [unwind builder](../patcher/unwind.py) puts the new index in a separate read-only mapping and derives frame rules at each original jump point. It retains 147,531 entries and adds 34. [Layout checks](../verification/layout.py) cover segment permissions, TLS, RELRO, the stack, changed byte ranges and the [registers used after each exit](../verification/contracts.py).

### Why the file contains a zero-filled gap

An earlier build used different values of `p_vaddr − p_offset` for the two executable segments. During remote sampling, the local version of libunwind used the last executable segment to calculate the load bias even for instructions in the first. In 445 of 720 samples the trace stopped at the first frame. Both executable segments now have matching virtual addresses and file offsets. The intervening file padding stays unmapped. Both segments retain identical instructions at identical virtual addresses across the layout change.

In the final fleet view, all 642 samples starting inside the game unwound to the entry point. Of these, 76 began in the new code at the end of the main segment and 149 began on the new page. Their minimum depths were 7 and 12 game frames. The original and the patched game each had one incomplete trace starting outside the game, leaving 719 complete out of 720 per process. The first capture did not identify those libraries.

A second capture recorded the module and file offset of every incomplete trace. Out of 4,096 samples each, 4,093 in the original and 4,092 in the release reached the entry point. All 2,677 and 3,668 samples starting within the respective games passed. The seven incomplete traces stopped in the host's libGL or libGLdispatch, at five offsets in `wtext` without frame description entries. A [separate check](../verification/frames.py) verifies stack depth, saved registers and return addresses at 1,108 reachable instructions in the completed game ELF.

### Code comparisons

* The [integer and fixed-width models](../verification/year_proofs.py) and [earlier proofs](../verification/proofs.py) have 76 checks with no counterexample under their assumptions. Fourteen negative controls and two endpoint examples have witnesses. The [task protocol](../verification/task_completion.py) adds nine separate checks and four negative controls. See [the conditional counterexample](structural.md). Three new checks assume valid allocations whose addresses do not wrap. The accepted ID and record destinations each exclude the input, and a four-row group preserves the length and source of every output slot even on fallback. Four more checks cover empty window progress and the smaller economy block. A wrong remainder base, dropping a vector group, shortening the ID bound by one byte and resuming one row late each produce a counterexample. The root argument also checks seed bounds over all 62 positive input intervals starting at 2.
* [Chained calls](../verification/composition.py) add 256 fixtures per build by default. Each runs seven native merge and copy operations on the same objects. A separate run with seed 20261222 and 1,024 fixtures per build triggered allocation in 186 merges and 285 copies per build. Both images must reach eight specific edit sites. We check stack alignment and the direction flag. We compare objects, definitions and allocation contents at callback entry and on function return, plus the sequence of calls and their arguments. The allocator, external copy and virtual methods use fixtures. Real instructions decide when and how much to allocate. Skipping a release inside the emulator was detected even though all three memory regions matched on return.
* The [instruction comparisons](../verification/year.py) run 429,713 cases on the original and release, plus 196,241 on the comparison image with default verification settings. They use Unicorn, a byte-equality substitute for libc `bcmp`, and controlled objects and alternate callbacks. Growth cases compare the state and requested size at the native allocation boundary. The tests cover signed keys, overlapping and unaligned ranges, duplicates, guard pages, sentinel ownership, refcounts and integer limits.
* The review extended [fault injection](../verification/negative.py) from 20 sites to all 35. Each injected fault reached the corresponding mismatch trap. At each of the 16 ID and flag scans the test verifies the first of two matches and then clears the vector key in emulator memory. Verification also requires the rebuilt comparison image to match the digest recorded for the ten-year run.
* In the development lab, 27,648 reference vectors across 18 groups matched on both executables. These cases retain their original subsystem substitutes. The source-only distribution does not contain the game, private saves or development databases.

### From linked instructions to callers

The [search verifier](../verification/search.py) derives the base, index, key, stride and exits from the original comparisons. It checks all 16 loop entries for a zero offset and positive bounded length. Outer back edges remain in the control flow graph. Every new invocation must establish the same conditions. The verifier tracks which keys contribute to each sign bit of the vector mask. Bitwise OR takes the union of the contributing keys. Signed packing preserves zeros and all ones. An empty mask can skip a window only when all keys contributed. Direct indexing by the lowest set bit also requires the expected lane order. The economy and flag reductions must replay scalar comparisons in order on a nonempty mask.

Let `first` denote the offset of the earliest match in the untested suffix, or the end on a miss. After an empty window, `first` is at or beyond the next offset. A partial tail may reuse a full final window. Its start advances strictly beyond the previous start and every overlapping key has already failed. Short arrays take the scalar loop. This argument assumes valid addresses, a stable input and the native count representation. Corrupting the loop branch and stride separately in each of 16 in-memory loops produced 32 rejections.

[Continuation checks](../verification/contracts.py) walk both exits at all 35 sites in both images. They distinguish low and high bytes, word and doubleword writes, and the preserved high half of `MOVHLPS`. Paths through subsequent edits are included. Calls rely on declared integer arguments and the System V AMD64 ABI. This analysis depends on the listed register contracts and signatures. It does not symbolically execute the entire game call tree.

[Frame checks](../verification/frames.py) walk 1,108 reachable instructions in the added functions. The [write inventory](../verification/effects.py) checks addressing forms, widths and multiplicity of 39 explicit store instructions across all 35 sites. A loop can execute a store many times. Pushes, pops and return addresses have separate stack rules. The inventory alone cannot establish runtime store values or ordering.

[Coordinate calculation](../verification/movement.py) runs from the entry of `1c2b850` to its return. This includes all three root sites and native angle handling, trigonometry, integer division and coordinate writes. The database and configuration use fixtures with initialized planar coordinates. We compare object and output memory, MXCSR, stack balance and callee-saved registers. Each build runs 512 cases by default. An additional 8,192 cases per build with seed 20261222 exercised the three sites 559, 6,888 and 6,888 times. Corrupting each integer root separately changed the parent output in all three negative controls. This does not replay complete fleet pathfinding or asynchronous scheduling.

## What the tests establish

The [evidence file](../evidence/linux.json) includes the executable and input hashes, both save members for each year, tick stream fingerprints and per-site counts. Each ten-year process loaded a private copy of the 2310.03.25 save and used the original game data. It saved through the game's menu every year and continued without reloading. Reloading can itself reset AI timers.

### System unwinding and cleanup

Run `python aya.py verify "$GAME" --native-unwind` for the [native integration test](../verification/native_frames.py). It compiles [stand-in functions](../verification/native_frames.S) in a temporary directory and links the actual exception and unwind tables from the checked images at their original relative addresses. Only the stand-ins execute. Each fixture's `PT_GNU_EH_FRAME` points to its own unmodified index, with no manual frame registration. The test checks how the local loader, libgcc and the C++ personality routine interpret these tables.

| System lookup | Original | v9 |
|---|---:|---:|
| Frame descriptions | 147,531 | 147,565 |
| First and last addresses resolving to the expected function and record | 295,062 | 295,130 |
| First and last addresses of intervening gaps resolving to no entry | 283,252 | 283,318 |

The [test process](../verification/native_frames.cpp) throws real C++ exceptions through calls with the original return addresses. At each of three parent sites the cases cover a normal return, failed validation, a throwing validator and a throwing evaluator. The original layout has 18 paths. The v9 layout adds direct evaluation and skipping validation inside the wrapper, for 30 paths. Checks cover callback order, local destruction, cleanup with empty and occupied slots, exception payload and catch. Zeroing the wrapper's cleanup offset causes a missing cleanup failure. Emulation separately checks the real destructor's null path.

The [signal test](../verification/native_samples.py) derives saved register locations from the original sites for 33 redirects. It uses pushes, pops and branches to model seven ranges of the name-search leaf. At each of 4,630 byte positions in the 40 ranges, a synchronous trap in test code verified recovery of all six saved registers. Four independent libraries separate nearby sample sites that cannot fit together. Repeated index and exception checks count only once.

At two positions following a pop, the leaf's unwind rules still reference slots below the stack pointer. The static verifier requires the intact slots to remain in the System V AMD64 red zone with only pops or a return to follow. Overwriting each of three such slots across the two positions produced a register recovery error.

This optional test needs a temporary directory that permits running test programs. Signals are synchronous in a single-threaded test process with the unwinder warmed up. This establishes results for the tested Linux x86-64 environment. It cannot certify arbitrary asynchronous signal handlers, other runtimes or every exception in a live game.

### Controlled simulation

Both processes restored the saved random seed with `-loadrandomseed`. Only the controlled trials used `-threads=1` and turned off task threads and AI with the game's own switches. The test read back both settings. The patch leaves them alone. Both games started with seed 1,626,943,385, a post-load count of 642,627,511 and 68 country controllers.

* The first year started at tick 6 and covered 3,594 ticks. The last year continued to tick 6. A hardware breakpoint at `b996f0` sampled both games before each tick increment. All 36,000 records were consecutive. Each date, phase, switch, global seed and count matched, along with 2,509,980 country-controller records. These include the full country ID, private and synchronized random streams, and weekly, monthly and yearly timers.
* Both runs reached 2320.03.25 at tick 6 with count 916,619,403 and 73 controllers. The complete uncompressed `gamestate` and `meta` files matched byte for byte at all ten annual checkpoints. The comparison excludes ZIP timestamps. Six event choices, 53 script effect lines and the error log after stripping clock prefixes also matched. The original game logs script warnings.
* A separate pair ordered the same 51 fleets to return. Both consumed 102 global random draws. The save immediately after the order, the following 3,594 ticks and the next annual save matched. Asynchronous polling can catch two different counts during one tick. In one case the patched game showed 664,568,007 followed by 664,568,009 and the original poll saw only the former. The synchronous point had the latter on both images. That tick was included in full.
* An independent campaign generated by the original game in 2200 matched across its first controlled year. This covered 3,600 ticks, 219,384 controller records, 216 country ID records before controller attachment and both save members. A separate run with normal AI reached 32 sites and made 319,737,566 checks without a mismatch.
* An extra controlled pair compared 16 bytes from each of 47,443 modifier definitions at load, with 65 objects selected, after clearing the selection and after a year. All four snapshots matched. The number with the usage bit set changed from 2,237 to 2,238. The validity method, name length and disabled byte also matched in order across 3,320 static entries.

### AI enabled with task workers disabled

[These 15 additional runs](../evidence/serial-ai.json) restored the saved random seed, disabled task workers in the test processes and kept AI on. Each launch ran continuously, recording the same fields as the controlled test. We compared every pair in each batch. For matching histories across builds we then read the raw data again. Strict comparison covers every tick, paused states, both decompressed members of each annual save, event inputs, decisions, script effects and error lines with their leading clock removed. Controller totals are per matching history.

| Campaign | Independent launches | Exact matches | Ticks | Controller records |
|---|---|---|---:|---:|
| 2200 to 2203 | 2 original, 1 release | All three | 10,800 | 660,704 |
| 2200 to 2210 | 3 original, 2 release, 1 instrumented | One original matched both releases. Two originals matched the instrumented build. | 36,000 each | 2,220,994 and 2,218,144 |
| 2310 to 2313 | 2 original, 1 release | Release matched original A | 10,794 | 723,082 |
| 2320 to 2321 | 2 original, 1 release | Release matched original B | 3,594 | 248,560 |

The 2200 campaign started on January 1 at tick 0. Every run also compared 216 records for country IDs awaiting controller attachment. The other two campaigns started on March 25 at tick 6 and ended on the anniversary at tick 0. The 2320 input came from the original's ten-year run with default AI and task workers.

Of the 15 decade pairs, six matched exactly. The other nine first diverged at observation 1,985. At tick 4 on 2200.07.19 the global counts were 5,593,629 and 5,593,631 with identical controller records. By the first anniversary the counts matched again but saves already differed. Comparing annual counts alone would miss the difference. The instrumented build performed 4,149,043,761 checks at 32 sites with no mismatch. It did not reach `rarity`, `cap_de` or `cap_179`.

The two originals in each later batch also diverged, first at observations 6,831 and 2,399 respectively. Every release and instrumented run had an exact match on the original. The data retains all differing pairs. Grouping after observing results cannot exclude a change in how often a history occurs. Runs with hardware breakpoints are excluded from timings.

### Normal AI and same-input checks

With normal AI and task threads, the original, release and comparison builds all reached 2320.03.25 at tick 6. The final global counts were 939,855,399, 937,388,637 and 936,849,058 respectively. Two earlier runs of the original alone had already diverged by day 26. Independent sessions can test stability and continued play. They cannot establish step-by-step equivalence. With default random seed handling, each build loaded the other build's ten-year save and played on to 2320.04.02.

The [comparison image](../verification/shadow.py) checks original and replacement results on the same inputs within a single invocation. Searches replay the scalar comparison and loop bounds. [Simulation checks](../verification/year_shadow.py) reuse the original integer division loop for roots, direct native insertions into scratch slots and check every committed row of a grouped copy. Operations that affect ownership, state or allocation act on the real object once. Only known pure methods are replayed. Fallback checks cover the conditions and arguments handed to the original code.

The counter rose from 403,080,284 at the initial checkpoint to 52,186,561,298 at the end. That gives **51,783,481,014 checks and zero mismatches** across all 35 sites. The total includes UI and save activity. A batch check counts once. Each site records both exits and failures. The live campaign saw only misses at `cap_179`, `cost_1`, `cost_3` and `cost_5`. Offline comparisons against original instructions cover hits as well. The three AND/OR sites called a child directly 6,467,452,586 times. Both usage-marker sites saw only already-set bits. Separate emulated instruction tests cover the first actual write.

The release logged three script warning locations missing from the separate unmodified campaign. The original game reproduced two event-target warnings during ordinary play after loading the release's 2315 and 2319 saves. The complete lines matched after removing wall-clock prefixes. A government configuration warning for a mirrored country did not recur naturally on two reloads. The original game reported a similar error for another country at the same script line in an earlier run.

For a direct comparison, two paused processes loaded the same July 2313 snapshot and invoked the body of `astral_rift.1699` for the exploring country. Both created the same country, logged the same warning and consumed 59 global random draws. Recorded state, normalized error logs and both post-event save members matched byte for byte. The warning in the independent campaign named the same country with a different allocated ID. The direct experiment did not reproduce the natural trigger conditions. It ran separately from the ten-year trials and benchmarks.

### Campaign from 2274 and intermediate states

[Additional evidence](../evidence/quality.json) covers 22 complete runs from an independent manual save dated 2274.03.07. The initial phase was tick 6. Annual measurements were at tick 0, with no reloads. Each manual save was decompressed. Both dates and the serialized tick, global seed and counter were checked against the paused process.

* **AI and task workers off, ten years.** The original and v9 matched across 35,994 ticks, 2,219,514 controller records, ten pairs of annual saves, event inputs and error logs after removing leading clocks. Three of the five retained autosaves matched. The other two pairs were written at ticks 2 and 4 of the same day. Strict equality including all autosaves is false.
* **AI on, task workers off, three years.** Five original, two release and one instrumented run matched across 10,794 synchronous ticks, 655,074 controller records and the checked logs. The instrumented run made 6,603,839,765 same-input checks without a mismatch. The first annual save matched. Years two and three each produced two variants, both present on the original and v9. Each release run matched an original on all three annual saves byte for byte. One release also matched all retained autosaves from three originals. The other release and its matching original saved at different ticks on two autosave dates.
* **Default AI and task workers, ten years.** All three programs completed ten saves. Final global counts for the original, release and instrumented runs were 1,250,774,734, 1,253,673,144 and 1,252,169,728 respectively. Excluding loading, the instrumented build performed 26,119,176,493 checks across all 35 sites without a mismatch. Five sites saw only misses, namely `cap_de`, `cap_179`, `cost_1`, `cost_4` and `cost_5`. These checks do not establish identical scheduling across processes.

The two three-year histories differed on 116 lines of each affected manual save. They involved one fleet and 28 ships, with 57 coordinate pairs, a path update counter and a path date. The difference was already present at tick 2 in the 2276.01.01 autosave. Checking random counters alone would miss a real state difference. The original reproduced both variants. Their cause and relative probabilities remain unknown. No differing fields were excluded.

Nine incomplete launches are listed separately. Six stopped at an event choice, one encountered stacked dialogs one failed to open the save menu, and one original trial lost its test driver in the first year with exit status 143 for an undetermined reason. None counts as a complete replay. One interrupted instrumented run produced a third autosave variant at tick 2 on 2276.01.01.

**Independent replication** used four new original processes and one v9 process for two years from the same input. All 7,194 ticks and 435,474 controller records matched. At tick 2 on 2276.01.01, original B matched both members of that previously unmatched instrumented autosave byte for byte. All three variants at this point were observed on the original. The new v9 run differed from all four originals in its batch at the second anniversary but matched both annual saves of original F from the earlier three-year batch. Two of the originals differed on an additional `order_id` field for a total of 117 lines. We then added four complete original runs to investigate autosave timing. The two-year group includes eight originals and one v9 in total. Additional original I matched that v9 run on the complete tick stream, annual saves, every retained autosave and the checked logs.

Some observation times in these earlier batches lacked a counterpart. On 2275.07.01 one release and one interrupted instrumented run saved at tick 2. The corresponding retained originals all saved at tick 4. Both AI-enabled breakpoint batches have matching tick 2 observations on the original and v9. Those observations cover selected fields and cannot reconstruct an entire autosave. A cross-tick difference cannot decide whether the same inputs produce the same result.

### Separate autosave timing experiment

The [additional comparison](../evidence/observer.json) preserves every earlier difference. The debugger waited at least 125 ms at tick 1 on the first day of each month without writing game state. The reader verifies dates, ticks and elapsed time for all 12 waits per simulated year. Every launch disabled task workers. This changes scheduling and excludes these runs from performance measurements.

* Starting in 2200 with AI on, ten years matched on 36,000 ticks, 2,220,994 controller records, ten annual saves and five retained autosaves. We also checked 216 records for countries awaiting a controller.
* Starting in 2274 with AI off, ten years matched on 35,994 ticks, 2,219,514 controller records, ten annual saves and five retained autosaves. With AI on, two years matched on 7,194 ticks, 435,474 controller records, two annual saves and four autosaves. All three pairs also matched on paused observations, actions, event logs and errors after removing clock times.
* The new original saved at tick 2 on 2275.07.01. All 44,310,286 bytes of game state and 1,059 bytes of metadata matched this batch's v9, the earlier v9 and the earlier interrupted instrumented run. Only the available archive from that interrupted run contributes to this check. Different phases remain separate.

The first two-year pair from 2310 with AI on differed. At tick 4 on 2310.10.27 a private controller count was 67,147 versus 67,146 with both global counts at 658,907,561. Global counts first differed 20 ticks later. Two further original launches diverged from the first original at that same tick. This batch's v9 matched original A of the earlier three-year group on all 7,194 shared ticks, 485,482 controller records and both annual saves. Cross-batch comparisons cover only the shared interval. The records cannot establish the entire internal state before this divergence or the frequency of each history.

Of six pairs across these four 2310 runs, one matched strictly. The v9 run and additional original A matched on the tick stream, two annual saves, four retained autosaves, actions and checked logs. Additional originals A and B first differed at observation 6,831 with identical controller records and global counts of 695,583,930 and 695,583,929. All four autosaves matched between A and B but the second annual saves differed. The original alone produced three histories in this sample.

### v9 performance baseline

The executable rebuilt from the source archive matches the accepted v9 byte for byte. This review makes no changes to game instructions. The table compares throughput with the original using the ratio of median elapsed times. The new pairs used direct loads with default AI and workers. Four independent processes ran in original, v9, v9, original order. Each ran `one_year` once, with no competing game, debugger or audit build. For 2310 we rechecked the original logs from the earlier six rounds that selected fleets and cleared the selection first.

| Input | Pairs | Original median seconds | v9 median seconds | Speedup |
|---|---:|---:|---:|---:|
| [2200.01.01](../evidence/quality-opening.json) | 2 | 5.0160 | 4.9635 | 1.06% |
| [2274.03.07](../evidence/quality-latest.json) | 2 | 27.4625 | 26.1795 | 4.90% |
| [2310.03.25](../benchmarks/simulation-year.tsv) | 6 | 55.5135 | 49.0975 | 13.07% |

Opening pairs saved 81 and 24 milliseconds. The 2274 pairs saved 1.936 and 0.630 seconds. The second v9 run included one extra event choice. All times were retained. Small samples cannot establish a lower bound on speedup or exclude regressions everywhere.

### Limits

These tests cover one Linux build, three starting campaigns and the states reached from them. The code assumes the game's normal object lifetimes, stable arrays during traversal and no concurrent reconstruction of the definition table. Multiplayer, all possible events, arbitrary mod combinations and other builds remain untested. Finite replays and local proofs cannot exclude every possible side effect. Timing trials ran separately from profiling, debugging and comparison checks.
