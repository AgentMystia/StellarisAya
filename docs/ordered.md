# The v10 candidate

[简体中文](ordered.zh-CN.md) · [Project guide](../README.md) · [Known differences in v9](structural.md)

This source package targets the user's Linux x86-64 Stellaris 4.6.2 (9281, build 27144646). It supplies the compiler inputs, checks and evidence. The commands below never start the game or replace an installed file. The existing installer still selects v9.

## Build and verify

Use the [project prerequisites](../README.md). Set `GAME` to the path of the original executable. For a supported older installation, the tool checks the corresponding backup. Run these commands in the package root.

```bash
python3 -B -m unittest discover
python3 -B aya.py build "$GAME" --v10
python3 -B aya.py verify "$GAME" --v10 --native-unwind --count 0
sha256sum build/v10/stellaris
```

The expected SHA-256 is `7599d49059f60d456fa1b9b1b7348ec7029d3da926f1ae14cc3843a9438d35cf`. The builder refuses to overwrite a different file. Verification rebuilds both v9 and v10 in temporary storage. With `--count 0`, all fixed boundary cases, structural checks, original instruction comparisons and negative controls run. Omit that option for extra randomized inputs. The native unwind check requires a C++ toolchain and an executable temporary directory.

## Changes and evidence

| Path | Candidate behavior | Evidence |
|---|---|---|
| Two merge markers | Both 32-bit ordinary OR instructions remain at their original addresses, `0xa37d66` and `0xa380f9`, including stores of unchanged values. | [Text in both directions, diagnostics and cleanup](../evidence/ordered-delta.json) |
| Unit-scale copy | With empty outputs and enough capacity, read each key from one 16-byte snapshot. Apply both masks and store the key, key count, record and record count in order. | [Bit-vector induction and overlap controls](../evidence/ordered-copy.json) |
| Merge scans and append | Three miss edges skip an unconditional jump to the same destination. The ID and zero padding are written separately after the amount. | [Instruction and store checks](../verification/ordered_delta.py) |
| Visibility | Check the actual getter before reading the ordinary object's next pointer. Unknown methods take the original path. | [Read and dispatch checks](../verification/observer_flow.py) |

For a given incoming state, mapping and external memory history, the two markers now have the original read-modify-write events. This eliminates the need to justify omitting a pending write in a race with another thread. It also preserves any races already present in the original. Independent launches can have different schedules and wall-clock inputs.

For a positive signed 32-bit length n, let i count the rows visited and j count the rows accepted. Both counters start at zero. Each step accepts at most one row, so 0 ≤ j ≤ i ≤ n. When a store is needed, j < n. Starting with both capacities at least n therefore excludes allocation inside the loop. Each step reads its input from current memory. An earlier store to an overlapping payload is visible to later loads in the original order. Both versions store 4, 4, 16 and 4 bytes in that order. Rejected rows do not write. The proof needs valid, stable metadata, private stack space and readable indices. It does not justify double ownership of a buffer. A separate reentrant allocator test reduces the advertised capacity and exercises the individual insertions and growth path.

## Random draws, decisions and arithmetic

The [event and RNG checks](../evidence/random-contract.json) follow 20 native entry points through 397 instruction positions. They check draw expressions, stream numbers, counters, return values and branches in all three images. Cases include counter wraparound, equal bounds that still advance the stream, the largest 31-bit result, floating-point rounding and zero-span exceptions. Of the 35 historical sites, 33 still carry optimizations. The other two retain native instructions. The checks follow the actual replacement edges and store boundaries, since identical RNG routines alone cannot establish equal decisions by callers.

When a controlled hidden event rolls 17, a chance of 17 fails and a chance of 18 succeeds. The latter consumes one more scoped draw with the same global draw count. Blocking the OR condition also causes the caller to retry its decision. The checks compare predicate bodies, short-circuit order, choices, effects and stream states. Other checks cover integer roots, fixed-point continuations, the first duplicate ID, [name registration and trigger entries](../evidence/residual-cases.json), and synchronous exception unwinding.

For corresponding entry states, matching observable exits and paired callbacks and stream operations, these local results compose over any finite execution prefix. The current evidence does not establish those conditions for arbitrary scripts, indirect calls, exception contexts, saves and thread schedules. Equivalence in every game state remains unproved.

## Edge cases and limits of live observations

[Negated predicates](../evidence/negated-logic.json) checks the normal evaluation paths of NOT, NOR and NAND. NOT and NOR stop at the first true child. NAND stops at the first false child. The NOR table shares a bucket with another type. A full offset mismatch sends it through native validation. Nested event options check child order, retries, rolls and effects.

[Intermediate observations](../evidence/stream-overlay.json) treats ID and padding bytes as a random state. With a draw advancing the next row ID from 2 to 3, stock and v10 both reject the row. The grouped v9 loop already copied it. This uses artificial objects and isolated execution. Whether such overlap can occur in a game is unknown.

In four local 2320 pairs with default workers, two candidate runs triggered a trader enclave destruction event absent from their v9 partners. The corresponding flag persisted in the saves. Worker schedules and external inputs could not be paired step by step. The cause remains unknown, which limits any claim about equivalence or relative speed. The offline package contains no user saves and cannot replay this scenario.

[Descriptor separation](../evidence/header-exclusion.json) explains the metadata requirement. Stock reloads the length after a row store. The optimized loop has the length in a register. For every valid index, inline storage and external arrays separated from the headers cannot overwrite these fields. Moving the inline row pointer from +72 to +68 overwrites the length. Stock ends with 0, v9 and v10 with 1. This pointer violates the checked construction and release contract. Temporary views still require independent separation and absence of conflicting header writers.

The [additional decision and lifetime checks](decisions.md) cover signed option weights, flag effects across calls, shared publication orders and the lifetime of copy destinations. They run with the same v10 verification command.
