# Additional checks for v9 and v10

[简体中文](decisions.zh-CN.md) · [Build and verify](ordered.md) · [Project guide](../README.md)

Run `python3 -B aya.py verify "$GAME" --v10 --native-unwind --count 0`. The verifier reads the original, rebuilds v9 and v10 and recomputes the eight records below. These additions leave both executable hashes unchanged. Installation still selects v9.

## What a different schedule can reproduce

[Named reads and ordered external events](../evidence/observation-sets.json) compares the possible observations on a finite event graph. Stock rewrites an already marked word. v9 can omit a store. Suppose publication only requires the store to have been issued and the preceding local store covering that bit to have drained. Insert the missing publication as soon as both conditions hold. With no pending store it writes the current shared value. Otherwise it forwards and immediately follows the preceding value. Under this condition each v9 observation can be reproduced by stock.

The converse can fail. A clear followed by delayed publication of the old value can let a stock reader see zero followed by one. With no other operation restoring the bit, v9 cannot reproduce that sequence in any order. A single read alone can yield either value in both builds. An external record establishing that the clear completed can make a single read decisive again. These are statements about possible orders. Their probabilities and their occurrence in a live game remain unknown.

[Two bits of the same word](../evidence/coupled-flags.json) requires the formatting flag and the script usage flag to share one order. Registration produces 7. A supplied input gives 0x20000007 after the first merge. Delaying the second same-value store past a clear, then running the parser, produces 0x20000107 on stock and v10 and 0x20000103 on v9. Stock and v10 yield empty text, v9 shows 5%. Each bit considered separately admits the same values in both versions. Their joint values differ. The input and delayed publication are controlled, with live reachability still open.

## Destination lifetimes

[Local object checks](../evidence/vector-lifetime.json) classifies 61 direct copy construction sites. There are 28 locals, 27 embedded fields, two positions in vector loops and four argument-dependent locations. Follow ordinary local continuations to cleanup of the same slot and resolve a shared cleanup call by its incoming edge. All three checked vector insertion entries start with zero capacity and length. For positive count n the caller allocates 184n bytes and publishes the pointer after construction. The proof requires valid inputs, independent successful allocations, ordinary calling conventions and callbacks preserving the live objects. Exceptional cleanup is a separate question.

## How a flag can change a later event

[Flag effects](../evidence/decision-effects.json) runs the actual flag set, lookup and removal paths. Two controlled first events differ only in the removal probability. Both leave the same global and scope counters but a different flag. The next event keeps the global stream and flag table and builds a fresh scope. Keeping the flag consumes an additional global word and an additional scope word. All three builds match for the same inputs.

[Signed weights](../evidence/weight-cases.json) contains 22 complete event cases. The [integer model](../verification/weight_arithmetic.py) checks arithmetic bounds and divisions. The eligible sum T wraps at 64 bits. A nonpositive sum retries without drawing a selection word. A positive sum below 100 draws, re-evaluates the first eligible weight and chooses that option. For other positive sums the divisor d is floor(T/100). Contributions accumulate with signed 32-bit wrap. The first eligible prefix equal to or above the roll wins. Effect probability uses strict comparison instead.

For stable nonnegative weights and a sum without overflow, the ordinary contribution is floor(weight/d). When multiplying the weight by 100000 would overflow and d is at least 10¹⁰, the effective divisor is 100000 × floor(d/100000). Start with weights 126000000000000 and 174000000000100. Move one unit from the first to the second, keeping the same total and roll 42. The first prefix changes from 42 to 41. The next scope draw and flag state change while the global selection word remains equal. Additional cases exercise cancellation, wrap and eligibility retry. These inputs are modeled getter results. The game script language may never generate some of them.

External callbacks, temporary views, arbitrary concurrent executions, exceptional paths and country-private AI streams still have open conditions. The offline checks require no user saves.

## Country streams and proposal order

[Response timing](../evidence/country-rolls.json) checks the standalone function and two inline paths. Expired proposals and those still in the waiting period consume no word. Inside the window the remaining full days must be strictly less than the remainder of a draw from the country's private stream. With expiry at 180 days and a seven-day cooldown, remainders of 129 and 130 can be separated only with 129 full days remaining. Checks also cover private counter wrap, wrapped date subtraction, a zero roll, the instant-diplomacy bypass and a constructed division by zero after the draw.

[Incoming proposal iteration](../evidence/country-prefix.json) uses four proposals with 150, 150, 40 and 40 days remaining. Starting at count 17426790 yields remainders 129, 39 and 82 and reaches evaluation on the third proposal. Count 17426789 yields 130, 129, 39 and 82 and reaches evaluation on the fourth. Both finish at 17426793. The three images agree for each input. The check stops at the first timing pass, before scoring or sending anything. The proposed deadlines are synthetic.

## Early reads

[Read boundaries](../evidence/hint-reads.json) distinguishes the hint from an ordinary eight-byte pointer load. The known visibility method reads offset 185. On normal return from an unknown method the caller checks offset 128. If the first page remains readable, the later original load succeeds and intervening calls never grant new permissions, then offsets 120 through 127 are also readable. v10 makes this early load only on the known-method branch. Three array loops check bounds for element i + 16 and reload at use. Abrupt exits require independent evidence for early access.
