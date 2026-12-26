# First-hit scan microbenchmark

The harness compares scalar, eight-lane and four-lane loops with a C reference over eight deterministic distributions. Each pass checks 4,096 arrays. It needs Linux x86-64 and a C compiler. Run from this directory on an otherwise idle machine.

```bash
tmp=$(mktemp -d)
gcc -O2 -Wall -Wextra bench.c scan.S -o "$tmp/scan"
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
"$tmp/scan" "$cpu" 8
```

Columns give distribution, round, implementation, checksum and elapsed nanoseconds for the batch. These standalone loops test first-match indices. The caller, exit flags, page guards, complete patch layout and game timing are assessed separately in the [v17 report](../../docs/v17.md).
