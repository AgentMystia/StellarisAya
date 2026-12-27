#include "band_exact3_native.hpp"

static int check(Word n, Word r) {
    if (n < r*r || n >= (r+1)*(r+1)) return failure(n, 4);
    const Word sum = r+n/r;
    if (!matches(root_a(n), r, sum)) return failure(n, 1);
    if (!matches(root_b(n), r, sum)) return failure(n, 2);
    if (!matches(root_c(n), r, sum)) return failure(n, 3);
    return 0;
}

extern "C" int run() {
    Word root = first_root, ends = 0, boundaries = 0;
    for (Word lo = start; lo < stop; lo += 4096) {
        const Word edges[] = {lo, lo+4095};
        for (Word n : edges) {
            while ((root+1)*(root+1) <= n) ++root;
            if (int error = check(n, root)) return error;
            ++ends;
        }
    }
    for (Word r = first_root; r <= last_root; ++r) {
        const Word offsets[] = {0, 1, r-1, r, r+1, 2*r-1, 2*r};
        for (Word k : offsets) {
            Word n = r*r+k;
            if (start <= n && n < stop) {
                if (int error = check(n, r)) return error;
                ++boundaries;
            }
        }
    }
    return root == last_root && ends == 2097152 && boundaries == 122922 ? 0 : 5;
}
