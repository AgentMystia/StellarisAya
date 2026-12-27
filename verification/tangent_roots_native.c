/* Observe synchronous division faults from isolated same-RVA blocks.
   All cases must trap. A normal exit or a different signal is a failure. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <ucontext.h>
#include <unistd.h>

typedef uint64_t U;
extern void root_a(U, U), root_b(U, U), root_c(U, U);
extern char recover;
volatile U expected_rsp;
static volatile sig_atomic_t seen;
static volatile U state[22];

static void capture(int signal, siginfo_t *si, void *raw) {
    ucontext_t *ctx = raw;
    greg_t *g = ctx->uc_mcontext.gregs;
    if (signal != SIGFPE || seen || si->si_code != FPE_INTDIV ||
        (U)si->si_addr != (U)g[REG_RIP] || g[REG_TRAPNO] != 0 ||
        (U)g[REG_RSP] != expected_rsp) _exit(3);
    const int fields[] = {REG_RAX,REG_RBX,REG_RCX,REG_RDX,REG_RSI,REG_RDI,
                          REG_RBP,REG_R8,REG_R9,REG_R10,REG_R11,REG_R12,
                          REG_R13,REG_R14,REG_R15,REG_RIP,REG_EFL,REG_ERR,
                          REG_TRAPNO,REG_CSGSFS};
    for (unsigned i = 0; i < sizeof(fields)/sizeof(*fields); ++i)
        state[i] = g[fields[i]];
    state[20] = (U)si->si_addr;
    state[21] = (U)si->si_code;
    seen = 1;
    g[REG_RIP] = (greg_t)&recover;
}

int main(void) {
    struct sigaction action = {.sa_sigaction = capture, .sa_flags = SA_SIGINFO};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGFPE, &action, NULL)) return 1;
    U n;
    while (fread(&n, sizeof(n), 1, stdin) == 1) {
        void (*const sites[])(U, U) = {root_a,root_b,root_c};
        for (unsigned i = 0; i < 3; ++i) {
            for (unsigned j = 0; j < 2; ++j) {
                seen = 0;
                sites[i](n, j ? 0xad7 : 0x202);
                if (!seen) return 2;
                for (unsigned k = 0; k < 22; ++k) {
                    U value = state[k];
                    if (fwrite(&value, sizeof(value), 1, stdout) != 1) return 4;
                }
            }
        }
    }
    return ferror(stdin) || ferror(stdout);
}
