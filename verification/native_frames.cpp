// Exercise the local C++ unwinder with a data-only copy of the metadata.
// The test library contains our own stand-ins for the five native calls.
#include <initializer_list>
#include <csignal>
#include <ucontext.h>
#include <unistd.h>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <link.h>
#include <unwind.h>

using Address = std::uintptr_t;
struct Bases { void *text, *data, *function; };
extern "C" const void* _Unwind_Find_FDE(const void*, Bases*);

static void require(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "unwind test failed at %s\n", what);
        std::exit(1);
    }
}

struct Trial;
using Function = bool (*)(Trial*);
extern "C" bool bridge(Trial*, Function);
extern "C" const char after_probe[];

enum class Action { Pass, Fail, ThrowValidation, ThrowEvaluation };
struct Trial {
    void* lifetime{};
    Function next{}, validate{}, evaluate{};
    void (*cleanup)(Trial*, void*) noexcept {};
    void (*resume)(_Unwind_Exception*) = _Unwind_Resume;
    bool second{}, skip_validation{};
    Action action{};
    Address parent{}, wrapper{};
    unsigned trace{};
    void record(unsigned digit) { trace = 10 * trace + digit; }
};
static_assert(offsetof(Trial, lifetime) == 0 && offsetof(Trial, next) == 8 &&
              offsetof(Trial, validate) == 16 && offsetof(Trial, evaluate) == 24 &&
              offsetof(Trial, cleanup) == 32 && offsetof(Trial, resume) == 40 &&
              offsetof(Trial, second) == 48 && offsetof(Trial, skip_validation) == 49);

struct Survey {
    Trial& trial;
    unsigned step{};
    bool interrupted{};
    void check(bool ok, const char* message, int code = 90) const {
        if (!ok && interrupted)
            _exit(code);
        require(ok, message);
    }
};

static _Unwind_Reason_Code inspect_frame(_Unwind_Context* context, void* arg) {
    auto& state = *static_cast<Survey*>(arg);
    const auto ip = _Unwind_GetIP(context);
    const auto& t = state.trial;
    if (ip == t.wrapper && ip != 0) {
        state.check(state.step == 0, "wrapper order");
        state.step = 1;
    } else if (ip == t.parent) {
        state.check(state.step == (t.wrapper ? 1u : 0u), "parent order");
        int before{};
        _Unwind_GetIPInfo(context, &before);
        state.check((before != 0) == state.interrupted, "signal vs return address lookup");
        state.step = 2;
    } else if (ip == reinterpret_cast<Address>(after_probe)) {
        state.check(state.step == 2, "bridge order");
        const int regs[] = {3, 6, 12, 13, 14, 15};
        for (unsigned i = 0; i != 6; ++i)
            state.check(_Unwind_GetGR(context, regs[i]) == 16 + 8*i, "saved register", 93);
        state.step = 3;
        return _URC_END_OF_STACK;
    }
    return _URC_NO_REASON;
}

static void backtrace(Trial& t) {
    Survey survey{t};
    _Unwind_Backtrace(inspect_frame, &survey);
    require(survey.step == 3, "incomplete backtrace");
}

struct Signal { Trial* origin; Action stage; };
struct Scope {
    Trial& t;
    ~Scope() { t.record(3); }
};
static bool validation(Trial* t) {
    t->record(1);
    if (t->action == Action::ThrowValidation) {
        Scope guard{*t};
        backtrace(*t);
        throw Signal{t, t->action};
    }
    return t->action != Action::Fail;
}

static bool evaluation(Trial* t) {
    t->record(2);
    Scope guard{*t};
    backtrace(*t);
    if (t->action == Action::ThrowEvaluation)
        throw Signal{t, t->action};
    return true;
}

static void cleanup(Trial* t, void* slot) noexcept {
    require(slot == t->lifetime, "cleanup received wrong slot");
    t->record(slot ? 5 : 4);
}

static Function entry(void* handle, const char* name) {
    auto f = reinterpret_cast<Function>(dlsym(handle, name));
    require(f != nullptr, name);
    return f;
}

// Look up both ends of every function using the system's loaded-object
// search. No private registration with __register_frame is performed.
template<typename T>
static T read(Address p) {
    T v;
    std::memcpy(&v, reinterpret_cast<const void*>(p), sizeof v);
    return v;
}

static unsigned check_index(Address base, Address hdr, unsigned expected) {
    require(read<unsigned>(hdr) == 0x3b031b01 && read<unsigned>(hdr + 8) == expected,
            "index header");
    unsigned gaps{};
    Address previous_end{};
    for (unsigned i = 0; i != expected; ++i) {
        const auto row = hdr + 12 + 8*i;
        const auto pc = hdr + read<std::int32_t>(row);
        const auto frame = hdr + read<std::int32_t>(row + 4);
        const auto start = frame + 8 + read<std::int32_t>(frame + 8);
        const auto size = read<unsigned>(frame + 12);
        require(start == pc && pc >= previous_end && size && size < 0x4000000, "index order/range");
        if (previous_end && previous_end < pc) {
            ++gaps;
            Bases bases{};
            require(!_Unwind_Find_FDE(reinterpret_cast<void*>(previous_end), &bases) &&
                    !_Unwind_Find_FDE(reinterpret_cast<void*>(pc-1), &bases), "gap between frames");
        }
        previous_end = pc + size;
        for (auto pos : {pc, pc + size - 1}) {
            Bases bases{};
            const auto* found = _Unwind_Find_FDE(reinterpret_cast<void*>(pos), &bases);
            if (reinterpret_cast<Address>(found) != frame ||
                reinterpret_cast<Address>(bases.function) != pc) {
                std::fprintf(stderr, "lookup at %#lx, start %#lx, frame %#lx\n",
                             pos-base, pc-base, frame-base);
                require(false, "system FDE lookup");
            }
        }
    }
    return gaps;
}

static void exercise(Address base, Function parent, Address ret, Function wrapper,
                     Action action, bool profiled, bool skip = false) {
    Trial t{};
    t.next = wrapper ? wrapper : evaluation;
    t.validate = validation;
    t.evaluate = evaluation;
    t.cleanup = cleanup;
    t.second = ret == 0x2d7541a;
    t.action = action;
    t.skip_validation = skip;
    t.parent = base + ret;
    t.lifetime = profiled ? &t : nullptr;
    if (wrapper)
        t.wrapper = base + (action == Action::ThrowValidation ? 0x1248f8e : 0x1248fa1);
    bool caught = false;
    try {
        const bool result = bridge(&t, parent);
        require(result == (action != Action::Fail), "ordinary return");
    } catch (const Signal& signal) {
        require(signal.origin == &t && signal.stage == action, "wrong exception");
        t.record(6);
        caught = true;
    }
    const bool throwing = action == Action::ThrowValidation || action == Action::ThrowEvaluation;
    require(caught == throwing, "exception propagation");
    unsigned expected = (wrapper && !skip) ? 1 : 0;
    if (action == Action::ThrowValidation)
        expected = 13;
    else if (action != Action::Fail)
        expected = expected * 100 + 23;
    if (throwing) {
        if (wrapper)
            expected = expected * 10 + (profiled ? 5 : 4);
        expected = expected * 10 + 6;
    }
    require(t.trace == expected, "callback/cleanup/catch order");
}

// The only signal source is INT3 in freshly assembled test functions.
// Enter libgcc synchronously from those functions, after warming it up in
// the exception tests. This is a Linux/glibc integration test, not an
// asynchronous profiler. No code or interrupted register is modified.
static volatile std::sig_atomic_t hits;

static void on_sample(int, siginfo_t*, void* context) {
    const auto& g = static_cast<ucontext_t*>(context)->uc_mcontext.gregs;
    const auto* plan = reinterpret_cast<const Trial*>(g[REG_RDI]);
    Trial copy{};
    copy.parent = plan->parent + hits;
    if (static_cast<Address>(g[REG_RIP]) != copy.parent)
        _exit(91);
    Survey survey{copy, 0, true};
    _Unwind_Backtrace(inspect_frame, &survey);
    if (survey.step != 3)
        _exit(92);
    hits = hits + 1;
}

static void sample(void* handle, Address base) {
    struct sigaction hook{}, old{};
    hook.sa_sigaction = on_sample;
    hook.sa_flags = SA_SIGINFO;
    sigemptyset(&hook.sa_mask);
    require(sigaction(SIGTRAP, &hook, &old) == 0, "sampling hook");
    unsigned rows{}, total{};
    char name[64];
    Address start{};
    int length{};
    while (std::scanf("%63s %lx %d",name,&start,&length) == 3) {
        Trial t{};
        t.parent = base + start;
        hits = 0;
        bridge(&t,entry(handle,name));
        require(hits == length, "missing signal sample");
        ++rows;
        total += hits;
    }
    require(std::feof(stdin) && rows != 0, "malformed signal plan");
    require(sigaction(SIGTRAP, &old, nullptr) == 0, "restore sampling hook");
    std::printf("signal samples %u in %u ranges\n", total, rows);
}

int main(int argc, char** argv) {
    require(argc == 3, "fixture and mode");
    // Removing the inline extract site in v11s leaves the FDE count unchanged.
    const bool stack = std::strcmp(argv[2], "v11s") == 0;
    const bool precise = std::strcmp(argv[2], "v13") == 0 || std::strcmp(argv[2], "v17") == 0 ||
                         std::strcmp(argv[2], "v18") == 0 || std::strcmp(argv[2], "v19") == 0 ||
                         std::strcmp(argv[2], "v20") == 0;
    const bool serial = precise || std::strcmp(argv[2], "v12u") == 0;
    const bool current = serial || std::strcmp(argv[2], "v12") == 0;
    const bool ordered = stack || current || std::strcmp(argv[2], "ordered") == 0 ||
                         std::strcmp(argv[2], "v11") == 0;
    const bool release = ordered || std::strcmp(argv[2], "release") == 0;
    const bool composed = std::strcmp(argv[2], "v23s") == 0;
    const bool refined = std::strcmp(argv[2], "v21b") == 0 || composed;
    require(release || refined || std::strcmp(argv[2], "original") == 0, "mode");
    void* handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        std::fprintf(stderr, "%s\n", dlerror());
        return 1;
    }
    auto wrapper = entry(handle, "trial_wrapper");
    auto conjunction = entry(handle, "trial_and");
    auto disjunction = entry(handle, "trial_or");
    Dl_info info{};
    require(dladdr(reinterpret_cast<void*>(wrapper), &info), "load bias");
    const auto base = reinterpret_cast<Address>(info.dli_fbase);
    const auto count = composed ? 147569u : refined ? 147572u : serial ? 147582u : current ? 147562u : ordered ? 147563u : release ? 147565u : 147531u;
    const auto hdr = composed ? 0x57d05c8 : refined ? 0x57d0600 : serial ? 0x57d0720 : current ? 0x57d0460 : ordered ? 0x57d04a0 : release ? 0x57d04c8 : 0x3b55cb8;
    const auto gaps = check_index(base, base + hdr, count);
    // v11s append_pair ends exactly at 0x3829730, the following FDE start.
    // v13 aligns the compare loops and places their entries back-to-back.
    require(gaps == (composed ? 141629u : refined ? 141632u : precise ? 141641u : serial ? 141676u : current ? 141656u : stack ? 141656u : ordered ? 141657u : release ? 141659u : 141626u),
            "index gap count");
    unsigned trials{};
    for (const Address ret : {0x124ae93, 0x2d753e7, 0x2d7541a}) {
        const auto parent = ret == 0x124ae93 ? conjunction : disjunction;
        for (auto action : {Action::Pass, Action::Fail, Action::ThrowValidation, Action::ThrowEvaluation}) {
            exercise(base, parent, ret, wrapper, action, false);
            ++trials;
            if (action == Action::ThrowValidation || action == Action::ThrowEvaluation) {
                exercise(base, parent, ret, wrapper, action, true);
                ++trials;
            }
            if (release && (action == Action::Pass || action == Action::ThrowEvaluation)) {
                exercise(base, parent, ret, nullptr, action, false);
                exercise(base, parent, ret, wrapper, action, false, true);
                trials += 2;
            }
        }
    }
    if (release || refined) sample(handle,base);
    require(dlclose(handle) == 0, "fixture close");
    std::printf("%s %u FDE endpoints, %u gap endpoints, %u callback paths\n",
                argv[2], 2*count, 2*gaps, trials);
}
