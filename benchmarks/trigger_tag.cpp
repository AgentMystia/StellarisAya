#define main original_tasks
#include "trigger_operator.cpp"
#undef main

static void extra(Word kind) {
    constexpr Code ops[] = {1,467,468,971,972,1063};
    Word expected[64];
    rng = 27144646u;
    for (Word i=0; i<64; ++i) {
        auto &q = queries[i];
        auto &item = items[i];
        item.methods = methods;
        slots[i] = &item;
        item.children = &slots[i];
        q.item = &item;
        q.tag = 1;
        q.code = ops[draw()%6];
        if ((kind==18 || kind==19) && i%16==0) {
            q.tag = 0;
            q.code = ops[(kind==19 ? 3 : 0)+(i/16)%3];
        } else if (kind==20 && i%2==0) q.tag = 0;
        else if (kind==21 && i%8==0) q.tag = 2;
        auto &x = item.value;
        auto &y = q.operand;
        x = draw()&1;
        y = draw()&1;
        if (kind==16) y=x;
        if (kind==17) y=x^1;
        expected[i] = q.tag==0 ? result(q.code,x,y) : q.tag==1 ? x==y : Word(x);
    }
    Tick single = 0;
    for (Word &index : order) {
        index = draw()%64;
        if (evaluate(&queries[index])!=expected[index]) std::abort();
        single += expected[index];
    }
    Tick sum = 0, start = now();
    for (Word i=0; i<512; ++i)
        for (Word index : order) sum += evaluate(&queries[index]);
    Tick ns = now()-start;
    if (sum!=512*single) std::abort();
    const Tick row[] = {kind,524288,sum,ns};
    if (std::fwrite(row,sizeof(row),1,stdout)!=1) std::abort();
}

int main() {
    if (original_tasks()) return 1;
    for (Word kind=16; kind<22; ++kind) extra(kind);
    return std::fflush(stdout)!=0;
}
