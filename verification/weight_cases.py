"""Cross-check fixed point option weights, the subsequent flag and both random streams."""
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import sys

if __package__:
    from . import decision_effects as de, weight_arithmetic as math, weight_routes as routes
    from . import ordered_delta as od
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import decision_effects as de
    import weight_arithmetic as math
    import weight_routes as routes
    import ordered_delta as od

sim,X,check = de.sim,de.X,de.check
signed = math.signed
BASE = 3000000000000


class Options(de.Chain):
    def __init__(self,data):
        super().__init__(data)
        for pc in (0x16b3f18,0x16ba880,0x16b4435,0x16b3fca,0x16b4455,0x16b3fe7,
                   0x16b44c5,0x16b3fb5,0x16b3b56):
            self.watch(pc,self.arithmetic)

    def arithmetic(self,u,ip,size,unused):
        reg = u.reg_read
        pc = ip-sim.BASE
        if pc==0x16b3f18:
            self.divisors.append(reg(X.UC_X86_REG_RDX))
        elif pc==0x16ba880:
            who = self.options.index(reg(X.UC_X86_REG_RDI))
            site = self.get(reg(X.UC_X86_REG_RSP))-sim.BASE
            self.getters.append((who,site))
        elif pc in (0x16b4435,0x16b3fca):
            q = reg(X.UC_X86_REG_RSI if pc==0x16b4435 else X.UC_X86_REG_RAX)
            self.quotients.append(signed(q,64))
        elif pc in (0x16b4455,0x16b3fe7):
            bound = reg(X.UC_X86_REG_R15D if pc==0x16b4455 else X.UC_X86_REG_R13D)
            self.scores.append((reg(X.UC_X86_REG_R12D),reg(X.UC_X86_REG_R14D),signed(bound,32)))
        else:
            self.wide.append({0x16b3b56:"total",0x16b44c5:"split numerator",
                              0x16b3fb5:"reduced divisor"}[pc])

    def measured(self,weights,deny=0,start=de.BASELINE):
        self.divisors,self.getters,self.quotients,self.scores,self.wide = [],[],[],[],[]
        n = len(weights)
        check(1<=n<=4 and 0<=deny<(1<<n),"concrete fixture length")
        self.seed_rows(de.initial())
        result,log,visits = self.event_run((*start,n,0,deny,0,0,*weights,*([0]*(4-n)),100,100,0))
        counter,stream = start
        draw = de.i31((counter+1)&sim.MASK,stream)
        allowed = [not ((deny>>i)&1) for i in range(n)]
        choice = math.choose(weights,allowed,draw)
        retry = choice.selected is None
        # In these ordinary fixtures the retry handler chooses the first
        # eligible option, without drawing a new weighted-choice word.
        selected = next((i for i,t in enumerate(allowed) if t),-1) if retry else choice.selected
        def rows(event):
            return [r[1:] for r in log if r[0]==event]
        check(rows("total")==[(choice.total%(1<<64),0)],"signed eligible sum",weights)
        check(len(rows("fallback"))==int(retry),"retry",weights)
        check(self.divisors==([choice.divisor] if choice.drawn else []),"divisor",weights)
        calls = [(i,0x16b4fd7) for i,e in enumerate(allowed) if e]
        if choice.drawn:
            ret = (0x16b4593 if not choice.divisor else
                   0x16b44a2 if choice.divisor<math.LARGE else 0x16b4034)
            calls.extend((row[0],ret) for row in choice.visits)
        check(self.getters==calls,"getter order",weights,self.getters,calls)
        check(self.quotients==[r[2] for r in choice.visits if r[2] is not None],
              "quotient",weights,self.quotients,choice)
        check(self.scores==[(r[0],draw%100,r[4]) for r in choice.visits if r[4] is not None],
              "inexact prefix",weights,self.scores,choice)
        wide = ["total"] if choice.total>math.LIMIT else []
        wide.extend(r[5] for r in choice.visits if r[5] not in ("direct","tiny"))
        check(self.wide==wide,"wrong precision path",weights,self.wide,wide)
        seed = de.i31(counter,stream)
        after = (counter+1+choice.drawn)&sim.MASK
        scope = sim.word(seed,0x5ea6ba9f)
        actions = [(1,100)]
        if selected>=0:
            actions.append((2+selected,100))
            if selected>0:
                actions.append((12+selected,0))
        actions.append((6,0))
        rolls = []
        for label,threshold in actions:
            value = de.i31(scope,0)%100
            scope = (scope+1)&sim.MASK
            rolls.append((label,value,threshold,int(value<threshold)))
        check(rows("compare")==rolls,"wrong downstream scope",weights)
        expect = seed,draw if choice.drawn else -1,selected,after,after,scope,de.i31(after,stream)
        check(result[:7]==expect,"option or random state",weights,result[:7],expect)
        check([r[0] for r in rows("return")]==([6838,1135] if choice.drawn else [6838]),
              "extra global draw",weights)
        flag = self.snapshot()
        wanted = de.initial()+([] if selected==0 else [(de.KEY,de.DATE,sim.MASK)])
        check(flag==wanted,"subsequent flag",weights)
        return dict(start=start,weights=weights,deny=deny,choice=asdict(choice),
                    retry=retry,selected=selected,choice_word=result[1],global_count=after,
                    next_global=result[6],scope_count=scope,present=selected!=0,
                    getters=[e[0] for e in calls],rolls=rolls,ordered_log=sha256(
                        json.dumps(log,separators=(",",":")).encode()).hexdigest()),log

def cases():
    n = math.LIMIT
    q = math.LARGE*100
    w = BASE*42
    x = math.MAX
    return {
        "zero":((0,0),),
        "tiny":((0,1),),
        "tiny_skip":((543210,99),1),
        "first_division":((0,100),),
        "zero_choice":((0,100),0,de.ZERO_CHOICE),
        "none_allowed":((0,100),3),
        "negative":((-1,101),),
        "retry":((1999,1999,96002),0,de.HIGH_CHOICE),
        "last_small_divisor":((0,q-1),),
        "first_large_divisor":((0,q),),
        "multiply_limit":((n,n+12),),
        "one_over_limit":((n+1,n+11),),
        "reduced_equal":((w,BASE*58+100),),
        "reduced_below":((w-1,BASE*58+101),),
        "total_max":((0,x),),
        "total_wrap":((x,1),),
        "split_positive":((x,100-x),),
        "split_negative":((-x+100,x),),
        "double_min":((math.MIN,math.MIN,100),),
        "prefix_sign":(((1<<31)+42,58-(1<<31)),),
        "prefix_wrap":(((1<<32)+42,58-(1<<32)),),
        "counter_wrap":((41,59),0,(sim.MASK,de.BASELINE[1])),
    }


def verify(stock,v9,new, *, v11=False):
    hashes = [od.digest(x) for x in (stock,v9,new)]
    check(hashes==[de.rng.patch.SHA,od.V9,od.candidate_hash(v11)],"wrong images")
    for i,data in enumerate((stock,v9,new)):
        with Options(data) as g:
            # The source and both candidates must agree on the entire recorded
            # sequence, including events irrelevant to the arithmetic proof.
            checked = routes.route(data,g)
            observed = {name:g.measured(*args) for name,args in cases().items()}
            if not i:
                original,binding = observed,checked
            else:
                check(checked==binding and original==observed,"arithmetic or event mismatch",i)
    summaries = {name:pair[0] for name,pair in original.items()}
    a,b = [summaries[k] for k in ("reduced_equal","reduced_below")]
    check(a["choice"]["total"]==b["choice"]["total"] and
          a["selected"]==0 and b["selected"]==1 and a["global_count"]==b["global_count"]
          and a["scope_count"]+1==b["scope_count"] and not a["present"] and b["present"],
          "one-unit boundary")
    check(a["weights"][0]//a["choice"]["divisor"]==41 and a["choice"]["visits"][0][4]==42,
          "missing reduced-denominator witness")
    check(summaries["zero"]["global_count"]+1==summaries["tiny"]["global_count"] and
          summaries["zero"]["selected"]==summaries["tiny"]["selected"]==0,
          "global draw hidden by equal result")
    report = dict(images=hashes,arithmetic=math.bounds(),reciprocals=math.reciprocals(),
                  sections=binding,observations=summaries,
                  scope="Normal nonexclusive eligibility and stable vector locations. Model "
                        "uses returned signed weights, not a promise about script grammar. "
                        "The event fixtures set a flag, attempt selection and optionally "
                        "remove it. The abstract branch ends at selection or retry.")
    return json.loads(json.dumps(report))


if __name__=="__main__":
    print(json.dumps(verify(*(Path(p).read_bytes() for p in sys.argv[1:])),indent=2))
