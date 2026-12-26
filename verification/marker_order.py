"""Exact observation criteria for one marked word on a fixed finite event graph.

An issue reads the local FIFO view. H issues its ordinary full-word store
only in the original. K is a marker retained in both. B/W clear bit 2 by
a low-byte/word write. R is sensitive, F drains the local FIFO, X is an
ordering point. Each store has a publication named by appending +, a ghost
event for H in v9. The program and any additional edges are common.
"""
from collections import defaultdict, deque
import ctypes as ct
import json
import re


def require(ok,detail):
    if not ok:
        raise ValueError(detail)


class Graph:
    """Finite strict order with transitive closure and an optional last writer."""
    def __init__(self,events,edges):
        self.events = tuple(events)
        parents = {k:set() for k in events}
        children = defaultdict(set)
        for a,b in edges:
            require(a in parents and b in parents,"unknown endpoint")
            parents[b].add(a)
            children[a].add(b)
        todo = deque(a for a in events if not parents[a])
        self.before = {}
        while todo:
            a = todo.popleft()
            if a in self.before:
                continue
            self.before[a] = parents[a].union(*(self.before[x] for x in parents[a]))
            for b in sorted(children[a]):
                if parents[b]<=self.before.keys():
                    todo.append(b)
        self.valid = len(self.before)==len(events)

    def consecutive(self,w,r,writers):
        """Construct a linear extension with w the last publication before r."""
        if not self.valid or w not in self.before[r]:
            return None
        early,between,late = [],[],[]
        for x in self.before:
            if x not in self.before[r]:
                if x!=r:
                    late.append(x)
            elif w in self.before[x]:
                if x in writers:
                    return None
                between.append(x)
            elif x!=w:
                early.append(x)
        return early+[w]+between+[r]+late


class History:
    def __init__(self,threads,edges=()):
        self.owner,self.op,self.latest = {},{},{}
        self.edges = set(edges)
        self.stores,self.reads = [],[]
        for cpu,thread in enumerate(threads):
            prev,tail,kept = None,None,None
            for event,op in thread:
                require(event and "+" not in event and event not in self.op,"duplicate event")
                require(op in ("H","K","B","W","R","F","X"),"bad operation")
                self.owner[event],self.op[event] = cpu,op
                self.latest[event] = (tail,kept)
                if prev:
                    self.edges.add((prev,event))
                prev = event
                if op=="F" and tail:
                    self.edges.add((tail+"+",event))
                if op=="R":
                    self.reads.append(event)
                if op in "HKBW":
                    self.edges.add((event,event+"+"))
                    if tail:
                        self.edges.add((tail+"+",event+"+"))
                    tail = event
                    if op!="H":
                        kept = event
                    self.stores.append(event)
        self.events = [*self.op,*(e+"+" for e in self.stores)]
        self.graph = Graph(self.events,self.edges)
        require(self.reads and self.graph.valid,"missing observer or cyclic order")

    def replay(self,order,initial=0x20000107):
        """Independent full-word replay including every buffered byte update."""
        require(0<=initial<1<<32 and initial&0x20000000,"initial mark")
        pos = {e:i for i,e in enumerate(order)}
        require(len(pos)==len(order) and pos.keys()==set(self.events),"incomplete order")
        require(all(pos[a]<pos[b] for a,b in self.edges),"unsatisfied edge")
        def run(skip):
            mem,queue,samples = initial,defaultdict(deque),{}
            for event in order:
                name = event.rstrip("+")
                op,q = self.op[name],queue[self.owner[name]]
                if op=="H" and skip:
                    continue
                if event!=name:
                    k,bits,mask = q.popleft()
                    require(k==name,"out of FIFO order")
                    mem = (mem&~mask)|(bits&mask)
                elif op=="F":
                    require(not q,"nonempty fence")
                elif op!="X":
                    v = mem
                    for _,bits,mask in q:
                        v = (v&~mask)|(bits&mask)
                    if op=="R":
                        samples[name] = v
                    else:
                        new = v&~4 if op in "BW" else v|0x20000000
                        q.append((name,new,0xff if op=="B" else 0xffffffff))
            return [samples[k] for k in self.reads]
        return run(False),run(True)

    def captured(self):
        """Graph-only criterion if all H must capture the set initial bit.

        Return a distinguishing linear extension or None. Reject unknown
        captures and retained copies instead of treating them as constants.
        """
        pub = {k+"+" for k in self.stores}
        clears = [k+"+" for k in self.stores if self.op[k] in "BW"]
        hits = [k for k in self.stores if self.op[k]=="H"]
        require(len(clears)+len(hits)==len(pub),"retained marker")
        for h in hits:
            require(not self.latest[h][1] and all(h in self.graph.before[c] for c in clears),
                    "capture can follow clear")
        for r in self.reads:
            local = self.latest[r][0]
            if local and self.op[local]=="H":
                # Private 1 via the last issue, common 0 via a published clear.
                for c in clears:
                    g = Graph(self.events,self.edges|{(c,r),(r,local+"+")})
                    if g.valid:
                        return list(g.before)
            for h in hits:
                w = h+"+"
                needed = {(w,r)}
                if local and local!=h:
                    needed.add((local+"+",w))
                for c in clears:
                    g = Graph(self.events,self.edges|needed|{(c,w)})
                    order = g.consecutive(w,r,pub)
                    if order:
                        return order
        return None

    def encoding(self, *, prefix="", timeline=True):
        """Encode a linear extension and both FIFO projections with quadratic size.

        Select only one last published bit per reader, after testing for
        local forwarding. Boolean references always lead to earlier issues
        in a satisfying rank assignment, even across thread cycles.
        Separate projections can share one set of times in the same query
        when their event list and graph are identical.
        """
        require(re.fullmatch("[a-z]*",prefix) is not None,"invalid projection name")
        ids = {e:k for k,e in enumerate(self.events)}
        times = {e:f"t{k}" for e,k in ids.items()}
        smt = ["(set-logic QF_LIA) (set-option :timeout 10000)"] if timeline else []
        def declare(x,sort):
            smt.append(f"(declare-const {x} {sort})")
        def add(expr):
            smt.append(f"(assert {expr})")
        if timeline:
            for t in times.values():
                declare(t,"Int")
                add(f"(< 0 {t})")
            add("(distinct "+" ".join(times.values())+")")
            for a,b in sorted(self.edges):
                add(f"(< {times[a]} {times[b]})")
        results = []
        for side in (0,1):
            stores = [x for x in self.stores if not (side and self.op[x]=="H")]
            bits = {}
            for x in stores+self.reads:
                if self.op[x] in "BW":
                    bits[x] = "false"
                else:
                    bits[x] = f"{prefix}b{side}_{ids[x]}"
                    declare(bits[x],"Bool")
            for x in stores+self.reads:
                if self.op[x] in "BW":
                    continue
                last = f"{prefix}l{side}_{ids[x]}"
                declare(last,"Int")
                add(f"(< {last} {times[x]})")
                choices,ones = [f"(= {last} 0)"],[f"(= {last} 0)"]
                for k in stores:
                    pub = times[k+"+"]
                    add(f"(=> (< {pub} {times[x]}) (<= {pub} {last}))")
                    choices.append(f"(= {last} {pub})")
                    ones.append(f"(and (= {last} {pub}) {bits[k]})")
                add("(or "+" ".join(choices)+")")
                read = "(or "+" ".join(ones)+")"
                own = self.latest[x][side]
                if own:
                    read = f"(ite (< {times[x]} {times[own+'+']}) {bits[own]} {read})"
                add(f"(= {bits[x]} {read})")
            results.append(bits)
        return smt,times,results

    def formula(self):
        smt,times,results = self.encoding()
        difference = " ".join(f"(xor {results[0][r]} {results[1][r]})" for r in self.reads)
        smt.append(f"(assert (or {difference}))")
        return "\n".join(smt)+"\n(check-sat)",times

    def witness(self):
        """Return a distinguishing order. None means no paired order differs."""
        query,times = self.formula()
        return self.solve(query,times,lambda order,a,b:a!=b)

    def solve(self,query,times,confirm):
        """Require every positive certificate to survive independent concrete replay."""
        z3 = ct.CDLL("libz3.so.4")
        ptr = ct.c_void_p
        def fun(name,result,*args):
            fn = getattr(z3,"Z3_"+name)
            fn.restype,fn.argtypes = result,args
            return fn
        cfg = fun("mk_config",ptr)()
        ctx = fun("mk_context",ptr,ptr)(cfg)
        fun("del_config",None,ptr)(cfg)
        solve = fun("eval_smtlib2_string",ct.c_char_p,ptr,ct.c_char_p)
        try:
            status = solve(ctx,query.encode()).decode().strip()
            if status=="unsat":
                return None
            require(status=="sat",status)
            text = solve(ctx,("(get-value ("+" ".join(times.values())+"))").encode()).decode()
            values = {k:int(v) for k,v in re.findall(r"\((t\d+)\s+(\d+)\)",text)}
            require(len(set(values.values()))==len(times),"model times")
            order = sorted(self.events,key=lambda k:values[times[k]])
            a,b = self.replay(order)
            require(confirm(order,a,b),"symbolic result disagrees with concrete replay")
            return order
        finally:
            fun("del_context",None,ptr)(ctx)


def verify():
    """Structural examples. A SAT model is replayed and a stable example saved."""
    cases = {}
    def case(label,threads,chains,answers,*,captured=False,sample=None):
        # Concise fixtures. Event labels start with their operation letter.
        program = [[(event,event[0].upper()) for event in t.split()] for t in threads]
        edges = [(a,b) for chain in chains for a,b in zip(chain.split(),chain.split()[1:])]
        h = History(program,edges)
        expected = answers[0]!=answers[1]
        order = h.witness()
        require((order is not None)==expected,label)
        if captured:
            direct = h.captured()
            require((direct is not None)==expected,label+" graph criterion")
            if direct:
                x,y = h.replay(direct)
                require(x!=y,label+" graph witness")
        # A stable example is independent of the solver's choice of ranks.
        sample = sample.split() if sample else list(h.graph.before)
        bits = [[v&4 for v in row] for row in h.replay(sample)]
        require(bits==answers,(label,bits))
        cases[label] = dict(threads=threads,constraints=chains,observers=h.reads,
                            graph_criterion=captured,distinguishable=expected,
                            sample=sample,stock=bits[0],v9=bits[1])

    # Same global memory at R. Moving R to the issuing processor changes
    # the answer. Both possible clear widths and a still-live queue occur.
    case("remote_before_drain",["h","b","r"],["h b+ r h+"],[[0],[0]],captured=True)
    case("own_before_drain",["h r","b"],["h b+ r h+"],[[4],[0]],captured=True)
    # Shared memory differs. R's own unpublished W decides what it sees.
    case("own_clear_shields",["h","b","w r"],["h b+ h+ r w+"],[[0],[0]],captured=True)
    case("peer_clear_cannot_shield",["h","b","w","r"],["h b+ h+ r w+"],[[4],[0]],captured=True)
    case("intermediate_only",["h","b w","r r2"],
         ["h b+ h+ r w+ r2"],[[4,0],[0,0]],captured=True)
    case("fence_before_clear",["h f","w","r"],["f w","w+ r"],[[0],[0]],captured=True)
    case("forced_later_clear",["h","b w","r"],["h b+","h+ w+ r"],[[0],[0]],captured=True)

    # Distinct stale markers carry a one through two clears. Neither
    # marker spans both clears. The second depends on the first.
    case("relay",["h1","h2","b w","r"],["h1 b+ h1+ h2 w+ h2+ r"],[[4],[0]])
    # A retained marker copies the issuing CPU's different forwarded bits.
    # Both local queues and shared memory have converged just before k+,
    # except for K's pending payload.
    case("retained_forwarding",["h k","b w","r"],["h b+ k h+ w+ k+ r"],[[4],[0]])
    # A common delayed K revives bit 2, then only the native H writes 0.
    case("reverse",["k","b","h","r"],["k b+ h k+ h+ r"],[[0],[4]])
    case("joined_before_clear",["k h f","h2 k2 f2","b","r"],["f b","f2 b","b+ r"],[[0],[0]])

    # The reader's two mutex scopes and two polling iterations do not
    # by themselves exclude the hypothetical actions of reader_epoch.py.
    threads = ["fq0 h xretry xsample fq1 r","xopen w fexchange xclose xfinish"]
    base = ["fq0 xopen","xclose fq1","xretry xfinish","fexchange xsample"]
    # The first query has unlocked and the parser has opened. It may clear
    # after the marker load but before its publication.
    case("reader_gap",threads,base,[[4],[0]],
         sample="fq0 xopen h w w+ h+ fexchange xretry xsample xclose fq1 r xfinish")
    case("reader_prefix",["h fq0 xretry xsample fq1 r",threads[1]],
         base,[[0],[0]],captured=True)
    return dict(initial="0x20000107",mask="0x4",cases=cases,
                scope="Finite common event graphs, one already marked word, empty local queues at entry. "
                      "H and K copy bit 2, B and W clear it. Unbounded per-thread FIFO publication and "
                      "byte forwarding. H publication is a v9 ghost. The model does not establish live "
                      "reachability, control-flow feasibility, timing or game-visible consumers.")


if __name__=="__main__":
    print(json.dumps(verify(),indent=2))
