"""Two observations of one definition word must share a publication order.

Lane 2 starts true. Encode *absence* of bit 8 as a second initially true
lane. P sets bit 8, W clears bit 2 and both copy the other lane. B edits
only the low byte. Its publication still occupies a FIFO position even in
the projection where its value is irrelevant.
"""
from collections import defaultdict,deque
from copy import copy
from hashlib import sha256
import json
from pathlib import Path
import sys

if __package__:
    from .marker_order import History,require
    from . import dual_flag_fixture as fixture
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from marker_order import History,require
    import dual_flag_fixture as fixture

FULL, MARK, TEXT, SCRIPT = 0xffffffff,0x20000000,4,256
EITHER = TEXT|SCRIPT
INITIAL = MARK|7


class Word(History):
    def __init__(self,threads,chains=()):
        events = [[(name,name[0].upper()) for name in line.split()] for line in threads]
        self.actual = dict(pair for thread in events for pair in thread)
        edges = set()
        for line in chains:
            steps = line.split()
            edges.update(zip(steps,steps[1:]))
        # P has the same effect as a retained copy on bit 2.
        low = [[(name,"K" if op=="P" else op) for name,op in thread] for thread in events]
        super().__init__(low,edges)

    def _other_lane(self):
        """Transform the value equations only. B still orders all the same events."""
        other = copy(self)
        other.op = {e:{"P":"W","W":"K","B":"X"}.get(op,op) for e,op in self.actual.items()}
        other.stores = [e for e in self.stores if self.actual[e]!="B"]
        last,kept = {},{}
        other.latest = {}
        for e,op in other.op.items():
            thread = self.owner[e]
            other.latest[e] = (last.get(thread),kept.get(thread))
            if op in "HKW":
                last[thread] = e
                if op!="H":
                    kept[thread] = e
        return other

    def replay(self,order,initial=INITIAL):
        """Concrete complete word. Use byte masks directly, no lane transformations."""
        rank = {k:i for i,k in enumerate(order)}
        require(len(order)==len(rank) and rank.keys()==set(self.events),"invalid order")
        require(all(rank[a]<rank[b] for a,b in self.edges),"infeasible order")
        require(initial&MARK and 0<=initial<=FULL,"unmarked initial state")
        def write(old,mask,value):
            return (old&~mask)|(mask&value)
        def run(skip):
            memory,queues,seen = initial,defaultdict(deque),{}
            for event in order:
                k = event.removesuffix("+")
                op = self.actual[k]
                q = queues[self.owner[k]]
                if op=="H" and skip:
                    continue
                if k!=event:
                    name,mask,value = q.popleft()
                    require(name==k,"publication overtook a store")
                    memory = write(memory,mask,value)
                    continue
                if op=="F":
                    require(not q,"fence did not drain")
                    continue
                if op=="X":
                    continue
                view = memory
                for _,mask,value in q:
                    view = write(view,mask,value)
                if op=="R":
                    seen[k] = view
                elif op in "BW":
                    q.append((k,255 if op=="B" else FULL,view&~TEXT))
                else:
                    require(op in "HKP","unknown store")
                    q.append((k,FULL,view|MARK|(SCRIPT if op=="P" else 0)))
            require(not any(queues.values()),"incomplete order")
            return [seen[x] for x in self.reads]
        return run(False),run(True)

    def joint(self):
        low,rank,v = self.encoding(prefix="lo")
        high,other,w = self._other_lane().encoding(prefix="hi",timeline=False)
        require(rank==other,"different event times")
        return low+high,rank,v,w

    def formula(self):
        smt,rank,v,w = self.joint()
        clauses = [f"(xor {lane[0][e]} {lane[1][e]})" for e in self.reads for lane in (v,w)]
        smt.append("(assert (or "+" ".join(clauses)+"))")
        return "\n".join(smt)+"\n(check-sat)",rank

    def admit(self,side,wanted):
        """A single conjunction across both bits and all selected reads."""
        require(side in (0,1) and wanted and wanted.keys()<=set(self.reads),"unknown read")
        smt,rank,v,w = self.joint()
        for e,(mask,value) in wanted.items():
            require(mask in (TEXT,SCRIPT,EITHER) and not value&~mask,"unsupported projection")
            if mask&TEXT:
                smt.append(f"(assert (= {v[side][e]} {'true' if value&TEXT else 'false'}))")
            if mask&SCRIPT:
                smt.append(f"(assert (= {w[side][e]} {'false' if value&SCRIPT else 'true'}))")
        def confirm(order,a,b):
            values = dict(zip(self.reads,(a,b)[side],strict=True))
            return all(values[q]&mask==val for q,(mask,val) in wanted.items())
        return self.solve("\n".join(smt)+"\n(check-sat)",rank,confirm)


def reachable(model,mask):
    # Four output values, not a search over delays, input words or interleavings.
    values = [0,TEXT,SCRIPT,EITHER] if mask==EITHER else [0,mask]
    return [[value for value in values if model.admit(side,{"r":(mask,value)}) is not None]
            for side in (0,1)]


def proof():
    results = {}
    for clear in ("b","w"):
        graph = Word(["h",clear+" p","r"])
        one = reachable(graph,TEXT)
        two = reachable(graph,SCRIPT)
        both = reachable(graph,EITHER)
        require(one==[[0,4]]*2 and two==[[0,256]]*2,"unexpected individual projections")
        require(both==[[0,4,256,260],[0,4,256]],"lost shared-clock distinction")
        order = f"h {clear} {clear}+ h+ p p+ r".split()
        stock,v9 = graph.replay(order)
        require(stock==[INITIAL|SCRIPT] and v9==[(INITIAL|SCRIPT)&~TEXT],"mixed word example")
        # Two separate ordered tests suffice. Merely inverting their order
        # can make the v9 request feasible again.
        demand = {"r8":(SCRIPT,SCRIPT),"r2":(TEXT,TEXT)}
        for names,expected in (("r8 r2",[True,False]),("r2 r8",[True,True])):
            test = Word(["h",clear+" p",names])
            require([test.admit(side,demand) is not None for side in (0,1)]==expected,
                    "separate observer order")
        # A pending byte clear cannot forward the script bit, but its later
        # publication can delay the whole-word marker which would forward it.
        forced = [f"h p p+ r {clear}+"]
        pending = Word([clear+" h r","p"],forced)
        backlog = reachable(pending,SCRIPT)
        require(backlog==([[0],[256]] if clear=="b" else [[0],[0]]),"partial forwarding")
        pending_order = f"{clear} h p p+ r {clear}+ h+".split()
        a,b = pending.replay(pending_order)
        require([a[0]&SCRIPT,b[0]&SCRIPT]==[v[0] for v in backlog],"pending trace")
        results[clear] = dict(text=one,script=two,together=both,order=order,
                              final=[hex(stock[0]),hex(v9[0])],backlog=backlog,
                              backlog_order=pending_order)
    return results


def verify(stock,v9,new, *, v11=False):
    images = stock,v9,new
    od = fixture.od
    hashes = [od.digest(x) for x in images]
    require(hashes==[od.blocks.patch.SHA,od.V9,od.candidate_hash(v11)],"unrecognized images")
    theory = proof()
    observed = {}
    for key in fixture.o.ROWS:
        triple = [fixture.sample(image,key) for image in images]
        original,previous,current = triple
        require(original==current,"ordered result differs from stock")
        expected = theory["w" if key==597 else "b"]["final"]
        for index,row in enumerate(triple):
            marker = index!=1
            require(row["first"]["read"]=="0x7" and row["first"]["write"]==hex(INITIAL),
                    "initial unsaturated script bit")
            require(len(row["pending"])==int(marker) and
                    all(e["read"]==e["write"]==hex(INITIAL) and e["width"]==4
                        for e in row["pending"]),"delayed marker")
            require(row["clear"]["width"]==(4 if key==597 else 1) and
                    int(row["clear"]["read"],16)^int(row["clear"]["write"],16)==TEXT,
                    "clear projection")
            require(row["word"]==row["parsed"]["write"]==expected[int(not marker)] and
                    int(row["parsed"]["read"],16)^int(row["word"],16)==SCRIPT,
                    "parser projection")
        require(original["text_sha256"]==sha256(b"").hexdigest()!=previous["text_sha256"],
                "text observer failed")
        observed[str(key)] = {"original_and_v11" if v11 else "original_and_v10":original, "v9":previous}
    return dict(images=hashes,model=theory,observed=observed,
                scope="Native registration, prepopulated modifier input and real merge, clear, "
                      "parser and formatting. Delay of the second merge store is modeled. "
                      "The joint read is an additional observer of the final word. Mixed "
                      "scheduling and caller reachability in a campaign remain unproved.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(s).read_bytes() for s in sys.argv[1:])),indent=2))
