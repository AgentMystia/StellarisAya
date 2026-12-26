"""Compare sets of game observations on one flag bit, allowing different schedules.

Visible events retain their chronological order and reader identity. Clear
publication is never moved across a visible consequence of that publication.
For one class of partial orders we give an exact inclusion test by reduction
to existence of a *single* offending source order, without enumerating traces.
A second construction inserts the stock stores at their earliest legal times.
"""
from collections import defaultdict
import json
from pathlib import Path
import sys

if __package__:
    from .marker_order import History,Graph,require
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from marker_order import History,Graph,require


def either(terms):
    return "(or false "+" ".join(terms)+")"


def history(threads,chains=()):
    edges = set()
    for line in chains:
        names = line.split()
        edges.update(zip(names,names[1:]))
    return History([[(e,e[0].upper()) for e in line.split()] for line in threads],edges)


class Observations:
    def __init__(self,model,visible=()):
        self.m = m = model
        self.reads = set(m.reads)
        self.visible = self.reads|set(visible)
        self.clear = {k for k in m.stores if m.op[k] in "BW"}
        self.pubs = {k+"+" for k in self.clear}
        require(self.visible<=m.op.keys()|self.pubs,"invalid observation point")
        before = m.graph.before
        self.local = {q for q in m.op if any(c in before[q] and m.owner[c]==m.owner[q]
                                             for c in self.clear)}
        self.evidence = {v for v in self.visible if v in self.pubs or before[v]&self.pubs}

    def signature(self,order,side):
        words = self.m.replay(order)[side]
        values = dict(zip(self.m.reads,(bool(w&4) for w in words),strict=True))
        return [(e,values.get(e)) for e in order if e in self.visible]

    def normal(self,signature):
        """A zero following a local clear alone is *not* proof of public zero."""
        require(set(e for e,_ in signature)==self.visible and
                len(signature)==len(self.visible),"not a complete observation")
        published = False
        for e,v in signature:
            published |= e in self.evidence
            if e in self.reads:
                require(isinstance(v,bool),"missing bit")
                if v and (e in self.local or published):
                    return False
                if not v and e not in self.local:
                    published = True
        return True

    def abnormal(self,side):
        """Find an order which cannot occur on a monotone first-clear timeline."""
        m = self.m
        smt,t,values = m.encoding()
        bits = values[side]
        bad = []
        for r in m.reads:
            if r in self.local or r in self.evidence:
                bad.append(bits[r])
                continue
            prior = [f"(< {t[e]} {t[r]})" for e in sorted(self.evidence)]
            prior.extend(f"(and (not {bits[q]}) (< {t[q]} {t[r]}))"
                         for q in m.reads if q!=r and q not in self.local)
            bad.append(f"(and {bits[r]} {either(prior)})")
        smt.append(f"(assert {either(bad)})")
        return m.solve("\n".join(smt)+"\n(check-sat)",t,
                       lambda order,a,b:not self.normal(self.signature(order,side)))

    def admit(self,signature,side):
        """Test a specified observation as a whole, including all ordered log points."""
        self.normal(signature)  # validate the alphabet even for abnormal signatures
        m = self.m
        smt,t,values = m.encoding()
        for (p,_),(q,_) in zip(signature,signature[1:]):
            smt.append(f"(assert (< {t[p]} {t[q]}))")
        for e,v in signature:
            if e in self.reads:
                smt.append(f"(assert (= {values[side][e]} {'true' if v else 'false'}))")
            else:
                require(v is None,"unexpected observation")
        return m.solve("\n".join(smt)+"\n(check-sat)",t,
                       lambda order,a,b:self.signature(order,side)==signature)

    def clean(self,markers):
        # Every retained copy publishes before all public clears, or its
        # issue is already reached by a local or published clear.
        m = self.m
        return all(k in self.local or self.pubs & m.graph.before[k] or
                   all(k+"+" in m.graph.before[c] for c in self.pubs)
                   for k in m.stores if m.op[k] in markers)

    def movable(self,markers):
        """No extra blocking edges into selected publications.

        A marker can be published exactly when both it and its immediately
        preceding local publication have been issued/completed respectively.
        """
        m = self.m
        for k in m.stores:
            if m.op[k] not in markers:
                continue
            required = {k}
            prev = m.latest[k][0]
            if prev:
                required.add(prev+"+")
            implied = required.union(*(m.graph.before[p] for p in required))
            if not m.graph.before[k+"+"]<=implied:
                return False
        return True

    def pull(self,order,markers):
        """Earliest insertion, preserving the order of all other events."""
        require(self.movable(markers),"unjustified early publication")
        m = self.m
        m.replay(order)
        pending = {k+"+" for k in m.stores if m.op[k] in markers}
        moving = set(pending)
        output = []
        done = set()
        for k in order:
            if k in moving:
                continue
            output.append(k)
            done.add(k)
            while pending:
                ready = sorted(p for p in pending if m.graph.before[p]<=done)
                if not ready:
                    break
                output.extend(ready)
                done.update(ready)
                pending.difference_update(ready)
        require(not pending,"stalled movement")
        m.replay(output)
        require([e for e in order if e not in moving]==[e for e in output if e not in moving],
                "unrelated event moved")
        return output

    def base(self,order):
        """Replay with every marker store erased. Observe the first public clear."""
        result = []
        published = False
        for e in order:
            published |= e in self.pubs
            if e in self.visible:
                result.append((e,not (e in self.local or published) if e in self.reads else None))
        return result

    def reorder(self,order,src,dst):
        """Map a normal observation to a target which admits the base timelines."""
        m = self.m
        visible = self.signature(order,src)
        require(self.normal(visible),"not a normal observation")
        # Keep observable order. A nonlocally-zero observation in a real source
        # execution necessarily follows at least one public clear, even when it
        # received its zero through a chain of buffered H or K copies.
        edges = m.edges|{(a,b) for (a,_),(b,_) in zip(visible,visible[1:])}
        first = next((e for e in order if e in self.pubs),None)
        for e,v in visible:
            if v is False and e not in self.local:
                require(first is not None,"no source of zero")
                edges.add((first,e))
            if v is True:
                edges.update((e,c) for c in self.pubs)
        g = Graph(m.events,edges)
        require(g.valid,"cycle in normal extension")
        target = list(g.before)
        require(self.base(target)==visible,"bad base schedule")
        if not self.clean("HK" if dst==0 else "K"):
            target = self.pull(target,"HK")
        require(self.signature(target,dst)==visible,"observation changed")
        return target

    def classify(self,samples=()):
        """Compare languages. Leave unsupported pairs open, never infer from samples."""
        m = self.m
        paired = m.witness() is None
        normal = [self.abnormal(i) is None for i in (0,1)]
        clean = [self.clean("HK"),self.clean("K")]
        require(all(not c or n for c,n in zip(clean,normal)),"clean lemma failed")
        base_ok = [c or self.movable("HK") for c in clean]
        contains = [None,None]  # index of source whose inclusion we are checking
        reasons = ["open","open"]
        for source in (0,1):
            target = 1-source
            if paired:
                contains[source],reasons[source] = True,"same order"
            elif source==1 and self.movable("H"):
                contains[source],reasons[source] = True,"earliest H"
            elif normal[source] and base_ok[target]:
                contains[source],reasons[source] = True,"first clear"
            elif not normal[source] and normal[target]:
                contains[source],reasons[source] = False,"abnormal trace"
        records = []
        for order in samples:
            def record(i):
                target = 1-i
                value = self.signature(order,i)
                answer = self.admit(value,target)
                if answer is None:
                    require(contains[i]!=True,"inclusion contradicted by trace")
                    contains[i],reasons[i] = False,"unmatched trace"
                rebuilt = None
                if i==1 and self.movable("H"):
                    rebuilt = self.pull(order,"H")
                elif self.normal(value) and base_ok[target]:
                    rebuilt = self.reorder(order,i,target)
                if rebuilt is not None:
                    require(answer is not None and self.signature(rebuilt,target)==value,
                            "constructive match failed")
                return dict(sequence=[[e,x] for e,x in value],matched=answer is not None,
                            constructed=rebuilt)
            records.append(dict(order=order,stock=record(0),v9=record(1)))
        return dict(paired=paired,all_normal=normal,clean=clean,
                    can_pull_hits=self.movable("H"),can_pull_all=self.movable("HK"),
                    stock_in_v9=contains[0],v9_in_stock=contains[1],reasons=reasons,
                    equal=(False if False in contains else None if None in contains else True),
                    samples=records)


def verify():
    folder = Path(__file__).resolve().parents[1]/("evidence" if __package__ else "results")
    prior = json.loads((folder/"marker-order.json").read_text())
    cases = {}
    def add(name,threads,chains,example,visible=()):
        model = history(threads,chains)
        signatures = Observations(model,visible)
        result = signatures.classify([example.split()])
        cases[name] = dict(threads=threads,chains=chains,visible=list(visible),**result)
        return result

    for label,entry in prior["cases"].items():
        answer = add(label,entry["threads"],entry["constraints"]," ".join(entry["sample"]))
        require(answer["paired"]!=entry["distinguishable"],"original model changed")
    a = add("movable_one",["h","b","r"],[],"h b b+ h+ r")
    b = add("movable_two",["h","b","r r2"],[],"h b b+ r h+ r2")
    c = add("retained_single",["k h","w","r"],[],"k k+ h w w+ h+ r")
    d = add("local_zero",["b r","h r2"],[],"h b r r2 b+ h+")
    e = add("hidden_completion",["h","w f x","r"],[],"h w w+ f x h+ r")
    f = add("visible_completion",["h","w f x","r"],[],"h w w+ f x h+ r",["x"])
    g = add("late_hit",["h r","b"],["h b+ r h+"],"h b b+ r h+")
    require(not a["paired"] and a["equal"] and c["equal"],"rescheduling not recognized")
    require(b["stock_in_v9"] is False and b["v9_in_stock"],"missing zero then one")
    require(d["samples"][0]["stock"]["matched"],"local zero should not force publication")
    require(e["equal"] and not f["equal"],"lost extra observation")
    require(not g["can_pull_hits"] and g["v9_in_stock"] is False,"lost extra constraint")
    return dict(cases=cases,scope="One already marked word. Bit 2 observed at named reads, "
                "chronological order of reads and designated external events. Finite common "
                "event graph. H+ is a ghost in v9. No fairness, clocks or trace probabilities. "
                "A null implication is unresolved. The examples alone do not imply game reachability.")


if __name__=="__main__":
    print(json.dumps(verify(),indent=2))
