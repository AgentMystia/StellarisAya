"""Use independent labelled microsteps and count all observable target multisets."""
from collections import Counter,defaultdict
from itertools import product
from unittest import TestCase

from . import counter_assignment as model


def enumerate_orders(chains):
    outcomes=Counter()
    assignments=defaultdict(set)
    def visit(total,indices,held,published):
        if all(j==len(c) for j,c in zip(indices,chains,strict=True)):
            goal=tuple(sorted((value,site) for who,number,site,value in published))
            outcomes[goal,total]+=1
            assignments[goal,total].add(tuple(sorted(published)))
            return
        for i,words in enumerate(chains):
            j=indices[i]
            if j==len(words):
                continue
            locations=list(indices)
            current=list(held)
            if current[i] is None:
                current[i]=total
                visit(total,locations,current,published)
            else:
                write=current[i]+1
                current[i]=None
                locations[i]+=1
                visit(write,locations,current,published+[(i,j,words[j],write)])
    visit(0,[0]*len(chains),[None]*len(chains),[])
    return outcomes,assignments


class Assignment(TestCase):
    def test_all_labelled_small_histories(self):
        for work in ((),("a",),("a","a"),("a","b","a"),("aa","bb"),("ab","ab"),
                     ("a","b","b","a"),("abc","d"),("ab","c","a")):
            counts,ways=enumerate_orders(work)
            names="".join(work)
            n=len(names)
            goals={tuple(sorted(zip(r,names,strict=True))) for r in product(range(1,n+1),repeat=n)}
            for goal in goals:
                for end in range(n+1):
                    out=model.check(work,goal,end)
                    self.assertEqual(out["schedules"],counts[goal,end],(work,goal,end))
                    self.assertEqual(out["trace"] is not None,bool(counts[goal,end]))
                    if n-end<=1:
                        self.assertEqual(out["near"]["allocations"],len(ways[goal,end]),(work,goal,end))
                    else:
                        self.assertNotIn("near",out)

    def test_same_return_values_different_sites(self):
        work=[["a","b"],["a","c"]]
        good=[(1,"a"),(2,"c"),(3,"a"),(4,"b")]
        bad=[(1,"b"),(2,"a"),(3,"a"),(4,"c")]
        one=model.check(work,good,4)
        self.assertEqual(one["schedules"],1)
        self.assertEqual(model.verify(work,good,4,one["trace"]),[[3,4],[1,2]])
        two=model.check(work,bad,4)
        self.assertEqual(two["schedules"],0)
        self.assertEqual(two["near"]["blocked"],1)
        with self.assertRaises(ValueError):
            model.verify(work,bad,4,one["trace"])

    def test_two_lost_increments_need_general_solver(self):
        target=[(1,"a"),(2,"b"),(2,"c"),(1,"d")]
        self.assertGreater(model.solve(["abc","d"],target,2)["schedules"],0)
        with self.assertRaisesRegex(ValueError,"surplus"):
            model.near_maximum(["abc","d"],target,2)

    def test_invalid_samples(self):
        for bad in ([(1,"a")],[(1,"a"),(3,"b")],[(False,"a"),(2,"b")],[(1,"a"),(1,"c")]):
            with self.assertRaises(ValueError):
                model.solve(["a","b"],bad,2)
        with self.assertRaises(ValueError):
            model.verify(["a","b"],[(1,"a"),(1,"b")],1,[0,0,1,1])
        with self.assertRaises(ValueError):
            model.verify(["a","b"],[(1,"a"),(1,"b")],1,[0,1,2,1])
