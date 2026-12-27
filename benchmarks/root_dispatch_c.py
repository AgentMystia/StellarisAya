"""Cross two independent signed ranges with Jc's single-site dispatch."""
from functools import partial
from random import Random

from patcher import root_dispatch_c
from verification.root_flow import require
from verification.split_seed import SWITCH, TOP, WIDE, WORD
from . import root_dispatch as prior
from .root_dispatch import HERE, LEADS, MAPS, ORDERS, ROLES, window


PLAN = HERE/"root_dispatch_c_plan.zh-CN.md"
PROOF = HERE.parent/"verification/dispatch_c_evidence.json"
IMAGES = prior.IMAGES | {"dispatch":root_dispatch_c.EXPECTED}
PRIMARY = ("eleven","twentysix","shuffle","alternating")
SECONDARY = ("thirteen","nineteen","shuffle2","alternating2")


def datasets(lead):
    rng = Random(271446464)
    def shuffled(values):
        seq = list(values)
        rng.shuffle(seq)
        return seq
    def injection(repeats,positive_count):
        cycle = [5,3,7,2,6,2,4,5,3,7,6,5,2,6,4,3]
        if lead == "negative":
            cycle[0] = (1<<63)+3
        elif lead == "positive":
            cycle[:positive_count] = [3<<36]*positive_count
        return cycle*repeats
    rows = {}
    for i in range(8):
        rows[f"lead{i}"] = shuffled([i]*249+[(i+j)%8 for j in range(1,8)]),1024
    rows["injection"] = injection(16,11),256
    rows["eleven"] = [11]*240,1024
    rows["twentysix"] = [26]*240,1024
    rows["shuffle"] = shuffled(list(range(8,32))*10),1024
    rows["alternating"] = [x for pair in zip(range(31,19,-1),range(8,20),strict=True) for x in pair]*10,1024
    rows["cuts"] = shuffled([7,8,31,32]*57),256
    rows["widths"] = shuffled(k+d for k in (WORD,WIDE) for d in range(-56,56)),128
    rows["retrain"] = shuffled(list(range(8))*26),2048
    rows["injection2"] = injection(13,1),256
    rows["thirteen"] = [13]*208,512
    rows["nineteen"] = [19]*208,512
    rows["shuffle2"] = shuffled(list(range(16,32))*13),512
    rows["alternating2"] = [x for pair in zip(range(23,15,-1),range(8,16),strict=True) for x in pair]*13,512
    rows["mix"] = shuffled([0,1,2,3,6,7,8,9,15,16,30,31,32,33,63,64]*13),512
    rows["negative_min"] = shuffled(range((1<<63)+1000,(1<<63)+1208)),64
    rows["negative_zero"] = shuffled(range((1<<64)-1001,(1<<64)-793)),64
    rows["upper"] = shuffled(k+d for k in (TOP,1<<62,SWITCH,(1<<63)-26) for d in range(-26,26)),128
    rows["tangent"] = shuffled(k+d for k in (2*WORD,3*WORD) for d in range(-52,52)),256
    rows["sevens"] = [7,8]*104,512
    require(lead in LEADS and len(rows)==27 and sum(len(v) for v,_ in rows.values())==6212,"work")
    return rows


def sources(root):
    return prior.sources(root) | {"dispatch":root.parent/"dispatch-c1/stellaris"}


SPEC = prior.Experiment(PLAN,PROOF,IMAGES,sources,datasets,PRIMARY,SECONDARY)
cases = partial(prior.cases,inputs=datasets)
replay = partial(prior.replay,spec=SPEC)
validate = partial(prior.validate,spec=SPEC)
cells = partial(prior.cells,spec=SPEC)
comparisons = partial(prior.comparisons,spec=SPEC)


def warnings(rows, *, spec=SPEC):
    """Exploratory for Jc. Report all 11/12 or 12/12 adverse pairs separately."""
    result = {}
    for lead in LEADS:
        for other in ("stock","v9"):
            pairs = prior.comparisons(rows,lead,"dispatch",other,spec=spec)
            for case,v in pairs.items():
                count = sum(r>0 for r in v["changes"])
                if count>=11:
                    result[lead,other,case] = count, v["pct"]
    return result


if __name__=="__main__":
    prior.main(SPEC,__doc__)
