"""Build just the four ordered modifier scans, optionally over the M arithmetic."""
from argparse import ArgumentParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from . import ORIGINAL, angle_product, build, composed, fourth_cost, unwind
from .page_roots import require


SOURCE = build.PATCHES / "year_hot.S"
SITES = {name:build.SITES[name] for name in ("combine", "scale", "ship_a", "ship_b")}
TARGETS = dict(combine=unwind.FAST+1536, scale=unwind.FAST+1024,
               ship_a=unwind.FAST, ship_b=unwind.FAST+512)
BRANCHES = {name:(kind,b+4,b+9,hit,miss) for name,(kind,a,b,hit,miss) in SITES.items()}
MOTION = composed.sites("v24e") | {
    "root_d":fourth_cost.SITES["root_d"],
    "wave":("wave",angle_product.START,angle_product.STOP,angle_product.STOP,angle_product.STOP),
}


def economy_parts(raw,selection):
    """Use only the local, unmodified build-27144646 dual-scan interface."""
    if not selection:
        return {}
    from verification import economy_dual
    with TemporaryDirectory() as tmp:
        return economy_dual.assemble(Path(tmp)/"dual",raw,selection)


def unchanged(base,trial,economy=None):
    """All executable bytes of the base survive except four CMP/JNE pairs."""
    start = build.RX_START
    spans = [(a,b) for _,a,b,_,_ in BRANCHES.values()]
    for part in (economy or {}).values():
        require(trial[part.start:part.stop]==part.body,"different auxiliary query",part.name)
        for a,data in part.changes.items():
            spans.append((a,a+len(data)))
            require(trial[a:a+len(data)]==data,"changed query gate",part.name)
    for a,b in sorted(spans):
        require(start<a<b and base[start:a]==trial[start:a],
                "different caller or an overlapping site",hex(a))
        start = b
    require(base[start:build.RX_END]==trial[start:build.RX_END],"unexpected executable change")


def motion_include(m,economy=None):
    """Keep the M helper and each of its sites at its exact linked address."""
    require(build.digest(m)==angle_product.PRODUCT,"wrong M image")
    def directive(data):
        return ".byte " + ",".join(map(str,data))
    source = []
    for name,(_,a,b,_,_) in MOTION.items():
        source += [f'.section .site_{name},"ax",@progbits', directive(m[a:b])]
    count = fourth_cost.PLAN.width
    require(0<count<=0x3829b40-build.CODE,"M exceeds reserved original page")
    source += [".text","lookup_root_a:","original_frame root_a",
               directive(m[build.CODE:build.CODE+count]),".cfi_endproc"]
    if economy:
        require(set(economy)=={"econ_category","econ_resource"},"missing query pair")
        last = build.CODE+count
        for part in sorted(economy.values(),key=lambda p:p.start):
            require(last<=part.start<part.stop<=build.LIMIT,"overlapping query",part.name)
            source += [".text",f".org {part.start-build.CODE},0x90",
                       f"lookup_{part.name}:",f"original_frame {part.name}",
                       directive(part.body),".cfi_endproc"]
            last = part.stop
            for a,data in part.changes.items():
                name = part.name if a==part.head+9 else part.name+"_gate"
                source += [f'.section .site_{name},"ax",@progbits',directive(data)]
    return "\n".join(source)+"\n"


def construct(raw,folder,width,*,motion=None,economy=None):
    require(__debug__ and build.digest(raw)==ORIGINAL and width in (8,16),
            "expected original 27144646 and eight or sixteen lanes")
    require(not economy or motion is not None,"dual queries require the M base")
    folder = folder.resolve()
    folder.mkdir(mode=0o700,parents=True)
    sites = BRANCHES.copy()
    options = {f"WIDTH={width}"}
    with TemporaryDirectory(dir=folder) as work:
        here = Path(work)
        (here/"loops.S").write_bytes(SOURCE.read_bytes())
        if motion is not None:
            (here/"motion.inc").write_text(motion_include(motion,economy))
            sites.update(MOTION)
            for part in (economy or {}).values():
                for a,data in part.changes.items():
                    name = part.name if a==part.head+9 else part.name+"_gate"
                    sites[name] = ("economy",a,a+len(data),*build.SITES[part.name][3:])
            options.add("ADD_MOTION")
        with patch.object(build,"PATCHES",here):
            build._emit(here,raw,sites,{"year_hot"},options,2048)
        trial = (here/"stellaris").read_bytes()
        parent = raw if motion is None else motion
        unchanged(parent,trial,economy)
        if motion is not None:
            helper = slice(build.CODE,build.CODE+fourth_cost.PLAN.width)
            require(trial[helper]==motion[helper],"changed M helper")
        note = json.loads((here/"manifest.json").read_bytes())
        note.update(parent=build.digest(parent),source=build.digest(SOURCE.read_bytes()),width=width)
        if economy:
            from verification import economy_dual
            note.update(economy=economy_dual.manifest(economy))
        require(note["sha256"]==build.digest(trial),"wrong manifest")
        with (folder/"manifest.json").open("x") as file:
            print(json.dumps(note,sort_keys=True,indent=1),file=file)
        (here/"stellaris").rename(folder/"stellaris")
    return trial


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("output",type=Path)
    cli.add_argument("--motion",type=Path,help="prior v28m full image")
    cli.add_argument("--width",type=int,default=16,choices=(8,16))
    args = cli.parse_args()
    construct(args.original.read_bytes(),args.output,args.width,
              motion=args.motion.read_bytes() if args.motion else None)
