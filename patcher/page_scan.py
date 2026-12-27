"""Three comparisons with the untouched scalar first read in the original loop."""
from unittest.mock import patch

from . import ORIGINAL,build,unwind
from .countdown import SITES


OFFSETS={"econ_category":9,"econ_resource":9,"cap_de":13}
BRANCHES={k:(kind,a+OFFSETS[k],a+OFFSETS[k]+5,hit,miss) for k,(kind,a,_,hit,miss) in SITES.items()}
ENTRIES=dict(zip(SITES,(build.CODE,unwind.FAST,unwind.FAST+640),strict=True))
SOURCE=build.PATCHES/"page_scan.S"
VARIANTS=("F16","W4","W8","W16")


def construct(raw,folder,label):
    if build.digest(raw)!=ORIGINAL or folder.exists() or label not in VARIANTS:
        raise ValueError("unexpected product or directory")
    folder.mkdir(mode=0o700,parents=True)
    (folder/"loops.S").write_bytes(SOURCE.read_bytes())
    options={"WIDTH="+label[1:]}
    if label=="F16":
        options.add("UNGUARDED")
    with patch.object(build,"PATCHES",folder.resolve()):
        build._emit(folder,raw,BRANCHES,{v[0] for v in BRANCHES.values()},options,1280)
    return (folder/"stellaris").read_bytes()
