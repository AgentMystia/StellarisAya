"""Construct only the three isolated, original-width countdown experiments."""
from pathlib import Path
from unittest.mock import patch

from . import ORIGINAL,build,unwind

SITES={name:build.PRECISE_SCANS[name] for name in ("econ_category","econ_resource","cap_de")}
ENTRIES=dict(zip(SITES,(build.CODE,unwind.FAST,unwind.FAST+512),strict=True))
VARIANTS=tuple(k+str(lanes) for lanes in (4,8,16) for k in "DP")
SOURCE=build.PATCHES/"countdown.S"


def construct(raw,folder,key):
    if build.digest(raw)!=ORIGINAL or key not in VARIANTS or folder.exists():
        raise ValueError("unexpected input, version or previous output")
    folder.mkdir(mode=0o700,parents=True)
    (folder/"loops.S").write_bytes(SOURCE.read_bytes())
    options={"WIDTH="+key[1:]}
    if key[0]=="P":
        options.add("POINTER")
    with patch.object(build,"PATCHES",folder.resolve()):
        build._emit(folder,raw,SITES,{v[0] for v in SITES.values()},options,1024)
    return (folder/"stellaris").read_bytes()
