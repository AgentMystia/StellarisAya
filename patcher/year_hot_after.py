"""E1. Delay the long-vector choice until an actual non-final first miss."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from . import ORIGINAL,angle_product,build,year_hot_ship as prior
from .page_roots import require


SOURCE = build.PATCHES/"year_hot_after.S"
GATE = prior.FAST+439
REST = prior.FAST+448
EMPTY = 0x1ca2ae9
POST = prior.HEAD+12
SITES = dict(empty=("modifier",EMPTY,EMPTY+2,prior.HEAD+0x4e,EMPTY+2),
             ship_a=("modifier",POST,prior.HEAD+0x15,prior.HEAD+0x15,prior.HEAD+0x53))


def source():
    old = prior.SOURCE.read_text()
    left = old.index("    .org 32,0x90\n.Lfirst:")
    split = old.index('#include "grouped.inc"')
    new = SOURCE.read_text()
    require(new.count('#include "long.inc"')==new.count('#include "search.inc"')==1,
            "missing long-query template")
    return new.replace('#include "long.inc"',old[left:split]).replace(
        '#include "search.inc"',old[split:])


def unchanged(m,trial):
    require(build.digest(m)==angle_product.PRODUCT and
            m[build.RX_START:EMPTY]==trial[build.RX_START:EMPTY] and
            m[EMPTY+2:POST]==trial[EMPTY+2:POST] and
            m[prior.HEAD+0x15:build.LIMIT]==trial[prior.HEAD+0x15:build.LIMIT],
            "changed first read or other M code")


def construct(raw,m,folder):
    require(__debug__ and build.digest(raw)==ORIGINAL,"unexpected stock image")
    with TemporaryDirectory() as directory:
        file = Path(directory)/"after.S"
        file.write_text(source())
        with patch.object(prior,"SOURCE",file),patch.object(prior,"SITES",SITES),\
                patch.object(prior,"unchanged",unchanged):
            image = prior.construct(raw,m,folder,"L63")
    path = folder/"manifest.json"
    note = json.loads(path.read_bytes())
    note.update(features=["year_hot_after"],kind="E1",after_first_miss=True,
                root=build.digest(SOURCE.read_bytes()))
    path.write_text(json.dumps(note,sort_keys=True,indent=1)+"\n")
    return image
