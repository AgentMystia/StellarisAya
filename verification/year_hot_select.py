"""Isolate D8's unit merge and the first ship scan. Recover all other original paths."""
from io import BytesIO
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,angle_product,build
from patcher.year_hot_low import CHANGES
from patcher.year_hot_prefix import TARGETS
from . import (scan_refinement as scans,year_hot as hot,year_hot_prefix as prior,
               year_hot_low as low)
from .root_flow import require


HOME = Path(__file__).resolve().parents[1]
KEEP = dict(U=("combine",),V=("combine","count","ship_a"))
D8 = "f18a1c0bbd8bc1cc9dd428c1b697820c8e19dab002b8c30a4941d5ed947c2d63"


def verify_parent(raw,m,d8):
    require(build.digest(d8)==D8,"different signed-low build")
    proof,specs = low.proof(raw,m,d8,"D8")
    saved = json.loads((HOME/"evidence/year-hot-D8.json").read_bytes())
    for k,v in proof.items():
        if k=="sites":
            for name,site in v.items():
                require(all(saved[k][name][field]==value for field,value in site.items()),
                        "different verified fragment",name)
        else:
            require(v==saved[k],"different proof",k)
    return specs


def emit(raw,m,d8,folder,kind,specs):
    require(__debug__ and build.digest(raw)==ORIGINAL and build.digest(m)==angle_product.PRODUCT
            and build.digest(d8)==D8,"different control")
    folder.mkdir(mode=0o700)
    output = bytearray(d8)
    for name,(_,start,end,_,_) in CHANGES.items():
        if name not in KEEP[kind]:
            output[start:end] = m[start:end]
    trial = bytes(output)
    enabled = [name for name in KEEP[kind] if name in TARGETS]
    inactive = [name for name in TARGETS if name not in enabled]
    # Each retained call site and helper has the same bytes as its already
    # verified source. Other code, including all disabled original paths,
    # must match M. Keep section and frame layout fixed across the pair.
    require(trial[:build.RX_START]==d8[:build.RX_START] and
            trial[build.RX_END:]==d8[build.RX_END:],"different layout or helper")
    cursor = build.RX_START
    for key in KEEP[kind]:
        _,a,b,_,_ = CHANGES[key]
        require(cursor<a<b and trial[cursor:a]==m[cursor:a] and trial[a:b]==d8[a:b],
                "unexpected active region",key)
        cursor = b
    require(trial[cursor:build.RX_END]==m[cursor:build.RX_END],"other change")
    elf = ELFFile(BytesIO(trial))
    ext = scans.extensions(elf)
    code,protected = {},set()
    for name,addr in TARGETS.items():
        body = scans.instructions(trial,addr,addr+ext[addr]["address_range"])
        require(body[-1].mnemonic=="jmp","fallthrough into next kernel")
        code.update({op.address:op for op in body})
        if name in inactive:
            protected.update(op.address for op in body)
    edges = scans.direct(trial,elf,code,protected,protected)
    visits = {k:low.visits(trial,k,specs[k]) for k in enabled}
    guards = {}
    guests = [hot.serial_vectors.guest(b,low.SITES) for b in (raw,trial)]
    for name in enabled:
        guards[name] = hot.test_guards(guests,name,specs[name],20)
    receipt = dict(kind=kind,original=ORIGINAL,parent=angle_product.PRODUCT,d8=D8,
                   candidate=build.digest(trial),enabled=enabled,inactive=inactive,
                   edges=edges,visits=visits,guards=guards,merge=hot.merge_calls(raw,trial),
                   ship=prior.ships(raw,trial))
    path = folder/"stellaris"
    with path.open("xb") as file:
        file.write(trial)
    path.chmod(0o500)
    with (folder/"year_hot_select.json").open("x") as file:
        print(json.dumps(receipt,sort_keys=True,indent=1),file=file)
    return receipt
