"""Build private, non-installed variants of the scope predicate and its first split."""
from pathlib import Path
from tempfile import TemporaryDirectory

from . import ORIGINAL, build, inplace


START=0x16c1950
GUARD=0x16c1960
INVALID=0x16c197a
RANK=0x16c1996
MIDDLE=0x16c19b0
HIGH=0x16c1a41
LOW=0x16c1ab7
EMPTY=0x16c1b8a
END=0x16c2740
SITES={"scope_guard":("scope",GUARD,INVALID,RANK,INVALID),
       "scope_rank":("scope",RANK,MIDDLE,LOW,HIGH)}
KEYS=("O","I","M","L","IL","ML")


def compile_paths(raw):
    if build.digest(raw)!=ORIGINAL:
        raise ValueError("expected original")
    outputs={"O":{}}
    with TemporaryDirectory() as tmp:
        for key in KEYS[1:]:
            table={}
            options=[]
            if key[0] in "IM":
                table["scope_guard"]=SITES["scope_guard"]
                options.append("-DCHECK_GUARD")
            if key[0]=="I":
                options.append("-DID_FIRST")
            if key.endswith("L"):
                table["scope_rank"]=SITES["scope_rank"]
                options.append("-DLOW_FIRST")
            folder=Path(tmp)/key
            folder.mkdir()
            outputs[key]=inplace.compile_blocks(folder,["scope"],flags=options,
                                               definitions={"scope":("scope_guard.S",table)})
    return outputs


def routine(raw,chunks):
    block=bytearray(raw[START:END])
    for key,(at,code) in chunks.items():
        _,a,b,*_=SITES[key]
        if at!=a or len(code)!=b-a:
            raise ValueError("unexpected placement",key)
        block[a-START:b-START]=code
    return bytes(block)
