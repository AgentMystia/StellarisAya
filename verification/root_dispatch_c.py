"""Jc retains the G prefix, B, both other helpers and all frame bytes."""
from argparse import ArgumentParser
import json
from pathlib import Path

from patcher import build, root_dispatch_c as candidate
from . import guarded_layout, root_dispatch as both
from .root_flow import require


class Profile(both.Profile):
    SITES = candidate.SITES

    @staticmethod
    def gates(image,site,positions):
        check = both.Profile.gates if site=="root_c" else guarded_layout.gates
        return check(image,site,positions)


def verify(raw,image,*,full=False):
    return both.verify(raw,image,full=full,profile=Profile,expected=candidate.EXPECTED,changed=("root_c",))


def checked_build(source,folder):
    return both.checked_build(source,folder,assembler=candidate,verifier=verify)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--replay",action="store_true")
    args=cli.parse_args()
    root=args.folder.resolve()
    if args.replay:
        result = both.check_directory(args.original,root,verifier=verify)
        report = (root/"proof.json").read_bytes()
        require(json.loads(report)==json.loads(json.dumps(result)),"different report")
    else:
        result,report = checked_build(args.original,root)
    print("Jc",result["candidate"],build.digest(report))
