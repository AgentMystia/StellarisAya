"""D2's own inputs and identities on the unchanged D timing and reporting protocol."""
from argparse import ArgumentParser
import json
from pathlib import Path
from unittest.mock import patch

from verification.root_flow import require
from . import motion_parent as native, trig_fourth as d, trig_fourth2 as second
from . import trig_fourth_bench as protocol


PLAN = Path(__file__).with_name("trig_fourth2_plan.zh-CN.md")
OLD = PLAN.with_name("trig_fourth_measurements.json")


def expected():
    digest = native.sha_file(OLD)
    require(digest == "4d73eb7939788ff91f99e08d978d97a6c3296581835ff5f89b45825e288c4069", "different D1 archive")
    previous = json.loads(OLD.read_bytes())["setup"]
    record = json.loads(second.PROOF.read_bytes())
    require(previous["registration"] == protocol.registration() and record["images"] == second.IDS and
            record["previous"] == native.sha_file(d.PROOF) and record["wave"] == d.compat.proof.BLOCK and
            all(record["programs"][role] == previous["programs"][role] for role in ("O", "R")),
            "D2 proof or control executable")
    return dict(registration=previous["registration"] | dict(plan=native.sha_file(PLAN), prior=digest,
                                                            proof=native.sha_file(second.PROOF)),
                programs=record["programs"], trials=previous["trials"])


def validate(setup):
    require(setup == expected(), "changed D2 registration, programs or inputs")


def prepare(folder, path):
    protocol.summarize(json.loads(OLD.read_bytes()))
    folder.mkdir(mode=0o700, parents=True)
    setup = expected()
    images = second.images(path)
    block = second.w.assemble(folder)
    require(second.fixtures(folder, path, block) == setup["programs"], "D2 executable identity")
    inputs, _ = d.ordinary(images["stock"])
    groups = d.timing_groups(inputs)
    require(tuple(groups) == protocol.COHORTS, "cohort order")
    for key, items in groups.items():
        data = native.corpus(items, protocol.TARGET)
        trial = dict(groups=list(items), inputs={k: len(v) for k, v in items.items()},
                     payload=native.sha(data.payload), outputs=native.sha(data.outputs),
                     work=[list(row) for row in data.summaries])
        require(setup["trials"][key] == trial, "altered native calls", key)
        (folder/(key+".bin")).write_bytes(data.payload)
        for role in d.ROLES:
            for index in range(len(protocol.ORDERS)):
                native.run_one(folder/role/"motion", data, index)
    validate(setup)
    native.write_new(folder/"setup.json", setup)
    return setup


def execute(verb, path):
    # The original driver's validator is specific to D1. Bind the complete
    # expected D2 manifest for this process only. All work checks are retained.
    with patch.object(protocol, "validate", validate):
        if verb == "measure":
            return protocol.measure(path)
        if verb == "report":
            return protocol.report(path)
        require(verb == "verify", "unknown action")
        return protocol.summarize(json.loads(path.read_bytes()))


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    verbs = cli.add_subparsers(dest="action", required=True)
    pre = verbs.add_parser("prepare")
    pre.add_argument("path", type=Path)
    pre.add_argument("--image", type=Path, default=second.SOURCE)
    pre.add_argument("--receipt", type=Path)
    for name in ("measure", "report", "verify"):
        verbs.add_parser(name).add_argument("path", type=Path)
    args = cli.parse_args()
    location = args.path.resolve()
    if args.action == "prepare":
        setup = prepare(location, args.image)
        if args.receipt:
            execute("verify", args.receipt)
            require(setup == json.loads(args.receipt.read_bytes())["setup"], "D2 preparation")
        print(native.sha_file(location/"setup.json"))
    else:
        rows = execute(args.action, location)
        if rows is not None:
            protocol.show(rows)
