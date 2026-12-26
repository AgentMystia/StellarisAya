"""Audit two independent in-game DLC diagnostics against indexed inputs."""
import argparse
import json
from pathlib import Path

from .annual import IMAGES, PROFILE, timings
from .content import catalog, parse, script
from .paired import checkpoint
from .snapshots import digest, indexed


def diagnose(run, version, packages):
    profile = run / PROFILE
    inputs = json.loads((run / "inputs.json").read_bytes())
    image = inputs.pop("image")
    if image != IMAGES[version] or timings(profile):
        raise ValueError("expected a separate diagnostic process for " + version)
    if (profile / "ayadlc.txt").read_text() != script(packages):
        raise ValueError("unexpected diagnostic script")
    source, = (profile / "save games").glob("*/ayabase.sav")
    if digest(source.read_bytes()) != inputs["save"]:
        raise ValueError("unexpected source save")
    start = checkpoint(source.with_name("ayastart.sav"))
    logs = profile / "logs"
    result = parse((logs / "game.log").read_bytes(), (logs / "error.log").read_bytes(), packages)
    return dict(image=image, inputs=inputs, start=start, result=result)


def audit(game, saves, original, trial, version):
    packages = catalog(game.parent)
    runs = [diagnose(original, "stock", packages), diagnose(trial, version, packages)]
    groups = {}
    for save in indexed(saves):
        groups.setdefault(save.dlcs, []).append(save.date)
    requirements = []
    for keys, dates in groups.items():
        confirmed = [sorted(set(keys) & set(run["result"]["host"]["enabled"])) for run in runs]
        requirements.append(dict(dates=dates, required=keys, confirmed_by_host=confirmed))
    return dict(runs=runs, differences=[key for key in ("inputs", "start", "result")
                                       if runs[0][key] != runs[1][key]],
                requirements=requirements,
                scope="Two paused single-player probes. Unknown names are reported separately. "
                      "The required list only describes compatibility, not the entire content set.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("game", type=Path)
    parser.add_argument("saves", type=Path)
    parser.add_argument("original", type=Path)
    parser.add_argument("trial", type=Path)
    parser.add_argument("--version", choices=IMAGES, default="v19")
    print(json.dumps(audit(**vars(parser.parse_args())), indent=1, sort_keys=True))
