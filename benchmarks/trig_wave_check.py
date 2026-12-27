"""Rebuild the local Wave fixtures. Verify functions, full calls and synthetic read pairs."""
from argparse import ArgumentParser
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from verification.root_flow import require
from . import band_trig_check as angles, motion_parent as native, trig_oracle, trig_proof, trig_wave as wave


HERE = Path(__file__).resolve().parent
BEFORE = HERE/"band_trig_proof.json"
PROOF = HERE/"trig_wave_proof.json"
LABELS = ("stock", "v25ra")


def sources():
    data = {key: angles.SOURCES[key].read_bytes() for key in LABELS}
    for key, raw in data.items():
        require(wave.sha(raw) == angles.IMAGES[key], "input image identity", key)
    return data


def fixtures(work, data, block):
    fixtures = {}
    rows = angles.common.layouts()["ra"]
    for key in LABELS:
        extra = {} if key == "stock" else {v["start"]: v["size"] for v in rows.values()}
        fixture = wave.motion_pair(work/key, angles.SOURCES[key], extra, block)
        require(fixture["original"]["image_sha256"] == wave.sha(data[key]), "changed source", key)
        fixtures[key] = fixture
    return fixtures


def verify(work):
    data = sources()
    raw = data["stock"]
    block = wave.assemble(work)
    arithmetic = trig_proof.arithmetic()
    symbolic = trig_proof.symbolic(block)
    maps = {key: trig_proof.projection(image, block) for key, image in data.items()}
    costs = trig_oracle.cost(raw, block)
    negatives = trig_oracle.negative(raw, block)
    paired = wave.fixture(work, raw, block)
    angles_before = json.loads(BEFORE.read_bytes())
    helper = angles.native(work, raw)
    require(helper == angles_before["native"], "changed baseline helper")
    trial, pos = wave.update_fixture(work/"angle", work/"angle-wave", block)
    subprocess.run([work/"angle-wave"], check=True)
    helper = dict(base=helper, wave=wave.sha(trial), offset=pos)
    ordinary, staged = trig_oracle.ordinary(raw)
    parent = trig_oracle.complete(ordinary, data, block)
    other = trig_oracle.complete(staged, data, block, injected=True)
    pieces = fixtures(work, data, block)
    calls = native.corpus(ordinary, 1)
    for role in LABELS:
        for variant in ("base", "wave"):
            result = native.run_one(work/role/variant/"motion", calls)
            require(all(info["ns"] == 0 and info["calls"] == len(ordinary[k])
                        for k, info in result.items()), "unexpected time or counts")
    return dict(original={key: wave.sha(blob) for key, blob in data.items()},
                source=wave.sha_file(wave.SOURCE), block=wave.sha(block), previous=wave.sha_file(BEFORE),
                arithmetic=arithmetic, symbolic=symbolic, maps=maps, costs=costs, controls=negatives,
                paired=paired, native=helper, parent=parent, synthetic=other, fixtures=pieces,
                corpus=wave.sha(calls.payload), outputs=wave.sha(calls.outputs))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    folder = args.directory.resolve()
    folder.mkdir(mode=0o700, parents=True)
    with TemporaryDirectory(dir=folder) as temporary:
        proof = verify(Path(temporary))
    encoded = (json.dumps(proof, sort_keys=True, indent=1)+"\n").encode()
    if args.receipt:
        require(encoded == args.receipt.read_bytes(), "different local fixture proof")
    else:
        with (folder/"proof.json").open("xb") as output:
            output.write(encoded)
    print(proof["block"], proof["costs"], proof["parent"], proof["synthetic"])
