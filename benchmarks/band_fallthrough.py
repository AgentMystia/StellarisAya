"""Reorder Ra's positive blocks so H=2 reaches the tangent without taken branches."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from patcher import piecewise, signed_all, split_roots
from verification.root_flow import require


EXPECTED = "89af9b51b700429fd23f5befce2c1eb026ffd32d5955258604519e9a626ef147"


def source():
    text = signed_all.source()
    start = text.index(r"    jae .Lother_\site")
    end = text.index(r".Llow_\site:", start)
    before = text[start:end]
    power = before[before.index("    closer"):before.index(r".Lother_\site:")]
    cold = before[before.index("    cmp esi,8"):before.index(r".Ltangent_\site:")]
    hot = before[before.index(r".Ltangent_\site:"):]
    after = (r"""    jb .Lpower_\site
.Lother_\site:
    cmp esi,2
    jne .Lrest_\site
""" + hot + r".Lrest_\site:" + "\n" + cold + r".Lpower_\site:" + "\n" + power)
    require(text.count(before) == 2, "changed Ra positive blocks")
    return text.replace(before, after)


def build_from_stock(raw, folder):
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        path = Path(tmp).resolve() / "fallthrough.S"
        path.write_text(source())
        return split_roots.build_from_stock(raw, folder, sites=signed_all.SITES, source_name=path,
                                            expected=EXPECTED)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--stock", type=Path, default=piecewise.STOCK)
    args = cli.parse_args()
    build_from_stock(args.stock.read_bytes(), args.folder.resolve())
