"""Read DLC activation with the running game's host and local predicates.

These diagnostic effects only log values. Keep their process separate from
timing. Names come from the private installation's English descriptors.
"""
from pathlib import Path
import re

from .snapshots import digest

SCOPES = ("host", "local")
LABEL = re.compile(rb"\bAYA_DLC_(host|local)_(\d+)_(ON|OFF)\b")
UNKNOWN = re.compile(rb"(host|local)_has_dlc trigger .*?unknown DLC ([^!\r\n]+)!")


def catalog(root: Path):
    packages = {}
    for file in sorted((root / "dlc").glob("*/*.dlc")):
        text = file.read_text(encoding="utf-8-sig")
        name, = re.findall(r'^name\s*=\s*"([\w ]+)"\s*$', text, re.M)
        archive, = re.findall(r'^archive\s*=\s*"([^"]+)"\s*$', text, re.M)
        if name in packages or not (root / archive).is_file():
            raise ValueError(f"duplicate name or missing archive for {name}")
        packages[name] = file.relative_to(root).as_posix()
    if not packages:
        raise ValueError("empty DLC catalog")
    return packages


def script(packages):
    # In this build 'run' parses one console command per line. Each
    # conditional and its else must belong to the same effect command.
    lines = ['effect log = "AYA_DLC_BEGIN"']
    for index, name in enumerate(packages):
        for scope in SCOPES:
            label = f"AYA_DLC_{scope}_{index}"
            lines.append(f'effect if = {{ limit = {{ {scope}_has_dlc = "{name}" }} '
                         f'log = "{label}_ON" }} else = {{ log = "{label}_OFF" }}')
    lines.append('effect log = "AYA_DLC_END"')
    return "\n".join(lines) + "\n"


def parse(raw, errors, packages):
    """Reject missing, duplicated, reordered and out-of-range observations."""
    if raw.count(b"AYA_DLC_BEGIN") != 1 or raw.count(b"AYA_DLC_END") != 1:
        raise ValueError("expected exactly one DLC probe")
    body = raw.split(b"AYA_DLC_BEGIN")[1].split(b"AYA_DLC_END", 1)[0]
    events = [(s.decode(), int(i), value == b"ON") for s, i, value in LABEL.findall(body)]
    names = list(packages)
    expected = [(scope, i) for i in range(len(names)) for scope in SCOPES]
    if [(s, i) for s, i, _ in events] != expected or len(LABEL.findall(raw)) != len(expected):
        raise ValueError("incomplete or unordered DLC probe")
    # Unknown names can return true. Treat that as an unresolved name,
    # never as evidence that the corresponding DLC is enabled.
    unknown = {(s.decode(), name.decode()) for s, name in UNKNOWN.findall(errors)}
    result = dict(catalog=names, probe=digest(script(packages).encode()))
    for scope in SCOPES:
        result[scope] = {"enabled": [], "disabled": [], "unknown": []}
        for s, i, active in events:
            if s == scope:
                status = "enabled" if active else "disabled"
                if (scope, names[i]) in unknown:
                    status = "unknown"
                result[scope][status].append(names[i])
    return result
