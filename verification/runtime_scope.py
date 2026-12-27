"""Independent checks for the *scope* of a Linux offline baseline.

These functions only consume existing observations. They do not change a save,
load a library, accept a reduced DLC set, or make an equivalence decision for
a game patch.
"""
from hashlib import sha256
import re

from benchmarks.controlled_history import require


def sha(data):
    return sha256(data).hexdigest()


def content_order(raw, expected):
    """Cross-check API traffic, including duplicate passes. Never sort IDs."""
    matches = re.findall(rb"\bBIsDlcInstalled unlocked (\d+)\b", raw)
    observed = [int(i) for i in matches]
    flat = raw.count(b"SteamAPI_ISteamApps_BGetDLCDataByIndex called")
    objects = raw.count(b"ISteamApps->BGetDLCDataByIndex called")
    installed = raw.count(b"ISteamApps->BIsDlcInstalled called")
    require(len(set(expected)) == len(expected) == 29 and observed == list(expected)*3,
            "wrong installed content or order")
    require(objects == installed == len(observed), "incomplete object queries")
    return dict(objects=objects, installed=installed, flat=flat,
                order=sha(",".join(map(str, observed)).encode()))


def sdk_control(controls, expected):
    modes = ["default", "sdk-anonymous", "initial", "with-exit", "initial-full", "fixed-full"]
    require([row["mode"] for row in controls] == modes and
            len({row["folder"] for row in controls}) == len(modes) and
            all(row["exit"] == 0 for row in controls), "missing or unsuccessful SDK control")
    require(len(set(expected)) == len(expected) == 29, "not the full input")
    native, anon, initial, fixed, full_before, full_after = controls
    require(native["info"]["initialized"] == "0", "expected no client in this sandbox")
    reference = None
    for row in (anon,initial,fixed,full_before,full_after):
        items = row["info"]
        require(items["initialized"] == items["active"] == items["active_after"] == "1"
                and items["active_shutdown"] == "0", "unexpected init or cleanup")
        require(items["dispatch_from"] == items["callbacks_from"] ==
                items["shutdown_from"] == "libsteam_api.so", "wrong API provider")
        values = {k: v for k, v in items.items()
                  if not k.endswith(("_from","_table")) and k != "entries"}
        if reference is None:
            reference = values
        require(reference == values, "changed non-DLC SDK value")
        is_full = row["mode"].endswith("-full")
        provider = "lib64Creamlinux.so" if is_full else "steamclient.so"
        require(items["apps_table"] == items["user_table"] == provider and
                items["storage_table"] == items["utils_table"] == "steamclient.so",
                "unexpected interface provider")
        require(row["cleanup"] == ([[0,0]] if row["mode"] in ("with-exit","fixed-full") else []),
                "duplicate or missing exit handler")
        n = len(expected) if is_full else 0
        require(int(items["entries"]) == len(row["listed"]) == len(row["dispatched"]) == n,
                "incomplete DLC observation")
        require(row["dispatched"] == [[i,1,1,1] for i in expected[:n]],
                "installed SDK virtual dispatch mismatch")
    require(full_before["listed"] == full_after["listed"] == [[0,0,0,0]]*len(expected),
            "flat API counterexample changed")
    return dict(common=reference, virtual_success=len(expected), flat_success=0,
                virtual_and_flat_equivalent=False)


def flags(data):
    marker = b"\ncheated_on_save="
    require(data.count(marker) == 1, "ambiguous console state")
    pos = data.index(marker)
    stop = data.index(b"\n", pos + 1)
    value = data[pos+len(marker):stop].rstrip(b"\r")
    require(value in (b"yes", b"no"), "unexpected console state")
    section = b"\nachievement="
    require(data.count(section) <= 1, "ambiguous achievement block")
    block = None
    if section in data:
        start = data.index(section)
        match = re.compile(rb"\nachievement=\r?\n\{[\t \r\n\d]*\}(?=\r?\n)").match(data, start)
        require(match, "unexpected achievement block")
        block = dict(offset=start, bytes=len(match[0]), sha256=sha(match[0]),
                     entries=len(re.findall(rb"\d+", match[0])))
    return dict(cheated=value.decode(), field=[pos,stop], achievement=block)


def two_changes(default, serial):
    """Verify a concrete negative control. No canonicalized digest replaces raw data."""
    left, right = flags(default), flags(serial)
    a,b = left["field"]
    c,d = right["field"]
    region = left["achievement"]
    require(left["cheated"] == "no" and right["cheated"] == "yes" and
            region and not right["achievement"] and a == c, "wrong control pair")
    e = region["offset"]
    f = e + region["bytes"]
    require(b <= e and default[:a] == serial[:c] and
            default[b:e] == serial[d:d+e-b] and default[f:] == serial[d+e-b:],
            "unexpected third difference")
    return dict(offsets=[a,e], default=left, serial=right, raw=[sha(default),sha(serial)])
