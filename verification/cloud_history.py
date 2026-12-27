"""Audit the public joins of private A/J evidence. No game or acceptance by pass flag."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from benchmarks.controlled_history import day_number, require
from patcher import ORIGINAL
from .stock_closure import PRODUCT, canonical

EVIDENCE = Path(__file__).resolve().parents[1]/"evidence"
ORDER = ("verified-2307", "verified-2200-replay", "fleet-2200",
         "verified-2274", "verified-2310", "verified-2320", "verified-2311")
COMPARE = ("input","version","driver","api","api_providers","resources","saves","operations",
           "logs","annual_logs","controlled_events","join","sync","calendar")


def load(name):
    return json.loads((EVIDENCE/(name+".json")).read_bytes())


def conditions(report):
    """Bind all launches to the runtime audit and to the independent local DLC list."""
    env = report["environment"]
    official = load("v29cb-control")["dlc"]
    runtime = load("runtime-scope")
    prior = runtime["common"]
    require(env["options"] == ["-loadrandomseed", "-nointro", "-nosound", "-debug_mode",
                               "-continuelastsave", "-threads=1"] and env["network_routes"] == 0 and
            env["load"] == {"enabled_mods": [], "disabled_dlcs": []} and
            env["effective"] == prior["settings"], "changed launch conditions")
    require(env["host"] == env["local"] == official["host"] == official["local"] and
            env["script"] == official["script"] and env["probe"] == prior["api"], "DLC reference differs")
    content = {k:env[k] for k in ["host", "local", "catalog"]}
    content["probe"] = env["script"]
    names = env["host"]
    require(len(names["enabled"]) == 29 and not names["disabled"] and len(names["unknown"]) == 4 and
            len(env["catalog"]) == len(set(env["catalog"])) == official["descriptors"] == 33 and
            Counter(env["catalog"]) == Counter(names["enabled"]+names["unknown"]) and
            sha256(canonical(content)).hexdigest() == env["identification"] == prior["content"],
            "unexpected descriptor interpretation")
    resources = env["inputs"]
    require(resources["libsteam_api.so"] == runtime["static"]["libsteam_api.so"]["image"] and
            all(resources[name] == runtime["identities"]["vendor/"+name] for name in
                ["lib64Creamlinux.so", "cream_api.ini", "libaya_lifecycle.so"]), "unverified runtime")
    trials = report["bindings"]
    arms = [arm for pair in report["pairs"] for arm in pair["arms"]]
    require(set(trials) == set(report["closing"]) == {arm["id"] for arm in arms}
            and len(arms) == len(trials), "unbound test")
    require(set(report["errors"]) == {pair["label"] for pair in report["pairs"]}, "missing log boundary")
    for pair in report["pairs"]:
        errors = report["errors"][pair["label"]]
        require(set(errors) == {"setup","annual","closing"}, "partial startup history")
        for phase in errors.values():
            require((phase["A"] == phase["J"]) == (phase["changed"] == 0) ==
                    (phase["first"] is None and phase["last"] is None) and
                    sum(phase["positions"].values()) == phase["changed"], "log accounting")
            if phase["changed"]:
                require(1 <= phase["first"] <= phase["last"] <= max(phase[v]["lines"] for v in "AJ"),
                        "bad error range")
        for label,arm in zip("AJ",pair["arms"],strict=True):
            require(errors["annual"][label] == arm["annual_logs"]["error"] and
                    sum(phase[label]["lines"] for phase in errors.values()) == arm["logs"]["error"]["lines"],
                    "log coverage")
    for arm in arms:
        snap = trials[arm["id"]]
        returned, before, after = report["closing"][arm["id"]]
        require(returned["digest"] == arm["sync"]["final_at_return"] and
                before["digest"] == arm["sync"]["after_save"] and
                before["count"] == arm["saves"]["ayaend"]["count"] and
                (returned == before) == arm["join"]["stable_after_return"], "wrong closing boundary")
        require(after == before, "state changed after the final save")
        clock = arm["saves"]["ayastart"]["date"] == "2310.03.25"
        providers = arm["api_providers"]
        require(snap["raw"] == arm["raw"]["root"] and arm["api"] == env["probe"] and
                set(snap["monitors"]) == ({"libaya_clock.so"} if clock else set()), "wrong adapter set")
        require(providers["SteamAPI_Init"] == providers["SteamInternal_FindOrCreateUserInterface"] ==
                providers["dlsym"] == ["lib64Creamlinux.so"] and
                providers["SteamAPI_RunCallbacks"] == ["libsteam_api.so"] and
                providers["glDrawElements"] == ["libaya_draw.so"] and
                (providers["time"] == ["libaya_clock.so"]) == clock, "unexpected API provider")
    clocks = [b["monitors"] for b in trials.values() if b["monitors"]]
    require(not clocks or (len(clocks)==2 and clocks[0]==clocks[1]), "clock source mismatch")
    return len(trials)


def legacy(date):
    records = load("v29cb-control")["J"]
    if date in records:
        return records[date]
    return load("v29cb-sync-"+date[:4])["comparison"]


def projected(arm):
    raw = arm["calendar"]
    observed = raw["controllers"]+raw["unattached"]
    require(arm["sync"]["controllers"]+arm["sync"]["unattached"]==observed,
            "disagreeing physical coverage")
    if arm["saves"]["ayastart"]["date"]=="2200.01.01":
        derived = raw["serialized"]
        require(raw["unattached"]==0 and observed==221720 and
                derived["controllers"]==221504 and derived["unattached"]==216 and
                derived["ticks"]==raw["ticks"] and raw["sha256"]!=derived["sha256"],
                "incomplete opening projection")
        return derived
    require("serialized" not in raw,"unexpected projection")
    return raw


def arm_check(arm, controls):
    sv = arm["saves"]
    a,b = sv["ayastart"],sv["ayaend"]
    key = a["date"]
    require(arm["image"] in (ORIGINAL,PRODUCT) and
            arm["version"]=="4.6.2 (9281)" and controls["save"]==arm["input"] and
            all(a[k]==controls["start"][k] for k in ("date","tick","seed","count")),
            "different source or checkpoint")
    require(arm["exit"]==arm["crashes"]==0 and arm["sdk"]==[[1,0]],"unclean exit")
    require(arm["api"]["installed"]==arm["api"]["objects"]==87 and arm["api"]["flat"]==0 and
            all(arm["dlc"][k] is True for k in ("host","local","descriptors","script")),
            "missing DLC evidence")
    require(arm["graphics"]["readbacks"]==[0,0] and arm["graphics"]["skipped"]>0,
            "unexpected graphics measurement")
    ops = arm["operations"]
    times = arm["sync"]
    raw = arm["calendar"]
    attached = projected(arm)
    expected = 3600-a["tick"]
    # The delay is tied to tick 1 of the first day of a month, inside the
    # half-open observation window. 2311.01.01 starts after this first delay.
    first_tick = 10*day_number(key)+a["tick"]
    waits = sum(pos%300==1 for pos in range(first_tick,first_tick+expected))
    require(times["ticks"]==raw["ticks"]==expected and
            times["time_calls"]==times["decisions"] and times["monthly_waits"]==waits and
            day_number(b["date"])-day_number(key)==360 and a["seed"]==b["seed"] and b["tick"]==0,
            "year or input coverage")
    require(sum(k.startswith("autosave_") for k in sv)==2 and len(sv)==4,"incomplete archives")
    joins = arm["join"]
    require(joins["saves"].keys()==sv.keys() and joins["stable_after_return"]==
            (times["final_at_return"]==times["after_save"]), "wrong save or return boundary")
    for name,row in sv.items():
        want = (day_number(row["date"])-day_number(key))*10+row["tick"]-a["tick"]
        require(joins["saves"][name]["index"]==want and 0<=want<=expected,"save shifted")
    require(len(ops["inputs"])==len(joins["responses"]),"unknown prompt")
    for (day,tick,cmd),match in zip(ops["inputs"],joins["responses"],strict=True):
        require((day-day_number(key))*10+tick-a["tick"]==match["index"] and
                cmd==match["key"], "response drift")
    require(Counter(v[0] for v in ops["ordered"])==
            Counter(decision=len(ops["decisions"]),effect=ops["effects"]), "decision coverage")
    index = controls["images"][arm["image"]]
    record, = [r for r in controls["runs"] if r["role"]==index]
    old = arm["legacy"]
    actual = dict(ticks_sha256=attached["sha256"],controller_records=attached["controllers"],
                  unattached_ids=attached["unattached"],input_sha256=ops["input_sha256"],
                  selection_sha256=ops["decision_sha256"],effects_sha256=ops["effect_sha256"],
                  inputs=len(ops["inputs"]),selections=len(ops["decisions"]),effects=ops["effects"],
                  meta=b["meta"],game=b["gamestate"],counter=b["count"])
    require(record["tag"]==old["tag"] and old["reference"]=={k:record[k] for k in actual}
            and old["match"]=={k:record[k]==v for k,v in actual.items()}, "old evidence mismatch")
    return dict(ticks=expected,attached=attached["controllers"],other=attached["unattached"],
                counter=b["count"],untimed_inputs=len(ops["inputs"]),clock=times["time_calls"],
                different_legacy=sorted(k for k,v in old["match"].items() if not v),
                unaligned=[k for k,v in joins["saves"].items() if v["error"] is not None])


def pair_check(item):
    a,b = item["arms"]
    require((a["variant"],b["variant"])==("stock","v29cb") and
            (a["image"],b["image"])==(ORIGINAL,PRODUCT) and a["id"]!=b["id"],"wrong pair")
    controls = legacy(a["saves"]["ayastart"]["date"])
    left,right = [arm_check(x,controls) for x in (a,b)]
    comparisons = {k:a[k]==b[k] for k in COMPARE}
    require(item["same"]==comparisons and comparisons["input"] and comparisons["api"] and
            comparisons["driver"] and comparisons["resources"],"incompatible test arms")
    require(item["strict_equal"]==(not item["differences"] and
            all(all(r["dlc"].values()) for r in (a,b))), "misclassified strict result")
    for name,key in (("saves","saves"),("logs","logs"),("annual_logs","annual_logs"),
                     ("sync","sync"),("calendar","calendar"),("events","controlled_events")):
        require((name in item["differences"])!=comparisons[key],"hidden mismatch "+key)
    delta = item["delta"]
    require((a["calendar"]["sha256"]==b["calendar"]["sha256"])==(delta["total"]==0)
            and 0<=max(delta["controller"],delta["global_count"])<=delta["total"]<=
                min(left["ticks"],delta["controller"]+delta["global_count"]), "different history coverage")
    if delta["total"]:
        require(item["first_history_difference"]["calendar"]["index"]==delta["first"][0]
                and 0<=delta["first"][0]<=delta["last"][0]<left["ticks"],"missing first difference")
    for name in a["saves"]:
        for member in ("meta","gamestate"):
            mismatch = a["saves"][name][member]!=b["saves"][name][member]
            require(mismatch==(member in item["first_save_difference"].get(name,{})), "hidden save edit")
    return dict(label=item["label"],A=left,J=right,differences=item["differences"],
                same_sign=a["negative"]==b["negative"],different_ticks=delta["total"],
                different_controllers=delta["controller"],different_globals=delta["global_count"],
                strict=item["strict_equal"])


def totals(records):
    result = {}
    for side in ["A","J"]:
        result[side] = {k:sum(x[side][k] for x in records)
                        for k in ("ticks","attached","other","untimed_inputs","clock")}
    return result


def audit(items):
    require(tuple(r["label"] for r in items)==ORDER,"missing, reordered or substituted pair")
    ids = [arm["id"] for item in items for arm in item["arms"]]
    require(len(ids)==len(set(ids)), "reused launch")
    rows = [pair_check(x) for x in items]
    primary = [r for r in rows if r["label"]!="fleet-2200"]
    require({x["arms"][0]["saves"]["ayastart"]["date"] for x in items}==
            {"2200.01.01","2274.03.07","2307.03.17","2310.03.25","2311.01.01","2320.03.25"},
            "wrong dates")
    return dict(summary=rows,primary=totals(primary),extra=totals([rows[2]]),
                strict_pairs=sum(x["strict"] for x in primary))


if __name__=="__main__":
    from .cloud_routes import analyze, WATCH
    report=load("cloud-v29cb")
    conditions(report)
    routes=analyze(report["pairs"], report["snapshots"])
    require(routes == report["route_tests"] and set(routes) == set(WATCH),"different route observations")
    actual=audit(report["pairs"])
    require(actual==report["audit"],"changed summary")
    print(json.dumps(actual,ensure_ascii=False,indent=1))
