"""Exercise the original CALL and both direct returns through the publication cases."""
from collections import Counter
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import name_stream as times
from . import name_stream as verify


class DirectExit(TestCase):
    def test_complete_image(self):
        receipts=times.info()
        old=json.loads(verify.stream.VERIFY.read_bytes())["variants"]["H"]
        self.assertEqual(receipts["programs"]["O"]|dict(image=receipts["parent"]),
                         receipts["programs"]["J"])
        self.assertEqual(len({row["executable"] for row in receipts["programs"].values()}),4)
        self.assertEqual(len({row["input"] for row in receipts["programs"].values()}),1)
        for k,meta in receipts["variants"].items():
            manifest=meta["manifest"]
            s=manifest["symbols"]
            self.assertEqual(meta["access"],old["access"])
            self.assertEqual(meta["instructions"]["proof"],old["instructions"]["induction"])
            self.assertEqual(manifest["first"],old["manifest"]["sha256"])
            self.assertEqual(manifest["site"],old["manifest"]["site"])
            self.assertEqual(manifest["comparison"],old["manifest"]["comparison"])
            self.assertEqual(s["consume"]%32,0)
            self.assertEqual(s["prime"],s["slow"]+8)
            self.assertEqual(s["consume"]-s["prime"],22)
            self.assertEqual(len(set(meta["instructions"]["negative"])),17)
            self.assertEqual(meta["earlier"],old["earlier"])
            self.assertEqual(meta["references"]["metadata"]["overlaps"],0)
            self.assertEqual(len(meta["references"]["added"]),3 if k=="C" else 2)
            self.assertEqual(meta["frames"]["info"]["entries"],147533)
            self.assertEqual(meta["readelf"]["common"],147532)
            self.assertEqual(meta["readelf"]["extra"],6)
            self.assertEqual(meta["frames"]["native"]["signal_positions"],
                manifest["stop"]-verify.frames.BEFORE+verify.paths.HIT-verify.SITE)
            self.assertEqual(meta["frames"]["info"]["ranges"],
                [[verify.frames.BEFORE,manifest["start"],"country"],
                 [manifest["start"],s["prime_saved"],"caller"],
                 [s["prime_saved"],s["remaining"],"leaf"],
                 [s["remaining"],s["again"],"caller"],
                 [s["again"],s["released"],"leaf"],
                 [s["released"],manifest["stop"],"caller"]])

    def test_reload_and_slot_publications(self):
        receipt=times.info()
        for k,meta in receipt["variants"].items():
            obs=meta["native"]["events"]
            self.assertEqual(obs["counts"],dict(normal=18080,failed=2112,changed=2112,published=1056,
                                               next_fault=96,stack_diff=0,flags=0))
            self.assertEqual(obs["converged"],4*sum(range(1,33)))
            self.assertEqual(obs["interventions"],32)
            self.assertEqual(obs["changed_words"],0 if k=="C" else 32)

    def test_complete_orders_and_exclusion(self):
        data=json.loads(times.FILE.read_bytes())
        table,candidates=times.summary(data)
        self.assertEqual(Counter(row["variant"] for row in data["runs"]),{k:10 for k in "OJHCU"})
        self.assertEqual(len(table),19)
        self.assertFalse(candidates["U"]["eligible"])
        for group in zip(*data["orders"],strict=True):
            self.assertEqual(Counter(group),{k:2 for k in "OJHCU"})
        for k,s in candidates.items():
            positive=all(table[t][b+k]["direction"]=="faster" for t in ("none","scattered") for b in "OJ")
            no_loss=not any(table[t][b+k]["direction"]=="slower" for t in table for b in "OJ")
            self.assertEqual(s["performance"],positive and no_loss)
            self.assertEqual(s["eligible"],k=="C" and positive and no_loss)
            for b in "OJH":
                self.assertEqual(s["warnings"][b],[t for t in table if table[t][b+k]["slower"]>=9])

    def test_reject_extra_work_and_different_builds(self):
        data=json.loads(times.FILE.read_bytes())
        def reject(mutate):
            changed=deepcopy(data)
            mutate(changed)
            with self.assertRaises(ValueError):
                times.summary(changed)
        reject(lambda w:w["runs"].pop())
        reject(lambda w:w["runs"][3].update(variant="J"))
        reject(lambda w:w["runs"][4]["tasks"].pop())
        reject(lambda w:w["runs"][18]["tasks"][7].__setitem__(1,8192))
        reject(lambda w:w["runs"][12]["tasks"][5].__setitem__(4,0))
        reject(lambda w:w["programs"]["H"].update(image=w["programs"]["J"]["image"]))
