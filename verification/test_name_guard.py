"""Bind the short-name evidence to the two complete candidate images."""
import json
from copy import deepcopy
from unittest import TestCase

from benchmarks import name_guard as study
from patcher import name_guard as guard
from verification import name_chain_step


class Guard(TestCase):
    def test_images(self):
        evidence=study.evidence()
        self.assertEqual(evidence["programs"]["O"]|dict(image=guard.PREVIOUS),evidence["programs"]["J"])
        self.assertEqual(set(evidence["variants"]),{"P","L"})
        lemma=name_chain_step.proof()
        for k,d in evidence["variants"].items():
            m=d["manifest"]
            self.assertEqual(m["version"],guard.VERSIONS[k])
            self.assertEqual(m["size"],75410520)
            self.assertLess(m["stop"],guard.build.LIMIT)
            self.assertEqual(d["walk"]["induction"],lemma)
            self.assertEqual(d["walk"]["faults"],12)
            self.assertEqual(d["walk"]["dispatch"]["counts"],dict(altered=496,alignment=64,
                                                                   unaligned=63,bounds=288,
                                                                   unresolved=8,null=8))
            self.assertEqual(d["walk"]["dispatch"]["private_change"],"rsi")
            self.assertEqual(d["references"]["metadata"]["overlaps"],0)
            self.assertEqual(d["original"]["country"]["queries"],76381)
            self.assertEqual(d["original"]["motion"]["calls"],1806)
            self.assertEqual(d["entry"]["bytes"],10+m["stop"]-guard.ENTRY)
            self.assertEqual(d["directory"]["info"]["entries"],147533)
            self.assertEqual(d["directory"]["native"]["signal_positions"],m["stop"]-guard.country.HELPER+10)
            self.assertEqual(d["readelf"]["common"],147532)
            self.assertEqual(d["readelf"]["extra"],8)
            for r in d["harness"]["signals"].values():
                self.assertEqual(r["counts"],dict(normal=18080,failed=2112,changed=2112,published=1056,
                                                  next_fault=96,stack_diff=0,flags=0))

    def test_guards(self):
        source=bytes((j*7+2) & 255 for j in range(62))
        head,syms=guard.gate(source)
        self.assertEqual(len(head),guard.HOT-guard.ENTRY)
        self.assertLess(syms["accepted"],syms["unknown"])
        self.assertLess(syms["generic"],syms["limit"])
        for i in range(62):
            altered=bytearray(source)
            altered[i]^=1
            body,new=guard.gate(bytes(altered))
            self.assertEqual(syms,new)
            self.assertEqual(sum(a!=b for a,b in zip(head,body,strict=True)),1)
        for short in (source[:-1],source+b"\x90"):
            with self.assertRaises(ValueError):
                guard.gate(short)

    def test_small_parent_and_long_parent(self):
        data=json.loads(study.FILE.read_bytes())
        measured,scores=study.review(data)
        self.assertEqual(len(measured),12)
        self.assertTrue(scores["L"]["main"])
        self.assertFalse(scores["P"]["main"])
        for k in "PL":
            self.assertFalse(scores[k]["eligible"])
            for base in "OJ":
                self.assertEqual(scores[k]["losses"][base],["disabled_duplicate"])
                self.assertEqual(measured["disabled_duplicate"][base+k]["slower"],8)
                for t in ("none","scattered"):
                    self.assertEqual(measured[t][base+k]["slower"],0)
                self.assertIn("two_rows",scores[k]["warnings"][base])
        for reason in ("drop","program","work"):
            wrong=deepcopy(data)
            if reason=="drop":
                wrong["runs"].pop()
            elif reason=="program":
                wrong["programs"]["L"]["executable"]="0"*64
            else:
                wrong["runs"][0]["tasks"][1][1]-=1
            with self.assertRaises(ValueError):
                study.review(wrong)
