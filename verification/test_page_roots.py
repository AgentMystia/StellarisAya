"""Bind one-instead-of-three FDEs to the already checked hot code."""
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

import aya
from patcher import ORIGINAL, ROOT_RESEARCH, V25H, V25I, V25G, V25RA, V26B, bridge_roots, page_roots
from patcher.release import PRODUCT as DEFAULT_PRODUCT

ROOT=Path(__file__).resolve().parents[1]


def report():
    return json.loads((ROOT/"evidence/proof-v25i.json").read_bytes())


class Repacked(unittest.TestCase):
    def test_unchanged_code_and_proofs(self):
        h=json.loads((ROOT/"verification/bridge_evidence.json").read_bytes())
        i=report()
        self.assertEqual((i["original"],i["candidate"],i["parent"]),(ORIGINAL,V25I,V25H))
        self.assertEqual(i["parent"],h["candidate"])
        self.assertEqual(i["registers"],h["registers"])
        self.assertEqual(i["roots"],h["proof"])
        self.assertEqual(i["trace"],h["traces"])
        self.assertEqual(i["faults"],h["faults"])
        self.assertEqual(i["kernel"],h["kernel"]["paths"]["proofs"]["final"])
        self.assertEqual(i["words"],h["kernel"]["words"])
        self.assertEqual(i["layout"]["size"],75410520)
        self.assertEqual(i["layout"]["program_headers"],[3,11])
        self.assertEqual(len(i["layout"]["pages"]),4)
        self.assertEqual({k for k in i["controls"]},
                         {"permission","code","data","cie","bounds","rule","width","cfa"})
        self.assertEqual(i["index"]["counts"],dict(moved=50,plain=110536,other=36995,shortened=10))
        self.assertEqual(i["native"],dict(gaps=141627,index_entries=147532,root_ranges=1,
                                          signal_positions=364))
        self.assertEqual(i["native"]["signal_positions"],h["layout"]["size"])

    def test_saved_locations(self):
        rec=report()["index"]
        independent=json.loads((ROOT/"evidence/v25i-frames.json").read_bytes())
        self.assertEqual((independent["original"],independent["product"]),(ORIGINAL,V25I))
        self.assertEqual(independent["existing"],rec["old_entries"])
        self.assertEqual(independent["rows_including_inherited"],1271416)
        cfi=independent["shared"]
        self.assertEqual((int(cfi["LOC"],16),cfi["CFA"]),(int(rec["code"],16),"rsp+128"))
        for name,reg in (("rbx",3),("rbp",6),("r12",12),("r13",13),("r14",14),("r15",15),("ra",16)):
            self.assertEqual(cfi[name],"c"+str(rec["slots"][str(reg)]))
        binary=page_roots.description()
        p=int(rec["shared"],16)
        length,back,rel,width=struct.unpack_from("<IIiI",binary)
        self.assertEqual(length+4,len(binary))
        self.assertEqual(p+4-back,page_roots.FRAME+8)
        self.assertEqual((p+8+rel,width),(int(rec["code"],16),rec["width"]))
        self.assertEqual((binary[16:20],rec["cfa"]),(bytes((0,14,128,1)),128))
        slots={"16":-8}
        for op,n in struct.iter_unpack("<BB",binary[20:]):
            self.assertEqual(op&192,128)
            self.assertNotIn(str(op&63),slots)
            slots[str(op&63)]=-8*n
        self.assertEqual(slots,rec["slots"])

    def test_iteration_only(self):
        self.assertEqual((bridge_roots.EXPECTED,page_roots.EXPECTED),(V25H,V25I))
        self.assertEqual(aya._variant(False,False)[1],DEFAULT_PRODUCT)
        with TemporaryDirectory() as tmp:
            for key,code in (("v25h",V25H),("v25i",V25I),("v25g",V25G),("v25ra",V25RA),("v26b",V26B)):
                self.assertEqual(ROOT_RESEARCH[key],code)
                with self.assertRaisesRegex(ValueError,"isolated"):
                    aya.switch("install",Path(tmp)/"no-install",v11=key)
                with self.assertRaisesRegex(ValueError,"new directory"):
                    aya.research(Path(tmp)/"input",key,Path(tmp))
