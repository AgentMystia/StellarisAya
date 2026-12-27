"""Keep complete caller measurements and the distinction between loads and signal state."""
from copy import deepcopy
from itertools import combinations
import json
from unittest import TestCase

from benchmarks import name_short as test
from patcher import angle_product, ORIGINAL
from .name_exact import PROOF, masks


class Lookup(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=json.loads((test.HERE/"name-short.json").read_bytes())
        cls.stats=test.review(cls.data)
        cls.inputs=cls.data["inputs"]

    def test_parent(self):
        lib=json.loads(PROOF.read_bytes())
        self.assertEqual(self.inputs["images"],{"stock":ORIGINAL,"M":angle_product.PRODUCT})
        self.assertEqual(self.inputs["origin"],lib["bodies"]["system_copy"])
        self.assertEqual(self.inputs["binding"],lib["game"])
        self.assertEqual(len(set(self.inputs["files"][k] for k in test.ORDER)),5)
        self.assertEqual(self.inputs["bodies"]["O"],self.inputs["origin"]["body"])
        self.assertEqual(set(self.inputs["negative"]),set("DFBT"))
        for k in "DFBT":
            pcs=set(self.inputs["positions"][k])|{24,30,64}
            self.assertEqual(set(map(int,self.inputs["negative"][k])),pcs)
        self.assertEqual([len(set(self.inputs["positions"][k])) for k in test.ORDER],[2,2,2,4,2])

    def test_all_nonempty_masks(self):
        # n active bits. The low i bits are zero, the next is a one.
        amounts=[sum(1<<(n-i-1) for n in range(i+1,33)) for i in range(32)]
        self.assertEqual(sum(amounts)+33,masks()["masks"])
        self.assertEqual(amounts[0],(1<<32)-1)
        for i in range(32):
            for mask in (1<<i,(1<<32)-(1<<i),((1<<32)-1)^((1<<i)-1)):
                self.assertEqual((mask&-mask).bit_length()-1,i)
                self.assertEqual((mask&1)!=0,i==0)
        for a,b in combinations(range(256),2):
            self.assertEqual((a-b)&0xffffffff,2**32-(b-a))

    def test_protected_pages(self):
        for name,row in self.inputs["signals"]["counts"].items():
            self.assertEqual((row["normal"],row["first_faults"],row["rereads"]),(8976,1056,528))
            if name=="T":
                self.assertGreater(row["flag_differences"],0)
                self.assertFalse(self.stats["eligible"][name])
            else:
                self.assertEqual(row["flag_differences"],0)
                self.assertEqual(row["changed_flag_mask"],0)

    def test_process_pairs(self):
        self.assertEqual(len(self.data["runs"]),50)
        self.assertEqual(set(self.stats["tasks"]),set(test.parent.TASKS))
        for num in range(5):
            self.assertEqual(self.data["order"][2*num],self.data["order"][2*num+1][::-1])
            col="".join(r[num] for r in self.data["order"])
            self.assertEqual({k:col.count(k) for k in test.ORDER},dict.fromkeys(test.ORDER,2))
        for row in self.stats["tasks"].values():
            for ref in "OD":
                for trial in "DFBT":
                    if ref==trial:
                        continue
                    values=row[ref+trial]
                    self.assertEqual(len(values["changes"]),10)
                    self.assertEqual(values["warning"],sum(t>0 for t in values["changes"])>=9)
        for fault in ("swap","work","image"):
            wrong=deepcopy(self.data)
            if fault=="swap":
                wrong["runs"][1],wrong["runs"][2]=wrong["runs"][2],wrong["runs"][1]
            elif fault=="work":
                wrong["runs"][0]["tasks"][0][2]+=1
            else:
                wrong["inputs"]["images"]["stock"]="wrong"
            with self.assertRaises(ValueError):
                test.review(wrong)
