"""Verify the 24 selected address pairs without reading a local game image."""
from collections import Counter
import json
import unittest

from . import year_hot_idmask as proof


class IdentifierMask(unittest.TestCase):
    def test_published(self):
        data = json.loads((proof.HERE/"evidence/year-hot-idmask.json").read_bytes())
        refs = json.loads((proof.HERE/"evidence/register-traffic.json").read_bytes())["profiles"]
        self.assertEqual(data["streams"],[r["trace"] for r in refs])
        self.assertEqual(data["original"],proof.ORIGINAL)
        self.assertEqual(data["denominators"],[274100,388806])
        self.assertEqual(len(data["sites"]),24)
        self.assertFalse(any(v for k,v in data["edges"].items() if k!="embedded"))
        self.assertEqual(Counter(row["spec"] for row in data["sites"].values()),
                         Counter(edx_ecx=8,edx_eax=15,esi_edx=1))
        self.assertEqual([sum(row["samples"][i] for row in data["sites"].values()) for i in (0,1)],
                         [2415,4164])
        direct = [row for row in data["sites"].values() if not row["indirect"]]
        self.assertEqual(len(direct),22)
        self.assertEqual([sum(row["samples"][i] for row in direct) for i in (0,1)],[2292,3949])
        for key,assembly in {"edx_ecx":"89 ca 81 e2 ff ff ff 00","edx_eax":"89 c2 81 e2 ff ff ff 00",
                             "esi_edx":"89 d6 81 e6 ff ff ff 00"}.items():
            raw = bytes.fromhex(assembly)
            pair = list(proof.rm.DIS.disasm(raw,0))
            self.assertEqual(proof.prove(*pair),data["checks"][key])
            left,right = proof.alternate(*pair)
            for pc,item in data["sites"].items():
                if item["spec"]==key:
                    self.assertEqual(item["old"],proof.build.digest(raw))
                    self.assertEqual(item["new"],proof.build.digest(left.bytes+right.bytes))
                    self.assertEqual(int(item["stop"],16)-int(pc,16),left.size+right.size)

    def test_reject_alias_or_memory(self):
        for text in ("89 d2 81 e2 ff ff ff 00","89 ca 81 e2 ff ff 7f 00",
                     "8b 11 81 e2 ff ff ff 00","89 cc 81 e4 ff ff ff 00"):
            with self.assertRaises(ValueError):
                proof.alternate(*proof.rm.DIS.disasm(bytes.fromhex(text),0))


if __name__=="__main__":
    unittest.main()
