import json
from pathlib import Path
from struct import pack, unpack_from
import unittest

from patcher import ORIGINAL, V25I, V25G, build, packed_roots as packed, page_roots as page
from . import metadata_reads as md

ROOT=Path(__file__).resolve().parents[1]


def evidence(name):
    return json.loads((ROOT/"evidence"/(name+".json")).read_bytes())


class ThreeRanges(unittest.TestCase):
    def test_placement(self):
        self.assertEqual(page.ORIGINAL_I.product,V25I)
        self.assertEqual(packed.G.product,V25G)
        for plan in (page.ORIGINAL_I,*(p[0] for p in packed.PAIRS.values())):
            raw=page.description(plan.width)
            self.assertEqual(len(raw),32)
            self.assertEqual(unpack_from("<I",raw,12),(plan.width,))
            self.assertEqual(raw[:12]+raw[16:],page.description()[:12]+page.description()[16:])
        for width in (0,-1,0.5,True,build.LIMIT-build.CODE):
            with self.assertRaises(ValueError):
                page.Placement("x",packed.F.parent,width,packed.F.product)
            with self.assertRaises(ValueError):
                page.description(width)
        with self.assertRaises(ValueError):
            page.Placement("x",packed.S.parent,759,packed.S.parent)

    def test_arithmetic_replayed(self):
        reference=evidence("proof-v25i")
        reader=evidence("v25i-frames")
        for plan,name,maximum in ((packed.S,"split",6),(packed.F,"inline_small",5),
                                  (packed.G,"guarded",5)):
            summary=evidence("proof-"+plan.version)
            parent=json.loads((ROOT/"verification"/(name+"_evidence.json")).read_bytes())
            self.assertEqual(summary["original"],ORIGINAL)
            self.assertEqual(summary["parent"],parent["candidate"])
            self.assertEqual(summary["parent"],plan.parent)
            self.assertEqual(summary["candidate"],plan.product)
            self.assertEqual(summary["reader"],reader|dict(product=plan.product))
            self.assertEqual(summary["index"],reference["index"]|dict(width=plan.width))
            self.assertEqual(summary["native"],reference["native"]|dict(signal_positions=plan.width))
            self.assertEqual(summary["controls"],reference["controls"])
            self.assertEqual(summary["layout"]["pages"],reference["layout"]["pages"])
            self.assertEqual(summary["layout"]["size"],75410520)
            for k in ("proof","registers","controls","traces","references"):
                self.assertEqual(summary["paths"][k],parent[k])
            for k in ("roots","edges"):
                self.assertEqual(summary["paths"][k],parent["layout"][k])
            self.assertEqual(summary["paths"]["incoming"],parent["layout"]["incoming"]["bridge"])
            self.assertEqual(summary["paths"].get("small"),parent.get("small"))
            self.assertEqual(summary["paths"].get("signed"),parent.get("signed"))
            if plan==packed.G:
                self.assertEqual(summary["paths"]["primary"],parent["edges"])
            for k in ("native","records_per_image"):
                self.assertEqual(summary["faults"][k],parent["faults"][k])
            self.assertEqual(summary["faults"]["records_per_image"],342)
            self.assertEqual(summary["kernel"]["regions"],parent["kernel"]["paths"]["proofs"]["final"])
            self.assertEqual(summary["kernel"]["words"],parent["kernel"]["words"])
            for k,v in summary["kernel"]["insert"].items():
                self.assertEqual(v,parent["kernel"]["insert"][k])
            self.assertEqual(set(summary["paths"]["vectors"]),{"root_a","root_b","root_c"})
            for run in summary["paths"]["vectors"].values():
                self.assertEqual((run["inputs"],run["exceptions"],run["maximum_positive_seen"]),
                                 (1094,57,maximum))

    def test_only_c_dispatch(self):
        before=evidence("proof-v25g")
        after=evidence("proof-v25jc")
        parent=json.loads((ROOT/"verification/dispatch_c_evidence.json").read_bytes())
        self.assertEqual((after["parent"],after["candidate"]),(parent["candidate"],packed.JC.product))
        detail=after["paths"]["delta"]
        self.assertEqual(detail["parent"],before["candidate"])
        self.assertEqual(detail["dispatch"],parent["dispatch"])
        self.assertEqual(detail["intervals"],[["0x1c2cc6e","0x1c2cc80"],["0x1c2cca7","0x1c2ccb4"]])
        self.assertEqual(detail["differences"],[hex(i) for a,b in detail["intervals"]
                                                for i in range(int(a,16),int(b,16))])
        for k in ("controls","faults","index","kernel","native","original"):
            self.assertEqual(before[k],after[k])
        self.assertEqual(before["reader"]|dict(product=packed.JC.product),after["reader"])
        for k in ("proof","registers","signed","controls","traces","references"):
            self.assertEqual(after["paths"][k],parent[k])
        self.assertEqual(after["paths"]["roots"],before["paths"]["roots"])
        for run in after["paths"]["vectors"].values():
            self.assertEqual((run["inputs"],run["exceptions"],run["maximum_positive_seen"]),(1095,57,5))
        self.assertEqual(evidence("v25jc-metadata")["v25jc"],
                         evidence("metadata-reads")["v25g"]|dict(identity=packed.JC.product))

    def test_b_full_input(self):
        before=evidence("proof-v25jc")
        after=evidence("proof-v25jcb")
        parent=json.loads((ROOT/"verification/dispatch_cb_evidence.json").read_bytes())
        self.assertEqual((after["parent"],after["candidate"]),(parent["candidate"],packed.JCB.product))
        detail=after["paths"]["delta"]
        self.assertEqual(detail["parent"],before["candidate"])
        for k in ("edges","dispatch","entry","mutations"):
            self.assertEqual(detail[k],parent[k])
        self.assertEqual(detail["intervals"],[["0x1c2bb6b","0x1c2bb80"],["0x1c2bbab","0x1c2bbb8"],
                                              ["0x38297c6","0x38297c7"]])
        self.assertEqual(len(detail["differences"]),33)
        self.assertIn("0x38297c6",detail["differences"])
        for k in ("faults","index","kernel","native","original"):
            self.assertEqual(before[k],after[k])
        self.assertEqual(before["reader"]|dict(product=packed.JCB.product),after["reader"])
        for k in ("proof","registers","signed","controls","traces","references"):
            self.assertEqual(after["paths"][k],parent[k])
        for run in after["paths"]["vectors"].values():
            self.assertEqual((run["inputs"],run["exceptions"],run["maximum_positive_seen"]),(1097,57,5))
        self.assertEqual(evidence("v25jcb-metadata")["v25jcb"],
                         evidence("metadata-reads")["v25g"]|dict(identity=packed.JCB.product))

    def test_quadratic_terminals(self):
        old=evidence("proof-v25jcb")
        after=evidence("proof-v25q")
        parent=json.loads((ROOT/"verification/quadratic_evidence.json").read_bytes())
        self.assertEqual((after["parent"],after["candidate"]),(parent["candidate"],packed.Q.product))
        self.assertEqual(after["index"],old["index"]|dict(width=960))
        self.assertEqual(after["native"],old["native"]|dict(signal_positions=960))
        self.assertEqual(after["reader"],old["reader"]|dict(product=packed.Q.product))
        self.assertEqual(after["layout"]["pages"],old["layout"]["pages"])
        self.assertEqual(after["layout"]["size"],old["layout"]["size"])
        for key in ("original","faults","controls","kernel"):
            self.assertEqual(after[key],old[key])
        paths=after["paths"]
        for k in ("proof","registers","signed","controls","traces","references"):
            self.assertEqual(paths[k],parent[k])
        for run in paths["vectors"].values():
            self.assertEqual((run["inputs"],run["exceptions"],run["maximum_positive_seen"]),(1097,57,5))
        delta=paths["delta"]
        self.assertEqual(delta["parent"],old["candidate"])
        self.assertEqual(delta["fields"],{"0x108":1,"0x110":1,"0x1c2bb99":1,"0x1c2c723":1,
                                          "0x1c2cc99":1,"0x3829680":652,"0x425a58c":1})
        for k in ("projected","boundaries","direct","mutations","entry","dispatch"):
            self.assertEqual(delta[k],parent[k])
        for group in delta["direct"].values():
            self.assertEqual(set(group["states"]),set(map(str,range(8,32))))
            self.assertEqual(group["flags_per_input"],2)
        self.assertEqual(evidence("v25q-metadata")["v25q"],evidence("metadata-reads")["v25g"]|
                         dict(identity=packed.Q.product,stop=hex(build.CODE+960)))

    def test_signed_retry(self):
        old=evidence("proof-v25q")
        after=evidence("proof-v25rb")
        parent=json.loads((ROOT/"verification/signed_retry_evidence.json").read_bytes())
        self.assertEqual((after["parent"],after["candidate"]),(parent["candidate"],packed.RB.product))
        self.assertEqual(after["index"],old["index"]|dict(width=987))
        self.assertEqual(after["native"],old["native"]|dict(signal_positions=987))
        self.assertEqual(after["reader"],old["reader"]|dict(product=packed.RB.product))
        self.assertEqual(after["layout"]["pages"],old["layout"]["pages"])
        self.assertEqual(after["layout"]["size"],old["layout"]["size"])
        for key in ("original","faults","controls","kernel"):
            self.assertEqual(after[key],old[key])
        self.assertEqual(after["forced_native"],parent["forced_native"])
        self.assertEqual(after["forced_native"]["overflow"],2)
        self.assertEqual(after["forced_native"]["zero"],4)
        self.assertEqual(after["forced_native"]["pc"],"0x1c2bb85")
        paths=after["paths"]
        self.assertEqual(paths["vectors"],old["paths"]["vectors"])
        for k in ("proof","registers","signed","controls","traces","references"):
            self.assertEqual(paths[k],parent[k])
        delta=paths["delta"]
        self.assertEqual(delta["parent"],old["candidate"])
        self.assertEqual(delta["fields"],{"0x108":1,"0x110":1,"0x1c2bba6":5,
                                          "0x3829a40":27,"0x425a58c":1})
        for k in ("projection","retry","damage","boundaries","mutations","entry","dispatch"):
            self.assertEqual(delta[k],parent[k])
        self.assertEqual(evidence("v25rb-metadata")["v25rb"],evidence("metadata-reads")["v25g"]|
                         dict(identity=packed.RB.product,stop=hex(build.CODE+987)))

    def test_direct_signed_gate(self):
        old=evidence("proof-v25rb")
        after=evidence("proof-v25rd")
        parent=json.loads((ROOT/"verification/direct_root_evidence.json").read_bytes())
        self.assertEqual((after["parent"],after["candidate"]),(parent["candidate"],packed.RD.product))
        for key in ("original","index","native","faults","forced_native","controls","kernel"):
            self.assertEqual(after[key],old[key])
        self.assertEqual(after["reader"],old["reader"]|dict(product=packed.RD.product))
        paths=after["paths"]
        self.assertEqual(paths["vectors"],old["paths"]["vectors"])
        for k in ("proof","registers","signed","controls","traces","references"):
            self.assertEqual(paths[k],parent[k])
        delta=paths["delta"]
        self.assertEqual(delta["parent"],old["candidate"])
        self.assertEqual(delta["fields"],{"0x1c2bb6b":18})
        for k in ("projection","retry","damage","boundaries","mutations","entry","dispatch"):
            self.assertEqual(delta[k],parent[k])
        self.assertEqual(evidence("v25rd-metadata")["v25rd"],evidence("v25rb-metadata")["v25rb"]|
                         dict(identity=packed.RD.product))

    def test_tiny_exit(self):
        old=evidence("proof-v25rd")
        after=evidence("proof-v25rt")
        parent=json.loads((ROOT/"verification/tiny_exit_evidence.json").read_bytes())
        self.assertEqual((after["parent"],after["candidate"]),(parent["candidate"],packed.RT.product))
        self.assertEqual(after["index"],old["index"]|dict(width=1017))
        self.assertEqual(after["native"],old["native"]|dict(signal_positions=1017))
        self.assertEqual(after["reader"],old["reader"]|dict(product=packed.RT.product))
        for key in ("original","faults","forced_native","controls","kernel"):
            self.assertEqual(after[key],old[key])
        paths=after["paths"]
        self.assertEqual(paths["vectors"],old["paths"]["vectors"])
        for k in ("proof","registers","signed","controls","traces","references"):
            self.assertEqual(paths[k],parent[k])
        delta=paths["delta"]
        self.assertEqual(delta["parent"],old["candidate"])
        self.assertEqual(delta["fields"],{"0x108":1,"0x110":1,"0x1c2bb77":5,"0x1c2bbab":12,
                                          "0x3829a5b":30,"0x425a58c":1})
        for k in ("projection","retry","damage","boundaries","mutations","entry","dispatch"):
            self.assertEqual(delta[k],parent[k])
        self.assertEqual(evidence("v25rt-metadata")["v25rt"],evidence("v25rd-metadata")["v25rd"]|
                         dict(identity=packed.RT.product,stop=hex(build.CODE+1017)))

    def test_all_retries(self):
        old=evidence("proof-v25rd")
        after=evidence("proof-v25ra")
        parent=json.loads((ROOT/"verification/signed_all_evidence.json").read_bytes())
        self.assertEqual((after["parent"],after["candidate"]),(parent["candidate"],packed.RA.product))
        self.assertEqual(after["index"],old["index"]|dict(width=1051))
        self.assertEqual(after["native"],old["native"]|dict(signal_positions=1051))
        self.assertEqual(after["reader"],old["reader"]|dict(product=packed.RA.product))
        for key in ("original","faults","controls","kernel"):
            self.assertEqual(after[key],old[key])
        self.assertEqual(after["forced_native"],parent["forced_native"])
        self.assertEqual(after["forced_native"]["root_b"],old["forced_native"])
        for site,pc in zip(("root_a","root_b","root_c"),(0x1c2c715,0x1c2bb85,0x1c2cc85),strict=True):
            record=after["forced_native"][site]
            self.assertEqual((record["pc"],record["overflow"],record["zero"]),(hex(pc),2,4))
        paths=after["paths"]
        self.assertEqual(paths["vectors"],old["paths"]["vectors"])
        for k in ("proof","registers","controls","traces","references"):
            self.assertEqual(paths[k],parent[k])
        delta=paths["delta"]
        self.assertEqual(delta["parent"],old["candidate"])
        self.assertEqual(delta["fields"],{"0x108":1,"0x110":1,"0x1c2c72c":5,"0x1c2cca2":5,
                                          "0x3829a5b":64,"0x425a58c":2})
        for k in ("projection","retry","damage","boundaries","mutations","entry","dispatch"):
            self.assertEqual(delta[k],parent[k])
        self.assertEqual(evidence("v25ra-metadata")["v25ra"],evidence("v25rd-metadata")["v25rd"]|
                         dict(identity=packed.RA.product,stop=hex(build.CODE+1051)))


class MetadataReferences(unittest.TestCase):
    def test_decoded_nearby(self):
        all_rows=evidence("metadata-reads")
        expected={"original":ORIGINAL,"v25i":V25I,"v25s":packed.S.product,"v25f":packed.F.product,
                  "v25g":V25G}
        self.assertEqual(set(all_rows),set(expected))
        for key,digest in expected.items():
            data=all_rows[key]
            self.assertEqual(data["identity"],digest)
            self.assertEqual((data["candidates"],data["functions"],data["overlaps"]),(1149,970,0))
            self.assertEqual(data["decoded"],all_rows["original"]["decoded"])
            self.assertEqual([r["mnemonic"] for r in data["decoded"]],["lea"]*3)
            self.assertTrue(all(int(r["address"],16)<md.FRAMES[0] for r in data["decoded"]))
            self.assertEqual(data["adjacent"],dict(slot="0x47c5880",offset=-31,first_zero=30))
            self.assertEqual(sum(data["kinds"].values()),sum(data["relocations"].values()))
            self.assertEqual(sum(data["relocations"].values()),347639)

    def test_last_byte_and_trailing_immediate(self):
        # MOV dword [RIP+disp32],imm32. The effective PC is after the immediate.
        for start,end in md.RANGES:
            for target,invalid in ((start-4,False),(start-3,True),(end-1,True),(end,False)):
                data=b"\xc7\x05"+pack("<iI",target-10,1)
                offsets=list(md.near(data,0,len(data)))
                if invalid:
                    self.assertIn(1,offsets)
                    with self.assertRaisesRegex(ValueError,"metadata operand"):
                        md.decode(data,0,len(data),offsets)
                else:
                    md.decode(data,0,len(data),offsets)

    def test_embedded_modrm(self):
        # B8+rd imm64 has no addressing byte, even when its immediate looks like one.
        data=b"\x48\xb8\x05"+pack("<i",md.FRAMES[0]-7)+bytes(3)
        self.assertIn(2,list(md.near(data,0,len(data))))
        self.assertEqual(md.decode(data,0,len(data),[2]),[])
