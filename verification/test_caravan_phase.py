import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from . import caravan_phase as c
from . import caravan_history as h


class CaravanPhase(unittest.TestCase):
    def test_member_prefix_and_complete_match(self):
        words={"a":{"gamestate":b"same","meta":b"old"},
               "b":{"gamestate":b"same","meta":b"older"},
               "c":{"gamestate":b"saMe","meta":b"old"}}
        def fake(folder,stamp,part):
            return words[folder.name][part]
        with patch.object(c,"member",side_effect=fake):
            ac=c.match_members("a","c",c.DATES[1])
            ab=c.match_members("a","b",c.DATES[1])
        self.assertEqual(ab["gamestate"],dict(equal=True,sizes=[4,4],first_different_byte=None))
        self.assertEqual(ab["meta"],dict(equal=False,sizes=[3,5],first_different_byte=3))
        self.assertEqual(ac["gamestate"],dict(equal=False,sizes=[4,4],first_different_byte=2))

    def test_reject_untagged_launch_before_io(self):
        for tag in ("eq25dA","carA2","../carA1",""):
            with self.assertRaises(ValueError):
                c.phase(tag)

    def test_toy_saves_and_profiles(self):
        """Exercise archive binding and the actual paired reader without private files."""
        def write(path,data):
            path.write_text(json.dumps(data))
        def toy(path,stamp,count,target,order):
            payload=(f'\ndate="{stamp}"\ntick=6\nrandom_count={count}\nrandom_seed=13\n'
                     'saved_event_target={ type=fleet id=123 opener_id=0 name="caravaneer_fleet1_fleet" }\n'
                     'fleet=\n{\n\t123=\n\t{\n'
                     f'\t\tauto_move_target={target}\n'
                     '\t\tarrival_effect="fleet1_continue_journey"\n'
                     f'\t\tmovement_manager={{ path={{ date="{stamp}" }} }}\n'
                     f'\t\torder_id={order}\n'
                     '\t\tcurrent_order={ orbit_planet_order={ orbitable={ '
                     f'planet={target} }} order_id={order-1} }} }}\n\t}}\n}}\n')
            with ZipFile(path,"w") as z:
                z.writestr("meta",f'\ndate="{stamp}"\n')
                z.writestr("gamestate",payload)

        with TemporaryDirectory() as tmp:
            base=Path(tmp)
            history=base/"history.json"
            (base/"benchmarks").mkdir()
            link=base/"benchmarks/v28m-m2310.json"
            route=["2310.08.24","2310.09.23"]
            with patch.multiple(c,LIVE=base,OUTPUT=history),patch.multiple(h,LIVE=base,ROOT=base,OUTPUT=history):
                for tag,image in c.TAGS.items():
                    folder=base/tag
                    saves=folder/c.SUFFIX/"test"
                    saves.mkdir(parents=True)
                    logs=saves.parent.parent/"logs"
                    logs.mkdir()
                    times=route[:1] if tag=="carA1" else route
                    logs.joinpath("game.log").write_text("".join(
                        f"[{d}] Log effect, {h.EFFECT}:{line} @ scripted effect fleet1_continue_journey end\n"
                        for d in times for line in (1822,1825,1853)))
                    for i,(stamp,day) in enumerate(zip(c.DATES,c.DAYS,strict=True)):
                        p=10+10*i+(i==2 and tag=="carM1")
                        point=dict(day=day,tick=6,count=p,seed=13,date=stamp,run_active=False,ai={})
                        write(folder/f"year{i:02d}.json",point)
                        write(folder/f"options{i:02d}.json",dict(ai=1,workers=1))
                        saved=saves/(stamp+".sav")
                        if i==0:
                            if tag=="carA1":
                                toy(saved,stamp,p,566,44)
                                write(link,dict(save=c.sha(saved.read_bytes()),start=c.digest(point)))
                                write(history,dict(opening=c.snapshot(folder,stamp),
                                                   panel={"eq25dM":dict(events=route)}))
                            else:
                                saved.write_bytes((base/"carA1"/c.SUFFIX/"test"/saved.name).read_bytes())
                            write(folder/"identity.json",dict(image=image,save=c.sha(saved.read_bytes()),
                                  tick_trace=False,arguments=["-loadrandomseed"]))
                        else:
                            (folder/f"year{i:02d}.trace").write_text(
                                f"{c.DAYS[i-1]} 6 13 {i*10}\n{day} 6 13 {p}\n")
                            second=i==2 and tag=="carM1"
                            toy(saved,stamp,p,3 if second else 2,46 if second else 45)
                result=c.report()
                self.assertEqual([r["match_dates"] for r in result["runs"]],[False,True])
                self.assertFalse(result["same_arrivals"])
                self.assertTrue(result["comparison"][c.DATES[1]]["members"]["gamestate"]["equal"])
                self.assertFalse(result["comparison"][c.DATES[2]]["fleet_fields"]["target"])
                write(base/"carM1/options02.json",dict(ai=1,workers=0))
                with self.assertRaises(ValueError):
                    c.phase("carM1")
