"""Verify v29cb from the protected stock inputs and one independent run per pairing."""
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import carry_game as study,guarded_years as games


class CarryGame(TestCase):
    def test_paused_game(self):
        rows=study.load(study.HERE,"u")
        controls=study.load(study.EVIDENCE,"control")
        stats=study.checked(rows,controls,"u")
        earlier=json.loads((study.HERE/"v28m-u.json").read_bytes())
        self.assertEqual(rows["selection"],earlier["selection"])
        self.assertEqual(rows["paused"],earlier["paused"])
        self.assertEqual([r["frames"] for r in rows["runs"]],[82,345,83,84,336,82])
        self.assertEqual([r["drag_ms"] for r in rows["runs"]],[472,165,462,463,165,468])
        self.assertEqual([r["drag_worst_ms"] for r in rows["runs"]],[475,170,472,469,167,480])
        self.assertAlmostEqual(stats["A"]["frame_ms"]["median_change_pct"],-0.6191065,6)
        self.assertAlmostEqual(stats["R"]["frame_ms"]["median_change_pct"],296.58,2)
        for k in games.UI:
            a,b=stats["A"][k],stats["R"][k]
            self.assertEqual([a["matched"],b["matched"]],[2,2])
            self.assertEqual(a["direction"],"mixed" if k in ("idle_ms","frame_p95") else "faster")
            self.assertEqual(b["direction"],"mixed" if k=="idle_ms" else "slower")
        for what in ("control","swap","time"):
            altered=deepcopy(rows)
            if what=="control":
                altered["paused"]="0"*64
            elif what=="time":
                altered["runs"][3]["frame_ms"]-=5
            else:
                altered["runs"].reverse()
            with self.assertRaises(ValueError):
                study.checked(altered,controls,"u")

    def test_serial_year(self):
        controls=study.load(study.EVIDENCE,"control")
        report=study.load(study.HERE,"y2307")
        forks=study.load(study.EVIDENCE,"y2307-forks")
        ui=study.load(study.HERE,"u")
        status=study.evaluate(controls,ui,report,forks)
        self.assertEqual(status,study.load(study.EVIDENCE,"screen"))
        self.assertEqual([r["seconds"] for r in report["runs"]],
                         [137.842,122.893,135.439,134.919,122.908,136.972])
        self.assertEqual(status["groups"],[list(games.J.order)])
        self.assertEqual({(r["inputs"],r["selections"]) for r in report["runs"]},{(7,7)})
        self.assertEqual({r["end"]["count"] for r in report["runs"]},{155193703})
        for metric in status["rates"].values():
            self.assertEqual(metric["seconds"]["matched"],2)
        self.assertIn("seconds",status["slower_than_v9"])
        self.assertIn("frame_ms",status["slower_than_v9"])
        for what in ("unknown","end","controls"):
            wrong=deepcopy(forks)
            alt=deepcopy(controls)
            if what=="unknown":
                wrong["groups"].clear()
            elif what=="end":
                wrong["archives"]["2308.03.17"]["entries"]["A1"]["gamestate"]="0"*64
            else:
                alt["J"]["2320.03.25"]["same_history"]=False
            with self.assertRaises(ValueError):
                study.evaluate(alt,ui,report,wrong)
