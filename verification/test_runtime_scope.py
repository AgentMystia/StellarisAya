from copy import deepcopy
import unittest
from .runtime_scope import content_order, flags, sdk_control, two_changes


class TestRuntimeScope(unittest.TestCase):
    def test_keeps_raw_and_detects_third_edit(self):
        a = b"v\ncheated_on_save=no\nother=123\nachievement=\n{\n 3 5 9\n}\nclusters={}"
        b = b"v\ncheated_on_save=yes\nother=123\nclusters={}"
        proof = two_changes(a,b)
        self.assertEqual(proof["default"]["achievement"]["entries"],3)
        self.assertNotEqual(*proof["raw"])
        for i in (0,b.index(b"123"),len(b)-1):
            changed = bytearray(b)
            changed[i] ^= 1
            with self.assertRaisesRegex(ValueError,"third"):
                two_changes(a,bytes(changed))
        for data in (a+a,a.replace(b" 3",b" a"),b"cheated_on_save=no",b.replace(b"yes",b"0")):
            with self.assertRaises(ValueError):
                flags(data)

    def test_api_history(self):
        ids = list(range(501,530))
        def visit(k):
            return (b"ISteamApps->BGetDLCDataByIndex called\nISteamApps->BIsDlcInstalled called\n"
                    b"BIsDlcInstalled unlocked %d\n" % k)
        raw = b"".join(map(visit,ids))
        self.assertEqual(content_order(raw*3,ids)["objects"],87)
        self.assertEqual(content_order(raw*3+b"SteamAPI_ISteamApps_BGetDLCDataByIndex called\n",
                                       ids)["flat"],1)
        for wrong in (raw*2,raw*4,(raw*3).replace(b"501", b"502", 1)):
            with self.assertRaises(ValueError):
                content_order(wrong,ids)
        with self.assertRaises(ValueError):
            content_order(raw*3,ids[::-1])

    def test_distinct_apis_count_and_identity(self):
        ids = list(range(501,530))
        controls = []
        for k in ["default","sdk-anonymous","initial","with-exit","initial-full","fixed-full"]:
            full = k.endswith("-full")
            dll = "lib64Creamlinux.so" if full else "steamclient.so"
            api = "libsteam_api.so"
            status = dict(initialized="0" if k=="default" else "1",active="1",active_after="1",
                          active_shutdown="0",dispatch_from=api,callbacks_from=api,shutdown_from=api,
                          app="281990",apps_table=dll,user_table=dll,utils_table="steamclient.so",
                          storage_table="steamclient.so",entries="29" if full else "0")
            controls.append(dict(mode=k,folder=k,exit=0,info=status,listed=[[0,0,0,0]]*29 if full else [],
                                 dispatched=[[i,1,1,1] for i in ids] if full else [],
                                 cleanup=[[0,0]] if k in ("with-exit","fixed-full") else []))
        self.assertEqual(sdk_control(controls,ids)["virtual_success"],29)
        for attr,value in (("folder","default"),("listed",controls[-1]["dispatched"]),
                           ("dispatched",controls[-1]["dispatched"][::-1]),("cleanup",[]),
                           ("info",status|dict(app="0")),("info",status|dict(user_table=api))):
            changed = deepcopy(controls)
            changed[-1][attr] = value
            with self.subTest(attr=attr), self.assertRaises(ValueError):
                sdk_control(changed,ids)
