"""Fixed identities for the split-divider plans in the original file footprint."""
from . import (direct_root, guarded_roots, inline_small_roots, quadratic_roots, root_dispatch_c,
               root_dispatch_cb, signed_all, signed_retry, split_roots, tiny_exit)
from .page_roots import Placement


S=Placement("v25s", split_roots.EXPECTED, 759,
            "f1d052dd459e987a4273c938b5e8720181a1f2a6d879313d8b763618cf480037")
F=Placement("v25f", inline_small_roots.EXPECTED, 802,
            "ff0952454ebd9aafffb02f333578cf95fdc0d050bcdcc72676efa34f3fd1b7ef")

G=Placement("v25g", guarded_roots.EXPECTED, 955,
            "06f00029c33b0fe1f0ee46f4c4b20f2b568ff99369cd96b20113c97667ad61f5")

JC=Placement("v25jc",root_dispatch_c.EXPECTED,955,
             "b7e5f559e2cd36fa2cad578de69652962c6a50dd15ab6dcb40a48562bfd7c041")
JCB=Placement("v25jcb",root_dispatch_cb.EXPECTED,955,
              "ce863b7bb09e283a78dcada6abd60b16927e2b747073440de9018647eb4e0a46")
Q=Placement("v25q",quadratic_roots.EXPECTED,960,
            "10f83d295b94fe952c28ccccf91c1d053308625e5410b4ca3902b11e7b6bdba0")
RB=Placement("v25rb",signed_retry.EXPECTED,987,
             "3d9bb667cddb6f2be536c579091f7453f14d130a1b86a32de446b98d343a9c84")
RD=Placement("v25rd",direct_root.EXPECTED,987,
             "45737c926bd8150aa78457410b0b8b72ed1655059e6baedac3473157a58a7d73")
RT=Placement("v25rt",tiny_exit.EXPECTED,1017,
             "9b0b364ebad6039f3825e6df6f29d4233fd09a8019be577afd6d4d9be0f3eaec")
RA=Placement("v25ra",signed_all.EXPECTED,1051,
             "8b6cdc169b0c7ac64b3e6ea4744f12137fac261d83fa8300f966a479ec0cf6cc")
PAIRS={S.version:(S,split_roots), F.version:(F,inline_small_roots), G.version:(G,guarded_roots),
       JC.version:(JC,root_dispatch_c), JCB.version:(JCB,root_dispatch_cb),
       Q.version:(Q,quadratic_roots), RB.version:(RB,signed_retry),RD.version:(RD,direct_root),
       RT.version:(RT,tiny_exit),RA.version:(RA,signed_all)}
