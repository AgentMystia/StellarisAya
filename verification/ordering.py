"""Replay the two-image ordering argument using only the pinned ELFs.

Reconcile the controlled examples with the recorded values. Private
watchpoint traces and the user's game-data files are not inputs here.
"""
import json
from pathlib import Path

from . import command_order, flag_consumers, format_scope, ideology_values
from . import load_children, load_order, task_completion
from .append_alias import check
from .marker_visibility import sha


def evidence(name):
    path = Path(__file__).resolve().parents[1]/"evidence"/(name+".json")
    return json.loads(path.read_text())


def check_registration(stock,product):
    """Use the same literal 5 percent input with the real category bits."""
    report = evidence("ideology-values")
    check(report["images"]==[sha(stock),sha(product)],"different ideology inputs")
    for name,data in (("stock",stock),("v9",product)):
        machine = ideology_values.Definitions(data)
        rows = machine.register()
        check(rows==report["definitions"],"changed definition registration")
        for size,record in zip((1,2),report["static"]["callbacks"],strict=True):
            check(record==dict(size=size,empty=machine.worker(False,size),
                               injected=machine.worker(True,size)),"empty worker premise")
        results = []
        for index in (597,598,599):
            for scale in (100000,200000):
                sample = machine.pair(index,5000,scale,name=="v9")
                results.append(dict(index=index,amount=5000,scale=scale,**sample))
        check(results==report["controlled"][name],"different delayed publication witness")
        del machine


def verify(stock,product):
    check(flag_consumers.verify(stock,product)==evidence("flag-consumers"),
          "changed flag consumer set")
    check(format_scope.verify(stock,product)==evidence("format-scope"),
          "changed formatter scope")
    check_registration(stock,product)
    print("Replayed registration, 5% literals and both publication orders.")
    print("Worker exclusion requires an empty empire_size. Local scripts were not read.")
    for label,module in (("load-order",load_order),("load-children",load_children),
                         ("task-completion",task_completion),("command-order",command_order)):
        expected = evidence(label)
        if label!="command-order":
            check((expected.pop("stock"),expected.pop("v9"))==(sha(stock),sha(product)),
                  "different ordering inputs")
        if label=="task-completion":
            check(expected.pop("proof")==module.protocol(),"task protocol evidence")
            expected.pop("scope")
        for data in stock,product:
            check(module.analyze(data)==expected,("different scheduling contract",label))
        print("Checked",label,"on both images.")
