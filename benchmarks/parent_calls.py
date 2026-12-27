"""Independent process rotations, typed per-call results, and balanced comparisons."""
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from patcher import ORIGINAL,build
from verification.root_flow import require


@dataclass(frozen=True)
class Experiment:
    versions:tuple
    cases:tuple
    sources:tuple
    rounds:int
    shift:int
    calls:int

    def __post_init__(self):
        require(self.versions[0]=="O" and len(self.versions)==len(set(self.versions))>=2,"versions")
        require(len(self.cases)==len(set(self.cases))>0 and self.calls>0,"cases")
        require(0<self.rounds<255 and self.rounds%(2*len(self.versions))==0,"unbalanced")
        require(all(p.exists() for p in self.sources),"missing source")

    def row(self,k):
        pos=k//2%len(self.versions)
        seq=self.versions[pos:]+self.versions[:pos]
        return seq[::-1] if k%2 else seq

    def order(self,k):
        if k==255:
            return self.cases
        i=(self.shift*(k//2))%len(self.cases)
        seq=self.cases[i:]+self.cases[:i]
        return seq[::-1] if k%2 else seq

    def fingerprints(self):
        files=(*self.sources,Path(__file__))
        result={p.name:build.digest(p.read_bytes()) for p in files}
        require(len(result)==len(files),"repeated file")
        return result

    def launch(self,folder,key,k):
        process=subprocess.run([folder/key,str(k)],cwd=folder,text=True,capture_output=True,timeout=40)
        require(process.returncode==0,"inconsistent parent",key,k,process.returncode,process.stderr[:240])
        answers=[]
        ns=[]
        for expected,line in zip(self.order(k),process.stdout.splitlines(),strict=True):
            j,a,t=map(int,line.split())
            require(0<=j<len(self.cases) and self.cases[j]==expected and
                    0<=a<1<<64 and (t==0 if k==255 else t>0),"invalid result")
            answers.append([expected,a])
            ns.append(t)
        return dict(answers),ns

    def identities(self,folder):
        return {key:build.digest((folder/key).read_bytes()) for key in self.versions}

    def prepare(self,folder,shared,meta):
        rows=[self.launch(folder,key,255)[0] for key in self.versions]
        require(all(r==rows[0] for r in rows),"inconsistent output")
        receipt=dict(original=ORIGINAL,files=self.identities(folder),shared=shared,answers=rows[0],
                     sources=self.fingerprints(),metadata=meta)
        require(receipt["files"]["O"]==shared,"parent control")
        with (folder/"preflight.json").open("x") as f:
            f.write(json.dumps(receipt)+"\n")
        return receipt

    def measure(self,folder,cpu):
        current=json.loads((folder/"preflight.json").read_bytes())
        def check():
            require(current["files"]==self.identities(folder) and current["sources"]==self.fingerprints(),
                    "different timing input")
        check()
        os.sched_setaffinity(0,{cpu})
        require(os.sched_getaffinity(0)=={cpu},"expected affinity")
        machine=next(s.split(":",1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                     if s.startswith("model name"))
        runs=[]
        with (folder/"runs.jsonl").open("x") as f:
            for k in range(self.rounds):
                for key in self.row(k):
                    answers,ns=self.launch(folder,key,k)
                    result=dict(k=k,key=key,cases=list(answers),ns=ns)
                    f.write(json.dumps(result)+"\n")
                    f.flush()
                    require(answers==current["answers"],"changed result",k,key)
                    runs.append(result)
        check()
        report=current|dict(cpu=cpu,machine=machine,runs=runs)
        self.summary(report)
        with (folder/"result.json").open("x") as f:
            f.write(json.dumps(report,separators=(",",":")).replace('},{"k":','},\n{"k":')+"\n")
        return report

    def summary(self,report):
        require(report["original"]==ORIGINAL and report["sources"]==self.fingerprints(),"plan changed")
        require(tuple(report["files"])==self.versions and report["files"]["O"]==report["shared"] and
                len(set(report["files"].values()))==len(self.versions),"binaries")
        require(tuple(report["answers"])==self.cases and
                len(report["runs"])==self.rounds*len(self.versions),"missing data")
        table={case:{key:[] for key in self.versions} for case in self.cases}
        for n,row in enumerate(report["runs"]):
            k,i=divmod(n,len(self.versions))
            key=self.row(k)[i]
            require(row["k"]==k and row["key"]==key and self.order(k)==tuple(row["cases"]),"changed order")
            for case,t in zip(row["cases"],row["ns"],strict=True):
                require(type(t) is int and t>0,"invalid CPU time")
                table[case][key].append(t)
        scores={}
        for case,entries in table.items():
            span={k:100*(max(v)-min(v))/median(v) for k,v in entries.items()}
            line=scores[case]={}
            for k,v in entries.items():
                pairs=[100*(b/a-1) for a,b in zip(entries["O"],v,strict=True)]
                slower=sum(t>0 for t in pairs)
                typical=median(pairs)
                direction="mixed"
                if abs(typical)>max(span[k],span["O"]):
                    if max(pairs)<0:
                        direction="faster"
                    if min(pairs)>0:
                        direction="slower"
                line[k]=dict(ns=median(v)/self.calls,worst=max(v)/self.calls,spread=span[k],
                             pairs=pairs,pct=typical,slower=slower,warning=slower>=self.rounds-1,
                             direction=direction)
        return scores

    def describe(self,data):
        result=self.summary(data)
        for key in self.versions[1:]:
            rows=[row[key] for row in result.values()]
            print(key,dict(Counter(r["direction"] for r in rows)),sum(r["warning"] for r in rows),"warnings")
        for case,line in result.items():
            print(case,*(f"{key} {r['ns']:.3f} {r['worst']:.3f} {r['pct']:+.2f}% {r['direction']} {r['slower']}"
                         for key,r in line.items()))
