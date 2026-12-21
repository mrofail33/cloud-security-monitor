"""Offline Windows event fixture triage; all identities and hosts are fictional."""
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

def correlate(events):
    failures=defaultdict(list); incidents=[]; seen=set()
    for e in sorted(events,key=lambda e:e["time"]):
        if e["id"] in seen: continue
        seen.add(e["id"])
        t=datetime.fromisoformat(e["time"]); key=(e["host"],e["account"])
        if e["event"]==4625:
            window=failures[key]=[(a,b) for a,b in failures[key] if timedelta(0)<=t-a<=timedelta(minutes=5)]
            window.append((t,e["id"]))
            if len(window)==5: incidents.append({"type":"repeated authentication failure","key":key,"severity":"medium","evidence":[b for a,b in window]})
        if e["event"]==4624 and len([(a,b) for a,b in failures[key] if timedelta(0)<=t-a<=timedelta(minutes=5)])>=5:
            incidents.append({"type":"success after repeated failures","key":key,"severity":"high","evidence":[b for a,b in failures[key] if timedelta(0)<=t-a<=timedelta(minutes=5)]+[e["id"]]}); failures[key]=[]
        if e["event"] in (4728,4732,4756) and e.get("privileged_group") is True:
            incidents.append({"type":"privileged group membership changed","key":key,"severity":"high","evidence":[e["id"]]})
    return incidents

def fixture():
    t=datetime(2026,1,1,tzinfo=timezone.utc)
    def ev(i,code,seconds,account="lab-user",**extra):return dict(id=str(i),event=code,time=(t+timedelta(seconds=seconds)).isoformat(),host="lab-dc",account=account,**extra)
    return [ev(i,4625,i*20) for i in range(5)]+[ev(5,4624,101),ev(6,4728,110,privileged_group=True),ev(7,4625,110,"other"),ev(8,4624,120,"other")]
if __name__=="__main__":
    print(json.dumps(correlate(fixture()),indent=2))
