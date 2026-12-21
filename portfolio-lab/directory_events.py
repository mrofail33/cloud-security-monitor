"""Translate Windows Event XML to reviewable incidents using a mock AD directory."""

import json
from datetime import datetime, timezone
from pathlib import Path
from defusedxml import ElementTree as ET
from ldap3 import Server, Connection, MOCK_SYNC, OFFLINE_AD_2012_R2, BASE
from lab import correlate

DOMAIN = "DC=example,DC=test"
ADMIN_SID = "S-1-5-21-100-200-300-512"
GROUPS = {ADMIN_SID: "Domain Admins", "S-1-5-21-100-200-300-1101": "Help Desk"}
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def directory():
    server = Server("offline.example.test", get_info=OFFLINE_AD_2012_R2)
    db = Connection(server, client_strategy=MOCK_SYNC)
    db.bind()
    for sid, name in GROUPS.items():
        dn = "CN=" + name + "," + DOMAIN
        db.strategy.add_entry(
            dn, {"objectClass": ["top", "group"], "cn": name, "objectSid": sid}
        )
    return db


def group_map(db):
    found = {}
    for name in GROUPS.values():
        if not db.search(
            "CN=" + name + "," + DOMAIN,
            "(objectClass=group)",
            search_scope=BASE,
            attributes=["cn", "objectSid"],
        ):
            raise ValueError("incomplete directory")
        attrs = db.entries[0].entry_attributes_as_dict
        found[str(attrs["objectSid"][0])] = str(attrs["cn"][0])
    return found


def field(node, tag):
    value = node.findtext(NS + tag)
    if not value or not value.strip():
        raise ValueError("missing " + tag)
    return value.strip()


def read_export(raw, groups):
    if len(raw) > 1_000_000:
        raise ValueError("export too large")
    root = ET.fromstring(raw, forbid_dtd=True)
    events = []
    reviews = []
    seen = {}
    for event in (
        root.findall(".//" + NS + "Event") if root.tag != NS + "Event" else [root]
    ):
        sys = event.find(NS + "System")
        if sys is None or field(sys, "Channel") != "Security":
            raise ValueError("expected Security channel")
        code = int(field(sys, "EventID"))
        if code not in (4624, 4625, 4728, 4732, 4756):
            continue
        host = field(sys, "Computer").casefold()
        rid = host + ":" + str(int(field(sys, "EventRecordID")))
        instant = datetime.fromisoformat(
            sys.find(NS + "TimeCreated").attrib["SystemTime"]
        )
        if instant.tzinfo is None:
            raise ValueError("missing timezone")
        data = {}
        for node in event.findall(NS + "EventData/" + NS + "Data"):
            key = node.attrib["Name"]
            if key in data:
                raise ValueError("duplicate field")
            data[key] = (node.text or "").strip()
        identity = (code, instant, data)
        if rid in seen:
            if seen[rid] != identity:
                raise ValueError("conflicting record ID")
            continue
        seen[rid] = identity
        if code in (4624, 4625):
            if not data.get("TargetUserName"):
                raise ValueError("missing account")
            who = data.get("TargetDomainName", "") + "\\" + data["TargetUserName"]
        else:
            who = data.get("MemberSid")
            sid = data.get("TargetSid")
            if not who or not sid:
                raise ValueError("missing membership identifier")
            if sid not in groups:
                reviews.append(
                    {
                        "record": rid,
                        "status": "unknown group, resolve SID before disposition",
                    }
                )
                continue
        events.append(
            dict(
                id=rid,
                host=host,
                event=code,
                account=who.casefold(),
                time=instant.astimezone(timezone.utc).isoformat(
                    timespec="microseconds"
                ),
                privileged_group=code in (4728, 4732, 4756)
                and groups.get(data.get("TargetSid")) == "Domain Admins",
            )
        )
    if not seen:
        raise ValueError("no supported records")
    return {"records": len(seen), "alerts": correlate(events), "manual_review": reviews}


if __name__ == "__main__":
    print(
        json.dumps(
            read_export(Path("events.xml").read_bytes(), group_map(directory())),
            indent=2,
        )
    )
