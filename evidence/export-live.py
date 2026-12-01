"""Select a single real endpoint alert by agent, Windows record and probe account."""
import argparse
import json
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("alerts", type=Path)
p.add_argument("record")
p.add_argument("account")
p.add_argument("out", type=Path)
args = p.parse_args()
with args.alerts.open(encoding="utf-8") as source:
    for line in source:
        obj = json.loads(line)
        win = obj.get("data", {}).get("win", {})
        system = win.get("system", {})
        agent = obj.get("agent", {})
        if (str(obj.get("rule", {}).get("id")) == "110108" and agent.get("id") not in (None, "000")
                and agent.get("name", "").upper() == "DC01"
                and system.get("computer", "").lower() in ("dc01", "dc01.corp.test")
                and system.get("channel") == "Security" and str(system.get("eventID")) == "4720"
                and str(system.get("eventRecordID")) == args.record
                and win.get("eventdata", {}).get("targetUserName") == args.account):
            with args.out.open("x", encoding="utf-8") as dest:
                json.dump(obj, dest, ensure_ascii=False, indent=2)
                dest.write("\n")
            print(obj["timestamp"], obj["id"])
            break
    else:
        raise SystemExit("No matching live alert for that record and account")
