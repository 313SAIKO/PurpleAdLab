"""Internal test harness. The fixture enters the manager after the agent transport."""
import json
import socket
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

BASE = Path("/var/ossec")
ARCHIVE = BASE / "logs/archives/archives.json"
ALERTS = BASE / "logs/alerts/alerts.json"
QUEUE = BASE / "queue/sockets/queue"


def event_message(win):
    meta = win["system"]
    root = ET.Element("Event", xmlns="http://schemas.microsoft.com/win/2004/08/events/event")
    system = ET.SubElement(root, "System")
    ET.SubElement(system, "Provider", Name=meta["providerName"])
    severity = meta["severityValue"]
    keywords = {"INFORMATION": "0x8000000000000000", "AUDIT_SUCCESS": "0x8020000000000000",
                "AUDIT_FAILURE": "0x8010000000000000"}[severity]
    for key, value in {"EventID": meta["eventID"], "Level": "4" if severity == "INFORMATION" else "0",
                       "Keywords": keywords, "EventRecordID": meta["eventRecordID"],
                       "Channel": meta["channel"], "Computer": meta["computer"]}.items():
        ET.SubElement(system, key).text = value
    ET.SubElement(system, "TimeCreated", SystemTime=meta["systemTime"])
    data = ET.SubElement(root, "EventData")
    for key, value in win["eventdata"].items():
        ET.SubElement(data, "Data", Name=key[:1].upper() + key[1:]).text = value
    # Windows renders XML attributes with single quotes inside the JSON envelope.
    xml = ET.tostring(root, encoding="unicode").replace('"', "'")
    return json.dumps({"Message": "Synthetic purple-ad-lab fixture", "Event": xml})


def lookup(path, record):
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue  # A writer may still be completing the last line.
            system = item.get("data", {}).get("win", {}).get("system", {})
            if str(system.get("eventRecordID")) == record:
                return item
    return None


def main():
    for _ in range(100):
        if QUEUE.exists():
            break
        time.sleep(0.1)
    results = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
        client.connect(str(QUEUE))
        for case in sorted(Path("/lab/attacks").glob("*.json")):
            if sys.argv[1] != "all" and not case.stem.startswith(sys.argv[1] + "-"):
                continue
            for row in json.loads(case.read_text())["events"]:
                record = row["win"]["system"]["eventRecordID"]
                payload = event_message(row["win"])
                client.send(b"f:EventChannel:" + payload.encode())
                for _ in range(100):
                    archived = lookup(ARCHIVE, record)
                    if archived:
                        break
                    time.sleep(0.1)
                if not archived:
                    raise RuntimeError(f"No decoded archive for record {record}")
                results.append({"case": case.stem, "record": record, "expected": row["expected"],
                                "archive_id": archived.get("id"), "archive_rule": archived.get("rule", {}).get("id"),
                                "decoder": archived.get("decoder", {}).get("name")})
    time.sleep(2)  # Let the independent alert writer finish.
    alerts = []
    for row in results:
        alert = lookup(ALERTS, row["record"])
        rid = int(alert["rule"]["id"]) if alert else None
        observed = rid if rid and 110101 <= rid <= 110108 else None
        row["observed"] = observed
        row["winning_alert_rule"] = rid
        row["pass"] = observed == row["expected"] and row["decoder"] == "windows_eventchannel"
        if alert and observed:
            row["alert_id"] = alert["id"]
            alerts.append(alert)
    print(json.dumps({"source": "synthetic replay into isolated analysisd queue",
                      "cases": results, "custom_alerts": alerts}))


if __name__ == "__main__":
    main()
