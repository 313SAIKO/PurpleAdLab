"""Take a real Discover screenshot of the recorded synthetic replay, on loopback only."""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
VER = "4.14.11"


def docker(*args, data=None):
    return subprocess.run(["docker", *args], input=data, stdout=subprocess.PIPE, check=True).stdout


def main():
    p = argparse.ArgumentParser()
    p.add_argument("evidence", type=Path)
    p.add_argument("png", type=Path)
    args = p.parse_args()
    if args.png.exists():
        p.error("Choose a new PNG path")
    alerts = json.loads(args.evidence.read_text(encoding="utf-8"))["custom_alerts"]
    if not alerts:
        p.error("No replay alerts")
    active = []
    try:
        def start(image, network, entry, *cmd, env=()):
            cid = docker("run", "-d", "--pull", "never", "--network", network, *env,
                         "--entrypoint", entry, image, *cmd).decode().strip()
            active.append(cid)
            return cid

        browser = start("zaproxy/zap-stable:2.17.1", "none", "/bin/sleep", "600")
        loopback = "container:" + browser
        index = start(f"wazuh/wazuh-indexer:{VER}", loopback,
                      "/usr/share/wazuh-indexer/bin/opensearch", "-Enetwork.host=127.0.0.1",
                      "-Eplugins.security.disabled=true", env=("-e", "OPENSEARCH_JAVA_OPTS=-Xms512m -Xmx512m",
                      "-e", "OPENSEARCH_PATH_CONF=/usr/share/wazuh-indexer/config"))
        # This disposable view uses the Discover application and its saved-object API.
        dash = start(f"wazuh/wazuh-dashboard:{VER}", loopback, "/bin/bash", "-c",
                     "exec bin/opensearch-dashboards --config /dev/null --server.host=127.0.0.1 "
                     "--opensearch.hosts='[\"http://127.0.0.1:9200\"]' --opensearch_security.enabled=false")
        for _ in range(90):
            if any(docker("inspect", "--format", "{{.State.Running}}", c).strip() != b"true" for c in (index, dash)):
                break
            if subprocess.run(["docker","exec",browser,"curl","-fsS","-o","/dev/null",
                               "http://127.0.0.1:5601/api/status"], capture_output=True).returncode == 0:
                break
            time.sleep(2)
        if subprocess.run(["docker", "exec", browser, "curl", "-fsS", "-o", "/dev/null",
                           "http://127.0.0.1:5601/api/status"], capture_output=True).returncode:
            for cid in (index, dash):
                subprocess.run(["docker", "logs", "--tail", "10", cid], stdout=sys.stderr)
            raise RuntimeError("Dashboard did not become ready")
        body = b"".join((json.dumps({"index": {"_index": "purple-ad-replay-alerts", "_id": a["id"]}}) +
                         "\n" + json.dumps(a) + "\n").encode() for a in alerts)
        response = json.loads(docker("exec", "-i", browser, "curl", "-fsS", "-H",
                                     "Content-Type: application/x-ndjson", "--data-binary", "@-",
                                     "http://127.0.0.1:9200/_bulk?refresh=true", data=body))
        if response["errors"]:
            raise RuntimeError(response)
        docker("exec", "-i", browser, "curl", "-fsS", "-H", "Content-Type: application/json",
               "-H", "osd-xsrf: replay", "--data-binary", "@-",
               "http://127.0.0.1:5601/api/saved_objects/index-pattern/purple-ad-replay",
               data=b'{"attributes":{"title":"purple-ad-replay-*"}}')
        png = docker("exec", "-i", browser, "python3", "-", alerts[0]["id"],
                     data=(HERE / "discover-browser.py").read_bytes())
        if not png.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("Browser did not return PNG")
        with args.png.open("xb") as f:
            f.write(png)
    finally:
        for cid in reversed(active):
            subprocess.run(["docker", "rm", "-fv", cid], capture_output=True)


if __name__ == "__main__":
    main()
