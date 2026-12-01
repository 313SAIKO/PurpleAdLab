"""Run the seven synthetic cases against a fresh, disconnected Wazuh manager."""
import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "wazuh/wazuh-manager:4.14.11"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", choices=[f"{n:02}" for n in range(1, 8)], default=None)
    parser.add_argument("--out", type=Path, required=True, help="New JSON evidence file")
    opts = parser.parse_args()
    if opts.out.exists():
        parser.error("Choose a new output file")
    inputs = [ROOT / "detection/purple_ad.xml", *sorted((ROOT / "attacks").glob((opts.case or "*") + "-*.json"))]
    command = ["docker", "run", "--pull", "never", "--rm", "--network", "none",
               "--hostname", "replay-wazuh", "--entrypoint", "/bin/bash"]
    for folder in ("detection", "attacks"):
        command.extend(["--mount", f"type=bind,src={ROOT / folder},dst=/lab/{folder},readonly"])
    command.extend([IMAGE, "/lab/detection/replay-container.sh", opts.case or "all"])
    result = subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace")
    if result.returncode:
        sys.exit(result.stderr + result.stdout[-2000:])
    evidence = json.loads(result.stdout)
    evidence.update(image=IMAGE, finished_utc=datetime.now(timezone.utc).isoformat(),
                    sha256={str(p.relative_to(ROOT).as_posix()): hashlib.sha256(p.read_bytes()).hexdigest()
                            for p in inputs})
    opts.out.parent.mkdir(parents=True, exist_ok=True)
    with opts.out.open("x", encoding="utf-8", newline="\n") as target:
        json.dump(evidence, target, ensure_ascii=False, indent=2)
        target.write("\n")
    for r in evidence["cases"]:
        print(r["case"], r["record"], r["expected"], r["observed"], r["pass"])
    return int(not all(r["pass"] for r in evidence["cases"]))


if __name__ == "__main__":
    sys.exit(main())
