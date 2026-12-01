"""Firefox Marionette screenshot in an ephemeral loopback namespace."""
import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def main():
    profile = Path(tempfile.mkdtemp())
    (profile / "user.js").write_text('user_pref("marionette.port", 2828);\n'
                                     'user_pref("browser.shell.checkDefaultBrowser", false);\n')
    os.environ["MOZ_HEADLESS"] = "1"
    proc = subprocess.Popen(["firefox", "--no-remote", "--marionette", "--profile", str(profile)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                conn = socket.create_connection(("127.0.0.1", 2828), timeout=2)
                break
            except OSError:
                time.sleep(.2)
        else:
            raise RuntimeError("Firefox failed to start")
        conn.settimeout(75)
        stream = conn.makefile("rb")
        def read():
            size = b""
            while True:
                char = stream.read(1)
                if char == b":":
                    break
                if not char.isdigit():
                    raise RuntimeError("Invalid Marionette response")
                size += char
            return json.loads(stream.read(int(size)))

        read()
        seq = 0
        def send(method, params):
            nonlocal seq
            seq += 1
            msg = json.dumps([0, seq, "WebDriver:" + method, params]).encode()
            conn.sendall(str(len(msg)).encode() + b":" + msg)
            _, _, error, result = read()
            if error:
                raise RuntimeError(error)
            return result

        send("NewSession", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": True}}})
        send("SetWindowRect", {"width": 1760, "height": 1020})
        url = ("http://127.0.0.1:5601/app/discover#/?_a=(columns:!(rule.id,rule.description,"
               "data.win.system.eventID,id),index:purple-ad-replay,sort:!())")
        send("Navigate", {"url": url})
        body = ""
        for _ in range(75):
            body = send("ExecuteScript", {"script": "return document.body.innerText",
                                          "args": [], "newSandbox": True})["value"]
            if sys.argv[1] in body and "110101" in body:
                break
            time.sleep(1)
        else:
            raise RuntimeError("Alert ID missing from Discover: " + body[-2000:])
        image = send("TakeScreenshot", {"full": False})["value"]
        sys.stdout.buffer.write(base64.b64decode(image))
    finally:
        proc.terminate()


if __name__ == "__main__":
    main()
