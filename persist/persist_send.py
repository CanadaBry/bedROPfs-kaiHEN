#!/usr/bin/env python3
"""persist_send.py - deploy FS-kaiHEN persistence to a console.

Usage:
  python3 persist_send.py <console-ip> [files.json]

files.json (default: next to this script) describes the deploy script + files:
  {
    "script": "persist_deploy.js",
    "files": [
      {"save": "user0:/games/.../main.js", "local": "upgraded_main.js"},
      ...
    ]
  }
"save" paths are full user0:/ paths (the receiver matches them against its
allowlist exactly). "local" paths are relative to files.json's directory.

Flow (mirrors bedrop's proven send_world.py two-connection pattern):
  1. connect :9026, sendall(deploy script), shutdown(SHUT_WR)
     - the runner reads until half-close, then evals the script
  2. recv once on :9026 (waits for the console's first log line = script
     started; aborts early if the runner reports a payload error)
  3. connect :9027, stream each file in the world_installer wire format:
     [u64le fnlen][fn bytes][u64le dlen][data bytes], then a u64 0
     end-of-files terminator; shutdown(SHUT_WR)
  4. read the :9026 log stream until close/timeout and print it

The console script receives all files into RAM, validates the whole set,
then writes + read-back verifies + commits ONCE (S1-S6).
"""
import json
import socket
import sys
import time
from pathlib import Path

FIRST_LOG_TIMEOUT = 20    # seconds to wait for the first console log line
STREAM_TIMEOUT = 60       # seconds to connect :9027 once the script is up
LOG_TIMEOUT = 300         # seconds to read the deploy log (read-back takes time)


def die(msg):
    print("[-] " + msg)
    sys.exit(1)


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(1)
    host = args[0]
    files_json = Path(args[1]) if len(args) > 1 else Path(__file__).parent / "files.json"
    if not files_json.exists():
        die("files.json not found: " + str(files_json))
    spec = json.loads(files_json.read_text())
    here = files_json.parent

    script_path = here / spec["script"]
    script = script_path.read_bytes()
    print("[+] script: %s (%d B)" % (script_path.name, len(script)))
    for entry in spec["files"]:
        p = here / entry["local"]
        if not p.exists():
            die("local file missing: " + str(p))
        print("[+] file: %s -> %s (%d B)" % (entry["local"], entry["save"], p.stat().st_size))

    # 1. :9026 - send the deploy script
    try:
        s_code = socket.create_connection((host, 9026), timeout=FIRST_LOG_TIMEOUT)
    except OSError as e:
        die("connect :9026 failed: %s" % e)
    s_code.sendall(script)
    s_code.shutdown(socket.SHUT_WR)
    print("[+] script sent to :9026, waiting for first log line...")

    # 2. first log line = script started (also catches runner-side payload errors).
    # NON-FATAL: the console may recycle its network every ~60s, which can kill
    # this read even though the script is running fine. We must NOT resend the
    # script in that case (it would double-eval once the first finishes), so on
    # failure we warn and proceed straight to :9027 streaming - the script logs
    # to the screen regardless, and its own accept loop waits ~90s.
    try:
        first = s_code.recv(65536)
        first_txt = first.decode("utf-8", "ignore")
        print(first_txt)
        if "Error in payload" in first_txt or "EXCEPTION" in first_txt:
            die("runner reported a payload error before streaming - aborting (no files sent)")
        if not first:
            die(":9026 closed without any log output")
    except OSError as e:
        print("[!] first-log read failed (%s) - assuming network recycle; proceeding to :9027" % e)

    # 3. :9027 - stream candidate files (world_installer wire format).
    # The receiver binds slowly (ROP setup) and the network may be mid-recycle,
    # so retry the connect for up to ~90s instead of failing on first refusal.
    s = None
    deadline = time.time() + 90
    while s is None:
        try:
            s = socket.create_connection((host, 9027), timeout=10)
        except OSError as e:
            if time.time() > deadline:
                die(":9027 never opened within 90s (%s) - receiver not up? check screen" % e)
            print("[+] :9027 not up yet (%s); retrying in 1.5s..." % e)
            time.sleep(1.5)
    for entry in spec["files"]:
        save = entry["save"].encode("utf-8")
        data = (here / entry["local"]).read_bytes()
        print("[+] streaming %s (%d B)..." % (entry["save"], len(data)))
        s.sendall(len(save).to_bytes(8, "little"))
        s.sendall(save)
        s.sendall(len(data).to_bytes(8, "little"))
        s.sendall(data)
    s.sendall((0).to_bytes(8, "little"))  # explicit end-of-files terminator
    s.shutdown(socket.SHUT_WR)
    s.close()
    print("[+] all files streamed; reading deploy log...")

    # 4. log stream
    s_code.settimeout(LOG_TIMEOUT)
    out = b""
    try:
        while True:
            chunk = s_code.recv(65536)
            if not chunk:
                break
            out += chunk
    except (socket.timeout, OSError):
        pass
    print(out.decode("utf-8", "ignore"))
    try:
        s_code.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    s_code.close()
    print("[+] done")


if __name__ == "__main__":
    main()