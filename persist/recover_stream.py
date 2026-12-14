#!/usr/bin/env python3
"""recover_stream.py — finish a deploy whose :9027 receiver is already waiting.

Probes :9027. If open (the deploy script is blocked at accept()), streams the
candidate files from files.json. If refused, reports and exits (the script
likely died before bind — diagnose via the runner log).
"""
import json
import socket
import sys
from pathlib import Path

if len(sys.argv) < 2:
    print("usage: recover_stream.py <console-ip>")
    sys.exit(1)
host = sys.argv[1]

try:
    s = socket.create_connection((host, 9027), timeout=5)
except OSError as e:
    print("[-] :9027 refused/closed: %s" % e)
    print("    The deploy script is NOT waiting at accept — it likely died before bind.")
    sys.exit(2)

print("[+] :9027 OPEN — deploy script is waiting at accept; streaming files now")
s.settimeout(60)

spec = json.loads((Path(__file__).parent / "files.json").read_text())
here = Path(__file__).parent
total = 0
for entry in spec["files"]:
    save = entry["save"].encode("utf-8")
    data = (here / entry["local"]).read_bytes()
    print("[+] streaming %s (%d B)..." % (entry["save"], len(data)))
    s.sendall(len(save).to_bytes(8, "little"))
    s.sendall(save)
    s.sendall(len(data).to_bytes(8, "little"))
    s.sendall(data)
    total += len(data)
s.sendall((0).to_bytes(8, "little"))
s.shutdown(socket.SHUT_WR)
s.close()
print("[+] done: %d B streamed + terminator. The script now validates -> writes ->" % total)
print("    read-back verifies -> commits ONCE. Its :9026 log socket is dead (sender")
print("    closed it), so watch the ON-SCREEN log; verify via verify_deploy.py after.")