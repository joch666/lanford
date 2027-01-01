"""Optional TCP interoperability check with a local Mihomo executable."""

import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack


ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "target" / "release"
SUFFIX = ".exe" if os.name == "nt" else ""
LOCAL = "127.0.0.1"


def reserve(stack):
    listener = stack.enter_context(socket.socket())
    listener.bind((LOCAL, 0))
    return listener.getsockname()[1]


def launch(stack, command, port):
    child = stack.enter_context(subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ))
    stack.callback(child.kill)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and child.poll() is None:
        try:
            with socket.create_connection((LOCAL, port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"{command[0]} did not start")


def check(mihomo, cipher):
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        server, client = folder / "server.yaml", folder / "client.yaml"
        with ExitStack() as ports:
            remote, local = reserve(ports), reserve(ports)
            options = dict(name="test", port=remote, cipher=cipher, password=secrets.token_hex(24))
            server.write_text(json.dumps({
                "log-level": "silent", "allow-lan": False,
                "listeners": [dict(options, type="shadowsocks", listen=LOCAL, udp=False)],
                "rules": ["MATCH,DIRECT"],
            }), encoding="utf-8")
            client.write_text(json.dumps({
                "mixed-port": local,
                "proxies": [dict(options, type="ss", server=LOCAL)],
                "rules": ["MATCH,test"],
            }), encoding="utf-8")
        launch(stack, [mihomo, "-d", folder, "-f", server], remote)
        launch(stack, [BUILD / ("lanford" + SUFFIX), "run", "-c", client], local)
        for transport in ["socks5", "http"]:
            output = subprocess.check_output([
                BUILD / "examples" / ("loopback" + SUFFIX), "short",
                "--transport", transport, "--port", str(local), "--seconds", "1", "--rate", "20",
            ], text=True, timeout=15)
            result = json.loads(output.splitlines()[-1])
            if result["ok"] != 20 or result["failed"]:
                raise RuntimeError(f"{cipher} {transport} failed: {result}")
            print(cipher, transport, "20/20", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mihomo", type=Path)
    args = parser.parse_args()
    for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"]:
        check(args.mihomo.resolve(), method)
