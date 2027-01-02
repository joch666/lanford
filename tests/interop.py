"""Optional TCP and UDP interoperability check with a local Mihomo executable."""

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
    # The reference listener needs the same port free for both protocols.
    for _ in range(32):
        with ExitStack() as attempt:
            tcp = attempt.enter_context(socket.socket())
            udp = attempt.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            tcp.bind((LOCAL, 0))
            port = tcp.getsockname()[1]
            try:
                udp.bind((LOCAL, port))
            except OSError:
                continue
            stack.enter_context(attempt.pop_all())
            return port
    raise RuntimeError("no common loopback TCP and UDP port available")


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


def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise RuntimeError("unexpected EOF on SOCKS control socket")
        data.extend(chunk)
    return bytes(data)


def check_udp(port):
    with ExitStack() as stack:
        control = stack.enter_context(socket.create_connection((LOCAL, port), timeout=5))
        client, target = [stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                          for _ in range(2)]
        for sock in (client, target):
            sock.settimeout(5)
            sock.bind((LOCAL, 0))
        control.sendall(b"\x05\x01\x00\x05\x03\x00\x01" + bytes(6))
        reply = read_exact(control, 12)
        if reply[:10] != b"\x05\x00\x05\x00\x00\x01" + socket.inet_aton(LOCAL):
            raise RuntimeError("SOCKS UDP ASSOCIATE failed")
        relay = LOCAL, int.from_bytes(reply[10:], "big")
        head = bytes(3) + b"\x01" + socket.inet_aton(LOCAL) + target.getsockname()[1].to_bytes(2, "big")
        for size in [32, 1200, 8192]:
            payload = secrets.token_bytes(size)
            client.sendto(head + payload, relay)
            data, peer = target.recvfrom(65535)
            if data != payload:
                raise RuntimeError("UDP upstream payload mismatch")
            target.sendto(data, peer)
            if client.recvfrom(65535) != (head + payload, relay):
                raise RuntimeError("UDP reply or source mismatch")


def check(mihomo, cipher):
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        server, client = folder / "server.yaml", folder / "client.yaml"
        with ExitStack() as ports:
            remote, local = reserve(ports), reserve(ports)
            options = dict(name="test", port=remote, cipher=cipher, password=secrets.token_hex(24))
            server.write_text(json.dumps({
                "log-level": "silent", "allow-lan": False,
                "listeners": [dict(options, type="shadowsocks", listen=LOCAL, udp=True)],
                "rules": ["MATCH,DIRECT"],
            }), encoding="utf-8")
            client.write_text(json.dumps({
                "mixed-port": local,
                "proxies": [dict(options, type="ss", server=LOCAL, udp=True)],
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
        check_udp(local)
        print(cipher, "udp", "3/3", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mihomo", type=Path)
    args = parser.parse_args()
    for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"]:
        check(args.mihomo.resolve(), method)
