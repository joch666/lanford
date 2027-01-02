"""Run the release binaries against local TCP and UDP sockets. Requires Python 3.10+ and psutil."""

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import time

import psutil


ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "target" / "release"
SUFFIX = ".exe" if os.name == "nt" else ""
LOAD = BUILD / "examples" / ("loopback" + SUFFIX)
LANFORD = BUILD / ("lanford" + SUFFIX)
HOST = "127.0.0.1"


@contextlib.contextmanager
def running(command, **options):
    with subprocess.Popen(command, **options) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()


@contextlib.contextmanager
def proxy(name, executable, controller):
    if name == "raw":
        yield None, None
        return
    with tempfile.TemporaryDirectory(prefix="lanford-bench-") as folder:
        config = Path(folder) / "config.yaml"
        with socket.socket() as reservation:
            # Leave Windows' dynamic client ports available for short connections.
            for candidate in random.sample(range(15000, 30000), 32):
                try:
                    reservation.bind((HOST, candidate))
                    break
                except OSError:
                    pass
            else:
                raise RuntimeError("no available loopback listener port")
            port = reservation.getsockname()[1]
            control = ""
            if controller:
                with socket.socket() as api:
                    api.bind((HOST, 0))
                    control = (f"external-controller: {HOST}:{api.getsockname()[1]}\n"
                               f'secret: "{secrets.token_hex(24)}"\n')
        config.write_text(
            f"mixed-port: {port}\nallow-lan: false\nmode: rule\nlog-level: silent\n"
            f"{control}rules:\n  - MATCH,DIRECT\n", encoding="utf-8"
        )
        args = ["-d", folder, "-f", config] if name == "mihomo" else ["run", "-c", config]
        with running([executable, *args], cwd=folder, stdout=sys.stderr) as child:
            deadline = time.monotonic() + 10
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    with socket.create_connection((HOST, port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError(f"{name} did not start on {HOST}:{port}")
            yield psutil.Process(child.pid), port
            if child.poll() is not None:
                raise RuntimeError(f"{name} exited unexpectedly")


def cpu(proc):
    times = proc.cpu_times()
    return times.user + times.system


def sample(args, mode, name, binary):
    with proxy(name, binary, args.controller) as (proc, port):
        command = [LOAD, mode, "--seconds", str(args.seconds), "--warmup", str(args.warmup),
                   "--connections", str(args.connections), "--rate", str(args.rate)]
        if mode == "udp":
            command.extend(["--udp-senders", str(args.udp_senders)])
        if args.blocking_connect:
            command.append("--blocking-connect")
        if proc:
            command.extend(["--transport", args.transport, "--port", str(port)])
            if mode == "idle":
                time.sleep(1)
                baseline = proc.memory_info().rss
        with running(command, stdout=subprocess.PIPE, text=True) as load:
            if load.stdout.readline().strip() != "ready":
                raise RuntimeError(f"{name} failed during setup")
            if proc:
                before = cpu(proc)
                rss = proc.memory_info().rss
                if mode == "idle":
                    samples = [rss]
                    until = time.monotonic() + args.seconds
                    while time.monotonic() + 0.25 < until and load.poll() is None:
                        time.sleep(0.25)
                        samples.append(proc.memory_info().rss)
            out, _ = load.communicate(timeout=args.seconds + 30)
            if load.returncode:
                raise RuntimeError(f"{name} load failed ({load.returncode})")
            result = json.loads(out)
            if proc:
                consumed = cpu(proc) - before
                result.update(cpu_seconds=consumed, rss_at_start=rss,
                              rss_at_end=proc.memory_info().rss)
                if "bytes" in result:
                    result["cpu_seconds_per_gib"] = consumed * 2**30 / result["bytes"]
                if mode == "idle":
                    median = statistics.median(samples[len(samples) // 2:])
                    result.update(baseline_rss=baseline, idle_rss=median,
                                  bytes_per_tunnel=(median - baseline) / args.connections)
            return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lanford", type=Path, default=LANFORD, help="local Lanford binary")
    parser.add_argument("--baseline", type=Path, help="earlier Lanford binary for paired measurements")
    parser.add_argument("--udp-senders", type=int, choices=range(1, 5), default=1,
                        help="distribute UDP traffic across this many sender threads")
    parser.add_argument("--blocking-connect", action="store_true",
                        help="use a blocking client dial for short TCP runs only")
    parser.add_argument("--controller", action="store_true", help="enable local connection metering")
    parser.add_argument("--skip-raw", action="store_true", help="skip the direct socket run")
    parser.add_argument("--mihomo", type=Path, help="optional path to a local reference binary")
    parser.add_argument("--transport", choices=["socks5", "http"], default="socks5")
    parser.add_argument("--mode", nargs="+", choices=["upload", "download", "short", "idle", "udp"],
                        default=["upload", "download", "short", "idle"])
    parser.add_argument("--connections", type=int, default=32)
    parser.add_argument("--rate", type=int, default=1000, help="short connections or UDP datagrams per second")
    parser.add_argument("--seconds", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=1, help="bulk transfer warmup in seconds")
    parser.add_argument("--rounds", type=int, default=1)
    args = parser.parse_args()
    if args.blocking_connect and args.mode != ["short"]:
        parser.error("--blocking-connect requires --mode short")
    if "udp" in args.mode and args.connections % args.udp_senders:
        parser.error("connections must be divisible by --udp-senders")
    if "udp" in args.mode and args.transport != "socks5":
        parser.error("UDP requires SOCKS5")
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    binaries = {} if args.skip_raw else {"raw": None}
    if args.baseline:
        binaries["baseline"] = args.baseline.resolve()
    binaries["lanford"] = args.lanford.resolve()
    if args.mihomo:
        binaries["mihomo"] = args.mihomo.resolve()
    hashes = {name: hashlib.sha256(path.read_bytes()).hexdigest()
              for name, path in binaries.items() if path}
    print(json.dumps({"system": platform.platform(), "architecture": platform.machine(),
                      "sha256": hashes, "options": vars(args)}, default=str), flush=True)
    failed = False
    for mode in args.mode:
        order = list(binaries)
        for number in range(1, args.rounds + 1):
            for name in order:
                row = {"mode": mode, "path": name, "round": number}
                try:
                    row.update(sample(args, mode, name, binaries[name]))
                    failed |= bool(row.get("failed") or row.get("invalid") or row.get("duplicates"))
                except (OSError, RuntimeError, psutil.Error, subprocess.TimeoutExpired) as exc:
                    row["error"] = str(exc)
                    failed = True
                print(json.dumps(row), flush=True)
            order = order[1:] + order[:1]
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
