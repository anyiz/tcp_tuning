#!/bin/bash
# TCP 网络优化 v3.1 | Debian 12/13 amd64 | 本文件包含全部 Python 源码
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export DEBIAN_FRONTEND=noninteractive
fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail '请使用 root 运行 bash tcp.sh'
if [[ -f /etc/centos-release ]] && grep -Eq 'release 7[.]' /etc/centos-release && [[ -x /usr/bin/python2 ]]; then
    echo 'CentOS 7 仅作为临时落地测速端。输入中转 IP，然后在中转选 15。不安装、不改内核和网络配置。'
    probe=$(mktemp)
    trap 'rm -f -- "$probe"' EXIT
    cat > "$probe" <<'COMPAT'
# coding: utf-8
"""Bounded v3.1 wire protocol. Also used as a temporary legacy measurement endpoint."""

from __future__ import print_function, division
import os, sys, socket, json, struct, time, threading, binascii
from contextlib import closing

clock = getattr(time, "monotonic", time.time)
PORT = 49378
MIB = 1048576
CAPS = (256, 512, 1024, 2048, 4096)
BLOCK = 65536
ALG = getattr(socket, "TCP_CONGESTION", 13)


def need(test, msg):
    if not test:
        raise RuntimeError(msg)


def read(s, n):
    parts = []
    end = clock() + 35
    while n:
        need(clock() < end, "read timeout")
        p = s.recv(n)
        need(p, "peer closed")
        parts.append(p)
        n -= len(p)
    return b"".join(parts)


def send(s, obj):
    b = json.dumps(obj, allow_nan=False).encode("ascii")
    need(0 < len(b) <= 4096, "control size")
    s.sendall(struct.pack("!H", len(b)) + b)


def recv(s):
    n = struct.unpack("!H", read(s, 2))[0]
    need(0 < n <= 4096, "control size")
    obj = json.loads(read(s, n).decode("ascii"))
    need(type(obj) == dict, "control type")
    return obj


def accept(s, peer, seconds):
    end = clock() + seconds
    while clock() < end:
        s.settimeout(max(0.1, end - clock()))
        conn, addr = s.accept()
        if addr[0] == peer:
            conn.settimeout(35)
            return conn
        conn.close()
    raise RuntimeError("peer timeout")


def algorithm(s):
    return s.getsockopt(6, ALG, 32).split(b"\0")[0].decode("ascii")


def info(s):
    b = s.getsockopt(6, 11, 232)
    need(len(b) >= 104, "TCP_INFO")

    def val(i, fmt="I"):
        return struct.unpack_from("=" + fmt, b, i)[0]

    segs = val(156) if len(b) >= 160 else (val(136) if len(b) >= 144 else 0)
    return (
        val(100),
        segs,
        val(68),
        val(176, "Q") if len(b) >= 184 else 0,
        val(168, "Q") if len(b) >= 176 else 0,
    )


def quota(cap, flows, legacy=False, down=False):
    # Legacy: no download duel or buffer trial. At most three DL and six UL samples.
    shares = 12 if legacy else 16
    weight = 2 if legacy and down else 1
    return cap * MIB * weight // (shares * BLOCK * flows)


def worker(s, writer, limit, gate, rows, errors):
    try:
        frame = os.urandom(BLOCK) if writer else None
        need(gate.wait(10), "start timeout")
        start = clock()
        if writer:
            n = 0
            while n < limit and clock() - start < 4:
                s.sendall(frame)
                n += 1
            s.shutdown(socket.SHUT_WR)
            need(read(s, 1) == b"K", "ack")
            rows.append((start, clock(), n * BLOCK))
        else:
            n = 0
            end = start + 19
            while True:
                need(clock() < end, "transfer timeout")
                b = s.recv(BLOCK)
                if not b:
                    break
                if not n:
                    start = clock()
                n += len(b)
                need(n <= limit * BLOCK, "budget exceeded")
            need(n and n % BLOCK == 0, "truncated sample")
            rows.append((start, clock(), n))
            s.sendall(b"K")
    except BaseException as exc:
        errors.append(exc)
        s.close()


class Link(object):
    def __init__(self, relay, local, peer, cap, health, rows, legacy=False):
        self.relay, self.local, self.peer, self.cap = relay, local, peer, cap
        self.health, self.rows, self.legacy = health, rows, legacy
        self.seq = 0
        self.total = 0

    def connect(self):
        return socket.create_connection(
            (self.peer, PORT), timeout=8, source_address=(self.local, 0)
        )

    def open(self, action):
        need(self.cap in CAPS, "budget")
        with closing(socket.socket()) as srv:
            if not self.relay:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind((self.local, PORT))
                srv.listen(4)
                self.srv = srv
                print("Waiting on TCP 49378 for", self.peer, "(900s)")
                sys.stdout.flush()
            with closing(
                self.connect() if self.relay else accept(srv, self.peer, 900)
            ) as ctl:
                self.ctl = ctl
                ctl.settimeout(45)
                ctl.setsockopt(6, 1, 1)
                hello = self.exchange(v=31, cap=self.cap, legacy=self.legacy)
                need(
                    hello.get("v") == 31 and hello.get("cap") in CAPS,
                    "both ends need v3.1 / 15",
                )
                self.cap = min(self.cap, int(hello["cap"]))
                self.remote_legacy = hello.get("legacy") is True
                need(not self.remote_legacy or self.relay, "unexpected legacy relay")
                return action(self)

    def exchange(self, **kw):
        send(self.ctl, kw)
        return recv(self.ctl)

    def sample(self, down, flows, cc, label):
        self.health()
        need(self.seq < 16 and flows in (1, 2), "sample limit")
        self.seq += 1
        blocks = quota(self.cap, flows, self.legacy or self.remote_legacy, down)
        need(self.total + flows * blocks * BLOCK <= self.cap * MIB, "budget exhausted")
        key = os.urandom(16)
        tag = [self.seq, int(down), flows, cc]
        other = self.exchange(key=binascii.hexlify(key).decode("ascii"), tag=tag)
        need(other["tag"] == tag, "test order")
        if self.relay:
            key = binascii.unhexlify(other["key"].encode("ascii"))
        need(len(key) == 16, "key")
        socks = []
        try:
            for i in range(flows):
                s = self.connect() if self.relay else accept(self.srv, self.peer, 12)
                socks.append(s)
                s.settimeout(10)
                if self.relay:
                    s.sendall(key)
                else:
                    need(read(s, 16) == key, "test pairing")
            writer = self.relay != down
            if writer:
                for s in socks:
                    if cc:
                        need(cc in ("bbr", "cubic"), "unknown CC")
                        s.setsockopt(6, ALG, cc.encode("ascii"))
                    need(
                        algorithm(s) == (cc or self.current),
                        "unexpected effective congestion control",
                    )
                old = [info(s) for s in socks]
            ready = self.exchange(ready=True)
            need(ready.get("ready") is True, "not ready")
            gate = threading.Event()
            results, errors = [], []
            threads = [
                threading.Thread(
                    target=worker,
                    args=(s, writer, blocks, gate, results, errors),
                )
                for s in socks
            ]
            for t in threads:
                t.daemon = True
                t.start()
            gate.set()
            for t in threads:
                t.join(22)
            if errors:
                raise errors[0]
            need(len(results) == flows, "incomplete sample")
            size = sum(z[2] for z in results)
            elapsed = max(z[1] for z in results) - min(z[0] for z in results)
            need(size > 0 and elapsed > 0, "empty transfer")
            if writer:
                new = [info(s) for s in socks]
                delta = [sum(b[i] - a[i] for a, b in zip(old, new)) for i in range(5)]
                ack = self.exchange(
                    size=size,
                    cc=cc or self.current,
                    retr=delta[0],
                    segs=delta[1],
                    rtt=max(z[2] for z in new),
                    wnd=delta[3],
                    busy=delta[4],
                )
                stats = dict(
                    cc=cc or self.current,
                    retr=delta[0],
                    segs=delta[1],
                    rtt=max(z[2] for z in new),
                    wnd=delta[3],
                    busy=delta[4],
                )
                sec = float(ack["sec"])
                need(
                    sec <= elapsed + 0.1
                    and elapsed - sec < max(1, 6 * stats["rtt"] / 1e6),
                    "clock mismatch",
                )
            else:
                ack = self.exchange(size=size, sec=elapsed)
                stats = ack
                sec = elapsed
            need(
                ack["size"] == size
                and 0 < sec <= 30
                and stats["cc"] in ("bbr", "cubic"),
                "invalid sample",
            )
            need(
                all(
                    type(stats[k]) in (int, float) and 0 <= stats[k] < 2**40
                    for k in ["retr", "segs", "rtt", "wnd", "busy"]
                ),
                "bad counters",
            )
            self.total += size
            need(self.total <= self.cap * MIB, "traffic budget")
            pct = 100.0 * stats["retr"] / max(1, stats["segs"])
            row = dict(
                step=label,
                down=down,
                flows=flows,
                cc=stats["cc"],
                size=size,
                sec=sec,
                mbps=round(size / sec / 125000, 3),
                pct=round(pct, 5),
                retr=stats["retr"],
                segs=stats["segs"],
                rtt=round(stats["rtt"] / 1000, 3),
                wnd=round(100 * stats["wnd"] / max(1, stats["busy"]), 2),
                limit=0,
            )
            self.rows.append(row)
            if not ok(row):
                print("Insufficient sample, excluded from tuning", round(sec, 3), "s")
            print(
                label,
                flows,
                "x",
                row["cc"],
                row["mbps"],
                "Mbps",
                row["pct"],
                "% retrans",
                row["rtt"],
                "ms",
                round(size / MIB, 2),
                "MiB",
            )
            sys.stdout.flush()
            self.health()
            return row
        finally:
            for s in socks:
                s.close()


def ok(r):
    return (
        r["size"] >= MIB
        and r["segs"] >= 300
        and r["sec"] >= 0.22
        and 5 <= r["mbps"] < 100000
        and r["rtt"] > 0
    )


def close_rate(a, b):
    return min(a["mbps"], b["mbps"]) >= 0.85 * max(a["mbps"], b["mbps"])


def safe(a, b):
    return (
        ok(a)
        and ok(b)
        and b["rtt"] <= max(a["rtt"] + 8, a["rtt"] * 1.2)
        and b["pct"] <= max(a["pct"] + 0.05, a["pct"] * 1.15)
    )


def better(a, b, c, d):
    return (
        close_rate(a, d)
        and close_rate(b, c)
        and all(
            safe(x, y) and y["mbps"] >= 1.05 * x["mbps"] for x, y in [(a, b), (d, c)]
        )
        and b["mbps"] + c["mbps"] >= 1.08 * (a["mbps"] + d["mbps"])
    )


def duel(link, local_cc, allow, high):
    link.current = local_cc
    hello = link.exchange(cc=local_cc, allow=allow, high=high)
    need(hello["cc"] in ("bbr", "cubic"), "bad CC")
    series = []
    winners = []
    for down in (True, False):
        local = down != link.relay
        current = local_cc if local else hello["cc"]
        can = allow if local else hello["allow"] is True
        other = "cubic" if current == "bbr" else "bbr"
        lab = "DL" if down else "UL"
        a = link.sample(down, 1, None, "A1-" + lab)
        need(a["cc"] == current, "unexpected CC")
        win = False
        if can and ok(a):
            b = link.sample(down, 1, other, "B1-" + lab)
            if ok(b) and b["mbps"] >= a["mbps"] * 0.95 and safe(a, b):
                c = link.sample(down, 1, other, "B2-" + lab)
                d = link.sample(down, 1, None, "A2-" + lab)
                win = better(a, b, c, d)
                a = d
        series.append(a)
        winners.append(other if win else None)
    multi = []
    if (high or hello["high"] is True or max(x["wnd"] for x in series) >= 10) and all(
        ok(x) for x in series
    ):
        for down in (True, False):
            multi.append(link.sample(down, 2, None, "dual-" + ("DL" if down else "UL")))
    return series, multi, winners


def legacy(link):
    a, m, w = duel(link, "cubic", False, False)
    go = link.exchange(change=False, buffer=False)
    if go.get("change") is True:
        for down in (True, False):
            link.sample(down, 1, None, "verify-" + ("DL" if down else "UL"))
    link.exchange(done=True)
    print("Total MiB", round(link.total / MIB, 2))


if __name__ == "__main__":
    import subprocess

    ask = (
        getattr(__import__("__builtin__"), "raw_input")
        if sys.version_info[0] == 2
        else input
    )
    peer = ask("Relay IPv4: ").strip()
    addr = socket.inet_pton(socket.AF_INET, peer)
    need(0 < ord(addr[:1]) < 224 and ord(addr[:1]) != 127, "invalid peer")
    dev = subprocess.check_output(["ip", "-4", "route", "get", peer]).decode().split()
    me = dev[dev.index("src") + 1]
    cap = int(ask("MiB per link [1024]: ").strip() or "1024")
    need(peer != me and cap in CAPS, "invalid input")
    need(
        open("/proc/sys/net/ipv4/tcp_congestion_control").read().strip() == "cubic",
        "legacy mode needs cubic",
    )
    if ask("Test only, transient listener. Start [y/N]? ").strip().lower() == "y":
        Link(False, me, peer, cap, lambda: None, [], True).open(legacy)
COMPAT
    /usr/bin/python2 -ESB "$probe" </dev/tty
    exit
fi
[[ -f /etc/debian_version && -d /run/systemd/system ]] || fail '需要 Debian 12/13 和 systemd'
. /etc/os-release
[[ $ID == debian && ( $VERSION_ID == 12 || $VERSION_ID == 13 ) && $(dpkg --print-architecture) == amd64 ]] || fail '适用于 Debian 12/13 amd64'
if [[ ! -x /usr/bin/python3 ]]; then
    apt-get update
    apt-get install -y --no-install-recommends --no-remove python3
fi
/usr/bin/python3 -IB -c 'import sys;sys.exit(sys.version_info<(3,9))' || fail '需要 Python 3.9 或以上版本'
[[ ! -e /var/lib/relay-tune/adaptive-trial.json ]] || fail '请先用 tcp2 选 16 恢复试验'
[[ ! -e /var/lib/relay-tune/rate-trial.json ]] || fail '请先用 tcp2 选 14 恢复进行中的试验'
base=/usr/local/lib/relay-tcp-menu
launcher=/usr/local/sbin/tcp2
[[ ! -L $base && ! -L $launcher ]] || fail '安装路径异常'
[[ ! -e $launcher ]] || grep -qxF '# relay-tcp-menu managed' "$launcher" || fail '已有其他 tcp2 命令，未覆盖'
[[ ! -e $base || -f $base/.managed ]] || fail '目标目录已被占用'
install -d -m 700 "$base"
touch "$base/.managed"
mkdir -p /usr/local/sbin
tmp=$(mktemp -d "$base/.new.XXXXXXXX")
trap 'rm -f -- "$tmp/core.py" "$tmp/menu.py" "$tmp/duplex.py" "$tmp/shaper.py" "$tmp/compare.py" "$tmp/probe.py" "$tmp/adaptive.py" "$tmp/tcp2"; rmdir -- "$tmp" 2>/dev/null || true' EXIT
cat > "$tmp/core.py" <<'PY_CORE'
#!/usr/bin/env python3
"""JP/US relay and landing TCP tuning. Python 3.9+, Debian x86_64, systemd + GRUB.
Derived from the intent of tcp.sh v100.0.1.17 options 6/11/22; no upstream installer executed.
"""

import argparse
import base64
import email.utils
import fcntl
import gzip
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path as P

os.environ.update(
    LC_ALL="C", PATH="/usr/sbin:/usr/bin:/sbin:/bin", DEBIAN_FRONTEND="noninteractive"
)
ROOT = P("/var/lib/relay-tune")
GRUB = P("/etc/default/grub.d/99-relay-tune.cfg")
CFG = P("/boot/grub/grub.cfg")
SYS = P("/etc/sysctl.d/99-zz-relay-tune.conf")
SERVICE = P("/etc/systemd/system/relay-tune-fq.service")
TOOL = ROOT / "live.py"
STATE = ROOT / "kernel.json"
ACTIVE = ROOT / "active.json"
# XanMod Kernel D38D7D1DA1349567ADED882D86F7D09EE734E623. Pinned binary key.
KEY = "mQENBFhxW04BCAC61HuxBVf1XJiQjXu/DSAtVcnuK38geDoDjcqFtHskFy32NgJGX118EFNym6noF+oibaSftI9yjHthWvMnYZ/+DPwd7YZhbAjBvxMIQCsP6cFVxrgcVV8g+uh4TCfbpalDBFoncRhQCgkmDN9Vd4kIWRh6BHJuzpKB/h2KxUHZVEKgWlK2dR1xUtbrc+kp8gLwPbxTgC3tZ4x2uMMMlnbyCMSRa5oJ/AvoW4W1XphKL9ivsFHMPSQkUBDvgv2RPw+0XBxPy8SYE0r0onx0ZIpjJRTODt3bSV6/0owwlpNogV9bT8HYkl3+w3mTwax6S1akHZuJtLkZS0uUBz1BHt5bABEBAAG0IVhhbk1vZCBLZXJuZWwgPGtlcm5lbEB4YW5tb2Qub3JnPokBNwQTAQgAIQUCWHFbTgIbAwULCQgHAgYVCAkKCwIEFgIDAQIeAQIXgAAKCRCG99Ce5zTmIwTmB/9/S4rmwU6efDgEaBDwBDbOfLBAP2+kDpabjG4K+V4NSvDqlPN49KrI7C21jHghAa2VuTPbSZVQ9ziUd5DjX9OuXov8CYVG+rrlG1UadHS8SBpgw0gNylEvo9/U6u0hl8mrbVOlpzu+eE+e4cMTHax2y580fC2xmnM8wKgyRFEyVc6ilWU+UNTAeUFlg0YfU3cV1Ut4DzVFfamtNYg0p7Q/9MSyVgFpt5C2U5prk4wi++51OgrtaNhMrUhzYXLINWVF6IrXhQ+mkI/FWXUZ0oyVo55v+dQzuds/gos90q+tKyE514pYAmwQSftSjf+RmHOMpPQyMZZKSywrz4vlfveDuQENBFhxW04BCACs5bXq73MDb2+AsvNL2XkkbnzmE4K3k0gejB9OxrO+puAZn3wWyYIkb0Op8qVUh+/FIiW/uFfmdFD8BypC3YkCNfg6e74f5TT3qQciccpMGy62teo3jfhTT8E1OL1i76ALq7eNbByJKiKLBrTUDM6BDIeRZBWXQMase4+aqUAP47Kd/ByPsmCh/pzb6yPdDPKwkspELssdPXYI7enddjQsCPoBko0j8CTPgKqMTeCuKMXCtD2gtRBNeoVj4cbjZoZvBh8oJktzbYA8FX8eKdxIXhSP9MoVOPSWhxIQdwzkzUPK+0vUV8jANBTnGOkrRJPOHGPJWFWnTUGrzvcwi7czABEBAAGJAR8EGAEIAAkFAlhxW04CGwwACgkQhvfQnuc05iMIswgAmzSpCHFGKdkFLdC673FidJcL8adKFTO5Mpyholc5N8vGROJbpso+DpssF14NKoBfBWqPRgHxYzHakxHiNf0R2+EEwXH3rblzpx3PXzB0OgNeT9T0UStrGgc9nZ8nZVURHZZ2z5zakEWS+rB2TiSxz3YArR3wiTHQW49G09uZvfp65Mim2w+eUxbQ689eT0DlDI1d2eDP/j5lrv1elsg3kBE2Awzdvi8DdGUpMFrSsYJwWS85uZrwbeAs/nPO62wNIvAbbRsWnDg3AV3vc02eRvy52tTBY1W/67N02M4AxgPdukDDFZMifwa03yTHD/a57O4dFOnzsEVojBnbzQ7W7w=="


def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def cmd(*args, ok=True, timeout=120):
    r = subprocess.run(
        list(map(str, args)),
        capture_output=True,
        check=False,
        text=True,
        timeout=timeout,
    )
    need(
        not ok or not r.returncode,
        str(args[0]) + " failed: " + (r.stdout + r.stderr)[-1400:],
    )
    return r.stdout.strip()


def read(p):
    return P(p).read_text().strip()


def put(p, data, mode=0o600):
    p = P(p)
    with tempfile.NamedTemporaryFile(dir=p.parent, delete=False) as f:
        f.write(data if isinstance(data, bytes) else data.encode())
        os.fchmod(f.fileno(), mode)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, p)


def save(p, o):
    put(p, json.dumps(o, indent=2) + "\n")


def load(p):
    return json.loads(read(p))


def sha(p):
    return hashlib.sha256(P(p).read_bytes()).hexdigest()


def isa():
    sets = [
        set(l.split(":")[1].split())
        for l in read("/proc/cpuinfo").splitlines()
        if l.startswith("flags")
    ]
    flags = set.intersection(*sets) if sets else set()
    if not {"cx16", "lahf_lm", "popcnt", "pni", "ssse3", "sse4_1", "sse4_2"} <= flags:
        return 1
    v3 = {
        "avx",
        "avx2",
        "bmi1",
        "bmi2",
        "f16c",
        "fma",
        "movbe",
        "xsave",
    } <= flags and flags.intersection({"abm", "lzcnt"})
    return 3 if v3 else 2


def repo(d, branch, level):
    need(re.fullmatch("[a-z]+", branch), "bad OS codename")
    base = "https://deb.xanmod.org/"

    def fetch(name, p):
        cmd(
            "curl",
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--retry",
            "2",
            "--connect-timeout",
            "10",
            "--max-time",
            "240",
            "-o",
            p,
            base + name,
            timeout=780,
        )

    key = d / "key.gpg"
    put(key, base64.b64decode(KEY))
    need(
        sha(key) == "58d4d6d3ce3a53b12037250a24b7ade62bbf9828c2346ff7ddc8ea1bc84388d6",
        "bad public key",
    )
    dist = f"dists/{branch}/"
    sig = d / "InRelease"
    fetch(dist + "InRelease", sig)
    if shutil.which("gpgv"):
        cmd("gpgv", "--keyring", key, "--output", d / "verified", sig)
    else:
        cmd("sqv", "--keyring", key, "--output", d / "verified", "--cleartext", sig)
    vr = read(d / "verified")
    need(f"Codename: {branch}" in vr.splitlines(), "repository mismatch")
    stamp = email.utils.parsedate_to_datetime(
        re.search(r"^Date: (.+)$", vr, re.MULTILINE)[1]
    ).timestamp()
    need(-86400 < time.time() - stamp < 45 * 86400, "stale metadata or bad clock")
    ix = "main/binary-amd64/Packages.gz"
    digest = re.search(
        r"^ ([0-9a-f]{64})\s+\d+ " + re.escape(ix) + "$", vr, re.MULTILINE
    )[1]
    pkgs = d / "Packages.gz"
    fetch(dist + ix, pkgs)
    need(sha(pkgs) == digest, "package index hash mismatch")
    records = [
        dict(
            l.split(": ", 1)
            for l in b.splitlines()
            if ": " in l and not l.startswith(" ")
        )
        for b in gzip.decompress(pkgs.read_bytes()).decode().split("\n\n")
    ]

    def latest(name):
        rows = [x for x in records if x.get("Package") == name]
        need(rows, "missing " + name)
        best = rows[0]
        for x in rows[1:]:
            if (
                subprocess.call(
                    ["dpkg", "--compare-versions", x["Version"], "gt", best["Version"]]
                )
                == 0
            ):
                best = x
        return best

    meta = latest("linux-xanmod-lts-x64v" + str(level))
    k = re.search(r"linux-image-([\w.+-]+)", meta["Depends"])[1]
    need(f"-x64v{level}-xanmod" in k, "unexpected kernel")
    image = latest("linux-image-" + k)
    print("LTS", k, image["Version"], image["SHA256"], flush=True)
    file = d / "image.deb"
    fetch(image["Filename"], file)
    need(
        sha(file) == image["SHA256"]
        and cmd("dpkg-deb", "-f", file, "Package") == image["Package"]
        and cmd("dpkg-deb", "-f", file, "Architecture") == "amd64",
        "image mismatch",
    )
    return k, image


def entry(k):
    m = re.search(
        r"'(gnulinux-" + re.escape(k) + r"-advanced-([a-zA-Z0-9-]+))'", read(CFG)
    )
    need(
        m and "'gnulinux-advanced-" + m[2] + "'" in read(CFG),
        "GRUB submenu unavailable for " + k,
    )
    return "gnulinux-advanced-" + m[2] + ">" + m[1]


def pick(k):
    e = entry(k)
    put(GRUB, "# relay-tune\nGRUB_DEFAULT='" + e + "'\n", 0o644)
    cmd("update-grub")
    cmd("grub-script-check", CFG)
    need(e in read(CFG) and e == entry(k), "GRUB default missing")


PRESERVE = (
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.ipv4.tcp_fastopen",
    "net.ipv4.tcp_moderate_rcvbuf",
    "net.ipv4.tcp_window_scaling",
)


def stage():
    need(
        not STATE.exists() and not GRUB.exists() and not GRUB.is_symlink(),
        "previous stage found, use status/arm/fallback",
    )
    need(
        platform.machine() == "x86_64"
        and cmd("dpkg", "--print-architecture") == "amd64",
        "amd64 only",
    )
    osinfo = dict(
        l.split("=", 1) for l in read("/etc/os-release").splitlines() if "=" in l
    )
    need(osinfo["ID"].strip('"') == "debian", "tested on Debian only")
    need(
        not P("/sys/firmware/efi").exists()
        and cmd("findmnt", "-no", "FSTYPE", "-T", "/boot/grub") == "ext4",
        "requires BIOS GRUB and ext4",
    )
    need(
        not list(P("/var/lib/dkms").glob("*/[0-9]*")) and not cmd("dpkg", "--audit"),
        "DKMS or broken packages",
    )
    need(
        cmd("grub-editenv", "list") in ("", "next_entry=")
        and 'set default="0"' in read(CFG),
        "custom or pending GRUB selection",
    )
    for exe in (
        "curl",
        "update-grub",
        "grub-script-check",
        "grub-reboot",
        "lsinitramfs",
        "tc",
        "ip",
        "ping",
        "systemctl",
        "sysctl",
    ):
        need(shutil.which(exe), "missing tool " + exe)
    need(
        shutil.disk_usage("/boot").free > 350 * 1024**2
        and shutil.disk_usage("/").free > 2 * 1024**3,
        "low disk",
    )
    old = platform.release()
    entry(old)
    need(
        P("/boot/initrd.img-" + old).is_file() and P("/boot/vmlinuz-" + old).is_file(),
        "missing fallback",
    )
    with tempfile.TemporaryDirectory(dir=ROOT) as t:
        d = P(t)
        k, image = repo(d, osinfo["VERSION_CODENAME"].strip('"'), isa())
        need(not P("/boot/vmlinuz-" + k).exists(), "already installed")
        info = {
            "old": old,
            "new": k,
            "package": image["Package"],
            "version": image["Version"],
            "sha256": image["SHA256"],
            "phase": "staging",
        }
        shutil.copy2(CFG, ROOT / "grub.cfg.before")
        shutil.copy2("/boot/grub/grubenv", ROOT / "grubenv.before")
        save(ROOT / "preboot.json", {k: val(k) for k in PRESERVE})
        info["services"] = [
            s
            for s in ("ssh", "gost", "xboard-node", "haproxy")
            if cmd("systemctl", "is-active", s, ok=False) == "active"
        ]
        save(STATE, info)
        pick(old)
        print(cmd("dpkg", "-i", d / "image.deb", timeout=600)[-600:])
        pick(old)
        entry(k)
        conf = read("/boot/config-" + k)
        for opt in [
            "TCP_CONG_BBR",
            "NET_SCH_FQ",
            "VIRTIO_NET",
            "VIRTIO_BLK",
            "EXT4_FS",
            "VIRTIO_PCI",
        ]:
            need(
                re.search("^CONFIG_" + opt + "=[ym]$", conf, re.MULTILINE),
                "missing " + opt,
            )
        init = cmd("lsinitramfs", "/boot/initrd.img-" + k)
        for opt, mod in [
            ("VIRTIO_BLK", "virtio_blk"),
            ("VIRTIO_PCI", "virtio_pci"),
            ("EXT4_FS", "ext4"),
        ]:
            need(
                "CONFIG_" + opt + "=y" in conf or "/" + mod + ".ko" in init,
                "missing initrd " + mod,
            )
        info.update(phase="staged")
        save(STATE, info)
        print(
            "Old kernel still default. Next: arm, reboot, verify SSH and services, commit."
        )


def kernel(action):
    st = load(STATE)
    old, k = st["old"], st["new"]
    if action == "arm":
        need(
            platform.release() == old
            and st["phase"] in ("staged", "armed", "fallback"),
            "not ready",
        )
        pick(old)
        cmd("grub-reboot", entry(k))
        need(
            "next_entry=" + entry(k) in cmd("grub-editenv", "list"),
            "GRUB one-time failed",
        )
        st["phase"] = "armed"
        print("One boot only. Reboot separately.")
    elif action == "commit":
        need(
            not (ROOT / "trial.json").exists(),
            "finish or cancel the memory trial before committing",
        )
        need(
            platform.release() == k
            and st["phase"] == "armed"
            and cmd("grub-editenv", "list") in ("", "next_entry="),
            "not on trial kernel",
        )
        verify()
        need(
            cmd("systemctl", "is-enabled", SERVICE.name) == "enabled",
            "FQ service disabled",
        )
        for path, digest in load(ACTIVE)["files"].items():
            need(sha(path) == digest, "changed before commit: " + path)
        entry(old)
        pick(k)
        st["phase"] = "committed"
    elif action == "fallback":
        need(not ACTIVE.exists(), "run undo first")
        cmd("grub-editenv", "-", "unset", "next_entry")
        pick(old)
        st["phase"] = "fallback"
        print("Next boot:", old, ". Old and new kernel packages retained.")
    save(STATE, st)


def val(k):
    return " ".join(cmd("sysctl", "-n", k).split())


def iface(peer):
    return json.loads(cmd("ip", "-j", "route", "get", peer))[0]["dev"]


def queues(dev):
    out = {}
    for l in cmd("tc", "qdisc", "show", "dev", dev).splitlines():
        if l.startswith("qdisc clsact "):
            continue
        m = re.match(r"qdisc (\w+) (\w+:) (root|parent :[0-9a-f]+)(?: |$)", l)
        need(m, "custom qdisc, leaving intact: " + l)
        kind, handle, parent = m.groups()
        if kind == "mq" and parent == "root":
            continue
        need(
            kind in ("fq_codel", "fq", "pfifo_fast")
            and (kind == "fq" or handle == "0:"),
            "custom queue: " + l,
        )
        if kind == "fq_codel":
            need(
                "limit 10240p" in l
                and "flows 1024" in l
                and "target 5ms" in l
                and "interval 100ms" in l,
                "custom fq_codel",
            )
        out[parent] = kind
    need(out and not cmd("tc", "filter", "show", "dev", dev), "empty or managed qdisc")
    return out


def install_fq(dev):
    for parent, kind in queues(dev).items():
        if kind != "fq":
            cmd("tc", "qdisc", "replace", "dev", dev, *parent.split(), "fq")
    need(set(queues(dev).values()) == {"fq"}, "FQ failed")


def calc(role, paths, slots, mem, avail, page, existing, limited):
    # slots counts large transfers. Reserve send and receive space for both legs.
    need(slots >= 1 and paths, "specify active flows and peer(s)")
    rx = tx = 0
    for p in paths:
        down, up, r = p["down"], p["up"], p["ms"]
        need(
            0 < r <= 3000 and 0 < down <= 1e6 and 0 < up <= 1e6, "invalid capacity/RTT"
        )
        recv, send = (down, up) if role == "relay" else (up, down)
        rx = max(rx, recv * r * 125)
        tx = max(tx, send * r * 125)
    budget = min(mem // 4, avail // 2)
    cap = min(256 * 1024**2, budget // (slots * 4)) // page * page
    changes = {}
    details = {}
    for direction, bdp in [("rx", rx), ("tx", tx)]:
        key = "net.ipv4.tcp_" + ("r" if direction == "rx" else "w") + "mem"
        lo, initial, mx = map(int, existing[key].split())
        candidate = min(cap, math.ceil(2 * bdp / page) * page)
        details[direction] = {
            "bdp_bytes": round(bdp),
            "candidate": candidate,
            "current_max": mx,
        }
        if candidate > mx and limited in (direction, "both"):
            changes[key] = f"{lo} {initial} {candidate}"
    return {
        "budget_bytes": budget,
        "per_buffer_cap": cap,
        "sizing": details,
        "changes": changes,
    }


def measured(folder, role, peer):
    # Read existing complete, unpaced JSON tests. The client may be either endpoint.
    need(folder and P(folder).is_dir(), "auto requires --samples DIR")
    data = {True: {}, False: {}}
    for f in sorted(P(folder).glob("*.json")):
        try:
            doc = load(f)
            start = doc["start"]
            q = start["test_start"]
            if "error" in doc or q["protocol"] != "TCP" or "connecting_to" not in start:
                continue
            if (
                q.get("target_bitrate", 0)
                or start.get("target_bitrate", 0)
                or q.get("bidirectional")
                or q["duration"] < 5
            ):
                continue
            if abs(time.time() - start["timestamp"]["timesecs"]) > 86400:
                continue
            row = start["connected"][0]
            if peer not in (row["local_host"], row["remote_host"]):
                continue
            local = (
                row["remote_host"] if peer == row["local_host"] else row["local_host"]
            )
            if (
                local
                not in cmd("ip", "-o", "-4", "addr", "show").replace("/", " ").split()
            ):
                continue
            sender = row["remote_host"] if q["reverse"] else row["local_host"]
            down = (sender == peer) == (role == "relay")
            result = doc["end"]["sum_received"]
            if result["seconds"] < q["duration"] * 0.9:
                continue
            rate = float(result["bits_per_second"]) / 1e6
            if 0 < rate <= 1e6:
                data[down].setdefault(q["num_streams"], []).append(rate)
        except (ValueError, TypeError, KeyError, IndexError):
            continue
    need(
        all(data.values()),
        "need both directions of recent uncapped TCP tests for " + peer,
    )
    return [max(statistics.median(v) for v in data[k].values()) for k in (True, False)]


def makeplan(a, stored=()):
    need(
        a.peer and a.role and a.flows and a.flows > 0,
        "--role, --flows and --peer required",
    )
    # Previously applied paths already contain their measured rates and RTT.
    # Recheck only the local route, never contact an old peer during an add.
    paths = []
    seen = set()
    for item in stored:
        peer = str(ipaddress.IPv4Address(item["ip"]))
        need(
            peer not in seen and item["dev"] == iface(peer), "旧线路重复或出口网卡变更"
        )
        seen.add(peer)
        paths.append(dict(item))
    for addr, down, up in a.peer:
        peer = str(ipaddress.IPv4Address(addr))
        need(peer not in seen, "重复的对端 IP")
        seen.add(peer)
        if down == up == "auto":
            down, up = measured(a.samples, a.role, peer)
        s = cmd("ping", "-n", "-i", "0.3", "-W", "2", "-c", "6", peer)
        times = [float(x) for x in re.findall(r"time[=<]([\d.]+)", s)]
        need(len(times) >= 4, "unstable peer " + peer)
        paths.append(
            {
                "ip": peer,
                "dev": iface(peer),
                "down": float(down),
                "up": float(up),
                "ms": statistics.median(times),
            }
        )
    devs = sorted({p["dev"] for p in paths})
    need(all(re.fullmatch(r"[a-zA-Z0-9_.-]+", d) for d in devs), "unexpected interface")
    mem = {
        m[1]: int(m[2]) * 1024
        for m in re.finditer(
            r"^(MemTotal|MemAvailable):\s+(\d+)", read("/proc/meminfo"), re.MULTILINE
        )
    }
    total, avail = mem["MemTotal"], mem["MemAvailable"]
    cg = P("/sys/fs/cgroup")
    if (cg / "memory.max").exists() and read(cg / "memory.max").isdigit():
        limit = int(read(cg / "memory.max"))
        total, avail = (
            min(total, limit),
            min(avail, max(0, limit - int(read(cg / "memory.current")))),
        )
    old = {
        k: val(k)
        for k in (
            "net.ipv4.tcp_congestion_control",
            "net.core.default_qdisc",
            "net.ipv4.tcp_rmem",
            "net.ipv4.tcp_wmem",
        )
    }
    base = dict(old)
    if a.retain:
        saved = load(ROOT / "preboot.json")
        for k in PRESERVE:
            old[k] = val(k)
            base[k] = saved[k]
    plan = calc(
        a.role,
        paths,
        a.flows,
        total,
        avail,
        os.sysconf("SC_PAGE_SIZE"),
        base,
        a.limited,
    )
    if a.limited in ("rx", "both"):
        need(val("net.ipv4.tcp_moderate_rcvbuf") == "1", "receive autotuning disabled")
    cfg = {"net.ipv4.tcp_congestion_control": "bbr", "net.core.default_qdisc": "fq"}
    if a.retain:
        cfg.update({k: base[k] for k in PRESERVE})
    cfg.update(plan["changes"])
    plan.update(
        role=a.role,
        flows=a.flows,
        paths=paths,
        old=old,
        config=cfg,
        queues={d: queues(d) for d in devs},
        cpus=os.cpu_count(),
        memory=total,
        available=avail,
        kernel=platform.release(),
    )
    return plan


def live():
    plan = load(ACTIVE)
    for d in plan["queues"]:
        need(
            all(iface(p["ip"]) == d for p in plan["paths"] if p["dev"] == d),
            "route changed",
        )
        install_fq(d)


def verify():
    plan = load(ACTIVE)
    need(platform.release() == plan["kernel"], "kernel changed since apply")
    for k, v in plan["config"].items():
        need(val(k) == v, k + " mismatch")
    for p in plan["paths"]:
        need(
            iface(p["ip"]) == p["dev"] and set(queues(p["dev"]).values()) == {"fq"},
            "route or FQ changed",
        )
    need(read("/sys/module/tcp_bbr/version") == "3", "BBRv3 not verified")
    for svc in ["ssh"] + plan["services"]:
        need(cmd("systemctl", "is-active", svc) == "active", svc + " inactive")
    if IW_STATE.exists():
        iw_status(load(IW_STATE))
    print(
        "verified",
        platform.release(),
        plan["role"],
        plan["config"],
        list(plan["queues"]),
    )


def pressures():
    lines = read("/proc/net/netstat").splitlines()
    names = lines[0].split()
    need(names[0] == "TcpExt:", "TcpExt unavailable")
    counters = dict(zip(names[1:], map(int, lines[1].split()[1:])))
    return {
        "boot": read("/proc/sys/kernel/random/boot_id"),
        "t": time.time(),
        "hits": counters["TCPMemoryPressures"],
        "drops": counters["TCPOFODrop"],
        "abort": counters["TCPAbortOnMemory"],
        "pages": val("net.ipv4.tcp_mem"),
    }


def memory(action):
    first = ROOT / "observation.json"
    state = pressures()
    if action == "observe":
        save(first, state)
        print(state)
        return
    p = load(ACTIVE)
    key = "net.ipv4.tcp_mem"
    pending = ROOT / "trial.json"
    if action == "cancel-memory":
        trial = load(pending)
        need(key not in p["config"], "already persisted; use undo")
        if state["boot"] == trial["boot"] and state["pages"] != trial["original"]:
            need(
                state["pages"] == trial["target"],
                "TCP memory setting changed elsewhere",
            )
            cmd("sysctl", "-w", key + "=" + trial["original"])
        pending.unlink()
        return
    if action == "save-memory":
        trial = load(pending)
        need(
            state["boot"] == trial["boot"] and state["pages"] == trial["target"],
            "trial changed",
        )
        need(
            state["t"] - trial["t"] >= 10 and state["abort"] == trial["abort"],
            "short trial or TCP memory abort",
        )
        need(
            sha(SYS) == p["files"][str(SYS)] and key not in p["config"], "config drift"
        )
        verify()
        p["old"][key] = trial["original"]
        p["config"][key] = trial["target"]
        p["memory_trial"] = trial
        config = SYS.read_text() + key + " = " + trial["target"] + "\n"
        put(SYS, config, 0o644)
        p["files"][str(SYS)] = sha(SYS)
        save(ACTIVE, p)
        pending.unlink()
        return
    begin = load(first)
    need(
        begin["boot"] == state["boot"]
        and 5 <= state["t"] - begin["t"] <= 1800
        and begin["pages"] == state["pages"],
        "observe first on this boot and run a representative transfer",
    )
    need(not pending.exists() and key not in p["config"], "memory trial already exists")
    need(
        state["hits"] > begin["hits"]
        and state["drops"] > begin["drops"]
        and state["abort"] == begin["abort"],
        "no joint pressure + out-of-order drops or abort observed",
    )
    page = os.sysconf("SC_PAGE_SIZE")
    avail = (
        int(
            re.search(r"^MemAvailable:\s+(\d+)", read("/proc/meminfo"), re.MULTILINE)[1]
        )
        * 1024
    )
    bdp = max(v["bdp_bytes"] for v in p["sizing"].values())
    cap = (
        min(p["memory"] // 5, min(avail, p["available"]) // 4, 3 * bdp * p["flows"])
        // page
    )
    low, mid, high = map(int, state["pages"].split())
    need(
        cap > high and cap * 2 // 3 >= mid and cap // 2 >= low,
        "keep existing TCP limit",
    )
    target = f"{cap // 2} {cap * 2 // 3} {cap}"
    trial = dict(state, original=state["pages"], target=target, begin=begin, page=page)
    print(json.dumps(trial, indent=2))
    if action == "trial-memory":
        save(pending, trial)
        cmd("sysctl", "-w", key + "=" + target)
        need(val(key) == target, "memory trial failed")


def undo():
    need(
        not (ROOT / "adaptive-trial.json").exists()
        and (not (ROOT / "peer-cc.json").exists() or not load(ROOT / "peer-cc.json")),
        "remove peer CC via tcp2 first",
    )
    need(
        not (ROOT / "rate-trial.json").exists()
        and (not (ROOT / "rates.json").exists() or not load(ROOT / "rates.json")),
        "remove peer shaping via tcp2 first",
    )
    if IW_STATE.exists():
        iw_cleanup(load(IW_STATE))
    if (ROOT / "trial.json").exists():
        memory("cancel-memory")
    p = load(ACTIVE)
    for path, digest in p["files"].items():
        need(
            not P(path).exists() or sha(path) == digest,
            "file modified externally: " + path,
        )
    if SERVICE.exists():
        cmd("systemctl", "disable", "--now", SERVICE.name, ok=False)
    for k in p["config"]:
        cmd("sysctl", "-q", "-w", k + "=" + p["old"][k])
    for d, items in p["queues"].items():
        q = queues(d)
        for parent, kind in items.items():
            if q.get(parent) != kind:
                cmd("tc", "qdisc", "replace", "dev", d, *parent.split(), kind)
    for path in p["files"]:
        P(path).unlink(missing_ok=True)
    cmd("systemctl", "daemon-reload")
    ACTIVE.rename(ROOT / ("undo-" + str(time.time_ns()) + ".json"))
    print(
        "Previous values and queue types restored; reboot for original kernel defaults."
    )


def apply(plan):
    need(not ACTIVE.exists(), "already applied, verify or undo first")
    st = load(STATE)
    need(
        st["new"] == platform.release() and st["phase"] in ("armed", "committed"),
        "boot the verified kernel first",
    )
    need(
        cmd("dpkg-query", "-W", "-f=$" + "{Version}", st["package"]) == st["version"],
        "kernel package drift",
    )
    need(
        "bbr" in val("net.ipv4.tcp_available_congestion_control").split(), "BBR missing"
    )
    files = {
        SYS: "# relay-tune v1\n"
        + "".join(k + " = " + v + "\n" for k, v in plan["config"].items()),
        TOOL: P(__file__).read_text(),
        SERVICE: """[Unit]
Description=Apply FQ to verified relay-tune interfaces
Wants=network-online.target
After=network-online.target systemd-sysctl.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /var/lib/relay-tune/live.py live
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
""",
    }
    for f in files:
        need(not f.exists() and not f.is_symlink(), "file exists " + str(f))
    plan["files"] = {
        str(f): hashlib.sha256(v.encode()).hexdigest() for f, v in files.items()
    }
    plan["services"] = st.get(
        "services",
        [
            s
            for s in ("gost", "xboard-node", "haproxy")
            if cmd("systemctl", "is-active", s, ok=False) == "active"
        ],
    )
    save(ACTIVE, plan)
    try:
        for f, data in files.items():
            put(f, data, 0o600 if f == TOOL else 0o644)
        cmd("sysctl", "-p", SYS)
        live()
        cmd("systemctl", "daemon-reload")
        cmd("systemctl", "enable", SERVICE.name)
        verify()
    except BaseException:
        undo()
        raise


# v2: short TCP transfers, restricted to a single direct static gateway.
# Changes no host default route or forwarding policy.
IW_STATE = ROOT / "download.json"
IW_UNIT = P("/etc/systemd/system/relay-tune-download.service")
IW_TOOL = ROOT / "download.py"
IW_METRIC = "42713"
IW_GUARD = "relay-tune-download-guard"


def getroute(*args):
    return json.loads(cmd("ip", "-j", "-4", *args))


def lookup(peer):
    row = getroute("route", "get", peer)[0]
    return [row.get(k) for k in ("gateway", "dev", "prefsrc")]


def exact(peer):
    return getroute("route", "show", "table", "main", "exact", peer + "/32")


def base_route(peer):
    rules = getroute("rule", "show")
    need(
        rules
        == [
            {"priority": n, "src": "all", "table": t}
            for n, t in [(0, "local"), (32766, "main"), (32767, "default")]
        ],
        "policy routing detected",
    )
    routes = getroute("route", "show", "table", "main", "exact", "0.0.0.0/0")
    need(len(routes) == 1, "requires a single default gateway")
    r = routes[0]
    need(
        r.get("dst") == "default"
        and r.get("gateway")
        and r.get("dev")
        and set(r)
        <= {"dst", "gateway", "dev", "flags", "protocol", "prefsrc", "metric"}
        and r.get("flags", []) in ([], ["onlink"])
        and r.get("protocol", "static") in ["static", "boot"],
        "only simple static gateways supported",
    )
    addr = getroute("addr", "show", "dev", r["dev"])
    need(
        any(
            x["local"] == lookup(peer)[2] and x.get("valid_life_time") == 4294967295
            for x in addr[0]["addr_info"]
        ),
        "need a permanent source address",
    )
    return r


def matches_iw(st):
    routes = exact(st["peer"])
    if len(routes) != 1:
        return False
    r = routes[0]
    desc = cmd(
        "ip", "-4", "route", "show", "table", "main", "exact", st["peer"] + "/32"
    )
    return (
        r.get("protocol") == "static"
        and (
            ("congctl cubic" in desc)
            if st.get("cc") == "cubic"
            else ("congctl" not in desc)
        )
        and str(r.get("metric")) == IW_METRIC
        and [r.get(k) for k in ("gateway", "dev", "prefsrc")] == st["via"]
        and re.search(
            r"\binitcwnd\s+" + str(st["cwnd"]) + r"\b",
            cmd(
                "ip",
                "-4",
                "route",
                "show",
                "table",
                "main",
                "exact",
                st["peer"] + "/32",
            ),
        )
        is not None
    )


def iwargs(st):
    gw, dev, src = st["via"]
    return [
        st["peer"] + "/32",
        "via",
        gw,
        "dev",
        dev,
        "src",
        src,
        "proto",
        "static",
        "metric",
        IW_METRIC,
    ] + st["default"].get("flags", [])


def iw_install(st):
    peer = st["peer"]
    need(
        base_route(peer) == st["default"] and lookup(peer) == st["via"],
        "gateway, interface or source changed",
    )
    if matches_iw(st):
        return
    need(
        not exact(peer)
        and getroute("route", "get", "fibmatch", peer) == [st["default"]],
        "more specific route exists",
    )
    extra = []
    if st.get("cc") == "cubic":
        if "cubic" not in val("net.ipv4.tcp_available_congestion_control").split():
            cmd("modprobe", "tcp_cubic")
        need(
            "cubic" in val("net.ipv4.tcp_available_congestion_control").split(),
            "CUBIC unavailable",
        )
        extra = ["congctl", "cubic"]
    cmd("ip", "-4", "route", "add", *iwargs(st), "initcwnd", str(st["cwnd"]), *extra)
    try:
        need(
            matches_iw(st) and lookup(peer) == st["via"],
            "new route verification failed",
        )
        cmd("ping", "-n", "-c", "3", "-i", "0.3", "-W", "2", peer)
    except BaseException:
        cmd("ip", "-4", "route", "del", *iwargs(st))
        raise


def iw_remove(st):
    if exact(st["peer"]):
        need(matches_iw(st), "route externally changed; leaving it untouched")
        cmd("ip", "-4", "route", "del", *iwargs(st))
    need(not exact(st["peer"]), "host route still present")


def iw_status(st):
    need(
        matches_iw(st)
        and lookup(st["peer"]) == st["via"]
        and base_route(st["peer"]) == st["default"],
        "download route mismatch",
    )
    print(
        "download",
        st["phase"],
        "initcwnd",
        st["cwnd"],
        "device",
        st["via"][1],
        "cc",
        st.get("cc", "inherit"),
    )


def iw_cleanup(st):
    iw_remove(st)
    if IW_UNIT.exists():
        need(sha(IW_UNIT) == st.get("unit_hash"), "externally changed service")
        cmd("systemctl", "disable", "--now", IW_UNIT.name)
        IW_UNIT.unlink()
        cmd("systemctl", "daemon-reload")
    cmd("systemctl", "stop", IW_GUARD + ".timer", ok=False)
    if IW_TOOL.exists() and sha(IW_TOOL) == st["tool_hash"]:
        IW_TOOL.unlink()
    IW_STATE.rename(ROOT / ("download-undo-" + str(time.time_ns()) + ".json"))


def download(action, a):
    if action == "trial-download":
        need(
            not any(x.exists() or x.is_symlink() for x in (IW_STATE, IW_TOOL, IW_UNIT)),
            "download trial or files already exist",
        )
        verify()
        plan = load(ACTIVE)
        peer = str(ipaddress.IPv4Address(a.relay_ip or ""))
        need(
            plan["role"] == "landing" and peer in [p["ip"] for p in plan["paths"]],
            "only an existing relay peer on a landing",
        )
        need(
            not exact(peer) and not (ROOT / "trial.json").exists(),
            "other changes present",
        )
        route = base_route(peer)
        need(getroute("route", "get", "fibmatch", peer) == [route], "non-default path")
        need(
            lookup(peer)[0] != peer and lookup(peer)[2] != peer,
            "peer cannot be gateway or self",
        )
        p = next(p for p in plan["paths"] if p["ip"] == peer)
        need(
            p["down"] >= 200 and p["ms"] >= 60, "not a measured long high-capacity path"
        )
        cmd("ping", "-n", "-c", "3", "-W", "2", peer)
        st = {
            "phase": "trial",
            "peer": peer,
            "via": lookup(peer),
            "default": route,
            "cwnd": a.cwnd,
            "cc": a.download_cc,
            "start": time.time(),
            "tool_hash": sha(P(__file__)),
        }
        put(IW_TOOL, P(__file__).read_bytes())
        save(IW_STATE, st)
        try:
            cmd(
                "systemd-run",
                "--on-active=15min",
                "--unit=" + IW_GUARD,
                "/usr/bin/python3",
                IW_TOOL,
                "expire-download",
            )
            need(
                cmd("systemctl", "is-active", IW_GUARD + ".timer") == "active",
                "rollback timer failed",
            )
            iw_install(st)
            iw_status(st)
        except BaseException:
            iw_cleanup(st)
            raise
        return
    st = load(IW_STATE)
    if action == "boot-download":
        need(st["phase"] == "saved", "not committed")
        iw_install(st)
        iw_status(st)
    elif action == "save-download":
        need(
            st["phase"] == "trial"
            and cmd("systemctl", "is-active", IW_GUARD + ".timer") == "active",
            "trial expired",
        )
        need(
            time.time() - st["start"] >= 30 and a.validated,
            "confirm directional test results with --validated",
        )
        need(
            sha(IW_TOOL) == st["tool_hash"] and not IW_UNIT.exists(),
            "tool or service drift",
        )
        verify()
        iw_status(st)
        unit = """[Unit]
Description=Per-peer TCP startup window for relay-tune
After=network-online.target relay-tune-fq.service
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /var/lib/relay-tune/download.py boot-download
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
"""
        st["unit_hash"] = hashlib.sha256(unit.encode()).hexdigest()
        save(IW_STATE, st)
        try:
            put(IW_UNIT, unit, 0o644)
            cmd("systemctl", "daemon-reload")
            cmd("systemctl", "enable", IW_UNIT.name)
            st["phase"] = "saved"
            save(IW_STATE, st)
            cmd("systemctl", "stop", IW_GUARD + ".timer")
        except BaseException:
            iw_cleanup(st)
            raise
    elif action == "undo-download" or (
        action == "expire-download" and st["phase"] == "trial"
    ):
        iw_cleanup(st)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "action",
        choices=[
            "status",
            "trial-download",
            "save-download",
            "undo-download",
            "boot-download",
            "expire-download",
            "stage",
            "arm",
            "plan",
            "apply",
            "live",
            "verify",
            "commit",
            "undo",
            "fallback",
            "observe",
            "plan-memory",
            "trial-memory",
            "cancel-memory",
            "save-memory",
        ],
    )
    ap.add_argument("--role", choices=["relay", "landing"])
    ap.add_argument(
        "--peer", nargs=3, action="append", metavar=("IP", "DOWN_MBPS", "UP_MBPS")
    )
    ap.add_argument(
        "--flows", type=int, help="peak simultaneously large transfers across all peers"
    )
    ap.add_argument(
        "--samples", help="directory of iperf3 -J client files for --peer IP auto auto"
    )
    ap.add_argument(
        "--limited",
        choices=["none", "rx", "tx", "both"],
        default="none",
        help="only raise ceilings with observed socket pressure",
    )
    ap.add_argument(
        "--retain",
        action="store_true",
        help="preserve pre-trial TCP buffers, TFO and autotuning across boot",
    )
    ap.add_argument(
        "--download-cc",
        choices=["inherit", "cubic"],
        default="inherit",
        help="per-destination TCP only; global BBR remains unchanged",
    )
    ap.add_argument("--relay-ip", help="one configured JP relay IPv4 (landing only)")
    ap.add_argument("--cwnd", type=int, choices=[16, 24, 32], default=32)
    ap.add_argument(
        "--validated",
        action="store_true",
        help="short transfers, long transfers and upload checked",
    )
    a = ap.parse_args()
    if a.action == "status":
        print(
            platform.release(),
            isa(),
            val("net.ipv4.tcp_congestion_control"),
            cmd("tc", "qdisc", "show"),
        )
        if IW_STATE.exists():
            print(read(IW_STATE))
        if STATE.exists():
            print(read(STATE))
        if ACTIVE.exists():
            print(read(ACTIVE))
        return
    if a.action == "plan":
        print(json.dumps(makeplan(a), indent=2))
        return
    need(os.geteuid() == 0, "root required")
    os.umask(0o077)
    ROOT.mkdir(mode=0o700, exist_ok=True)
    need(
        not ROOT.is_symlink()
        and ROOT.stat().st_uid == 0
        and not ROOT.stat().st_mode & 0o022,
        "unsafe state directory",
    )
    with open(ROOT / "lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if a.action in ("arm", "commit", "fallback"):
            kernel(a.action)
        elif a.action.endswith("-download"):
            download(a.action, a)
        elif a.action == "apply":
            apply(makeplan(a))
        elif a.action == "observe" or a.action.endswith("-memory"):
            memory(a.action)
        else:
            {"stage": stage, "undo": undo, "verify": verify, "live": live}[a.action]()


if __name__ == "__main__":
    try:
        main()
    except (
        IndexError,
        RuntimeError,
        OSError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
    ) as e:
        sys.exit("ERROR: " + str(e))
PY_CORE
printf '%s  %s\n' '1fee67bb0313db881f52f1e74a49b11340e5dc5375099b4eeccad1e9d4d3c336' "$tmp/core.py" | sha256sum -c --status || fail '文件校验失败，请以二进制模式重新上传'
cat > "$tmp/duplex.py" <<'PY_DUPLEX'
"""Paired, bounded TCP goodput sampler. No remote command or file service."""

import ipaddress
import math
import re
import secrets
import socket
import struct
import time
from contextlib import closing

PORT = 49378
MAGIC = b"RT2.1\x01"
CHUNK = 32768
MAX_BYTES = 512 * 1024**2
SECONDS = 3
CLOCK = time.perf_counter


def check(x, text):
    if not x:
        raise RuntimeError(text)


def parse_peers(raw, role):
    hosts = []
    for item in re.split(r"[,，\s]+", raw.strip()):
        ip = ipaddress.IPv4Address(item)
        check(
            not (
                ip.is_loopback
                or ip.is_unspecified
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_link_local
                or int(ip) < 2**24
            ),
            "请输入可直连的单播 IPv4 地址",
        )
        if str(ip) not in hosts:
            hosts.append(str(ip))
    check(
        role in ("landing", "relay") and 0 < len(hosts) <= 16,
        "中转和落地各最多填写 16 个对端",
    )
    return hosts


def exact(sock, n, deadline):
    data = bytearray()
    while len(data) < n:
        check(CLOCK() < deadline, "测速超时")
        b = sock.recv(n - len(data))
        check(b, "对端退出，未使用不完整结果")
        data.extend(b)
    return bytes(data)


def pair(sock, role, health, notify=print):
    sock.settimeout(8)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    relay = role == "relay"
    deadline = CLOCK() + 90

    def take(n):
        return exact(sock, n, deadline)

    if relay:
        hello = MAGIC + secrets.token_bytes(16)
        sock.sendall(hello)
        check(take(len(hello)) == hello, "对端协议不匹配")
    else:
        hello = take(len(MAGIC) + 16)
        check(hello.startswith(MAGIC), "对端协议不匹配")
        sock.sendall(hello)

    def barrier():
        sock.sendall(b"K")
        check(take(1) == b"K", "对端未通过健康检查")

    barrier()
    rates = []
    limit = MAX_BYTES // CHUNK
    for download in (True, False):
        if relay != download:
            frame = b"+" + secrets.token_bytes(CHUNK)
            start = CLOCK()
            count = 0
            while count < limit and CLOCK() - start < SECONDS:
                sock.sendall(frame)
                count += 1
            sock.sendall(b".")
            seen, rate = struct.unpack("!Id", take(12))
            check(count == seen, "双方采样字节数不一致")
        else:
            count = 0
            start = None
            while True:
                flag = take(1)
                if flag == b".":
                    break
                check(flag == b"+" and count < limit, "对端测试超过约定上限")
                if start is None:
                    start = CLOCK()
                take(CHUNK)
                count += 1
            check(count >= 2, "样本过少")
            duration = CLOCK() - start
            check(duration > 0, "无效采样")
            rate = count * CHUNK / duration / 125000
            sock.sendall(struct.pack("!Id", count, rate))
        check(math.isfinite(rate) and 0.1 <= rate <= 100000, "测速结果无效")
        rates.append(round(rate, 2))
        notify(
            f"    用户{'下载' if download else '上传'}   {rate:.1f} Mbps   {count * CHUNK / 1048576:.1f} MiB"
        )
        health()
        barrier()
    return rates


def receive_batch(local, peers, health, record, notify=print, wait=900):
    # Only listed remote IPv4 addresses can participate, once each.
    pending = set(peers)
    check(1 <= len(pending) <= 16 and len(pending) == len(peers), "中转清单无效")
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((local, PORT))
        s.listen(2)
        while pending:
            notify(
                f"  等待中转 {', '.join(sorted(pending))} 连接 TCP {PORT}，本轮最多 {wait // 60} 分钟。请逐台启动中转，不要并发。"
            )
            end = CLOCK() + wait
            while CLOCK() < end:
                s.settimeout(max(0.1, end - CLOCK()))
                conn, addr = s.accept()
                with conn:
                    peer = addr[0]
                    if peer not in pending:
                        continue
                    notify(f"  正在测试 {peer}，还剩 {len(pending) - 1} 台。")
                    rates = pair(conn, "landing", health, notify)
                record(peer, rates)
                pending.remove(peer)
                break
            else:
                raise TimeoutError("未等到中转，已结束临时监听")


def measure(role, local, peer, health, notify=print, wait=900):
    if role == "landing":
        rows = {}
        receive_batch(local, [peer], health, rows.__setitem__, notify, wait)
        return rows[peer]
    check(role == "relay", "角色无效")
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        notify(f"  正在连接落地 {peer}:{PORT}，请确保落地已选 2、3 或 11")
        s.bind((local, 0))
        s.settimeout(6)
        s.connect((peer, PORT))
        return pair(s, role, health, notify)
PY_DUPLEX
printf '%s  %s\n' '6fcdf444d664079d8211c3f3631378cb6316fff881b67fa7e178e733a902a787' "$tmp/duplex.py" | sha256sum -c --status || fail '文件校验失败，请以二进制模式重新上传'
cat > "$tmp/shaper.py" <<'PY_SHAPER'
"""v3 per-destination IPv4 TCP shaping. The physical root queue is never replaced."""

import fcntl
import ipaddress
import json
import os
import re
import secrets
import sys
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core as c

ROOT = c.ROOT
DB = ROOT / "rates.json"
TEMP = ROOT / "rate-trial.json"
UNIT = Path("/etc/systemd/system/relay-peer-rates.service")
SERVICE = """[Unit]
Description=Restore confirmed TCP rates for individual relay destinations
Wants=network-online.target
After=network-online.target relay-tune-fq.service
Requires=relay-tune-fq.service
ConditionPathExists=/var/lib/relay-tune/rates.json
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB -X utf8 /usr/local/lib/relay-tcp-menu/shaper.py restore
[Install]
WantedBy=multi-user.target
"""
need = c.need


def run(*args, **kw):
    return c.cmd(*args, timeout=10, **kw)


def records():
    return c.load(DB) if DB.exists() else {}


def trial():
    return c.load(TEMP) if TEMP.exists() else {}


@contextmanager
def mutex():
    with (ROOT / "rates.lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def name(peer):
    return "rt3" + ipaddress.IPv4Address(peer).packed.hex()


def meta(peer, dev, rate, pref):
    need(re.fullmatch("[a-zA-Z0-9_.-]{1,15}", dev) and dev != "lo", "接口无效")
    need(
        type(rate) == int
        and (rate == 0 or 5 <= rate <= 40000)
        and 43100 <= pref < 43116,
        "无效整形参数",
    )
    return {
        "peer": str(ipaddress.IPv4Address(peer)),
        "dev": dev,
        "rate": rate,
        "pref": pref,
    }


def js(*args):
    return json.loads(run(*args) or "[]")


def link(entry):
    n = name(entry["peer"])
    if not Path("/sys/class/net", n).exists():
        return False
    j = js("ip", "-d", "-j", "link", "show", "dev", n)[0]
    need(
        j.get("linkinfo", {}).get("info_kind") == "ifb"
        and j.get("ifalias") == "relay-v3:" + entry["peer"],
        "同名接口不属于本工具，停止",
    )
    return True


def cls(dev):
    q = js("tc", "-j", "qdisc", "show", "dev", dev)
    need(not any(t["kind"] == "ingress" for t in q), "已有 ingress 队列，不接管")
    return any(t["kind"] == "clsact" for t in q)


def filters(dev):
    return js("tc", "-j", "filter", "show", "dev", dev, "egress")


def match(f, e):
    o = f.get("options", {})
    k = o.get("keys", {})
    act = o.get("actions", [])
    return (
        f.get("kind") == "flower"
        and f.get("protocol") == "ip"
        and f.get("pref") == e["pref"]
        and f.get("chain", 0) == 0
        and o.get("handle") == 1
        and k.get("ip_proto") == "tcp"
        and k.get("dst_ip") in (e["peer"], e["peer"] + "/32")
        and set(k) <= {"eth_type", "ip_proto", "dst_ip"}
        and len(act) == 1
        and act[0].get("kind") == "mirred"
        and act[0].get("direction") == "egress"
        and act[0].get("mirred_action") == "redirect"
        and act[0].get("to_dev") == name(e["peer"])
    )


def matched(e):
    dev = e["dev"]
    if not cls(dev):
        return False
    items = [i for i in filters(dev) if i.get("pref") == e["pref"]]
    if not items:
        return False
    need(
        sum(match(i, e) for i in items) == 1
        and all("options" not in i or match(i, e) for i in items),
        "过滤器已变更，拒绝覆盖",
    )
    return True


def owner(dev):
    tag = ROOT / ("clsact-" + dev + ".json")
    identity = {
        "boot": c.read("/proc/sys/kernel/random/boot_id"),
        "id": c.read("/sys/class/net/" + dev + "/ifindex"),
    }
    return tag, identity


def inspect(dev, db):
    need(set(c.queues(dev).values()) == {"fq"}, "需要已验证的 FQ 出口")
    if cls(dev):
        tag, identity = owner(dev)
        need(tag.exists() and c.load(tag) == identity, "检测到外部 clsact，拒绝接管")
        known = [e for e in db.values() if e["dev"] == dev]
        for f in filters(dev):
            need(
                any(
                    match(f, e)
                    or (
                        "options" not in f
                        and f.get("pref") == e["pref"]
                        and f.get("kind") == "flower"
                    )
                    for e in known
                ),
                "存在外部出口过滤器",
            )
        need(
            not js("tc", "-j", "filter", "show", "dev", dev, "ingress"),
            "存在外部入口过滤器",
        )


def rate_cmd(e, mode):
    n = name(e["peer"])
    r = e["rate"]
    burst = max(65536, r * 500)
    run(
        "tc",
        "class",
        mode,
        "dev",
        n,
        "parent",
        "1:",
        "classid",
        "1:10",
        "htb",
        "rate",
        f"{r}mbit",
        "ceil",
        f"{r}mbit",
        "burst",
        burst,
        "cburst",
        burst,
        "quantum",
        "1514",
    )


def verify(e):
    need(
        c.iface(e["peer"]) == e["dev"] and link(e) and matched(e),
        "对端路由或整形规则缺失",
    )
    n = name(e["peer"])
    s = run("tc", "class", "show", "dev", n)
    m = re.search(r"\brate ([\d.]+)([KMGT]?)bit", s, re.IGNORECASE)
    need(
        m
        and abs(
            float(m[1]) * 1000 ** (" KMGT".index(m[2].upper() or " ") - 2) - e["rate"]
        )
        < max(0.1, e["rate"] * 0.001),
        "HTB 速率校验失败",
    )
    need(
        any(
            q["kind"] == "fq" and q.get("parent") == "1:10"
            for q in js("tc", "-j", "qdisc", "show", "dev", n)
        ),
        "专用 FQ 缺失",
    )


def detach(e):
    dev = e["dev"]
    if matched(e):
        run(
            "tc",
            "filter",
            "del",
            "dev",
            dev,
            "egress",
            "protocol",
            "ip",
            "pref",
            e["pref"],
            "handle",
            "1",
            "flower",
        )
    if link(e):
        run("ip", "link", "del", "dev", name(e["peer"]))
    tag, identity = owner(dev)
    if tag.exists() and c.load(tag) == identity:
        if cls(dev):
            if filters(dev) or js("tc", "-j", "filter", "show", "dev", dev, "ingress"):
                return
            run("tc", "qdisc", "del", "dev", dev, "clsact")
        tag.unlink(missing_ok=True)


def install(e):
    dev = e["dev"]
    n = name(e["peer"])
    if not e["rate"]:
        detach(e)
        return
    need(c.iface(e["peer"]) == dev, "出口网卡改变")
    if link(e) and matched(e):
        rate_cmd(e, "change")
        verify(e)
        return
    need(not matched(e), "过滤器残留")
    if link(e):
        detach(e)
    if not Path("/sys/module/ifb").exists():
        run("modprobe", "ifb", "numifbs=0", ok=False)
    try:
        run("ip", "link", "add", "dev", n, "type", "ifb")
        run("ip", "link", "set", "dev", n, "alias", "relay-v3:" + e["peer"])
        run("ip", "link", "set", "dev", n, "txqueuelen", "1000", "up")
        run(
            "tc",
            "qdisc",
            "add",
            "dev",
            n,
            "root",
            "handle",
            "1:",
            "htb",
            "default",
            "10",
        )
        rate_cmd(e, "add")
        run("tc", "qdisc", "add", "dev", n, "parent", "1:10", "handle", "10:", "fq")
        if not cls(dev):
            tag, identity = owner(dev)
            run("tc", "qdisc", "add", "dev", dev, "clsact")
            c.save(tag, identity)
        tag, identity = owner(dev)
        need(tag.exists() and c.load(tag) == identity, "外部 clsact")
        run(
            "tc",
            "filter",
            "add",
            "dev",
            dev,
            "egress",
            "protocol",
            "ip",
            "pref",
            e["pref"],
            "handle",
            "1",
            "flower",
            "skip_hw",
            "dst_ip",
            e["peer"] + "/32",
            "ip_proto",
            "tcp",
            "action",
            "mirred",
            "egress",
            "redirect",
            "dev",
            n,
        )
        verify(e)
    except BaseException:
        detach(e)
        raise


def bytes_sent(e):
    return int(c.read("/sys/class/net/" + name(e["peer"]) + "/statistics/tx_bytes"))


def unit_setup():
    need(
        not UNIT.is_symlink() and (not UNIT.exists() or UNIT.read_text() == SERVICE),
        "外部服务同名",
    )
    if not UNIT.exists():
        c.put(UNIT, SERVICE, 0o644)
        run("systemctl", "daemon-reload")
    run("systemctl", "enable", UNIT.name)


def prepare(peer):
    need(not TEMP.exists(), "有未恢复的试验，选 14 恢复")
    p = c.load(c.ACTIVE)
    need(p["role"] == "landing", "只能在落地整形")
    dev = next((r["dev"] for r in p["paths"] if r["ip"] == peer), None)
    need(dev and c.iface(peer) == dev, "未登记的地址或路由变更")
    db = records()
    inspect(dev, db)
    if peer in db:
        verify(db[peer])
        return db[peer]
    occupied = {e["pref"] for e in db.values()}
    pref = next((x for x in range(43100, 43116) if x not in occupied), None)
    need(pref, "整形槽位已满")
    base = meta(peer, dev, 0, pref)
    need(not link(base) and not matched(base), "有残留规则，需先核查")
    return base


def timer(token):
    return "relay-v3-guard-" + token


def arm(base):
    with mutex():
        need(prepare(base["peer"]) == base, "测试期间原配置发生变化")
        token = secrets.token_hex(8)
        t = timer(token)
        run(
            "systemd-run",
            "--unit=" + t,
            "--on-active=180s",
            "--timer-property=AccuracySec=1s",
            "/usr/bin/python3",
            "-IB",
            "-X",
            "utf8",
            Path(__file__).resolve(),
            "expire",
            token,
        )
        need(
            run("systemctl", "is-active", t + ".timer") == "active", "未能启动回退保护"
        )
        c.save(TEMP, {"token": token, "base": base})
        return token


def change(token, rate):
    with mutex():
        st = trial()
        need(
            st.get("token") == token
            and run("systemctl", "is-active", timer(token) + ".timer") == "active",
            "试验保护已到期",
        )
        b = st["base"]
        e = meta(b["peer"], b["dev"], rate, b["pref"])
        install(e)
        return e


def persist(e):
    db = records()
    c.save(ROOT / "rates-before.json", db)
    if e["rate"]:
        unit_setup()
        verify(e)
        db[e["peer"]] = e
    else:
        db.pop(e["peer"], None)
    c.save(DB, db)


def finish(token, winner=None):
    with mutex():
        st = trial()
        if not st or st["token"] != token:
            need(winner is None, "已自动撤回，不可提交")
            return
        b = st["base"]
        if winner is not None:
            need(
                winner["peer"] == b["peer"]
                and run("systemctl", "is-active", timer(token) + ".timer") == "active",
                "试验过期",
            )
            persist(winner)
        else:
            # DB only changes on acceptance. A dead client must restore committed state.
            saved = records().get(b["peer"], dict(b, rate=0))
            try:
                install(saved)
            except BaseException:
                # Never leave an unverified experimental rate acting on live traffic.
                detach(b)
                raise
        TEMP.unlink()
        run("systemctl", "stop", timer(token) + ".timer", ok=False)


def remove(peer):
    with mutex():
        need(not TEMP.exists(), "请先恢复未完成试验")
        db = records()
        e = db[peer]
        detach(e)
        try:
            persist(dict(e, rate=0))
        except BaseException:
            install(e)
            raise


def restore():
    with mutex():
        db = records()
        if TEMP.exists():
            e = trial()["base"]
            if e["peer"] not in db and (link(e) or matched(e)):
                detach(e)
            elif e["peer"] in db:
                install(db[e["peer"]])
            TEMP.unlink()
        if not db:
            return
        p = c.load(c.ACTIVE)
        need(p["role"] == "landing", "角色已变")
        failures = []
        for ip, e in db.items():
            try:
                need(
                    any(r["ip"] == ip and r["dev"] == e["dev"] for r in p["paths"]),
                    "目标已移除",
                )
                inspect(e["dev"], db)
                install(e)
            except (RuntimeError, OSError, ValueError) as exc:
                failures.append(ip + " " + str(exc))
        need(not failures, "恢复失败：" + " / ".join(failures))


def cleanup():
    if TEMP.exists():
        finish(trial()["token"])
    for peer in list(records()):
        remove(peer)
    if UNIT.exists() and UNIT.read_text() == SERVICE:
        run("systemctl", "disable", UNIT.name)
        UNIT.unlink()
        run("systemctl", "daemon-reload")


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["restore"]:
        restore()
    elif len(sys.argv) == 3 and sys.argv[1] == "expire":
        finish(sys.argv[2])
    else:
        raise SystemExit(2)
PY_SHAPER
printf '%s  %s\n' 'a822ae1ecc067a6d35c7c5369e96c6ba349759cd68c7301dbbecab844da72796' "$tmp/shaper.py" | sha256sum -c --status || fail '文件校验失败，请以二进制模式重新上传'
cat > "$tmp/compare.py" <<'PY_COMPARE'
"""Bounded TCP experiments for a pair. All tc decisions are local to the landing."""

import json
import re
import secrets
import socket
import struct
import time

import core as c
import shaper as sh
from duplex import PORT, exact

need = c.need
now = time.perf_counter
MIB = 1024**2
SIZE = 65536
CAPS = (256, 512, 1024, 2048, 4096)
STEPS = (
    "A下载",
    "A上传",
    "B下载",
    "C下载",
    "A复测下载",
    "A复测上传",
    "确认下载",
    "确认上传",
)
UP = {1, 5, 7}
REPORT = c.ROOT / "comparisons"


def send(s, **msg):
    packet = json.dumps(msg, allow_nan=False, separators=(",", ":")).encode()
    need(len(packet) <= 8192, "控制消息过长")
    s.sendall(struct.pack("!H", len(packet)) + packet)


def read(s):
    n = struct.unpack("!H", exact(s, 2, now() + 30))[0]
    need(0 < n <= 8192, "控制帧错误")
    obj = json.loads(exact(s, n, now() + 10))
    need(type(obj) == dict, "控制消息无效")
    return obj


def port(local, listen=False):
    s = socket.socket()
    try:
        s.settimeout(30)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((local, PORT if listen else 0))
        if listen:
            s.listen(4)
        return s
    except BaseException:
        s.close()
        raise


def connect(local, peer):
    s = port(local)
    try:
        s.settimeout(6)
        s.connect((peer, PORT))
        s.settimeout(35)
        return s
    except BaseException:
        s.close()
        raise


def accept(server, peer, wait):
    deadline = now() + wait
    while now() < deadline:
        server.settimeout(max(0.1, deadline - now()))
        s, addr = server.accept()
        if addr[0] == peer:
            s.settimeout(35)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return s
        s.close()
    raise TimeoutError("配对超时")


def tcp_info(s):
    buf = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 232)
    need(len(buf) >= 160, "TCP_INFO 缺少统计字段")
    return tuple(struct.unpack_from("=I", buf, i)[0] for i in (100, 156, 68))


def quota(cap, i):
    # Five download tests receive two shares each. Three upload tests get one share.
    return cap * MIB // (13 * SIZE) * (1 if i in UP else 2)


def transfer(s, writer, nmax):
    s.settimeout(10)
    if writer:
        frame = b"D" + secrets.token_bytes(SIZE)
        retr0, segs0, _ = tcp_info(s)
        start = now()
        n = 0
        while n < nmax and now() - start < 4:
            s.sendall(frame)
            n += 1
        s.sendall(b"E")
        ack = read(s)
        elapsed = now() - start
        retr, segs, rtt = tcp_info(s)
        need(ack["n"] == n and n >= 4, "收发字节数不匹配")
        # Avoid accepting a fabricated wire rate above the local send window.
        duration = float(ack["sec"])
        steady = float(ack["tail"])
        need(
            0 < duration <= elapsed + 0.2
            and elapsed - duration < max(0.8, 5 * rtt / 1e6)
            and 0 < steady < 1e6,
            "测速时钟异常",
        )
        sent = segs - segs0
        lost = retr - retr0
        need(sent > 0 and lost >= 0, "TCP_INFO 计数异常")
        send(s, segs=sent, retr=lost, rtt=rtt)
    else:
        n = 0
        times = []
        deadline = now() + 16
        while True:
            flag = exact(s, 1, deadline)
            if flag == b"E":
                break
            need(flag == b"D" and n < nmax, "对端超出本轮流量预算")
            if not n:
                start = now()
            exact(s, SIZE, deadline)
            n += 1
            times.append(now())
        need(n >= 4, "传输不完整")
        duration = times[-1] - start
        warm = n // 4
        steady = (n - warm) * SIZE / max(0.000001, times[-1] - times[warm - 1]) / 125000
        send(s, n=n, sec=duration, tail=steady)
        ack = read(s)
        sent, lost, rtt = [ack[k] for k in ("segs", "retr", "rtt")]
        need(
            all(type(x) == int and 0 <= x <= 2**32 for x in (sent, lost, rtt))
            and sent > 0,
            "对端统计异常",
        )
    return {
        "size": n * SIZE,
        "sec": round(duration, 4),
        "mbps": round(n * SIZE / duration / 125000, 3),
        "tail": round(steady, 3),
        "retr": lost,
        "segs": sent,
        "pct": round(100 * lost / sent, 5),
        "rtt": round(rtt / 1000, 3),
    }


def describe(r):
    return f"{r['step']}  {r['mbps']:.1f} Mbps · 重传 {r['retr']}/{r['segs']} ({r['pct']:.3f}%) · RTT {r['rtt']:.1f} ms · {r['size'] / MIB:.1f} MiB"


def valid(r):
    return (
        r["size"] >= MIB
        and r["segs"] >= 300
        and r["sec"] >= 0.30
        and r["mbps"] >= 5
        and r["rtt"] > 0
    )


def mean(a, b):
    return {k: (a[k] + b[k]) / 2 for k in ("mbps", "pct", "rtt")}


def decide(rows):
    a, u, b, d, a2, u2, x, y = rows
    chosen = b if b["limit"] == x["limit"] else d
    before = mean(a, a2)
    after = mean(chosen, x)
    dup = mean(u, u2)

    def stable(i, j):
        return abs(i["mbps"] - j["mbps"]) <= 0.12 * max(i["mbps"], j["mbps"])

    if not all(valid(r) for r in rows):
        return False, "样本太短或统计不足"
    if not stable(a, a2) or not stable(u, u2) or not stable(chosen, x):
        return False, "重复采样波动超过 12%"
    if after["mbps"] < before["mbps"] or x["mbps"] < a2["mbps"] * 0.97:
        return False, "下载均值下降或确认轮回落超过 3%"
    if y["mbps"] < dup["mbps"] * 0.97:
        return False, "上传下降超过 3%"
    for old, new in [(before, after), (dup, y), (a2, x)]:
        if new["pct"] > max(old["pct"] * 1.15, old["pct"] + 0.05):
            return False, "重传率升高"
        if new["rtt"] > max(old["rtt"] * 1.25, old["rtt"] + 10):
            return False, "负载 RTT 升高"
    if after["mbps"] >= before["mbps"] * 1.03:
        return True, "下载均值提高至少 3%"
    if before["pct"] >= 0.1 and after["pct"] <= before["pct"] * 0.70:
        return True, "下载未下降且重传率相对降低至少 30%"
    return False, "未观察到足够收益"


def candidates(a, old):
    # HTB counts headers. Test a narrow range, never scan the whole interface.
    basis = min(a["tail"], a["mbps"] * 1.4)
    if old:
        return [
            0,
            min(40000, max(5, round(old * (0.97 if a["pct"] >= 0.10 else 1.08)))),
        ]
    return [max(5, min(40000, round(basis * x))) for x in (1.04, 0.98)]


def counters(dev):
    return [
        int(c.read(f"/sys/class/net/{dev}/statistics/{k}_bytes")) for k in ("rx", "tx")
    ]


def archive(report):
    REPORT.mkdir(mode=0o700, parents=True, exist_ok=True)
    c.save(REPORT / (str(time.time_ns()) + "-" + report["peer"] + ".json"), report)


def show(report):
    print(f"\n{report['peer']} · {report['result']} · {report['reason']}")
    print(
        f"  已完成样本载荷 {sum(r['size'] for r in report['rows']) / MIB:.1f} MiB / {report['cap']} MiB；网卡收发增量（含业务）{sum(report['wire']) / MIB:.1f} MiB"
    )
    for line in report.get("summary", []):
        print("  候选对照 ·", line)


def summary(rows):
    a, u, b, d, a2, u2, x, y = rows
    chosen = b if b["limit"] == x["limit"] else d
    lines = []
    for label, old, new in [
        ("下载", mean(a, a2), mean(chosen, x)),
        ("上传", mean(u, u2), y),
    ]:
        lines.append(
            f"{label}  {old['mbps']:.2f} → {new['mbps']:.2f} Mbps ({(new['mbps'] / old['mbps'] - 1) * 100:+.2f}%)，重传率 {old['pct']:.3f}% → {new['pct']:.3f}%"
        )
    return lines


def experiment(local, peer, cap, health, server, control, report, base):
    rows = report["rows"]
    old = base["rate"]
    token = None
    current = base

    def test(i):
        health()
        key = secrets.token_hex(16)
        before = sh.bytes_sent(current) if current["rate"] else 0
        send(control, i=i, key=key, limit=current["rate"])
        with accept(server, peer, 10) as sock:
            need(exact(sock, 16, now() + 5) == bytes.fromhex(key), "数据连接配对失败")
            r = transfer(sock, i not in UP, quota(cap, i))
        r.update(step=STEPS[i], limit=current["rate"])
        rows.append(r)
        print(describe(r), flush=True)
        if current["rate"] and i not in UP:
            need(
                sh.bytes_sent(current) - before >= 0.85 * r["size"],
                "整形未命中实际传输，取消",
            )
        health()
        return r

    try:
        a = test(0)
        u = test(1)
        if not valid(a) or not valid(u):
            return "保留原设置", "基线太短或样本不足，请提高预算后复测"
        if not old and (a["pct"] < 0.10 or a["retr"] < 10):
            return "保留原设置", "下载重传较少，提前停止节省流量"
        if not old and a["mbps"] > 35000:
            return "保留原设置", "超出自动候选速率范围"
        proposals = candidates(a, old)
        if old in proposals or len(set(proposals)) < 2:
            return "保留原设置", "候选速率不足"
        token = sh.arm(base)
        tested = []

        def switch(speed):
            nonlocal current
            current = sh.change(token, speed)
            print("  当前对端整形", speed or "关闭", flush=True)
            time.sleep(0.25)

        for i in (2, 3):
            speed = proposals[i - 2]
            if i == 3 and not old and tested and tested[0]["pct"] < a["pct"] * 0.5:
                # If the first rate fixed most retransmits, probe upward for useful throughput.
                speed = min(40000, max(proposals[0] + 1, round(proposals[0] * 1.04)))
            switch(speed)
            r = test(i)
            if (
                valid(r)
                and r["mbps"] >= a["mbps"] * 0.96
                and r["pct"] <= a["pct"] * 1.15 + 0.05
            ):
                tested.append(r)
            if r["mbps"] < 0.70 * a["mbps"] or r["rtt"] > max(
                3 * a["rtt"], a["rtt"] + 100
            ):
                return "自动撤回", "候选明显劣化，提前停止"
        if not tested:
            return "自动撤回", "两档均不适合"
        best = max(tested, key=lambda r: r["mbps"] * (1 - min(0.08, r["pct"] / 20)))
        switch(old)
        test(4)
        test(5)
        switch(best["limit"])
        test(6)
        test(7)
        report["summary"] = summary(rows)
        passed, why = decide(rows)
        if passed:
            health()
            # Both consoles must have completed the trial before local commit.
            send(control, check=True)
            need(read(control).get("ready") is True, "中转未确认测试完成")
            sh.finish(token, current)
            token = None
            return (
                "保留 " + str(current["rate"]) + " Mbps"
                if current["rate"]
                else "解除原整形"
            ), why
        return "自动撤回", why
    finally:
        if token:
            sh.finish(token)


def client(local, peer, cap, health, control, report):
    seen = report["rows"]
    confirmed = False
    while True:
        packet = read(control)
        if "result" in packet:
            need(
                packet["result"] in ("保留原设置", "自动撤回", "解除原整形")
                or re.fullmatch(r"保留 \d{1,5} Mbps", packet["result"]),
                "无效结果",
            )
            if len(seen) == 8:
                report["summary"] = summary(seen)
            return packet["result"], str(packet["reason"]).encode(
                "unicode_escape"
            ).decode() if not str(packet["reason"]).isprintable() else str(
                packet["reason"]
            )[:128]
        if packet.get("check"):
            need(len(seen) == 8 and not confirmed, "轮数不符")
            confirmed = True
            health()
            send(control, ready=True)
            continue
        i = packet["i"]
        need(type(i) == int and i == len(seen) and i < len(STEPS), "试验轮数或顺序异常")
        key = bytes.fromhex(packet["key"])
        rate = packet["limit"]
        need(
            len(key) == 16 and type(rate) == int and 0 <= rate <= 40000, "对端报文错误"
        )
        health()
        with connect(local, peer) as sock:
            sock.sendall(key)
            r = transfer(sock, i in UP, quota(cap, i))
        r.update(step=STEPS[i], limit=rate)
        seen.append(r)
        print(describe(r), flush=True)
        health()


def run(role, local, peer, budget, dev, health):
    landing = role == "landing"
    need(budget in CAPS, "预算无效")
    base = sh.prepare(peer) if landing else None
    report = {
        "peer": peer,
        "role": role,
        "cap": budget,
        "time": time.time(),
        "rows": [],
        "result": "未完成",
        "reason": "请核对落地状态",
    }
    start = counters(dev)
    try:
        if landing:
            with port(local, True) as server:
                print(f"等待 {peer} 在 15 分钟内选择 12，TCP {PORT}…", flush=True)
                with accept(server, peer, 900) as ctl:
                    hello = read(ctl)
                    need(hello.get("v") == 3 and hello["cap"] in CAPS, "两端均需 v3")
                    cap = min(budget, hello["cap"])
                    send(ctl, v=3, cap=cap)
                    start = counters(dev)
                    report["cap"] = cap
                    result, reason = experiment(
                        local, peer, cap, health, server, ctl, report, base
                    )
                    report.update(result=result, reason=reason)
                    send(ctl, result=result, reason=reason)
        else:
            with connect(local, peer) as ctl:
                send(ctl, v=3, cap=budget)
                cfg = read(ctl)
                need(
                    cfg.get("v") == 3 and cfg["cap"] in CAPS and cfg["cap"] <= budget,
                    "预算不匹配",
                )
                report["cap"] = cfg["cap"]
                result, reason = client(local, peer, cfg["cap"], health, ctl, report)
                report.update(result=result, reason=reason)
    except BaseException as err:
        report["reason"] = (
            "操作中断" if isinstance(err, KeyboardInterrupt) else str(err)[:240]
        )
        if landing:
            report["reason"] += (
                " · 待恢复，请选 14"
                if sh.TEMP.exists()
                else " · 以选项 14 实际规则为准"
            )
        raise
    finally:
        report["wire"] = [max(0, b - a) for a, b in zip(start, counters(dev))]
        if len(report["rows"]) == 8 and "summary" not in report:
            report["summary"] = summary(report["rows"])
        archive(report)
        show(report)
    return report
PY_COMPARE
printf '%s  %s\n' '8b8c60eeb90ff06306a6cfb24c222c20f54dbdc1f9c2d1498b92399c7d74f085' "$tmp/compare.py" | sha256sum -c --status || fail '文件校验失败，请以二进制模式重新上传'
cat > "$tmp/probe.py" <<'PY_PROBE'
# coding: utf-8
"""Bounded v3.1 wire protocol. Also used as a temporary legacy measurement endpoint."""

from __future__ import print_function, division
import os, sys, socket, json, struct, time, threading, binascii
from contextlib import closing

clock = getattr(time, "monotonic", time.time)
PORT = 49378
MIB = 1048576
CAPS = (256, 512, 1024, 2048, 4096)
BLOCK = 65536
ALG = getattr(socket, "TCP_CONGESTION", 13)


def need(test, msg):
    if not test:
        raise RuntimeError(msg)


def read(s, n):
    parts = []
    end = clock() + 35
    while n:
        need(clock() < end, "read timeout")
        p = s.recv(n)
        need(p, "peer closed")
        parts.append(p)
        n -= len(p)
    return b"".join(parts)


def send(s, obj):
    b = json.dumps(obj, allow_nan=False).encode("ascii")
    need(0 < len(b) <= 4096, "control size")
    s.sendall(struct.pack("!H", len(b)) + b)


def recv(s):
    n = struct.unpack("!H", read(s, 2))[0]
    need(0 < n <= 4096, "control size")
    obj = json.loads(read(s, n).decode("ascii"))
    need(type(obj) == dict, "control type")
    return obj


def accept(s, peer, seconds):
    end = clock() + seconds
    while clock() < end:
        s.settimeout(max(0.1, end - clock()))
        conn, addr = s.accept()
        if addr[0] == peer:
            conn.settimeout(35)
            return conn
        conn.close()
    raise RuntimeError("peer timeout")


def algorithm(s):
    return s.getsockopt(6, ALG, 32).split(b"\0")[0].decode("ascii")


def info(s):
    b = s.getsockopt(6, 11, 232)
    need(len(b) >= 104, "TCP_INFO")

    def val(i, fmt="I"):
        return struct.unpack_from("=" + fmt, b, i)[0]

    segs = val(156) if len(b) >= 160 else (val(136) if len(b) >= 144 else 0)
    return (
        val(100),
        segs,
        val(68),
        val(176, "Q") if len(b) >= 184 else 0,
        val(168, "Q") if len(b) >= 176 else 0,
    )


def quota(cap, flows, legacy=False, down=False):
    # Legacy: no download duel or buffer trial. At most three DL and six UL samples.
    shares = 12 if legacy else 16
    weight = 2 if legacy and down else 1
    return cap * MIB * weight // (shares * BLOCK * flows)


def worker(s, writer, limit, gate, rows, errors):
    try:
        frame = os.urandom(BLOCK) if writer else None
        need(gate.wait(10), "start timeout")
        start = clock()
        if writer:
            n = 0
            while n < limit and clock() - start < 4:
                s.sendall(frame)
                n += 1
            s.shutdown(socket.SHUT_WR)
            need(read(s, 1) == b"K", "ack")
            rows.append((start, clock(), n * BLOCK))
        else:
            n = 0
            end = start + 19
            while True:
                need(clock() < end, "transfer timeout")
                b = s.recv(BLOCK)
                if not b:
                    break
                if not n:
                    start = clock()
                n += len(b)
                need(n <= limit * BLOCK, "budget exceeded")
            need(n and n % BLOCK == 0, "truncated sample")
            rows.append((start, clock(), n))
            s.sendall(b"K")
    except BaseException as exc:
        errors.append(exc)
        s.close()


class Link(object):
    def __init__(self, relay, local, peer, cap, health, rows, legacy=False):
        self.relay, self.local, self.peer, self.cap = relay, local, peer, cap
        self.health, self.rows, self.legacy = health, rows, legacy
        self.seq = 0
        self.total = 0

    def connect(self):
        return socket.create_connection(
            (self.peer, PORT), timeout=8, source_address=(self.local, 0)
        )

    def open(self, action):
        need(self.cap in CAPS, "budget")
        with closing(socket.socket()) as srv:
            if not self.relay:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind((self.local, PORT))
                srv.listen(4)
                self.srv = srv
                print("Waiting on TCP 49378 for", self.peer, "(900s)")
                sys.stdout.flush()
            with closing(
                self.connect() if self.relay else accept(srv, self.peer, 900)
            ) as ctl:
                self.ctl = ctl
                ctl.settimeout(45)
                ctl.setsockopt(6, 1, 1)
                hello = self.exchange(v=31, cap=self.cap, legacy=self.legacy)
                need(
                    hello.get("v") == 31 and hello.get("cap") in CAPS,
                    "both ends need v3.1 / 15",
                )
                self.cap = min(self.cap, int(hello["cap"]))
                self.remote_legacy = hello.get("legacy") is True
                need(not self.remote_legacy or self.relay, "unexpected legacy relay")
                return action(self)

    def exchange(self, **kw):
        send(self.ctl, kw)
        return recv(self.ctl)

    def sample(self, down, flows, cc, label):
        self.health()
        need(self.seq < 16 and flows in (1, 2), "sample limit")
        self.seq += 1
        blocks = quota(self.cap, flows, self.legacy or self.remote_legacy, down)
        need(self.total + flows * blocks * BLOCK <= self.cap * MIB, "budget exhausted")
        key = os.urandom(16)
        tag = [self.seq, int(down), flows, cc]
        other = self.exchange(key=binascii.hexlify(key).decode("ascii"), tag=tag)
        need(other["tag"] == tag, "test order")
        if self.relay:
            key = binascii.unhexlify(other["key"].encode("ascii"))
        need(len(key) == 16, "key")
        socks = []
        try:
            for i in range(flows):
                s = self.connect() if self.relay else accept(self.srv, self.peer, 12)
                socks.append(s)
                s.settimeout(10)
                if self.relay:
                    s.sendall(key)
                else:
                    need(read(s, 16) == key, "test pairing")
            writer = self.relay != down
            if writer:
                for s in socks:
                    if cc:
                        need(cc in ("bbr", "cubic"), "unknown CC")
                        s.setsockopt(6, ALG, cc.encode("ascii"))
                    need(
                        algorithm(s) == (cc or self.current),
                        "unexpected effective congestion control",
                    )
                old = [info(s) for s in socks]
            ready = self.exchange(ready=True)
            need(ready.get("ready") is True, "not ready")
            gate = threading.Event()
            results, errors = [], []
            threads = [
                threading.Thread(
                    target=worker,
                    args=(s, writer, blocks, gate, results, errors),
                )
                for s in socks
            ]
            for t in threads:
                t.daemon = True
                t.start()
            gate.set()
            for t in threads:
                t.join(22)
            if errors:
                raise errors[0]
            need(len(results) == flows, "incomplete sample")
            size = sum(z[2] for z in results)
            elapsed = max(z[1] for z in results) - min(z[0] for z in results)
            need(size > 0 and elapsed > 0, "empty transfer")
            if writer:
                new = [info(s) for s in socks]
                delta = [sum(b[i] - a[i] for a, b in zip(old, new)) for i in range(5)]
                ack = self.exchange(
                    size=size,
                    cc=cc or self.current,
                    retr=delta[0],
                    segs=delta[1],
                    rtt=max(z[2] for z in new),
                    wnd=delta[3],
                    busy=delta[4],
                )
                stats = dict(
                    cc=cc or self.current,
                    retr=delta[0],
                    segs=delta[1],
                    rtt=max(z[2] for z in new),
                    wnd=delta[3],
                    busy=delta[4],
                )
                sec = float(ack["sec"])
                need(
                    sec <= elapsed + 0.1
                    and elapsed - sec < max(1, 6 * stats["rtt"] / 1e6),
                    "clock mismatch",
                )
            else:
                ack = self.exchange(size=size, sec=elapsed)
                stats = ack
                sec = elapsed
            need(
                ack["size"] == size
                and 0 < sec <= 30
                and stats["cc"] in ("bbr", "cubic"),
                "invalid sample",
            )
            need(
                all(
                    type(stats[k]) in (int, float) and 0 <= stats[k] < 2**40
                    for k in ["retr", "segs", "rtt", "wnd", "busy"]
                ),
                "bad counters",
            )
            self.total += size
            need(self.total <= self.cap * MIB, "traffic budget")
            pct = 100.0 * stats["retr"] / max(1, stats["segs"])
            row = dict(
                step=label,
                down=down,
                flows=flows,
                cc=stats["cc"],
                size=size,
                sec=sec,
                mbps=round(size / sec / 125000, 3),
                pct=round(pct, 5),
                retr=stats["retr"],
                segs=stats["segs"],
                rtt=round(stats["rtt"] / 1000, 3),
                wnd=round(100 * stats["wnd"] / max(1, stats["busy"]), 2),
                limit=0,
            )
            self.rows.append(row)
            if not ok(row):
                print("Insufficient sample, excluded from tuning", round(sec, 3), "s")
            print(
                label,
                flows,
                "x",
                row["cc"],
                row["mbps"],
                "Mbps",
                row["pct"],
                "% retrans",
                row["rtt"],
                "ms",
                round(size / MIB, 2),
                "MiB",
            )
            sys.stdout.flush()
            self.health()
            return row
        finally:
            for s in socks:
                s.close()


def ok(r):
    return (
        r["size"] >= MIB
        and r["segs"] >= 300
        and r["sec"] >= 0.22
        and 5 <= r["mbps"] < 100000
        and r["rtt"] > 0
    )


def close_rate(a, b):
    return min(a["mbps"], b["mbps"]) >= 0.85 * max(a["mbps"], b["mbps"])


def safe(a, b):
    return (
        ok(a)
        and ok(b)
        and b["rtt"] <= max(a["rtt"] + 8, a["rtt"] * 1.2)
        and b["pct"] <= max(a["pct"] + 0.05, a["pct"] * 1.15)
    )


def better(a, b, c, d):
    return (
        close_rate(a, d)
        and close_rate(b, c)
        and all(
            safe(x, y) and y["mbps"] >= 1.05 * x["mbps"] for x, y in [(a, b), (d, c)]
        )
        and b["mbps"] + c["mbps"] >= 1.08 * (a["mbps"] + d["mbps"])
    )


def duel(link, local_cc, allow, high):
    link.current = local_cc
    hello = link.exchange(cc=local_cc, allow=allow, high=high)
    need(hello["cc"] in ("bbr", "cubic"), "bad CC")
    series = []
    winners = []
    for down in (True, False):
        local = down != link.relay
        current = local_cc if local else hello["cc"]
        can = allow if local else hello["allow"] is True
        other = "cubic" if current == "bbr" else "bbr"
        lab = "DL" if down else "UL"
        a = link.sample(down, 1, None, "A1-" + lab)
        need(a["cc"] == current, "unexpected CC")
        win = False
        if can and ok(a):
            b = link.sample(down, 1, other, "B1-" + lab)
            if ok(b) and b["mbps"] >= a["mbps"] * 0.95 and safe(a, b):
                c = link.sample(down, 1, other, "B2-" + lab)
                d = link.sample(down, 1, None, "A2-" + lab)
                win = better(a, b, c, d)
                a = d
        series.append(a)
        winners.append(other if win else None)
    multi = []
    if (high or hello["high"] is True or max(x["wnd"] for x in series) >= 10) and all(
        ok(x) for x in series
    ):
        for down in (True, False):
            multi.append(link.sample(down, 2, None, "dual-" + ("DL" if down else "UL")))
    return series, multi, winners


def legacy(link):
    a, m, w = duel(link, "cubic", False, False)
    go = link.exchange(change=False, buffer=False)
    if go.get("change") is True:
        for down in (True, False):
            link.sample(down, 1, None, "verify-" + ("DL" if down else "UL"))
    link.exchange(done=True)
    print("Total MiB", round(link.total / MIB, 2))


if __name__ == "__main__":
    import subprocess

    ask = (
        getattr(__import__("__builtin__"), "raw_input")
        if sys.version_info[0] == 2
        else input
    )
    peer = ask("Relay IPv4: ").strip()
    addr = socket.inet_pton(socket.AF_INET, peer)
    need(0 < ord(addr[:1]) < 224 and ord(addr[:1]) != 127, "invalid peer")
    dev = subprocess.check_output(["ip", "-4", "route", "get", peer]).decode().split()
    me = dev[dev.index("src") + 1]
    cap = int(ask("MiB per link [1024]: ").strip() or "1024")
    need(peer != me and cap in CAPS, "invalid input")
    need(
        open("/proc/sys/net/ipv4/tcp_congestion_control").read().strip() == "cubic",
        "legacy mode needs cubic",
    )
    if ask("Test only, transient listener. Start [y/N]? ").strip().lower() == "y":
        Link(False, me, peer, cap, lambda: None, [], True).open(legacy)
PY_PROBE
printf '%s  %s\n' '0a8ee60c9392a7e37bce341c524b809ea2990d96d3b722b3f7f8460b1805b6eb' "$tmp/probe.py" | sha256sum -c --status || fail '文件校验失败，请以二进制模式重新上传'
cat > "$tmp/adaptive.py" <<'PY_ADAPTIVE'
"""v3.1 local decision and guarded changes for TCP endpoints."""

import sys, os, time, secrets, re, subprocess
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core as c
import compare, probe, shaper

need = c.need
DB = c.ROOT / "peer-cc.json"
TEMP = c.ROOT / "adaptive-trial.json"
UNIT = Path("/etc/systemd/system/relay-peer-cc.service")
SERVICE = """[Unit]
Description=Restore verified per-destination congestion control
Wants=network-online.target
After=network-online.target relay-tune-fq.service
Requires=relay-tune-fq.service
ConditionPathExists=/var/lib/relay-tune/peer-cc.json
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB -X utf8 /usr/local/lib/relay-tcp-menu/adaptive.py restore
[Install]
WantedBy=multi-user.target
"""


def db():
    return c.load(DB) if DB.exists() else {}


def cmd(*args, **kw):
    return c.cmd(*args, timeout=12, **kw)


def route_args(e):
    return [
        e["peer"] + "/32",
        "via",
        e["via"][0],
        "dev",
        e["via"][1],
        "src",
        e["via"][2],
        "proto",
        "static",
        "metric",
        "42731",
    ] + e["default"].get("flags", [])


def ours(e):
    rs = c.exact(e["peer"])
    if not rs:
        return False
    line = cmd("ip", "-4", "route", "show", "table", "main", "exact", e["peer"] + "/32")
    r = rs[0]
    need(
        len(rs) == 1
        and [r.get(k) for k in ("gateway", "dev", "prefsrc")] == e["via"]
        and str(r.get("metric")) == "42731"
        and r.get("protocol") == "static"
        and re.search(r"\bcongctl cubic\b", line)
        and not re.search(
            r"\b(initcwnd|mtu|advmss|rtt|lock|initrwnd|window|quickack|encap)\b", line
        ),
        "已有其他主机路由，拒绝接管",
    )
    return True


def eligible(peer, old):
    default = c.base_route(peer)
    via = c.lookup(peer)
    entry = dict(peer=peer, default=default, via=via)
    need(
        default["dev"] == via[1] and default["gateway"] == via[0] and via[2],
        "出口不一致",
    )
    if old:
        need(entry == old and ours(old), "原规则不一致")
    else:
        need(
            not c.exact(peer)
            and c.getroute("route", "get", "fibmatch", peer) == [default],
            "已有更具体路由",
        )
    return entry


def setroute(e, want):
    ip = e["peer"]
    if not want:
        if ours(e):
            cmd("ip", "-4", "route", "del", *route_args(e))
        return
    need(c.base_route(ip) == e["default"] and c.lookup(ip) == e["via"], "出口已变")
    if ours(e):
        return
    need(eligible(ip, None) == e, "出口已变")
    need(
        "cubic" in c.val("net.ipv4.tcp_available_congestion_control").split(),
        "CUBIC unavailable",
    )
    cmd("ip", "-4", "route", "add", *route_args(e), "congctl", "cubic")
    try:
        need(ours(e) and c.lookup(ip) == e["via"], "新路由未命中")
        cmd("ping", "-c", "2", "-i", "0.3", "-W", "2", ip)
    except BaseException:
        cmd("ip", "-4", "route", "del", *route_args(e), ok=False)
        raise


def unit():
    need(
        not UNIT.is_symlink() and (not UNIT.exists() or UNIT.read_text() == SERVICE),
        "外部同名服务",
    )
    if not UNIT.exists():
        c.put(UNIT, SERVICE, 0o644)
        cmd("systemctl", "daemon-reload")
    cmd("systemctl", "enable", UNIT.name)


def timer(token):
    return "relay-31-" + token


def arm(**st):
    with shaper.mutex():
        need(not TEMP.exists(), "有未恢复试验，选 16")
        t = secrets.token_hex(8)
        cmd(
            "systemd-run",
            "--unit=" + timer(t),
            "--on-active=180s",
            "--timer-property=AccuracySec=1s",
            "/usr/bin/python3",
            "-IB",
            "-X",
            "utf8",
            Path(__file__).resolve(),
            "expire",
            t,
        )
        need(
            cmd("systemctl", "is-active", timer(t) + ".timer") == "active",
            "试验保护未启动",
        )
        c.save(TEMP, dict(st, token=t))
        return t


def state(t):
    need(TEMP.exists(), "试验已过期")
    s = c.load(TEMP)
    need(
        s["token"] == t
        and cmd("systemctl", "is-active", timer(t) + ".timer") == "active",
        "保护已到期",
    )
    return s


def apply(t):
    with shaper.mutex():
        s = state(t)
        if "entry" in s:
            setroute(s["entry"], s["want"])
        else:
            for k, v in s["changes"].items():
                need(c.val(k) == s["old"][k], "原值已改变")
                cmd("sysctl", "-qw", k + "=" + v)
                need(c.val(k) == v, "缓冲未生效")


def restore_values(s):
    if "entry" in s:
        e = s["entry"]
        setroute(e, e["peer"] in db())
    else:
        for k, v in s["old"].items():
            if c.val(k) == s["changes"][k]:
                cmd("sysctl", "-qw", k + "=" + v)
            need(c.val(k) == v, "外部已改动缓冲区，请核对")


def finish(t, save=False):
    with shaper.mutex():
        if not TEMP.exists() or c.load(TEMP)["token"] != t:
            need(not save, "试验已过期")
            return
        s = state(t) if save else c.load(TEMP)
        if save and "entry" in s:
            e = s["entry"]
            peer = e["peer"]
            need(ours(e) == s["want"] and c.lookup(peer) == e["via"], "规则漂移")
            records = db()
            if s["want"]:
                unit()
                records[peer] = e
            else:
                records.pop(peer, None)
            c.save(DB, records)
        else:
            restore_values(s)
        TEMP.unlink()
        cmd("systemctl", "stop", timer(t) + ".timer", ok=False)


def remove(peer):
    with shaper.mutex():
        need(not TEMP.exists(), "请先恢复")
        records = db()
        e = records.pop(peer)
        setroute(e, False)
        try:
            c.save(DB, records)
        except BaseException:
            setroute(e, True)
            raise


def cleanup():
    if TEMP.exists():
        finish(c.load(TEMP)["token"])
    for p in list(db()):
        remove(p)
    if UNIT.exists() and UNIT.read_text() == SERVICE:
        cmd("systemctl", "disable", UNIT.name)
        UNIT.unlink()
        cmd("systemctl", "daemon-reload")


def restore():
    if TEMP.exists():
        finish(c.load(TEMP)["token"])
    with shaper.mutex():
        paths = {p["ip"]: p["dev"] for p in c.load(c.ACTIVE)["paths"]}
        errors = []
        for ip, e in db().items():
            try:
                need(paths.get(ip) == e["via"][1], "对端已移除")
                setroute(e, True)
            except (
                RuntimeError,
                ValueError,
                OSError,
                subprocess.SubprocessError,
            ) as err:
                errors.append(ip + " " + str(err))
        need(not errors, " / ".join(errors))


def candidate(peer, multi, solo):
    if not multi or not all(probe.ok(x) for x in multi + solo):
        return None
    a = c.load(c.ACTIVE)
    if a["role"] != "relay":
        return None
    import menu
    import copy

    p = copy.deepcopy(a)
    line = next(x for x in p["paths"] if x["ip"] == peer)
    line.update(
        down=multi[0]["mbps"],
        up=multi[1]["mbps"],
        sample_time=time.time(),
        sample_type="v3.1 dual",
    )
    m = c.read("/proc/meminfo")
    avail = int(re.search(r"MemAvailable:\s+(\d+)", m)[1]) * 1024
    avail = min(a["available"], avail)
    cg = Path("/sys/fs/cgroup")
    if (cg / "memory.max").exists() and c.read(cg / "memory.max").isdigit():
        avail = min(
            avail, int(c.read(cg / "memory.max")) - int(c.read(cg / "memory.current"))
        )
    if avail < 192 * probe.MIB:
        return None
    slots = max(a["flows"], menu.slots("relay", len(p["paths"])))
    p.update(
        c.calc(
            "relay",
            p["paths"],
            slots,
            a["memory"],
            avail,
            os.sysconf("SC_PAGE_SIZE"),
            a["config"],
            "both",
        )
    )
    p.update(available=avail, flows=slots)
    for i, k in enumerate(["net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem"]):
        if multi[i]["mbps"] < solo[i]["mbps"] * 1.15:
            p["changes"].pop(k, None)
        if k in p["changes"]:
            lo, init, limit = p["changes"][k].split()
            old = a["config"][k]
            p["old"][k] = old
            p["changes"][k] = f"{lo} {init} {min(int(limit), 2 * int(old.split()[2]))}"
    if not p["changes"]:
        return None
    # Leave room below the kernel pressure watermark for other traffic.
    pressure = int(c.val("net.ipv4.tcp_mem").split()[1])
    used = int(
        re.search(r"^TCP: .*?\bmem (\d+)", c.read("/proc/net/sockstat"), re.M)[1]
    )
    ceiling = (pressure * 4 // 5 - used) * os.sysconf("SC_PAGE_SIZE")
    demand = slots * sum(
        int(p["changes"].get(k, a["config"][k]).split()[2])
        for k in ("net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem")
    )
    if demand > ceiling:
        print("TCP 内存水位余量不足，跳过缓冲增长")
        return None
    return p


def guard_health(base):
    cur = c.pressures()
    need(
        all(cur[k] == base[k] for k in ("abort", "hits", "drops")),
        "出现 TCP 内存压力、中止或乱序丢弃",
    )
    need(
        int(re.search(r"MemAvailable:\s+(\d+)", c.read("/proc/meminfo"))[1]) > 98304,
        "内存余量不足",
    )


def unchanged(a, b):
    return probe.safe(a, b) and b["mbps"] >= 0.97 * a["mbps"]


def buffer_ok(old, multi, one, two, repeat, directions=(0, 1)):
    if not all(unchanged(x, y) for x, y in zip(old + multi + old, one + two + repeat)):
        return False
    if not all(probe.close_rate(x, y) for x, y in zip(one, repeat)):
        return False
    return any(
        min(one[i]["mbps"], repeat[i]["mbps"]) >= 1.05 * old[i]["mbps"]
        and two[i]["mbps"] >= 1.03 * multi[i]["mbps"]
        for i in directions
    )


def session(link, report, line):
    peer = link.peer
    report["cap"] = link.cap
    old = db().get(peer)
    current = "cubic" if old else "bbr"
    notes = report["summary"]
    entry = None
    try:
        entry = eligible(peer, old)
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        if old:
            raise
        notes.append("仅测速，不改路由 " + str(exc)[:140])
    can = bool(
        entry
        and {"bbr", "cubic"}
        <= set(c.val("net.ipv4.tcp_available_congestion_control").split())
    )
    if shaper.records().get(peer):
        can = False
    if not can:
        notes.append("本端不参与拥塞算法切换")
    solo, multi, w = probe.duel(link, current, can, line["ms"] >= 30)
    if not all(probe.ok(x) for x in solo):
        notes.append("存在不足 0.22 秒或数据不足的基线，不作为持续吞吐或调优依据")
    notes.append(
        "本端原算法 "
        + current
        + "；候选 "
        + ("cubic" if current == "bbr" else "bbr")
        + (" 通过初选" if w[int(link.relay)] else " 未通过或不适用")
    )
    notes.append("单流下载/上传 %.2f / %.2f Mbps" % (solo[0]["mbps"], solo[1]["mbps"]))
    if multi:
        notes.append(
            "双流下载/上传 %.2f / %.2f Mbps" % (multi[0]["mbps"], multi[1]["mbps"])
        )
    i = int(link.relay)
    target = w[i]
    change = bool(target and can)
    plan = None
    if not any(w) and not link.remote_legacy and link.relay:
        plan = candidate(peer, multi, solo)
    other = link.exchange(change=change, buffer=bool(plan))
    trial_cc = change or other.get("change") is True
    trial_buf = bool(plan) or (not link.relay and other.get("buffer") is True)
    need(not (trial_cc and trial_buf), "不叠加试验")
    token = None
    try:
        result = "保留原设置"
        reason = "未满足重复收益、样本或缓冲增长条件"
        if trial_cc:
            if change:
                token = arm(entry=entry, want=target == "cubic")
                apply(token)
                link.current = target
            check = [
                link.sample(d, 1, None, "verify-" + ("DL" if d else "UL"))
                for d in (True, False)
            ]
            passed = all(
                unchanged(a, b)
                and (not t or (b["cc"] == t and b["mbps"] >= 1.03 * a["mbps"]))
                for a, b, t in zip(solo, check, w)
            )
            reason = "新连接已复核" if passed else "新连接收益不足或反向性能下降"
        elif trial_buf:
            if plan:
                changes = plan["changes"]
                notes.append("候选缓冲 " + str(changes))
                token = arm(changes=changes, old={k: plan["old"][k] for k in changes})
                apply(token)
            sets = []
            rejected = False
            for n, phase in [(1, "buf1"), (2, "buf-dual"), (1, "buf2")]:
                part = []
                for d in (True, False):
                    row = link.sample(d, n, None, phase + ("-DL" if d else "-UL"))
                    part.append(row)
                    if not unchanged((solo if n == 1 else multi)[int(not d)], row):
                        rejected = True
                        break
                if rejected:
                    break
                sets.append(part)
            dirs = [
                i
                for i, k in enumerate(("net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem"))
                if not plan or k in plan["changes"]
            ]
            passed = not rejected and buffer_ok(solo, multi, *sets, directions=dirs)
            reason = (
                "缓冲复核通过"
                if passed
                else (
                    "吞吐、重传、时延或样本不合格，提前结束"
                    if rejected
                    else "单流或双流复核未通过"
                )
            )
        else:
            passed = False
        link.health()
        peer_done = link.exchange(done=True, passed=passed)
        need(peer_done.get("done") is True, "对端未完成")
        if not link.remote_legacy:
            if passed and not peer_done.get("passed"):
                reason = "对端复核未通过"
            passed = passed and peer_done.get("passed") is True
        if token and passed:
            if plan:
                import menu

                finish(token, True)
                token = None
                menu.refresh(plan)
                result = "保存缓冲上限"
            else:
                c.verify()
                finish(token, True)
                token = None
                result = "本端发送 " + target
        elif token:
            result = "自动撤回"
        elif passed:
            reason += "，本端无变更，对端状态以其报告为准"
        report.update(result=result, reason=reason)
    finally:
        if token:
            finish(token)


def run(role, local, line, cap):
    peer = line["ip"]
    baseline = c.pressures()
    r = dict(
        peer=peer,
        role=role,
        cap=cap,
        time=time.time(),
        rows=[],
        summary=[],
        result="未完成",
        reason="请核对本端状态",
        version=31,
    )
    start = compare.counters(line["dev"])
    link = probe.Link(
        role == "relay", local, peer, cap, lambda: guard_health(baseline), r["rows"]
    )
    try:
        link.open(lambda l: session(l, r, line))
    except BaseException as exc:
        r["reason"] = str(exc)[:180] or "中断"
        raise
    finally:
        r["wire"] = [
            max(0, y - x) for x, y in zip(start, compare.counters(line["dev"]))
        ]
        compare.archive(r)
        compare.show(r)


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["restore"]:
        restore()
    elif len(sys.argv) == 3 and sys.argv[1] == "expire":
        finish(sys.argv[2])
    else:
        raise SystemExit(2)
PY_ADAPTIVE
printf '%s  %s\n' '84917c96a0cf9c37b81f6eec5c836126bea81a2e94047eb2a6feaed7283ef4a5' "$tmp/adaptive.py" | sha256sum -c --status || fail '文件校验失败，请以二进制模式重新上传'
cat > "$tmp/menu.py" <<'PY_MENU'
"""中文控制台。请通过 tcp.sh 安装。"""

import argparse
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
import compare
import adaptive as ad
import core as c
import shaper as sh
from duplex import measure, parse_peers, receive_batch

R = c.ROOT
PENDING = R / "menu-pending.json"
LAST = R / "menu-results.json"
UNIT = Path("/etc/systemd/system/relay-tune-menu-resume.service")
TRIAL = R / "trial.json"
NAMES = {"relay": "中转", "landing": "落地"}
need = c.need
cmd = c.cmd
ERRORS = (
    RuntimeError,
    ValueError,
    OSError,
    KeyError,
    TypeError,
    IndexError,
    subprocess.SubprocessError,
)


def yes(s):
    return input(s + " [y/N] ").strip().lower() in ("y", "yes", "是")


def title(s):
    print(("\033[1;36m" + s + "\033[0m") if sys.stdout.isatty() else s)


def state():
    return c.load(c.STATE) if c.STATE.exists() else {}


def active():
    return c.load(c.ACTIVE) if c.ACTIVE.exists() else {}


def deps():
    missing = [
        p
        for k, p in {
            "curl": "curl",
            "ip": "iproute2",
            "tc": "iproute2",
            "ping": "iputils-ping",
            "sysctl": "procps",
            "lsinitramfs": "initramfs-tools",
        }.items()
        if not shutil.which(k)
    ]
    if not (shutil.which("gpgv") or shutil.which("sqv")):
        missing.append("gpgv")
    if not Path("/etc/ssl/certs/ca-certificates.crt").exists():
        missing.append("ca-certificates")
    if missing:
        print("补齐依赖", *sorted(set(missing)))
        for args in [
            ["update"],
            [
                "install",
                "--no-remove",
                "--no-install-recommends",
                "-y",
                *sorted(set(missing)),
            ],
        ]:
            subprocess.run(["apt-get", *args], check=True, timeout=600)
    need(
        all(
            shutil.which(x)
            for x in ("update-grub", "grub-reboot", "grub-editenv", "systemctl")
        ),
        "需要 Debian BIOS GRUB 和 systemd",
    )


def local_ip(peer):
    local = json.loads(cmd("ip", "-j", "-4", "route", "get", peer))[0].get("prefsrc")
    need(
        local and local != peer and not ipaddress.IPv4Address(local).is_loopback,
        "不能填本机地址，请填写对端直连 IPv4",
    )
    return local


def monitor():
    before = c.pressures()

    def health():
        after = c.pressures()
        need(after["abort"] == before["abort"], "检测到内存导致的 TCP 中止")
        avail = int(re.search(r"MemAvailable:\s+(\d+)", c.read("/proc/meminfo"))[1])
        need(avail > 64 * 1024, "可用内存低，已停止")

    return health


def run_pair(role, peer):
    local = local_ip(peer)
    print(f"\n  {local} ⇄ {peer}   下载为落地发往中转")
    rates = measure(role, local, peer, monitor())
    return {"ip": peer, "down": rates[0], "up": rates[1], "time": time.time()}


def sample(role, peers, previous=None):
    records = {
        r["ip"]: r
        for r in previous or []
        if r["ip"] in peers and 0 <= time.time() - r["time"] < 3600
    }
    todo = [x for x in peers if x not in records]
    if records:
        print("  复用中断批次已完成的样本", *records)

    def keep(row):
        records[row["ip"]] = row
        c.save(
            LAST,
            {
                "role": role,
                "peers": peers,
                "rows": [records[ip] for ip in peers if ip in records],
            },
        )

    if role == "landing" and len(todo) > 1:
        addresses = {local_ip(ip) for ip in todo}
        need(
            len(addresses) == 1,
            "多个中转须使用本机同一 IPv4，或先配置一个再用 11 逐台追加",
        )

        def record(ip, rates):
            keep({"ip": ip, "down": rates[0], "up": rates[1], "time": time.time()})

        receive_batch(addresses.pop(), todo, monitor(), record)
    else:
        for peer in todo:
            keep(run_pair(role, peer))
    return [records[ip] for ip in peers]


def slots(role, n):
    # Conservative budget for proxy TCP legs; not a count of users.
    return max(4, min(64, max(2 * (os.cpu_count() or 1), 4 * n)))


def plan(job, previous=None):
    role = job["role"]
    rows = job["rows"]
    stored = previous["paths"] if previous else []
    need(
        rows and all(0 <= time.time() - r["time"] < 86400 for r in rows),
        "样本超过 24 小时，请重新配对测速",
    )
    a = argparse.Namespace(
        role=role,
        peer=[(p["ip"], p["down"], p["up"]) for p in rows],
        flows=max(
            slots(role, len(rows) + len(stored)), previous["flows"] if previous else 0
        ),
        limited="both",
        retain=c.STATE.exists() and not c.ACTIVE.exists(),
    )
    p = c.makeplan(a, stored)
    for path, row in zip(p["paths"][len(stored) :], rows):
        path["sample_time"] = row["time"]
    print(
        f"  {NAMES[role]} · {p['cpus']} vCPU · {p['memory'] // 1048576} MiB · 按 {p['flows']} 条大流估算"
    )
    for r in p["paths"][len(stored) :]:
        print(
            f"  {r['ip']}   下载 {r['down']} / 上传 {r['up']} Mbps   RTT {r['ms']:.1f} ms"
        )
    for key, desc in (("rx", "接收"), ("tx", "发送")):
        d = p["sizing"][key]
        print(
            f"  {desc}上限  {d['current_max'] / 1048576:.2f} → {max(d['candidate'], d['current_max']) / 1048576:.2f} MiB"
        )
    return p


def refresh(p, previous=None):
    # Never undo an active installation just to apply fresh samples.
    a = active()
    if previous is not None:
        need(a == previous and p["paths"][:-1] == a["paths"], "旧清单已变，停止更新")
    need(
        a["role"] == p["role"] and set(a["queues"]) == set(p["queues"]),
        "角色或网卡已变，不能覆盖已有部署",
    )
    need(not c.IW_STATE.exists() and not TRIAL.exists(), "请先结束下载窗口和内存试验")
    c.verify()
    need(
        all(c.sha(f) == h for f, h in a["files"].items()), "外部更改了现有文件，已停止"
    )
    need(
        not set(p["changes"]) - {"net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem"},
        "出现意外配置",
    )
    need(
        (set(sh.records()) | set(ad.db())).issubset({r["ip"] for r in p["paths"]}),
        "请先用 14 / 16 解除即将移除的对端整形",
    )
    new = copy.deepcopy(a)
    for key in (
        "paths",
        "flows",
        "sizing",
        "memory",
        "available",
        "cpus",
        "budget_bytes",
        "per_buffer_cap",
    ):
        new[key] = p[key]
    new["changes"].update(p["changes"])
    new["config"].update(p["changes"])
    text = "# relay-tune v2\n" + "".join(
        f"{k} = {v}\n" for k, v in new["config"].items()
    )
    old = c.SYS.read_bytes()
    if p["changes"]:
        new["files"][str(c.SYS)] = hashlib.sha256(text.encode()).hexdigest()
    else:
        print("  当前缓冲上限已足够或受内存预算约束，仅更新线路记录和预算。")
    c.save(R / "menu-before-refresh.json", a)
    try:
        for k, v in p["changes"].items():
            cmd("sysctl", "-q", "-w", k + "=" + v)
        if p["changes"]:
            c.put(c.SYS, text, 0o644)
        c.save(c.ACTIVE, new)
        c.verify()
    except BaseException:
        if p["changes"]:
            c.put(c.SYS, old, 0o644)
        c.save(c.ACTIVE, a)
        for k in p["changes"]:
            cmd("sysctl", "-q", "-w", k + "=" + p["old"][k])
        raise
    print("已更新。保留原内核、队列、TCP 总内存和未涉及的参数。")


def add_peer(role):
    relay = role == "relay"
    other = "落地" if relay else "中转"
    here = NAMES[role]
    a = active()
    need(
        a.get("role") == role and a.get("paths"),
        f"仅限已配置的{here}。首次安装请用 {1 if relay else 2}。",
    )
    need(
        not PENDING.exists() and state().get("phase") == "committed", "请先完成本机验收"
    )
    need(not TRIAL.exists() and not c.IW_STATE.exists(), "请先结束独立试验")
    saved = {str(ipaddress.IPv4Address(r["ip"])) for r in a["paths"]}
    need(len(saved) == len(a["paths"]), "现有清单含重复地址，请先核对")
    need(len(saved) < 16, "已达 16 台对端上限，本次未测速")
    print(f"已配置 {len(saved)} 台。保留历史速率和 RTT，只测新增的一台。")
    if relay:
        print("落地新装选 2，已装落地追加本中转选 11，已登记本中转选 3。")
    else:
        print(
            "本机将等待新中转。新装中转选 1，已有中转追加本落地选 10，已登记本落地选 3。"
        )
    ips = parse_peers(input(f"新增{other} IPv4：").strip(), role)
    need(len(ips) == 1, "每次追加一个 IPv4 地址")
    peer = ips[0]
    need(peer not in saved, "该地址已登记，未重复测速。选 9 查看记录。")
    c.verify()
    need(all(c.sha(f) == h for f, h in a["files"].items()), "原配置被外部修改，未测速")
    dev = c.iface(peer)
    need(dev in a["queues"], "新增线路未使用现有出口网卡，未测速")
    if not yes(f"仅测 {peer} 并更新{here}？每端收发合计最多 1 GiB 载荷"):
        return
    row = run_pair(role, peer)
    p = plan({"role": role, "rows": [row]}, a)
    need(p["paths"][-1]["dev"] == dev, "测速期间出口网卡改变")
    refresh(p, a)
    print(f"✓ 已加入 {peer}，现有 {len(p['paths'])} 台。本机无需重启，选 9 查看清单。")


def show_results():
    paths = active().get("paths", [])
    need(paths or LAST.exists(), "还没有测速记录")
    if paths:
        title(f"当前生效的对端（{len(paths)} 台）")
        for r in paths:
            stamp = (
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["sample_time"]))
                if r.get("sample_time")
                else "旧版记录，时间未知"
            )
            print(
                f"  {r['ip']}  下载 {r['down']} / 上传 {r['up']} Mbps  RTT {r['ms']:.1f} ms  {stamp}"
            )
    if LAST.exists():
        title("上一次常规测速批次（选项 1 / 2 / 3，追加不覆盖此记录）")
        for r in c.load(LAST)["rows"]:
            print(
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["time"])),
                r["ip"],
                f"下载 {r['down']} / 上传 {r['up']} Mbps",
            )


def resume_unit():
    # Run only while pending, never reboot or commit automatically.
    text = f"""[Unit]
Description=Relay TCP configuration after a single test boot
Wants=network-online.target
After=network-online.target systemd-sysctl.service ssh.service gost.service haproxy.service xboard-node.service
ConditionPathExists={PENDING}
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB -X utf8 {BASE}/menu.py --resume
TimeoutStartSec=8min
[Install]
WantedBy=multi-user.target
"""
    need(
        not UNIT.is_symlink() and (not UNIT.exists() or UNIT.read_text() == text),
        "恢复服务已被修改，请先核查",
    )
    c.put(UNIT, text, 0o644)
    cmd("systemctl", "daemon-reload")
    cmd("systemctl", "enable", UNIT.name)


def finish_job():
    if UNIT.exists():
        need(
            not UNIT.is_symlink() and f"{BASE}/menu.py --resume" in UNIT.read_text(),
            "恢复服务内容已改变",
        )
        cmd("systemctl", "disable", UNIT.name)
        UNIT.unlink()
        cmd("systemctl", "daemon-reload")
    PENDING.unlink(missing_ok=True)


def apply_boot(job, background):
    st = state()
    need(
        st.get("phase") in ("armed", "committed") and platform.release() == st["new"],
        "未进入目标内核，不应用参数",
    )
    if not c.ACTIVE.exists():
        if "bbr" not in c.val("net.ipv4.tcp_available_congestion_control").split():
            cmd("modprobe", "tcp_bbr")
        need(c.read("/sys/module/tcp_bbr/version") == "3", "未检测到 BBRv3，停止")
        for n in range(6 if background else 1):
            try:
                p = plan(job)
                need(
                    all(
                        cmd("systemctl", "is-active", x, ok=False) == "active"
                        for x in st["services"]
                    ),
                    "原服务未就绪",
                )
                break
            except ERRORS:
                if not background or n == 5:
                    raise
                time.sleep(8)
        c.apply(p)
    c.verify()
    if background:
        print("基础调优已生效，登录后运行 tcp2 验收。")
        return
    if st["phase"] == "armed":
        if not yes("SSH、实际节点和双向业务均正常，永久使用这个内核？"):
            print("暂未提交。暂勿重启，确认后运行 tcp2，异常可选 8 回退。")
            return
        c.kernel("commit")
    finish_job()
    print("✓ 安装完成，已验证 BBRv3、FQ、参数和受监控服务。")


def proceed(background=False):
    job = c.load(PENDING)
    st = state()
    if background:
        if not c.ACTIVE.exists():
            apply_boot(job, True)
        return
    if not st:
        need(not c.ACTIVE.exists(), "已有其他部署")
        print("安装官方 XanMod LTS 并保留原内核，请勿断开终端…")
        c.stage()
        st = state()
    if platform.release() == st["new"]:
        apply_boot(job, False)
        return
    need(not c.ACTIVE.exists(), "正在旧内核上运行，曾应用的配置仍存在，请先检查并回退")
    need(st["phase"] in ("armed", "staged", "fallback"), "安装状态异常，请检查内核状态")
    if not yes("准备单次启动，确认有救援控制台且另一端在线。现在重启本机？"):
        print("保留进度，稍后输入 tcp2 继续。")
        return
    resume_unit()
    c.kernel("arm")
    print("即将重启。重新登录后运行 tcp2 完成验收。", flush=True)
    cmd("systemctl", "reboot")
    raise SystemExit(0)


def start(role, repeat=False):
    a = active()
    need(
        not PENDING.exists() or repeat, "存在待完成的安装，请选 4 继续，或选 3 重新测速"
    )
    if a:
        need(a["role"] == role, "该机已部署其他角色，拒绝覆盖")
        if not repeat:
            need(not c.IW_STATE.exists() and not TRIAL.exists(), "请先结束试验再调整")
            c.verify()
    old = c.load(LAST) if LAST.exists() else {}
    peers = [x["ip"] for x in a.get("paths", [])] if a else []
    if old.get("role") == role and (repeat or not a):
        peers = old.get("peers", peers)
    default = " ".join(peers)
    extra = 10 if role == "relay" else 11
    if a and not repeat:
        print(f"当前操作会重测完整清单。仅新增一台请返回菜单选 {extra}。")
    raw = input(
        (
            "落地 IPv4，多个用空格分隔"
            if role == "relay"
            else "中转 IPv4，多个用空格分隔"
        )
        + (f" [{default}]" if default else "")
        + "："
    ).strip()
    peers = parse_peers(raw or default, role)
    if a and not repeat:
        need(
            (set(sh.records()) | set(ad.db())).issubset(set(peers)),
            "先用 14 / 16 解除即将移除的整形",
        )
        missing = {r["ip"] for r in a["paths"]} - set(peers)
        if missing:
            print(f"本次清单遗漏 {len(missing)} 台。仅新增请使用 {extra}。")
            need(
                input("确需移除遗漏的记录并重测完整新清单，请输入 REPLACE：").strip()
                == "REPLACE",
                "已取消，原清单未变",
            )
    if PENDING.exists():
        need(c.load(PENDING)["role"] == role and not a, "请先完成已有部署")
    reuse = (
        old.get("rows")
        if not repeat
        and peers == old.get("peers")
        and len(old.get("rows", [])) < len(peers)
        else []
    )
    print(
        f"  {NAMES[role]} · {len(peers)} 条线路 · 每条双向合计最多 1 GiB 载荷，可能短时跑满。"
    )
    print(
        "  仅测速，保留配置。"
        if repeat
        else (
            "  更新本机缓冲预算，保留原内核和总内存。"
            if a
            else "  自动补依赖、测速、安装内核和调优。重启前另行确认。"
        )
    )
    if not yes("开始？"):
        return
    deps()
    if not a and not repeat:
        need(
            not Path("/sys/firmware/efi").exists()
            and cmd("findmnt", "-no", "FSTYPE", "-T", "/boot/grub") == "ext4",
            "仅支持 BIOS GRUB + ext4",
        )
    rows = sample(role, peers, reuse)
    job = {"role": role, "rows": rows}
    if repeat and not PENDING.exists():
        print("已记录本次结果。未修改网络配置。")
        return
    if repeat:
        c.save(PENDING, job)
        print("已更新待安装任务的样本，请选 4 继续。")
        return
    p = plan(job)
    if a:
        refresh(p)
    else:
        c.save(PENDING, job)
        proceed()


def diagnostic():
    need(c.ACTIVE.exists(), "还未应用基础配置")
    a = active()
    need(a["role"] == "landing", "请在落地机操作")
    if c.IW_STATE.exists():
        info = c.load(c.IW_STATE)
        if info["phase"] == "trial" and yes(
            "已确认短文件提速、上传和稳定性均正常，保存？"
        ):
            with locked():
                c.download("save-download", argparse.Namespace(validated=True))
                cmd("systemctl", "start", c.IW_UNIT.name)
        elif yes("撤销窗口设置？"):
            with locked():
                c.download("undo-download", None)
    else:
        peer = a["paths"][0]["ip"]
        if len(a["paths"]) > 1:
            for n, path in enumerate(a["paths"], 1):
                print(f"{n}. {path['ip']}  RTT {path['ms']:.1f} ms")
            idx = int(input("选择一台中转的序号（一次仅一个窗口目标）："))
            need(1 <= idx <= len(a["paths"]), "序号无效")
            peer = a["paths"][idx - 1]["ip"]
        if yes(f"仅试用发往 {peer} 的 32 段窗口？15 分钟未保存自动撤销"):
            with locked():
                c.download(
                    "trial-download",
                    argparse.Namespace(relay_ip=peer, cwnd=32, download_cc="inherit"),
                )
    c.verify()


def memory():
    need(c.ACTIVE.exists() and not c.IW_STATE.exists(), "需要基础配置且无窗口试验")
    if TRIAL.exists():
        if yes("已验证内存试验效果，确认保存？"):
            c.memory("save-memory")
        elif yes("撤销内存试验？"):
            c.memory("cancel-memory")
    elif "net.ipv4.tcp_mem" in active()["config"]:
        print("已使用经验证的 TCP 总内存配置，不覆盖。")
    elif yes("观察现有流量 30 秒，仅当同时出现内存压力和乱序丢包时建议调整？"):
        c.memory("observe")
        time.sleep(30)
        c.memory("plan-memory")
        if yes("临时应用？测试后再次选 7 保存或撤销，内存试验无自动计时回退"):
            c.memory("trial-memory")


def auto_peer(adapt=False):
    a = active()
    need(
        a and state().get("phase") == "committed" and not PENDING.exists(),
        "先在双方完成基础安装及选项 4 验收",
    )
    need(
        not TRIAL.exists() and not c.IW_STATE.exists() and not sh.TEMP.exists(),
        "请先结束 6 / 7 的试验或用 14 恢复",
    )
    c.verify()
    role = a["role"]
    paths = a["paths"]
    title(
        "按对端选算法与自适应双流 · 先落地后中转，两端均选 15"
        if adapt
        else "下载与重传自动对照 · 先落地后中转，两端均选 12"
    )
    for i, p in enumerate(paths, 1):
        print(f"  {i}. {p['ip']}   RTT {p['ms']:.1f} ms   历史下载 {p['down']} Mbps")
    if len(paths) > 1:
        answer = input(
            "对端序号" + ("，全部输入 all" if role == "relay" else "") + "："
        ).strip()
        if answer != "all" or role != "relay":
            i = int(answer)
            need(1 <= i <= len(paths), "无效序号")
            paths = [paths[i - 1]]
    print("每条线路双向有效载荷预算。样本不足会放弃变更，预算不含重传和协议开销。")
    cap = int(input("256 / 512 / 1024 / 2048 / 4096 MiB [1024]：").strip() or "1024")
    need(cap in compare.CAPS, "预算不在可选范围内")
    print(
        f"{len(paths)} 条线路，本机载荷合计最多 {cap * len(paths)} MiB。测试可能短时跑满带宽。"
    )
    print(
        "试验会按对端验证 TCP 算法，可能调整中转全机收发缓冲上限及目标 /32 路由。达标后自动保存。"
        if adapt
        else "试验期间，落地发往所选中转 IP 的全部 IPv4 TCP 共用候选速率；达标后自动保存。"
    )
    if not yes("开始自动测试？"):
        return
    for p in paths:
        peer = p["ip"]
        need(c.iface(peer) == p["dev"], "出口改变")
        print(f"正在配对 {peer} …")
        if adapt:
            ad.run(role, local_ip(peer), p, cap)
        else:
            compare.run(role, local_ip(peer), peer, cap, p["dev"], monitor())
    print("完成。选 13 查看本机报告，选 14 管理整形，选 16 管理拥塞算法。")


def reports():
    paths = sorted(compare.REPORT.glob("*.json"), reverse=True)[:30]
    need(paths, "尚无专项测试记录")
    for i, path in enumerate(paths, 1):
        r = c.load(path)
        print(
            i,
            time.strftime("%Y-%m-%d %H:%M", time.localtime(r["time"])),
            r["peer"],
            r["result"],
            r["reason"],
        )
    no = int(input("查看报告序号 [1]：").strip() or "1")
    need(1 <= no <= len(paths), "无效序号")
    report = c.load(paths[no - 1])
    for row in report["rows"]:
        if report.get("version") == 31:
            print(
                f"  {row['flows']} 流 · {row['cc']} · 窗口受限 {row['wnd']:.1f}% · {compare.describe(row)}"
            )
            continue
        print(f"  {row['limit'] or '不限'} · {compare.describe(row)}")
    compare.show(report)
    print("文件", paths[no - 1])


def manage():
    need(active().get("role") == "landing", "请在落地机管理下载整形")
    if sh.TEMP.exists():
        if yes("有未完成试验，恢复最近已提交状态？"):
            sh.finish(sh.trial()["token"])
        return
    db = sh.records()
    if not db:
        print("没有已保存的对端整形。")
        return
    peers = list(db)
    for i, e in enumerate(db.values(), 1):
        try:
            sh.verify(e)
            status = "生效"
        except ERRORS as exc:
            status = "未通过核对 " + str(exc)
        print(f"{i}. {e['peer']} · {e['dev']} · {e['rate']} Mbps · {status}")
    key = input("输入序号单独解除，输入 r 重建已保存规则，回车返回：").strip()
    if not key:
        return
    if key == "r":
        if yes("仅重建已保存的规则？"):
            sh.restore()
        return
    idx = int(key)
    need(1 <= idx <= len(peers), "无效序号")
    peer = peers[idx - 1]
    if yes(f"仅解除发往 {peer} 的整形，不改其他线路？"):
        sh.remove(peer)
        print("已解除。")


def manage_cc():
    if ad.TEMP.exists():
        if yes("恢复未完成的临时配置？"):
            ad.finish(c.load(ad.TEMP)["token"])
        return
    a = active()
    need(a, "请先完成基础配置")
    db = ad.db()
    for n, path in enumerate(a["paths"], 1):
        ip = path["ip"]
        status = "默认 BBR"
        if ip in db:
            try:
                status = (
                    "CUBIC 生效"
                    if ad.ours(db[ip]) and c.lookup(ip) == db[ip]["via"]
                    else "待恢复"
                )
            except ERRORS:
                status = "外部路由冲突"
        elif c.exact(ip):
            status = "外部路由，请核对"
        print(n, ip, status)
    print(
        "TCP 接收/发送自动上限（每个连接按需使用）",
        *[
            round(int(c.val(k).split()[2]) / 1048576, 2)
            for k in ("net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem")
        ],
        "MiB",
    )
    print(
        "TCP 内存水位（页）", c.val("net.ipv4.tcp_mem"), " · 大流预算估值", a["flows"]
    )
    if not db:
        return
    key = input("输入序号解除指定 CUBIC 规则，r 恢复，回车退出：").strip()
    if key == "r":
        if yes("仅重建本工具的规则？"):
            ad.restore()
    elif key:
        n = int(key)
        need(1 <= n <= len(a["paths"]), "序号无效")
        peer = a["paths"][n - 1]["ip"]
        need(peer in db, "该目标没有本工具的算法规则")
        if yes(f"解除 {peer} 的规则，让新连接使用全局默认算法？"):
            ad.remove(peer)


def rollback():
    need(c.STATE.exists() or PENDING.exists(), "没有可回退的任务")
    if yes("取消安装、撤回本工具的全部调优，恢复旧内核为默认项？"):
        ad.cleanup()
        sh.cleanup()
        finish_job()
        if c.ACTIVE.exists():
            c.undo()
        if c.STATE.exists():
            c.kernel("fallback")
            if yes("现在重启进入旧内核？"):
                cmd("systemctl", "reboot")
                raise SystemExit(0)


def panel():
    a = active()
    st = state()
    title("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    title("  TCP 网络优化   v3.1    XanMod LTS · BBRv3 · FQ")
    print("  系统", platform.release(), "  ", os.cpu_count(), "vCPU")
    print(
        "  角色",
        NAMES.get(a.get("role"), "未应用"),
        "  内核状态",
        st.get("phase", "未安装"),
        "  拥塞控制",
        c.read("/proc/sys/net/ipv4/tcp_congestion_control"),
    )
    if sh.records():
        print("  已整形", len(sh.records()), "条下载线路 · 选 14 管理")
    if PENDING.exists():
        print("  待完成任务 · 选 4 继续")
    if TRIAL.exists() or c.IW_STATE.exists():
        print("  有独立试验或窗口配置，请查看 6 / 7")
    title("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    print("""  1. 中转一键安装 / 优化      2. 落地一键安装 / 优化
  3. 仅双向测速               4. 继续安装 / 重启后验收
  5. 状态与验证               6. 落地下载窗口试验
  7. TCP 总内存观察与试调     8. 撤销调优 / 回退内核
  9. 线路清单与测速记录      10. 新增落地（仅测新 IP）
 11. 新增中转（仅测新 IP）   12. 下载提速与重传自动对照
 13. 前后对比与流量报告      14. 对端整形管理 / 单独解除
 15. 自适应多流与算法优选    16. 目标算法 / 缓冲状态 / 解除
  0. 退出
  首次先落地 2 后中转 1。已验收线路两端选 15，先落地后中转。""")


@contextmanager
def locked(name="lock"):
    with open(R / name, "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("另一个任务正在执行，等待自动配置完成后再试")
        yield


def dispatch(k):
    if ad.TEMP.exists() and k not in ("8", "9", "13", "16"):
        raise RuntimeError("先用 16 恢复自适应试验")
    if k == "6":
        need(not ad.db(), "请先用 16 解除算法路由")
    if sh.TEMP.exists() and k not in ("5", "8", "9", "13", "14"):
        raise RuntimeError("有未结束的整形试验，请用 14 恢复")
    if k in ("1", "2"):
        start("relay" if k == "1" else "landing")
    elif k == "3":
        a = active() or (c.load(PENDING) if PENDING.exists() else {})
        role = a.get("role") or {"1": "relay", "2": "landing"}.get(
            input("本机角色 1 中转 / 2 落地：").strip()
        )
        need(role, "请选择 1 或 2")
        start(role, True)
    elif k == "4":
        need(PENDING.exists(), "没有待完成任务")
        proceed()
    elif k == "5":
        if c.ACTIVE.exists():
            c.verify()
        print(cmd("tc", "qdisc", "show"))
        for p in active().get("paths", []):
            print(p)
        print("配置检查不能替代真实业务验证。")
    elif k == "6":
        need(not sh.records(), "请先解除对端整形，避免叠加试验")
        diagnostic()
    elif k == "7":
        memory()
    elif k == "8":
        rollback()
    elif k == "9":
        show_results()
    elif k == "10":
        add_peer("relay")
    elif k == "11":
        add_peer("landing")
    elif k == "12":
        auto_peer()
    elif k == "13":
        reports()
    elif k == "15":
        auto_peer(True)
    elif k == "16":
        manage_cc()
    elif k == "14":
        manage()
    else:
        print("请输入菜单编号。")


def main():
    os.umask(0o077)
    need(os.geteuid() == 0, "请使用 root")
    R.mkdir(mode=0o700, exist_ok=True)
    need(
        not R.is_symlink() and R.stat().st_uid == 0 and not R.stat().st_mode & 0o022,
        "状态目录权限异常",
    )
    if sys.argv[1:] == ["--resume"]:
        with locked("menu.lock"), locked():
            proceed(True)
        return
    while True:
        panel()
        k = input("请选择" + (" [4]" if PENDING.exists() else "") + "：").strip() or (
            "4" if PENDING.exists() else ""
        )
        if k in ("0", "99", "q"):
            return
        try:
            with locked("menu.lock"):
                if k in ("3", "5", "6", "9"):
                    dispatch(k)
                else:
                    with locked():
                        dispatch(k)
        except ERRORS as e:
            print("\n✗ 已停止：", e)
            if isinstance(e, (ConnectionError, TimeoutError)):
                print(
                    "检查角色、对端 IP、落地 TCP 49378 和剩余流量。不会自动开防火墙或反复压测。"
                )
            if PENDING.exists():
                print("进度已保留。选 4 重试，或选 8 回退。")
        input("\n按回车返回菜单…")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\n退出。可用 tcp2 重新打开。")
        raise SystemExit(130)
    except ERRORS as e:
        sys.exit("错误：" + str(e))
PY_MENU
printf '%s  %s\n' '2f7aaf70a0c7897474dd0bcca8c92b35d4c7ced8f436c1870e6f7afad6639e90' "$tmp/menu.py" | sha256sum -c --status || fail '文件校验失败，请以二进制模式重新上传'
/usr/bin/python3 -IB -X utf8 - "$tmp" <<'PY_CHECK'
import sys, pathlib
for file in pathlib.Path(sys.argv[1]).glob("*.py"):
    compile(file.read_bytes(),str(file),"exec")
PY_CHECK
cat > "$tmp/tcp2" <<'LAUNCHER'
#!/bin/bash
# relay-tcp-menu managed
set -eu
[[ $EUID -eq 0 ]] || { echo '请使用 root'; exit 1; }
cd /usr/local/lib/relay-tcp-menu
if [[ $# -gt 0 && $1 == core ]]; then
    shift
    exec /usr/bin/python3 -IB -X utf8 ./core.py "$@"
fi
exec /usr/bin/python3 -IB -X utf8 ./menu.py
LAUNCHER
chmod 700 "$tmp/tcp2"
for file in core.py duplex.py shaper.py compare.py probe.py adaptive.py menu.py; do
    mv -fT "$tmp/$file" "$base/$file"
done
mv -fT "$tmp/tcp2" "$launcher"
rmdir "$tmp"
trap - EXIT
echo '已安装中文菜单。以后输入 tcp2 即可打开。'
exec "$launcher" </dev/tty
