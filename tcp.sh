#!/bin/bash
# TCP 网络优化 v2.1 | Debian 12/13 amd64 | 本文件包含全部 Python 源码
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export DEBIAN_FRONTEND=noninteractive
fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail '请使用 root 运行 bash tcp.sh'
[[ -f /etc/debian_version && -d /run/systemd/system ]] || fail '需要 Debian 12/13 和 systemd'
. /etc/os-release
[[ $ID == debian && ( $VERSION_ID == 12 || $VERSION_ID == 13 ) && $(dpkg --print-architecture) == amd64 ]] || fail '适用于 Debian 12/13 amd64'
if [[ ! -x /usr/bin/python3 ]]; then
    apt-get update
    apt-get install -y --no-install-recommends --no-remove python3
fi
/usr/bin/python3 -IB -c 'import sys;sys.exit(sys.version_info<(3,9))' || fail '需要 Python 3.9 或以上版本'
base=/usr/local/lib/relay-tcp-menu
launcher=/usr/local/sbin/tcp2
[[ ! -L $base && ! -L $launcher ]] || fail '安装路径异常'
[[ ! -e $launcher ]] || grep -qxF '# relay-tcp-menu managed' "$launcher" || fail '已有其他 tcp2 命令，未覆盖'
[[ ! -e $base || -f $base/.managed ]] || fail '目标目录已被占用'
install -d -m 700 "$base"
touch "$base/.managed"
mkdir -p /usr/local/sbin
tmp=$(mktemp -d "$base/.new.XXXXXXXX")
trap 'rm -f -- "$tmp/core.py" "$tmp/menu.py" "$tmp/duplex.py" "$tmp/tcp2"; rmdir -- "$tmp" 2>/dev/null || true' EXIT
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

os.environ.update(LC_ALL="C", PATH="/usr/sbin:/usr/bin:/sbin:/bin", DEBIAN_FRONTEND="noninteractive")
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
        list(map(str, args)), capture_output=True, check=False, text=True, timeout=timeout
    )
    need(not ok or not r.returncode, str(args[0]) + " failed: " + (r.stdout + r.stderr)[-1400:])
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
        set(l.split(":")[1].split()) for l in read("/proc/cpuinfo").splitlines() if l.startswith("flags")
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
        sha(key) == "58d4d6d3ce3a53b12037250a24b7ade62bbf9828c2346ff7ddc8ea1bc84388d6", "bad public key"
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
    digest = re.search(r"^ ([0-9a-f]{64})\s+\d+ " + re.escape(ix) + "$", vr, re.MULTILINE)[1]
    pkgs = d / "Packages.gz"
    fetch(dist + ix, pkgs)
    need(sha(pkgs) == digest, "package index hash mismatch")
    records = [
        dict(l.split(": ", 1) for l in b.splitlines() if ": " in l and not l.startswith(" "))
        for b in gzip.decompress(pkgs.read_bytes()).decode().split("\n\n")
    ]

    def latest(name):
        rows = [x for x in records if x.get("Package") == name]
        need(rows, "missing " + name)
        best = rows[0]
        for x in rows[1:]:
            if subprocess.call(["dpkg", "--compare-versions", x["Version"], "gt", best["Version"]]) == 0:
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
    m = re.search(r"'(gnulinux-" + re.escape(k) + r"-advanced-([a-zA-Z0-9-]+))'", read(CFG))
    need(m and "'gnulinux-advanced-" + m[2] + "'" in read(CFG), "GRUB submenu unavailable for " + k)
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
    need(platform.machine() == "x86_64" and cmd("dpkg", "--print-architecture") == "amd64", "amd64 only")
    osinfo = dict(l.split("=", 1) for l in read("/etc/os-release").splitlines() if "=" in l)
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
        cmd("grub-editenv", "list") in ("", "next_entry=") and 'set default="0"' in read(CFG),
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
        shutil.disk_usage("/boot").free > 350 * 1024**2 and shutil.disk_usage("/").free > 2 * 1024**3,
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
        for opt in ["TCP_CONG_BBR", "NET_SCH_FQ", "VIRTIO_NET", "VIRTIO_BLK", "EXT4_FS", "VIRTIO_PCI"]:
            need(re.search("^CONFIG_" + opt + "=[ym]$", conf, re.MULTILINE), "missing " + opt)
        init = cmd("lsinitramfs", "/boot/initrd.img-" + k)
        for opt, mod in [
            ("VIRTIO_BLK", "virtio_blk"),
            ("VIRTIO_PCI", "virtio_pci"),
            ("EXT4_FS", "ext4"),
        ]:
            need("CONFIG_" + opt + "=y" in conf or "/" + mod + ".ko" in init, "missing initrd " + mod)
        info.update(phase="staged")
        save(STATE, info)
        print("Old kernel still default. Next: arm, reboot, verify SSH and services, commit.")


def kernel(action):
    st = load(STATE)
    old, k = st["old"], st["new"]
    if action == "arm":
        need(platform.release() == old and st["phase"] in ("staged", "armed", "fallback"), "not ready")
        pick(old)
        cmd("grub-reboot", entry(k))
        need("next_entry=" + entry(k) in cmd("grub-editenv", "list"), "GRUB one-time failed")
        st["phase"] = "armed"
        print("One boot only. Reboot separately.")
    elif action == "commit":
        need(not (ROOT / "trial.json").exists(), "finish or cancel the memory trial before committing")
        need(
            platform.release() == k
            and st["phase"] == "armed"
            and cmd("grub-editenv", "list") in ("", "next_entry="),
            "not on trial kernel",
        )
        verify()
        need(cmd("systemctl", "is-enabled", SERVICE.name) == "enabled", "FQ service disabled")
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
        m = re.match(r"qdisc (\w+) (\w+:) (root|parent :[0-9a-f]+)(?: |$)", l)
        need(m, "custom qdisc, leaving intact: " + l)
        kind, handle, parent = m.groups()
        if kind == "mq" and parent == "root":
            continue
        need(
            kind in ("fq_codel", "fq", "pfifo_fast") and (kind == "fq" or handle == "0:"),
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
        need(0 < r <= 3000 and 0 < down <= 1e6 and 0 < up <= 1e6, "invalid capacity/RTT")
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
        details[direction] = {"bdp_bytes": round(bdp), "candidate": candidate, "current_max": mx}
        if candidate > mx and limited in (direction, "both"):
            changes[key] = f"{lo} {initial} {candidate}"
    return {"budget_bytes": budget, "per_buffer_cap": cap, "sizing": details, "changes": changes}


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
            local = row["remote_host"] if peer == row["local_host"] else row["local_host"]
            if local not in cmd("ip", "-o", "-4", "addr", "show").replace("/", " ").split():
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
    need(all(data.values()), "need both directions of recent uncapped TCP tests for " + peer)
    return [max(statistics.median(v) for v in data[k].values()) for k in (True, False)]


def makeplan(a):
    need(a.peer and a.role and a.flows and a.flows > 0, "--role, --flows and --peer required")
    paths = []
    for addr, down, up in a.peer:
        peer = str(ipaddress.IPv4Address(addr))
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
        for m in re.finditer(r"^(MemTotal|MemAvailable):\s+(\d+)", read("/proc/meminfo"), re.MULTILINE)
    }
    total, avail = mem["MemTotal"], mem["MemAvailable"]
    cg = P("/sys/fs/cgroup")
    if (cg / "memory.max").exists() and read(cg / "memory.max").isdigit():
        limit = int(read(cg / "memory.max"))
        total, avail = min(total, limit), min(avail, max(0, limit - int(read(cg / "memory.current"))))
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
    plan = calc(a.role, paths, a.flows, total, avail, os.sysconf("SC_PAGE_SIZE"), base, a.limited)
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
        need(all(iface(p["ip"]) == d for p in plan["paths"] if p["dev"] == d), "route changed")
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
    print("verified", platform.release(), plan["role"], plan["config"], list(plan["queues"]))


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
            need(state["pages"] == trial["target"], "TCP memory setting changed elsewhere")
            cmd("sysctl", "-w", key + "=" + trial["original"])
        pending.unlink()
        return
    if action == "save-memory":
        trial = load(pending)
        need(state["boot"] == trial["boot"] and state["pages"] == trial["target"], "trial changed")
        need(
            state["t"] - trial["t"] >= 10 and state["abort"] == trial["abort"],
            "short trial or TCP memory abort",
        )
        need(sha(SYS) == p["files"][str(SYS)] and key not in p["config"], "config drift")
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
    avail = int(re.search(r"^MemAvailable:\s+(\d+)", read("/proc/meminfo"), re.MULTILINE)[1]) * 1024
    bdp = max(v["bdp_bytes"] for v in p["sizing"].values())
    cap = min(p["memory"] // 5, min(avail, p["available"]) // 4, 3 * bdp * p["flows"]) // page
    low, mid, high = map(int, state["pages"].split())
    need(cap > high and cap * 2 // 3 >= mid and cap // 2 >= low, "keep existing TCP limit")
    target = f"{cap // 2} {cap * 2 // 3} {cap}"
    trial = dict(state, original=state["pages"], target=target, begin=begin, page=page)
    print(json.dumps(trial, indent=2))
    if action == "trial-memory":
        save(pending, trial)
        cmd("sysctl", "-w", key + "=" + target)
        need(val(key) == target, "memory trial failed")


def undo():
    if IW_STATE.exists():
        iw_cleanup(load(IW_STATE))
    if (ROOT / "trial.json").exists():
        memory("cancel-memory")
    p = load(ACTIVE)
    for path, digest in p["files"].items():
        need(not P(path).exists() or sha(path) == digest, "file modified externally: " + path)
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
    print("Previous values and queue types restored; reboot for original kernel defaults.")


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
    need("bbr" in val("net.ipv4.tcp_available_congestion_control").split(), "BBR missing")
    files = {
        SYS: "# relay-tune v1\n" + "".join(k + " = " + v + "\n" for k, v in plan["config"].items()),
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
    plan["files"] = {str(f): hashlib.sha256(v.encode()).hexdigest() for f, v in files.items()}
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
        and set(r) <= {"dst", "gateway", "dev", "flags", "protocol", "prefsrc", "metric"}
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
    desc = cmd("ip", "-4", "route", "show", "table", "main", "exact", st["peer"] + "/32")
    return (
        r.get("protocol") == "static"
        and (("congctl cubic" in desc) if st.get("cc") == "cubic" else ("congctl" not in desc))
        and str(r.get("metric")) == IW_METRIC
        and [r.get(k) for k in ("gateway", "dev", "prefsrc")] == st["via"]
        and re.search(
            r"\binitcwnd\s+" + str(st["cwnd"]) + r"\b",
            cmd("ip", "-4", "route", "show", "table", "main", "exact", st["peer"] + "/32"),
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
        not exact(peer) and getroute("route", "get", "fibmatch", peer) == [st["default"]],
        "more specific route exists",
    )
    extra = []
    if st.get("cc") == "cubic":
        if "cubic" not in val("net.ipv4.tcp_available_congestion_control").split():
            cmd("modprobe", "tcp_cubic")
        need("cubic" in val("net.ipv4.tcp_available_congestion_control").split(), "CUBIC unavailable")
        extra = ["congctl", "cubic"]
    cmd("ip", "-4", "route", "add", *iwargs(st), "initcwnd", str(st["cwnd"]), *extra)
    try:
        need(matches_iw(st) and lookup(peer) == st["via"], "new route verification failed")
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
        matches_iw(st) and lookup(st["peer"]) == st["via"] and base_route(st["peer"]) == st["default"],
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
        need(not exact(peer) and not (ROOT / "trial.json").exists(), "other changes present")
        route = base_route(peer)
        need(getroute("route", "get", "fibmatch", peer) == [route], "non-default path")
        need(lookup(peer)[0] != peer and lookup(peer)[2] != peer, "peer cannot be gateway or self")
        p = next(p for p in plan["paths"] if p["ip"] == peer)
        need(p["down"] >= 200 and p["ms"] >= 60, "not a measured long high-capacity path")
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
            need(cmd("systemctl", "is-active", IW_GUARD + ".timer") == "active", "rollback timer failed")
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
            st["phase"] == "trial" and cmd("systemctl", "is-active", IW_GUARD + ".timer") == "active",
            "trial expired",
        )
        need(
            time.time() - st["start"] >= 30 and a.validated,
            "confirm directional test results with --validated",
        )
        need(sha(IW_TOOL) == st["tool_hash"] and not IW_UNIT.exists(), "tool or service drift")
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
    elif action == "undo-download" or (action == "expire-download" and st["phase"] == "trial"):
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
    ap.add_argument("--peer", nargs=3, action="append", metavar=("IP", "DOWN_MBPS", "UP_MBPS"))
    ap.add_argument("--flows", type=int, help="peak simultaneously large transfers across all peers")
    ap.add_argument("--samples", help="directory of iperf3 -J client files for --peer IP auto auto")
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
        "--validated", action="store_true", help="short transfers, long transfers and upload checked"
    )
    a = ap.parse_args()
    if a.action == "status":
        print(
            platform.release(), isa(), val("net.ipv4.tcp_congestion_control"), cmd("tc", "qdisc", "show")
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
        not ROOT.is_symlink() and ROOT.stat().st_uid == 0 and not ROOT.stat().st_mode & 0o022,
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
    except (IndexError, RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        sys.exit("ERROR: " + str(e))
PY_CORE
printf '%s  %s\n' '36b25b3afbfb26c61e0ad2cd00f0021faeb91bda3d2f0c1743fd072063bbb3d4' "$tmp/core.py" | sha256sum -c --status || fail '文件校验失败，请以二进制模式重新上传'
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
        0 < len(hosts) <= (16 if role == "relay" else 1),
        "每台落地填一个中转，中转最多填 16 个落地",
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


def measure(role, local, peer, health, notify=print, wait=900):
    # One explicit peer, one short session. Both hosts must opt in.
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        if role == "landing":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((local, PORT))
            s.listen(2)
            notify(
                f"  等待中转 {peer} 连接本机 TCP {PORT}，最多 {wait // 60} 分钟。中转安装选 1，仅测速选 3。"
            )
            end = CLOCK() + wait
            while CLOCK() < end:
                s.settimeout(max(0.1, end - CLOCK()))
                conn, addr = s.accept()
                with conn:
                    if addr[0] == peer:
                        return pair(conn, role, health, notify)
            raise TimeoutError("未等到中转")
        notify(f"  正在连接落地 {peer}:{PORT}，请确保落地已选 2 或 3")
        s.bind((local, 0))
        s.settimeout(6)
        s.connect((peer, PORT))
        return pair(s, role, health, notify)
PY_DUPLEX
printf '%s  %s\n' '275d180e3ffefea90e5d9b6dc538b3613e6fc2fcca8602bfd60308e3c6c51e7d' "$tmp/duplex.py" | sha256sum -c --status || fail '文件校验失败，请以二进制模式重新上传'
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
import core as c
from duplex import measure, parse_peers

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


def run_pair(role, peer):
    local = local_ip(peer)
    print(f"\n  {local} ⇄ {peer}   下载为落地发往中转")
    before = c.pressures()

    def health():
        after = c.pressures()
        need(after["abort"] == before["abort"], "检测到内存导致的 TCP 中止")
        avail = int(re.search(r"MemAvailable:\s+(\d+)", c.read("/proc/meminfo"))[1])
        need(avail > 64 * 1024, "可用内存低，已停止")

    rates = measure(role, local, peer, health)
    return {"ip": peer, "down": rates[0], "up": rates[1], "time": time.time()}


def sample(role, peers, previous=None):
    rows = []
    for peer in peers:
        cached = next(
            (
                r
                for r in previous or []
                if r["ip"] == peer and 0 <= time.time() - r["time"] < 3600
            ),
            None,
        )
        if cached:
            print("  继续使用上次已完成的样本", peer)
        rows.append(cached or run_pair(role, peer))
        c.save(LAST, {"role": role, "peers": peers, "rows": rows})
    return rows


def slots(role, n):
    # Conservative budget for proxy TCP legs; not a count of users.
    return max(
        4, min(64, max(2 * (os.cpu_count() or 1), 4 * n if role == "relay" else 4))
    )


def plan(job):
    role = job["role"]
    rows = job["rows"]
    need(
        rows and all(0 <= time.time() - r["time"] < 86400 for r in rows),
        "样本超过 24 小时，请重新配对测速",
    )
    a = argparse.Namespace(
        role=role,
        peer=[(p["ip"], p["down"], p["up"]) for p in rows],
        flows=slots(role, len(rows)),
        limited="both",
        retain=c.STATE.exists() and not c.ACTIVE.exists(),
    )
    p = c.makeplan(a)
    print(
        f"  {NAMES[role]} · {p['cpus']} vCPU · {p['memory'] // 1048576} MiB · 按 {p['flows']} 条大流估算"
    )
    for r in p["paths"]:
        print(
            f"  {r['ip']}   下载 {r['down']} / 上传 {r['up']} Mbps   RTT {r['ms']:.1f} ms"
        )
    for key, desc in (("rx", "接收"), ("tx", "发送")):
        d = p["sizing"][key]
        print(
            f"  {desc}上限  {d['current_max'] / 1048576:.2f} → {max(d['candidate'], d['current_max']) / 1048576:.2f} MiB"
        )
    return p


def refresh(p):
    # Never undo an active installation just to apply fresh samples.
    a = active()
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
    new["files"][str(c.SYS)] = hashlib.sha256(text.encode()).hexdigest()
    c.save(R / "menu-before-refresh.json", a)
    try:
        for k, v in p["changes"].items():
            cmd("sysctl", "-q", "-w", k + "=" + v)
        c.put(c.SYS, text, 0o644)
        c.save(c.ACTIVE, new)
        c.verify()
    except BaseException:
        c.put(c.SYS, old, 0o644)
        c.save(c.ACTIVE, a)
        for k in p["changes"]:
            cmd("sysctl", "-q", "-w", k + "=" + p["old"][k])
        raise
    print("已更新。保留原内核、队列、TCP 总内存和未涉及的参数。")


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
    raw = input(
        ("落地 IPv4，多个用空格分隔" if role == "relay" else "中转 IPv4")
        + (f" [{default}]" if default else "")
        + "："
    ).strip()
    peers = parse_peers(raw or default, role)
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
        need(len(a["paths"]) == 1, "只支持单一中转目标")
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


def rollback():
    need(c.STATE.exists() or PENDING.exists(), "没有可回退的任务")
    if yes("取消安装、撤回本工具的全部调优，恢复旧内核为默认项？"):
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
    title("  TCP 网络优化   v2.1    XanMod LTS · BBRv3 · FQ")
    print("  系统", platform.release(), "  ", os.cpu_count(), "vCPU")
    print(
        "  角色",
        NAMES.get(a.get("role"), "未应用"),
        "  内核状态",
        st.get("phase", "未安装"),
        "  拥塞控制",
        c.read("/proc/sys/net/ipv4/tcp_congestion_control"),
    )
    if PENDING.exists():
        print("  待完成任务 · 选 4 继续")
    if TRIAL.exists() or c.IW_STATE.exists():
        print("  有独立试验或窗口配置，请查看 6 / 7")
    title("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    print("""  1. 中转一键安装 / 优化      2. 落地一键安装 / 优化
  3. 仅双向测速               4. 继续安装 / 重启后验收
  5. 状态与验证               6. 落地下载窗口试验
  7. TCP 总内存观察与试调     8. 撤销调优 / 回退内核
  9. 上次测速                 0. 退出
  配对顺序：先在落地选 2，再在中转选 1。""")


@contextmanager
def locked(name="lock"):
    with open(R / name, "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("另一个任务正在执行，等待自动配置完成后再试")
        yield


def dispatch(k):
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
        diagnostic()
    elif k == "7":
        memory()
    elif k == "8":
        rollback()
    elif k == "9":
        need(LAST.exists(), "还没有测速记录")
        data = c.load(LAST)
        for r in data["rows"]:
            print(
                time.strftime("%F %T", time.localtime(r["time"])),
                r["ip"],
                f"下载 {r['down']} / 上传 {r['up']} Mbps",
            )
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
printf '%s  %s\n' 'bff0609a19e6c2f2f004fe62a8dd4f2346ad02334c1eb6baf11a272b6a23b267' "$tmp/menu.py" | sha256sum -c --status || fail '文件校验失败，请以二进制模式重新上传'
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
for file in core.py duplex.py menu.py; do
    mv -fT "$tmp/$file" "$base/$file"
done
mv -fT "$tmp/tcp2" "$launcher"
rmdir "$tmp"
trap - EXIT
echo '已安装中文菜单。以后输入 tcp2 即可打开。'
exec "$launcher" </dev/tty
