#!/usr/bin/env python3
"""Standalone loader of ``bpf/pqtc.bpf.c``'s server programs on a REAL interface in the root netns.

The sweep attaches the programs to veths inside ``ns_server`` (``pqbench.tcbpf.TcPrograms``). The
real-server test (docs/swarm/PREREG-DEVBOX-REALSERVER.md) needs the same two server programs,
``s_ingress`` and ``s_egress``, on the server's real uplink, in the root namespace, scoped to ONE
TCP port so nothing else on the interface is touched. ``c_egress`` is never attached here.

    rs_tc.py attach --iface tailscale0 --obj pqtc_l3.bpf.o --port 18443 --state rs_tc_state.json
    rs_tc.py arm    --arm base|ack_hold2 --port 18443      # config for the NEXT connections
    rs_tc.py stats  [--reset]                               # JSON: cfg + counters
    rs_tc.py detach --iface tailscale0 --state rs_tc_state.json

- The filters get their own preference (``PREF``), so ``detach`` deletes exactly them; the clsact
  qdisc is deleted only if ``attach`` created it (recorded in the state file).
- Every arm sets ``observe`` (partial ACKs counted and timed, never changed) and the port filter.
  ``base`` never changes a packet; ``ack_hold2`` withholds at most one pure partial ACK of the
  ClientHello per connection, only for a fresh head (``fresh_ms`` = 50, DESIGN §13.45).
- On an L3 device (a TUN: ``link/none``) the object must be built with ``-DPQTC_L3``
  (``make bpf-l3``); ``attach`` refuses a mismatch it can detect from the object's file name.

Needs root, ``bpftool`` and ``tc`` (absolute paths may be given with $BPFTOOL / $TC).
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pqbench.tcbpf import (  # noqa: E402
    ACK_HOLD_FRESH_MS,
    ACK_HOLD_MAX_PER_CONNECTION,
    ACK_HOLD_WINDOW_MS,
    CFG_FIELDS,
    TcConfig,
    TcTrialStats,
)

PIN = Path("/sys/fs/bpf/pqbench-realserver")
PREF = 4915  # tc filter preference of our two filters (anything else on the device is left alone)
ARMS = ("base", "ack_hold2")
SERVER_PROGRAMS = (("ingress", "s_ingress"), ("egress", "s_egress"))


def bpftool() -> str:
    return os.environ.get("BPFTOOL", "bpftool")


def tc() -> str:
    return os.environ.get("TC", "tc")


def config_for(arm: str, port: int) -> TcConfig:
    """The ``pq_cfg`` of an arm: observe on every arm, the port filter, withholding only for ack_hold2."""
    if arm not in ARMS:
        raise ValueError(f"unknown arm {arm!r}; expected one of {ARMS}")
    if not 0 < port < 65536:
        raise ValueError(f"port out of range: {port}")
    hold = arm == "ack_hold2"
    return TcConfig(ack_hold=hold, port=port, hold_max=ACK_HOLD_MAX_PER_CONNECTION,
                    hold_window_ms=ACK_HOLD_WINDOW_MS, observe=True, fresh_ms=ACK_HOLD_FRESH_MS if hold else 0)


def attach_plan(iface: str, pin: Path, create_clsact: bool) -> list[list[str]]:
    """The tc commands of ``attach`` (after ``bpftool prog loadall``)."""
    plan = [[tc(), "qdisc", "add", "dev", iface, "clsact"]] if create_clsact else []
    for hook, prog in SERVER_PROGRAMS:
        plan.append([tc(), "filter", "add", "dev", iface, hook, "pref", str(PREF), "bpf", "da", "object-pinned",
                     str(pin / "progs" / prog)])
    return plan


def detach_plan(iface: str, remove_clsact: bool) -> list[list[str]]:
    plan = [[tc(), "filter", "del", "dev", iface, hook, "pref", str(PREF)] for hook, _ in SERVER_PROGRAMS]
    if remove_clsact:
        plan.append([tc(), "qdisc", "del", "dev", iface, "clsact"])
    return plan


def is_l3_device(iface: str) -> bool:
    out = subprocess.run(["ip", "-o", "link", "show", "dev", iface], capture_output=True, text=True, check=True).stdout
    return "link/none" in out


def sh(argv: list[str], check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(argv, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise SystemExit(f"`{' '.join(argv)}` failed ({r.returncode}): {r.stderr.strip()[:400]}")
    return r


def map_update(name: str, value: bytes) -> None:
    sh([bpftool(), "map", "update", "pinned", str(PIN / "maps" / name), "key", "hex", "00", "00", "00", "00",
        "value", "hex", *[f"{b:02x}" for b in value]])


def read_cfg() -> dict:
    out = sh([bpftool(), "-j", "map", "dump", "pinned", str(PIN / "maps" / "pq_cfg")]).stdout
    entry = json.loads(out)[0]
    entry = entry.get("formatted", entry)
    value = entry["value"]
    if isinstance(value, dict):
        return {k: int(value.get(k, 0)) for k in CFG_FIELDS}
    raw = bytes(int(str(b), 16) for b in value)
    return dict(zip(CFG_FIELDS, struct.unpack("<7I", raw[:28])))


def read_stats() -> dict:
    out = sh([bpftool(), "-j", "map", "dump", "pinned", str(PIN / "maps" / "pq_stats")]).stdout
    st = TcTrialStats.from_bpftool_json(out)
    return {k: getattr(st, k) for k in st.__dataclass_fields__}


def reset_stats() -> None:
    map_update("pq_stats", bytes(8 * 11))


def cmd_attach(a: argparse.Namespace) -> int:
    obj = Path(a.obj)
    l3 = is_l3_device(a.iface)
    if l3 and "l3" not in obj.name:
        raise SystemExit(f"{a.iface} is an L3 device (link/none): use the -DPQTC_L3 object (make bpf-l3), not {obj}")
    if not l3 and "l3" in obj.name:
        raise SystemExit(f"{a.iface} has a link-layer header: use the default object, not {obj}")
    if PIN.exists():
        raise SystemExit(f"{PIN} exists: detach first")
    PIN.mkdir(parents=True)
    sh([bpftool(), "prog", "loadall", str(obj), str(PIN / "progs"), "pinmaps", str(PIN / "maps"), "type",
        "classifier"])
    qdiscs = sh([tc(), "qdisc", "show", "dev", a.iface]).stdout
    create = "clsact" not in qdiscs
    Path(a.state).write_text(json.dumps({"iface": a.iface, "created_clsact": create, "obj": str(obj)}))
    map_update("pq_cfg", config_for("base", a.port).pack())
    reset_stats()
    for argv in attach_plan(a.iface, PIN, create):
        sh(argv)
    print(json.dumps({"attached": a.iface, "created_clsact": create, "l3": l3, "cfg": read_cfg()}))
    return 0


def cmd_arm(a: argparse.Namespace) -> int:
    map_update("pq_cfg", config_for(a.arm, a.port).pack())
    reset_stats()
    print(json.dumps({"arm": a.arm, "cfg": read_cfg()}))
    return 0


def cmd_stats(a: argparse.Namespace) -> int:
    rec = {"cfg": read_cfg(), "stats": read_stats()}
    if a.reset:
        reset_stats()
    print(json.dumps(rec))
    return 0


def cmd_detach(a: argparse.Namespace) -> int:
    state = json.loads(Path(a.state).read_text()) if Path(a.state).exists() else {"created_clsact": False}
    for argv in detach_plan(a.iface, bool(state.get("created_clsact"))):
        sh(argv, check=False)
    sh(["rm", "-rf", str(PIN)], check=False)
    left = sh([tc(), "filter", "show", "dev", a.iface, "egress"], check=False).stdout + \
        sh([tc(), "filter", "show", "dev", a.iface, "ingress"], check=False).stdout
    print(json.dumps({"detached": a.iface, "pinned_left": PIN.exists(), "our_filters_left": f"pref {PREF}" in left}))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("attach")
    p.add_argument("--iface", required=True)
    p.add_argument("--obj", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--state", required=True)
    p = sub.add_parser("arm")
    p.add_argument("--arm", choices=ARMS, required=True)
    p.add_argument("--port", type=int, required=True)
    p = sub.add_parser("stats")
    p.add_argument("--reset", action="store_true")
    p = sub.add_parser("detach")
    p.add_argument("--iface", required=True)
    p.add_argument("--state", required=True)
    a = ap.parse_args(argv)
    return {"attach": cmd_attach, "arm": cmd_arm, "stats": cmd_stats, "detach": cmd_detach}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
