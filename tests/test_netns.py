"""Tests for pqbench.netns with a FakeRunner: exact argv sequences, half-delay math, teardown guarantees, ping parsing."""

from __future__ import annotations

import json
import logging
import math
import os

import pytest

from pqbench.commands import CommandRunner, FakeResponse, FakeRunner
from pqbench.netns import (
    CLIENT_MAC,
    GSO_LINK_FIELDS,
    REQUIRED_GSO_MAX_SEGS,
    REQUIRED_TCP_SYSCTLS,
    SEGMENTATION_GUARD_ID,
    SERVER_MAC,
    TCP_SYSCTL_KEYS,
    NamespaceManager,
    NamespaceSpec,
    NetemCommands,
    NetemController,
    NetemCounters,
    NetemVerificationError,
    NetnsCommands,
    NetnsError,
    NotRootError,
    PingCommand,
    RttMeasurement,
    RttTolerance,
    RttVerificationError,
    RttVerifier,
    _percentile_linear,
)
from pqbench.profiles import NetworkProfile

# --------------------------------------------------------------------------------------
# canned tool output (verbatim shapes from docs/research/netns-netem.md sections 1.2, 2.2, 3.7, 4)
# --------------------------------------------------------------------------------------


def link_json(ifname: str, mac: str, *, mtu: int = 1500, qdisc: str = "noqueue", up: bool = True) -> str:
    flags = ["BROADCAST", "MULTICAST"] + (["UP", "LOWER_UP"] if up else [])
    return json.dumps(
        [
            {
                "ifindex": 2,
                "ifname": ifname,
                "flags": flags,
                "mtu": mtu,
                "qdisc": qdisc,
                "operstate": "UP" if up else "DOWN",
                "linkmode": "DEFAULT",
                "group": "default",
                "txqlen": 1000,
                "link_type": "ether",
                "address": mac,
                "broadcast": "ff:ff:ff:ff:ff:ff",
                "link_netnsid": 0,
            }
        ]
    )


def link_detail_json(ifname: str, mac: str, *, gso_max_segs: int = 1, gso_max_size: int = 65536) -> str:
    """``ip -d -j link show`` for a veth end (field names verified on iproute2 6.19 / kernel 6.18)."""
    parsed = json.loads(link_json(ifname, mac))
    parsed[0].update(
        {
            "promiscuity": 0,
            "allmulti": 0,
            "min_mtu": 68,
            "max_mtu": 65535,
            "linkinfo": {"info_kind": "veth"},
            "num_tx_queues": 1,
            "num_rx_queues": 1,
            "gso_max_size": gso_max_size,
            "gso_max_segs": gso_max_segs,
            "tso_max_size": 524280,
            "tso_max_segs": 65535,
            "gro_max_size": 65536,
            "gso_ipv4_max_size": gso_max_size,
            "gro_ipv4_max_size": 65536,
        }
    )
    return json.dumps(parsed)


def ethtool_k(dev: str, *, tso: str = "off", gso: str = "off", gro: str = "off", tx: str = "off") -> str:
    return (
        f"Features for {dev}:\n"
        "rx-checksumming: on\n"
        f"tx-checksumming: {tx}\n"
        "\ttx-checksum-ipv4: off [fixed]\n"
        f"\ttx-checksum-ip-generic: {tx}\n"
        "\ttx-checksum-ipv6: off [fixed]\n"
        "scatter-gather: on\n"
        "\ttx-scatter-gather: on\n"
        f"tcp-segmentation-offload: {tso}\n"
        f"\ttx-tcp-segmentation: {tso}\n"
        f"\ttx-tcp6-segmentation: {tso}\n"
        f"generic-segmentation-offload: {gso}\n"
        f"generic-receive-offload: {gro}\n"
        "large-receive-offload: off [fixed]\n"
        "rx-vlan-offload: on\n"
        "tx-vlan-offload: on\n"
    )


def tc_netem_json(
    *,
    delay_s: float | None = 0.025,
    jitter_s: float | None = None,
    loss: float | None = None,
    rate_bps: int | None = None,
    packets: int = 97,
    drops: int = 1,
    nbytes: int = 123456,
) -> str:
    options: dict = {"limit": 1000}
    if delay_s is not None:
        options["delay"] = {"delay": delay_s, "jitter": jitter_s or 0, "correlation": 0}
    if loss is not None:
        options["loss-random"] = {"loss": loss, "correlation": 0}
    if rate_bps is not None:
        options["rate"] = {"rate": rate_bps, "packetoverhead": 0, "cellsize": 0, "celloverhead": 0}
    options.update({"ecn": False, "gap": 0})
    return json.dumps(
        [
            {
                "kind": "netem",
                "handle": "8001:",
                "root": True,
                "refcnt": 2,
                "options": options,
                "bytes": nbytes,
                "packets": packets,
                "drops": drops,
                "overlimits": 0,
                "requeues": 0,
                "backlog": 0,
                "qlen": 0,
            }
        ]
    )


TC_NOQUEUE_JSON = json.dumps([{"kind": "noqueue", "handle": "0:", "root": True, "refcnt": 2, "options": {}}])

PING_50MS = (
    "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
    "64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=50.3 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=2 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=3 ttl=64 time=50.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=4 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=5 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=6 ttl=64 time=50.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=7 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=8 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=9 ttl=64 time=50.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=10 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=11 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=12 ttl=64 time=50.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=13 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=14 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=15 ttl=64 time=50.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=16 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=17 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=18 ttl=64 time=50.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=19 ttl=64 time=50.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=20 ttl=64 time=50.1 ms\n"
    "\n"
    "--- 10.0.0.2 ping statistics ---\n"
    "20 packets transmitted, 20 received, 0% packet loss, time 1911ms\n"
    "rtt min/avg/max/mdev = 50.081/50.142/50.301/0.061 ms\n"
)

PING_50MS_QUIET = (  # the `-q` form of section 4, no per-reply lines
    "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
    "\n"
    "--- 10.0.0.2 ping statistics ---\n"
    "20 packets transmitted, 20 received, 0% packet loss, time 1911ms\n"
    "rtt min/avg/max/mdev = 50.081/50.142/50.301/0.061 ms\n"
)

PING_LOSSY_PIPE = (
    "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
    "64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=200.4 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=2 ttl=64 time=201.0 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=4 ttl=64 time=200.2 ms\n"
    "\n"
    "--- 10.0.0.2 ping statistics ---\n"
    "21 packets transmitted, 19 received, +1 duplicates, 9.52381% packet loss, time 2041ms\n"
    "rtt min/avg/max/mdev = 200.102/200.512/201.030/0.261 ms, pipe 3\n"
)

PING_NO_REPLIES = (
    "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
    "\n"
    "--- 10.0.0.2 ping statistics ---\n"
    "20 packets transmitted, 0 received, 100% packet loss, time 19455ms\n"
    "\n"
)

# A loss probe whose -w deadline expired first: the summary and rtt lines are intact and `transmitted`
# is what ping really sent, which is nowhere near the requested count.  Shape and numbers verified
# against `ping -c 500 -i 0.005 -W 2 -w 2` to a 210 ms target (exit status 1, 2.00 s wall clock).
PING_TRUNCATED_BY_DEADLINE = (
    "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
    + "".join(f"64 bytes from 10.0.0.2: icmp_seq={i} ttl=64 time={203 + i % 9} ms\n" for i in range(1, 159))
    + "\n--- 10.0.0.2 ping statistics ---\n"
    "204 packets transmitted, 158 received, 22.549% packet loss, time 2000ms\n"
    "rtt min/avg/max/mdev = 202.597/206.622/218.891/2.704 ms, pipe 24\n"
)

# The other side of the ``-c``-counts-replies change: with a deadline set, ping keeps sending until it
# has `-c` REPLIES, so a lossy probe transmits more than requested (`-c 200` -> 210 sent, 200 received).
PING_OVERSENT_UNDER_LOSS = (
    "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
    + "".join(f"64 bytes from 10.0.0.2: icmp_seq={i} ttl=64 time=20.{i} ms\n" for i in range(1, 10))
    + "\n--- 10.0.0.2 ping statistics ---\n"
    "210 packets transmitted, 200 received, 4.7619% packet loss, time 2058ms\n"
    "rtt min/avg/max/mdev = 20.081/20.512/21.030/0.261 ms\n"
)

# --- real iputils captures at every printed precision (pqbench smoke run 1, 2026-09-20) --------
# iputils reduces the decimals it prints as the RTT grows (ping_common.c): 3 dp below 1 ms, 2 dp
# below ~10 ms, 1 dp below ~100 ms, whole milliseconds above it -- while the summary line always
# keeps 3 dp.  The 100 ms capture is the one that produced the median-below-minimum bug.

PING_SUB_MS_REAL = (  # 0 ms profile: sub-millisecond replies, 3 dp
    "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
    "64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=0.606 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=2 ttl=64 time=0.071 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=3 ttl=64 time=0.074 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=4 ttl=64 time=0.080 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=5 ttl=64 time=0.026 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=6 ttl=64 time=0.026 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=7 ttl=64 time=0.029 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=8 ttl=64 time=0.032 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=9 ttl=64 time=0.033 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=10 ttl=64 time=0.031 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=11 ttl=64 time=0.031 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=12 ttl=64 time=0.066 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=13 ttl=64 time=0.032 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=14 ttl=64 time=0.075 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=15 ttl=64 time=0.031 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=16 ttl=64 time=0.040 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=17 ttl=64 time=0.031 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=18 ttl=64 time=0.035 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=19 ttl=64 time=0.049 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=20 ttl=64 time=0.031 ms\n"
    "\n"
    "--- 10.0.0.2 ping statistics ---\n"
    "20 packets transmitted, 20 received, 0% packet loss, time 1975ms\n"
    "rtt min/avg/max/mdev = 0.026/0.071/0.606/0.123 ms\n"
)

PING_20MS_REAL = (  # 20 ms profile: 1 dp (quantum 0.1 ms)
    "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
    "64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=20.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=2 ttl=64 time=20.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=3 ttl=64 time=20.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=4 ttl=64 time=20.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=5 ttl=64 time=20.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=6 ttl=64 time=20.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=7 ttl=64 time=20.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=8 ttl=64 time=20.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=9 ttl=64 time=20.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=10 ttl=64 time=20.3 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=11 ttl=64 time=20.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=12 ttl=64 time=20.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=13 ttl=64 time=20.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=14 ttl=64 time=20.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=15 ttl=64 time=20.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=16 ttl=64 time=20.1 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=17 ttl=64 time=20.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=18 ttl=64 time=20.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=19 ttl=64 time=20.2 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=20 ttl=64 time=20.2 ms\n"
    "\n"
    "--- 10.0.0.2 ping statistics ---\n"
    "20 packets transmitted, 20 received, 0% packet loss, time 1906ms\n"
    "rtt min/avg/max/mdev = 20.061/20.138/20.261/0.053 ms\n"
)

PING_100MS_REAL = (  # 100 ms profile: whole milliseconds; summary min 100.057 > every reply's 100.0
    "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
    "64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=2 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=3 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=4 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=5 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=6 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=7 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=8 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=9 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=10 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=11 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=12 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=13 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=14 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=15 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=16 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=17 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=18 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=19 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=20 ttl=64 time=100 ms\n"
    "\n"
    "--- 10.0.0.2 ping statistics ---\n"
    "20 packets transmitted, 20 received, 0% packet loss, time 1904ms\n"
    "rtt min/avg/max/mdev = 100.057/100.126/100.228/0.047 ms\n"
)

PING_200MS_REAL_SHAPE = (  # 200 ms: the same shape (the smoke grid stops at 100 ms; sweep.yaml has 200)
    "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
    "64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=2 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=3 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=4 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=5 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=6 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=7 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=8 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=9 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=10 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=11 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=12 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=13 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=14 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=15 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=16 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=17 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=18 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=19 ttl=64 time=200 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=20 ttl=64 time=200 ms\n"
    "\n"
    "--- 10.0.0.2 ping statistics ---\n"
    "20 packets transmitted, 20 received, 0% packet loss, time 3806ms\n"
    "rtt min/avg/max/mdev = 200.062/200.131/200.243/0.048 ms\n"
)

PING_100MS_MIXED_PRECISION = (  # straddling the 100 ms boundary: 1 dp and 0 dp lines in one burst
    "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
    "64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=99.9 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=2 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=3 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=4 ttl=64 time=99.9 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=5 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=6 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=7 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=8 ttl=64 time=99.9 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=9 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=10 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=11 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=12 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=13 ttl=64 time=99.9 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=14 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=15 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=16 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=17 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=18 ttl=64 time=99.9 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=19 ttl=64 time=100 ms\n"
    "64 bytes from 10.0.0.2: icmp_seq=20 ttl=64 time=100 ms\n"
    "\n"
    "--- 10.0.0.2 ping statistics ---\n"
    "20 packets transmitted, 20 received, 0% packet loss, time 1908ms\n"
    "rtt min/avg/max/mdev = 99.876/100.043/100.312/0.148 ms\n"
)


def script_healthy_namespace(runner: FakeRunner, spec: NamespaceSpec = NamespaceSpec()) -> None:
    """Register the read-back responses a healthy setup produces."""
    # the segmentation guard's read-backs (sysctl -n + ip -d -j link show) come first: the
    # detail form must win over the plain `ip -j link show` expectation registered below.
    for ns in (spec.client_ns, spec.server_ns):
        for key, value in REQUIRED_TCP_SYSCTLS:
            runner.expect(NetnsCommands.sysctl_read(ns, [key]), FakeResponse(stdout=f"{value}\n"))
    runner.expect(
        NetnsCommands.link_show_detail_json(spec.client_ns, spec.veth_client),
        FakeResponse(stdout=link_detail_json(spec.veth_client, spec.client_mac)),
    )
    runner.expect(
        NetnsCommands.link_show_detail_json(spec.server_ns, spec.veth_server),
        FakeResponse(stdout=link_detail_json(spec.veth_server, spec.server_mac)),
    )
    runner.expect(
        NetnsCommands.link_show_json(spec.client_ns, spec.veth_client),
        FakeResponse(stdout=link_json(spec.veth_client, spec.client_mac)),
    )
    runner.expect(
        NetnsCommands.link_show_json(spec.server_ns, spec.veth_server),
        FakeResponse(stdout=link_json(spec.veth_server, spec.server_mac)),
    )
    runner.expect(
        NetnsCommands.offloads_show(spec.client_ns, spec.veth_client),
        FakeResponse(stdout=ethtool_k(spec.veth_client)),
    )
    runner.expect(
        NetnsCommands.offloads_show(spec.server_ns, spec.veth_server),
        FakeResponse(stdout=ethtool_k(spec.veth_server)),
    )


def make_manager(runner: CommandRunner, **kwargs: object) -> NamespaceManager:
    kwargs.setdefault("require_root", False)
    return NamespaceManager(runner, **kwargs)  # type: ignore[arg-type]


CLEANUP_ARGV = [
    ("ip", "netns", "del", "ns_client"),
    ("ip", "netns", "del", "ns_server"),
    ("ip", "link", "del", "veth-c"),
    ("ip", "link", "del", "veth-s"),
]

SETUP_ARGV = [
    ("ip", "netns", "add", "ns_client"),
    ("ip", "netns", "add", "ns_server"),
    (
        "ip", "link", "add", "veth-c", "address", CLIENT_MAC, "mtu", "1500", "netns", "ns_client",
        "type", "veth", "peer", "name", "veth-s", "address", SERVER_MAC, "mtu", "1500", "netns", "ns_server",
    ),
    ("ip", "-n", "ns_client", "link", "set", "dev", "veth-c", "mtu", "1500"),
    ("ip", "-n", "ns_server", "link", "set", "dev", "veth-s", "mtu", "1500"),
    ("ip", "netns", "exec", "ns_client", "sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1"),
    ("ip", "netns", "exec", "ns_server", "sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1"),
    ("ip", "-n", "ns_client", "link", "set", "dev", "lo", "up"),
    ("ip", "-n", "ns_server", "link", "set", "dev", "lo", "up"),
    ("ip", "-n", "ns_client", "addr", "add", "10.0.0.1/24", "dev", "veth-c"),
    ("ip", "-n", "ns_server", "addr", "add", "10.0.0.2/24", "dev", "veth-s"),
    ("ip", "-n", "ns_client", "link", "set", "dev", "veth-c", "up"),
    ("ip", "-n", "ns_server", "link", "set", "dev", "veth-s", "up"),
    ("ip", "netns", "exec", "ns_client", "ethtool", "-K", "veth-c", "tso", "off", "gso", "off", "gro", "off", "tx", "off"),
    ("ip", "netns", "exec", "ns_server", "ethtool", "-K", "veth-s", "tso", "off", "gso", "off", "gro", "off", "tx", "off"),
    ("ip", "netns", "exec", "ns_client", "ethtool", "-k", "veth-c"),
    ("ip", "netns", "exec", "ns_server", "ethtool", "-k", "veth-s"),
    # one segment per skb: set in both namespaces, clamped on both devices, then read back
    ("ip", "netns", "exec", "ns_client", "sysctl", "-q", "-w", "net.ipv4.tcp_min_tso_segs=1"),
    ("ip", "netns", "exec", "ns_server", "sysctl", "-q", "-w", "net.ipv4.tcp_min_tso_segs=1"),
    ("ip", "-n", "ns_client", "link", "set", "dev", "veth-c", "gso_max_segs", "1"),
    ("ip", "-n", "ns_server", "link", "set", "dev", "veth-s", "gso_max_segs", "1"),
    ("ip", "netns", "exec", "ns_client", "sysctl", "-n", "net.ipv4.tcp_min_tso_segs"),
    ("ip", "-n", "ns_client", "-d", "-j", "link", "show", "dev", "veth-c"),
    ("ip", "netns", "exec", "ns_server", "sysctl", "-n", "net.ipv4.tcp_min_tso_segs"),
    ("ip", "-n", "ns_server", "-d", "-j", "link", "show", "dev", "veth-s"),
    ("ip", "-n", "ns_client", "neigh", "replace", "10.0.0.2", "lladdr", SERVER_MAC, "dev", "veth-c", "nud", "permanent"),
    ("ip", "-n", "ns_server", "neigh", "replace", "10.0.0.1", "lladdr", CLIENT_MAC, "dev", "veth-s", "nud", "permanent"),
    ("ip", "-n", "ns_client", "-j", "link", "show", "dev", "veth-c"),
    ("ip", "-n", "ns_server", "-j", "link", "show", "dev", "veth-s"),
]  # fmt: skip


# --------------------------------------------------------------------------------------
# NetnsCommands builders
# --------------------------------------------------------------------------------------


def test_netns_command_builders_exact() -> None:
    spec = NamespaceSpec()
    assert NetnsCommands.netns_del("ns_x") == ["ip", "netns", "del", "ns_x"]
    assert NetnsCommands.netns_add("ns_x") == ["ip", "netns", "add", "ns_x"]
    assert NetnsCommands.link_del_root("veth-c") == ["ip", "link", "del", "veth-c"]
    assert NetnsCommands.veth_add_in_ns(spec) == list(SETUP_ARGV[2])
    assert NetnsCommands.veth_add_root(spec) == [
        "ip", "link", "add", "veth-c", "address", CLIENT_MAC,
        "type", "veth", "peer", "name", "veth-s", "address", SERVER_MAC,
    ]  # fmt: skip
    assert NetnsCommands.link_set_netns("veth-c", "ns_client") == ["ip", "link", "set", "dev", "veth-c", "netns", "ns_client"]
    assert NetnsCommands.link_set_mtu("ns_client", "veth-c", 1500) == ["ip", "-n", "ns_client", "link", "set", "dev", "veth-c", "mtu", "1500"]
    assert NetnsCommands.link_up("ns_server", "lo") == ["ip", "-n", "ns_server", "link", "set", "dev", "lo", "up"]
    assert NetnsCommands.addr_add("ns_client", "veth-c", "10.0.0.1", 24) == ["ip", "-n", "ns_client", "addr", "add", "10.0.0.1/24", "dev", "veth-c"]
    assert NetnsCommands.offloads_off("ns_client", "veth-c") == list(SETUP_ARGV[13])
    assert NetnsCommands.offloads_show("ns_client", "veth-c") == ["ip", "netns", "exec", "ns_client", "ethtool", "-k", "veth-c"]
    assert NetnsCommands.neigh_replace("ns_client", "10.0.0.2", SERVER_MAC, "veth-c") == list(SETUP_ARGV[25])
    assert NetnsCommands.sysctl_write("ns_client", (("a", "1"), ("b", "2"))) == [
        "ip", "netns", "exec", "ns_client", "sysctl", "-q", "-w", "a=1", "b=2",
    ]  # fmt: skip
    assert NetnsCommands.disable_ipv6("ns_client") == list(SETUP_ARGV[5])
    assert NetnsCommands.set_required_sysctls("ns_client") == list(SETUP_ARGV[17])
    assert NetnsCommands.link_set_gso_max_segs("ns_client", "veth-c") == list(SETUP_ARGV[19])
    assert NetnsCommands.link_set_gso_max_segs("ns_server", "veth-s", 3)[-2:] == ["gso_max_segs", "3"]
    assert NetnsCommands.link_show_detail_json("ns_client", "veth-c") == list(SETUP_ARGV[22])
    assert NetnsCommands.link_show_json("ns_client", "veth-c") == ["ip", "-n", "ns_client", "-j", "link", "show", "dev", "veth-c"]
    assert NetnsCommands.addr_show_json("ns_client", "veth-c") == ["ip", "-n", "ns_client", "-j", "addr", "show", "dev", "veth-c"]
    assert NetnsCommands.netns_list() == ["ip", "netns", "list"]
    assert NetnsCommands.tcp_metrics_flush("ns_client") == ["ip", "-n", "ns_client", "tcp_metrics", "flush"]
    assert NetnsCommands.sysctl_read("ns_client", ["a", "b"]) == ["ip", "netns", "exec", "ns_client", "sysctl", "-n", "a", "b"]
    assert NetnsCommands.exec_prefix("ns_client") == ["ip", "netns", "exec", "ns_client"]


# --------------------------------------------------------------------------------------
# NamespaceManager
# --------------------------------------------------------------------------------------


def test_enter_exit_issues_exact_argv_sequence() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    with make_manager(runner) as ns:
        assert runner.calls == CLEANUP_ARGV + SETUP_ARGV
        assert ns.client_exec_prefix == ["ip", "netns", "exec", "ns_client"]
        assert ns.server_exec_prefix == ["ip", "netns", "exec", "ns_server"]
        assert (ns.client_ip, ns.server_ip, ns.mtu) == ("10.0.0.1", "10.0.0.2", 1500)
        assert ns.spec == NamespaceSpec()
    assert runner.calls == CLEANUP_ARGV + SETUP_ARGV + CLEANUP_ARGV


def test_mtu_1500_is_set_explicitly_on_both_ends_after_creation() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    with make_manager(runner):
        pass
    mtu_calls = [c for c in runner.calls if "mtu" in c and c[:2] == ("ip", "-n")]
    assert mtu_calls == [
        ("ip", "-n", "ns_client", "link", "set", "dev", "veth-c", "mtu", "1500"),
        ("ip", "-n", "ns_server", "link", "set", "dev", "veth-s", "mtu", "1500"),
    ]
    create = runner.assert_called(["ip", "link", "add"])
    assert create.count("mtu") == 2 and create.count("1500") == 2  # also passed at creation for both ends
    assert runner.calls.index(mtu_calls[0]) > runner.calls.index(create)


def test_offloads_disabled_with_ethtool_on_both_ends_and_static_neighbours_both_directions() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    with make_manager(runner):
        pass
    assert runner.calls_matching(["ip", "netns", "exec", "ns_client", "ethtool", "-K"]) == [SETUP_ARGV[13]]
    assert runner.calls_matching(["ip", "netns", "exec", "ns_server", "ethtool", "-K"]) == [SETUP_ARGV[14]]
    neigh = [c for c in runner.calls if "neigh" in c]
    assert neigh == [SETUP_ARGV[25], SETUP_ARGV[26]]


def test_custom_names_flow_into_every_command() -> None:
    spec = NamespaceSpec(
        client_ns="pqb_st_c", server_ns="pqb_st_s", veth_client="stc", veth_server="sts",
        client_ip="10.99.0.1", server_ip="10.99.0.2",
    )  # fmt: skip
    runner = FakeRunner()
    script_healthy_namespace(runner, spec)
    with make_manager(
        runner, client_ns="pqb_st_c", server_ns="pqb_st_s", veth_client="stc", veth_server="sts",
        client_ip="10.99.0.1", server_ip="10.99.0.2",
    ) as ns:  # fmt: skip
        assert ns.spec == spec
        assert ns.exec_in_client(["ping", "10.99.0.2"]) == ["ip", "netns", "exec", "pqb_st_c", "ping", "10.99.0.2"]
        assert ns.exec_in_server(["true"]) == ["ip", "netns", "exec", "pqb_st_s", "true"]
    for call in runner.calls:
        assert "ns_client" not in call and "ns_server" not in call
        assert "veth-c" not in call and "veth-s" not in call
    runner.assert_called(["ip", "-n", "pqb_st_c", "addr", "add", "10.99.0.1/24", "dev", "stc"])
    runner.assert_called(["ip", "-n", "pqb_st_s", "neigh", "replace", "10.99.0.1", "lladdr", CLIENT_MAC, "dev", "sts"])


def test_mid_setup_failure_tears_down_and_reraises() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    addr_add = NetnsCommands.addr_add("ns_client", "veth-c", "10.0.0.1", 24)
    runner.expect(addr_add, FakeResponse(returncode=2, stderr="RTNETLINK answers: Invalid argument"))
    with pytest.raises(NetnsError, match="addr add") as excinfo:
        with make_manager(runner):
            raise AssertionError("must not enter the with-block")
    assert "Invalid argument" in str(excinfo.value)
    failing_index = runner.calls.index(tuple(addr_add))
    # nothing of the remaining setup ran ...
    assert runner.calls[: failing_index + 1] == CLEANUP_ARGV + SETUP_ARGV[: SETUP_ARGV.index(tuple(addr_add)) + 1]
    runner.assert_not_called(["ip", "-n", "ns_server", "addr", "add"])
    runner.assert_not_called(["ip", "netns", "exec", "ns_client", "ethtool"])
    # ... and the teardown commands ran in the finally path
    assert runner.calls[failing_index + 1 :] == CLEANUP_ARGV


def test_verify_failure_after_full_setup_still_tears_down() -> None:
    runner = FakeRunner()
    # server end reads back with the wrong MTU (registered first, so it wins over the healthy script)
    runner.expect(NetnsCommands.link_show_json("ns_server", "veth-s"), FakeResponse(stdout=link_json("veth-s", SERVER_MAC, mtu=1280)))
    script_healthy_namespace(runner)
    with pytest.raises(NetnsError, match="mtu 1280 != 1500"):
        with make_manager(runner):
            pass
    assert runner.calls == CLEANUP_ARGV + SETUP_ARGV + CLEANUP_ARGV


def test_exception_inside_with_block_still_tears_down_and_propagates() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    with pytest.raises(RuntimeError, match="trial exploded"):
        with make_manager(runner):
            raise RuntimeError("trial exploded")
    assert runner.calls[-4:] == CLEANUP_ARGV


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [({"qdisc": "netem"}, "leaked qdisc"), ({"up": False}, "not UP"), ({"mtu": 1280}, "mtu 1280 != 1500")],
)
def test_verify_detects_leaked_qdisc_down_link_and_wrong_mtu(kwargs: dict, match: str) -> None:
    runner = FakeRunner()
    runner.expect(NetnsCommands.link_show_json("ns_client", "veth-c"), FakeResponse(stdout=link_json("veth-c", CLIENT_MAC, **kwargs)))
    script_healthy_namespace(runner)
    with pytest.raises(NetnsError, match=match):
        with make_manager(runner):
            pass
    assert runner.calls[-4:] == CLEANUP_ARGV


def test_verify_detects_wrong_mac() -> None:
    runner = FakeRunner()
    runner.expect(NetnsCommands.link_show_json("ns_client", "veth-c"), FakeResponse(stdout=link_json("veth-c", "02:50:51:00:00:99")))
    runner.expect(NetnsCommands.link_show_json("ns_server", "veth-s"), FakeResponse(stdout=link_json("veth-s", SERVER_MAC)))
    with pytest.raises(NetnsError, match="address"):
        make_manager(runner).verify()


def test_verify_mac_comparison_is_case_insensitive() -> None:
    runner = FakeRunner()
    runner.expect(NetnsCommands.link_show_json("ns_client", "veth-c"), FakeResponse(stdout=link_json("veth-c", CLIENT_MAC.upper())))
    runner.expect(NetnsCommands.link_show_json("ns_server", "veth-s"), FakeResponse(stdout=link_json("veth-s", SERVER_MAC)))
    make_manager(runner).verify()


def test_verify_rejects_empty_or_invalid_json() -> None:
    runner = FakeRunner()  # default response: empty stdout
    with pytest.raises(NetnsError, match="no device object"):
        make_manager(runner).verify()
    runner = FakeRunner()
    runner.expect(["ip", "-n", "ns_client", "-j"], FakeResponse(stdout="not json"))
    with pytest.raises(NetnsError, match="invalid JSON"):
        make_manager(runner).verify()


def test_verify_returns_parsed_json_per_device() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    info = make_manager(runner).verify()
    assert set(info) == {"veth-c", "veth-s"}
    assert info["veth-c"]["address"] == CLIENT_MAC and info["veth-s"]["mtu"] == 1500


def test_require_root_blocks_before_any_command() -> None:
    if os.geteuid() == 0:
        pytest.skip("running as root")
    runner = FakeRunner()
    with pytest.raises(NotRootError, match="requires root"):
        with NamespaceManager(runner):
            pass
    assert runner.calls == []


def test_operation_not_permitted_maps_to_not_root_error_and_tears_down() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    runner.expect(["ip", "netns", "add", "ns_client"], FakeResponse(returncode=1, stderr="RTNETLINK answers: Operation not permitted"))
    with pytest.raises(NotRootError):
        with make_manager(runner):
            pass
    assert runner.calls == CLEANUP_ARGV + [("ip", "netns", "add", "ns_client")] + CLEANUP_ARGV


def test_cleanup_tolerates_already_clean_state_and_raises_on_real_errors() -> None:
    runner = FakeRunner()
    runner.expect(["ip", "netns", "del"], FakeResponse(returncode=1, stderr='Cannot remove namespace file "/run/netns/ns_client": No such file or directory'))
    runner.expect(["ip", "link", "del"], FakeResponse(returncode=1, stderr='Cannot find device "veth-c"'))
    make_manager(runner).cleanup()  # no exception
    assert runner.calls == CLEANUP_ARGV

    runner = FakeRunner()
    runner.expect(["ip", "netns", "del", "ns_server"], FakeResponse(returncode=1, stderr="Cannot remove namespace file: Device or resource busy"))
    with pytest.raises(NetnsError, match="resource busy"):
        make_manager(runner).cleanup()

    runner = FakeRunner()
    runner.expect(["ip", "link", "del"], FakeResponse(returncode=2, stderr="RTNETLINK answers: Operation not permitted"))
    with pytest.raises(NotRootError):
        make_manager(runner).cleanup()


def test_netns_add_file_exists_deletes_and_retries_once() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    runner.expect(
        ["ip", "netns", "add", "ns_server"],
        FakeResponse(returncode=1, stderr='Cannot create namespace file "/run/netns/ns_server": File exists'),
        times=1,
    )
    with make_manager(runner):
        pass
    expected = (
        CLEANUP_ARGV
        + [("ip", "netns", "add", "ns_client"), ("ip", "netns", "add", "ns_server"), ("ip", "netns", "del", "ns_server"), ("ip", "netns", "add", "ns_server")]
        + SETUP_ARGV[2:]
        + CLEANUP_ARGV
    )
    assert runner.calls == expected


def test_veth_creation_falls_back_to_root_namespace_form() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    runner.expect(["ip", "link", "add", "veth-c", "address", CLIENT_MAC, "mtu"], FakeResponse(returncode=2, stderr='Error: argument "netns" is wrong: unknown option'))
    with make_manager(runner):
        pass
    fallback = [
        ("ip", "link", "add", "veth-c", "address", CLIENT_MAC, "type", "veth", "peer", "name", "veth-s", "address", SERVER_MAC),
        ("ip", "link", "set", "dev", "veth-c", "netns", "ns_client"),
        ("ip", "link", "set", "dev", "veth-s", "netns", "ns_server"),
    ]
    assert runner.calls == CLEANUP_ARGV + SETUP_ARGV[:3] + fallback + SETUP_ARGV[3:] + CLEANUP_ARGV


def test_veth_file_exists_cleans_up_and_retries_primary_form() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    runner.expect(["ip", "link", "add", "veth-c", "address", CLIENT_MAC, "mtu"], FakeResponse(returncode=2, stderr="RTNETLINK answers: File exists"), times=1)
    with make_manager(runner):
        pass
    retry = CLEANUP_ARGV + [("ip", "netns", "add", "ns_client"), ("ip", "netns", "add", "ns_server"), SETUP_ARGV[2]]
    assert runner.calls == CLEANUP_ARGV + SETUP_ARGV[:3] + retry + SETUP_ARGV[3:] + CLEANUP_ARGV


def test_missing_ethtool_is_a_loud_error_and_tears_down() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    runner.expect(["ip", "netns", "exec", "ns_client", "ethtool", "-K"], FakeResponse(returncode=1, stderr='exec of "ethtool" failed: No such file or directory'))
    with pytest.raises(NetnsError, match="ethtool is NOT installed") as excinfo:
        with make_manager(runner):
            pass
    assert "64 KB" in str(excinfo.value)
    assert runner.calls[-4:] == CLEANUP_ARGV
    runner.assert_not_called(["ip", "-n", "ns_client", "neigh"])


def test_offloads_still_on_fails_verification() -> None:
    runner = FakeRunner()
    runner.expect(NetnsCommands.offloads_show("ns_server", "veth-s"), FakeResponse(stdout=ethtool_k("veth-s", tso="on")))
    script_healthy_namespace(runner)
    with pytest.raises(NetnsError, match="tcp-segmentation-offload is on"):
        with make_manager(runner):
            pass
    assert runner.calls[-4:] == CLEANUP_ARGV
    runner.assert_not_called(["ip", "-n", "ns_client", "neigh"])  # setup stopped at the offload check


def test_verify_offloads_requires_all_four_features_reported() -> None:
    runner = FakeRunner()
    runner.expect(["ip", "netns", "exec", "ns_client", "ethtool", "-k"], FakeResponse(stdout="Features for veth-c:\ntcp-segmentation-offload: off\n"))
    runner.expect(["ip", "netns", "exec", "ns_server", "ethtool", "-k"], FakeResponse(stdout=ethtool_k("veth-s")))
    with pytest.raises(NetnsError, match="generic-segmentation-offload' not reported"):
        make_manager(runner).verify_offloads()


def test_disable_offloads_false_skips_ethtool() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    with make_manager(runner, disable_offloads=False):
        pass
    runner.assert_not_called(["ip", "netns", "exec", "ns_client", "ethtool"])
    runner.assert_not_called(["ip", "netns", "exec", "ns_server", "ethtool"])
    # only the four ethtool calls disappear; the segmentation guard is applied either way
    assert runner.calls == CLEANUP_ARGV + [c for c in SETUP_ARGV if "ethtool" not in c] + CLEANUP_ARGV


# --------------------------------------------------------------------------------------
# one segment per skb (netem drops whole skbs: the 2-MSS super-packet bug)
# --------------------------------------------------------------------------------------


def test_tcp_min_tso_segs_is_set_to_one_in_both_namespaces() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    with make_manager(runner):
        pass
    writes = [c for c in runner.calls if c[4:7] == ("sysctl", "-q", "-w") and "net.ipv4.tcp_min_tso_segs=1" in c]
    assert writes == [
        ("ip", "netns", "exec", "ns_client", "sysctl", "-q", "-w", "net.ipv4.tcp_min_tso_segs=1"),
        ("ip", "netns", "exec", "ns_server", "sysctl", "-q", "-w", "net.ipv4.tcp_min_tso_segs=1"),
    ]
    # and it is SET, not merely recorded: the key is in both lists
    assert ("net.ipv4.tcp_min_tso_segs", "1") in REQUIRED_TCP_SYSCTLS
    assert "net.ipv4.tcp_min_tso_segs" in TCP_SYSCTL_KEYS


def test_gso_max_segs_is_pinned_on_both_veth_ends() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    with make_manager(runner):
        pass
    assert [c for c in runner.calls if "gso_max_segs" in c] == [
        ("ip", "-n", "ns_client", "link", "set", "dev", "veth-c", "gso_max_segs", "1"),
        ("ip", "-n", "ns_server", "link", "set", "dev", "veth-s", "gso_max_segs", "1"),
    ]
    # gso_max_size is deliberately NOT touched (it is a byte cap read through gso_ipv4_max_size)
    runner.assert_not_called(["ip", "-n", "ns_client", "link", "set", "dev", "veth-c", "gso_max_size"])
    runner.assert_not_called(["ip", "-n", "ns_server", "link", "set", "dev", "veth-s", "gso_max_size"])


def test_segmentation_read_back_uses_the_detail_link_form_and_sysctl_n() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    with make_manager(runner):
        pass
    reads = [c for c in runner.calls if c[3:6] == ("-d", "-j", "link") or c[4:6] == ("sysctl", "-n")]
    assert reads == [
        ("ip", "netns", "exec", "ns_client", "sysctl", "-n", "net.ipv4.tcp_min_tso_segs"),
        ("ip", "-n", "ns_client", "-d", "-j", "link", "show", "dev", "veth-c"),
        ("ip", "netns", "exec", "ns_server", "sysctl", "-n", "net.ipv4.tcp_min_tso_segs"),
        ("ip", "-n", "ns_server", "-d", "-j", "link", "show", "dev", "veth-s"),
    ]


def test_sysctl_that_did_not_take_fails_loudly_and_tears_down() -> None:
    runner = FakeRunner()
    # the write "succeeds" but the value reads back as the kernel default (registered first: first match wins)
    runner.expect(NetnsCommands.sysctl_read("ns_server", ["net.ipv4.tcp_min_tso_segs"]), FakeResponse(stdout="2\n"))
    script_healthy_namespace(runner)
    with pytest.raises(NetnsError, match=r"tcp_min_tso_segs reads '2', not '1'"):
        with make_manager(runner):
            pass
    assert runner.calls[-4:] == CLEANUP_ARGV  # partial setup never leaks


def test_gso_max_segs_that_did_not_take_fails_loudly() -> None:
    runner = FakeRunner()
    runner.expect(  # registered before the healthy script so this response wins
        NetnsCommands.link_show_detail_json("ns_client", "veth-c"),
        FakeResponse(stdout=link_detail_json("veth-c", CLIENT_MAC, gso_max_segs=65535)),
    )
    script_healthy_namespace(runner)
    with pytest.raises(NetnsError, match=r"veth-c: gso_max_segs 65535 != 1"):
        with make_manager(runner):
            pass
    assert runner.calls[-4:] == CLEANUP_ARGV


def test_gso_max_segs_not_reported_by_iproute2_fails_loudly() -> None:
    runner = FakeRunner()
    runner.expect(  # an `ip` too old to print the detail fields
        NetnsCommands.link_show_detail_json("ns_client", "veth-c"),
        FakeResponse(stdout=link_json("veth-c", CLIENT_MAC)),
    )
    script_healthy_namespace(runner)
    with pytest.raises(NetnsError, match="did not report gso_max_segs"):
        with make_manager(runner):
            pass


def test_segmentation_metadata_records_what_was_applied() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    with make_manager(runner) as ns:
        meta = ns.segmentation_metadata()
    assert meta["guard"] == SEGMENTATION_GUARD_ID == "one_segment_per_skb/v1"
    assert meta["applied"] is True and meta["verified"] is True
    assert meta["sysctl_set"] == {"net.ipv4.tcp_min_tso_segs": "1"}
    assert meta["sysctl_readback"] == {
        "ns_client": {"net.ipv4.tcp_min_tso_segs": "1"},
        "ns_server": {"net.ipv4.tcp_min_tso_segs": "1"},
    }
    assert meta["gso_max_segs_requested"] == REQUIRED_GSO_MAX_SEGS == 1
    assert meta["gso_max_size_changed"] is False
    assert meta["link_readback"]["veth-c"]["gso_max_segs"] == 1
    assert meta["link_readback"]["veth-s"]["gso_max_size"] == 65536  # recorded, not changed
    assert set(meta["link_readback"]["veth-c"]) <= set(GSO_LINK_FIELDS)
    assert ["ip", "netns", "exec", "ns_client", "sysctl", "-q", "-w", "net.ipv4.tcp_min_tso_segs=1"] in meta["argv"]
    json.dumps(meta)  # storable inside netem_json


def test_metadata_before_setup_says_the_guard_was_not_applied() -> None:
    meta = make_manager(FakeRunner()).segmentation_metadata()
    assert meta == {"guard": SEGMENTATION_GUARD_ID, "applied": False, "verified": False}


def test_netem_describe_carries_the_segmentation_guard() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    script_netem(runner, tc_netem_json(delay_s=0.01, loss=0.01))
    with make_manager(runner) as ns:
        with NetemController(runner, ns, NetworkProfile(20, loss_pct=1)) as netem:
            described = netem.describe()
    assert described["segmentation"]["guard"] == SEGMENTATION_GUARD_ID
    assert described["segmentation"]["verified"] is True
    assert described["segmentation"]["sysctl_readback"]["ns_server"]["net.ipv4.tcp_min_tso_segs"] == "1"
    json.dumps(described)  # this is what becomes profile_verifications.netem_json


def test_ipv6_sysctl_missing_is_tolerated() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    runner.expect(NetnsCommands.disable_ipv6("ns_client"), FakeResponse(returncode=255, stderr="sysctl: cannot stat /proc/sys/net/ipv6/conf/all/disable_ipv6: No such file or directory"))
    with make_manager(runner):
        pass
    assert runner.calls == CLEANUP_ARGV + SETUP_ARGV + CLEANUP_ARGV


def test_missing_sysctl_binary_is_a_loud_error_and_tears_down() -> None:
    # The bare "No such file or directory" also appears when procps is missing; that must NOT be tolerated
    # (IPv6 would stay enabled and DAD/MLD/RS frames would land in the netem packet counters).
    runner = FakeRunner()
    script_healthy_namespace(runner)
    runner.expect(["ip", "netns", "exec", "ns_client", "sysctl", "-q", "-w"], FakeResponse(returncode=1, stderr='exec of "sysctl" failed: No such file or directory'))
    with pytest.raises(NetnsError, match="procps") as excinfo:
        with make_manager(runner):
            pass
    assert "DAD/MLD/RS" in str(excinfo.value)
    runner.assert_not_called(["ip", "netns", "exec", "ns_server", "sysctl"])  # setup stopped at the client sysctl
    runner.assert_not_called(["ip", "-n", "ns_client", "link", "set", "dev", "lo", "up"])
    assert runner.calls[-4:] == CLEANUP_ARGV


def test_vanished_namespace_during_ipv6_sysctl_is_not_tolerated() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    runner.expect(["ip", "netns", "exec", "ns_client", "sysctl", "-q", "-w"], FakeResponse(returncode=1, stderr='Cannot open network namespace "ns_client": No such file or directory'))
    with pytest.raises(NetnsError, match="Cannot open network namespace"):
        with make_manager(runner):
            pass
    assert runner.calls[-4:] == CLEANUP_ARGV


def test_ipv6_sysctl_not_permitted_maps_to_not_root_error() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    runner.expect(["ip", "netns", "exec", "ns_client", "sysctl", "-q", "-w"], FakeResponse(returncode=1, stderr="sysctl: permission denied on key: Operation not permitted"))
    with pytest.raises(NotRootError):
        with make_manager(runner):
            pass
    assert runner.calls[-4:] == CLEANUP_ARGV


def test_flush_tcp_metrics_and_sysctl_snapshot() -> None:
    runner = FakeRunner()
    ns = make_manager(runner)
    ns.flush_tcp_metrics()
    assert runner.calls == [("ip", "-n", "ns_client", "tcp_metrics", "flush"), ("ip", "-n", "ns_server", "tcp_metrics", "flush")]

    runner = FakeRunner()
    runner.expect(["ip", "netns", "exec", "ns_client", "sysctl", "-n", "net.ipv4.tcp_congestion_control"], FakeResponse(stdout="cubic\n"))
    runner.expect(["ip", "netns", "exec", "ns_client", "sysctl", "-n", "net.ipv4.tcp_rmem"], FakeResponse(stdout="4096\t131072\t33554432\n"))
    runner.expect(["ip", "netns", "exec", "ns_client", "sysctl", "-n", "net.ipv4.tcp_early_retrans"], FakeResponse(returncode=255, stderr="sysctl: cannot stat"))
    runner.expect(["ip", "netns", "exec", "ns_client", "sysctl", "-n"], FakeResponse(stdout="1\n"))
    values = make_manager(runner).snapshot_tcp_sysctls()
    assert values["net.ipv4.tcp_congestion_control"] == "cubic"
    assert values["net.ipv4.tcp_rmem"] == "4096\t131072\t33554432"
    assert "net.ipv4.tcp_early_retrans" not in values
    assert values["net.ipv4.tcp_sack"] == "1"
    assert len(runner.calls) == len(TCP_SYSCTL_KEYS)
    assert all(c[:6] == ("ip", "netns", "exec", "ns_client", "sysctl", "-n") and len(c) == 7 for c in runner.calls)


def test_snapshot_tcp_sysctls_best_effort_on_timeout() -> None:
    runner = FakeRunner()
    runner.expect(["ip"], FakeResponse(raise_timeout=True))
    assert make_manager(runner).snapshot_tcp_sysctls() == {}


# --------------------------------------------------------------------------------------
# NetemCommands: the half-delay math
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("profile", "expected"),
    [
        (NetworkProfile(0), ["limit", "1000"]),
        (NetworkProfile(50), ["limit", "1000", "delay", "25000us"]),
        (NetworkProfile(20), ["limit", "1000", "delay", "10000us"]),
        (NetworkProfile(200), ["limit", "1000", "delay", "100000us"]),
        (NetworkProfile(5), ["limit", "1000", "delay", "2500us"]),
        (NetworkProfile(0.5), ["limit", "1000", "delay", "250us"]),
        (NetworkProfile(50, loss_pct=1), ["limit", "1000", "delay", "25000us", "loss", "random", "1%"]),
        (NetworkProfile(0, loss_pct=0.5), ["limit", "1000", "loss", "random", "0.5%"]),
        (NetworkProfile(100, loss_pct=5), ["limit", "1000", "delay", "50000us", "loss", "random", "5%"]),
        (NetworkProfile(50, jitter_ms=4), ["limit", "1000", "delay", "25000us", "2000us", "rate", "1gbit"]),
        (NetworkProfile(50, bandwidth_mbit=10), ["limit", "1000", "delay", "25000us", "rate", "10mbit"]),
        (NetworkProfile(50, jitter_ms=4, bandwidth_mbit=2.5), ["limit", "1000", "delay", "25000us", "2000us", "rate", "2.5mbit"]),
        (NetworkProfile(0, bandwidth_mbit=1), ["limit", "1000", "rate", "1mbit"]),
    ],
)
def test_netem_args(profile: NetworkProfile, expected: list[str]) -> None:
    assert NetemCommands.netem_args(profile) == expected


def test_netem_delay_is_half_the_rtt_with_explicit_microsecond_unit() -> None:
    args = NetemCommands.netem_args(NetworkProfile(50))
    delay = args[args.index("delay") + 1]
    assert delay == "25000us"  # 50 ms RTT -> 25 ms per direction; NEVER "50000us" (doubles the RTT)
    assert delay.endswith("us")  # a bare number would be nanoseconds to tc
    assert int(delay[:-2]) == round(50 * 500)


def test_netem_replace_delete_show_argv() -> None:
    p = NetworkProfile(50, loss_pct=1)
    assert NetemCommands.replace("ns_client", "veth-c", p) == [
        "tc", "-n", "ns_client", "qdisc", "replace", "dev", "veth-c", "root", "netem",
        "limit", "1000", "delay", "25000us", "loss", "random", "1%",
    ]  # fmt: skip
    assert NetemCommands.delete("ns_server", "veth-s") == ["tc", "-n", "ns_server", "qdisc", "del", "dev", "veth-s", "root"]
    assert NetemCommands.show_json("ns_client", "veth-c") == ["tc", "-n", "ns_client", "-s", "-j", "qdisc", "show", "dev", "veth-c"]


# --------------------------------------------------------------------------------------
# NetemController
# --------------------------------------------------------------------------------------

SHOW_C = NetemCommands.show_json("ns_client", "veth-c")
SHOW_S = NetemCommands.show_json("ns_server", "veth-s")
DEL_C = NetemCommands.delete("ns_client", "veth-c")
DEL_S = NetemCommands.delete("ns_server", "veth-s")


def script_netem(runner: FakeRunner, installed_json: str, *, cleaned_json: str = TC_NOQUEUE_JSON) -> None:
    """verify() sees the installed qdisc once per end; every later show sees the cleaned state."""
    runner.expect(SHOW_C, FakeResponse(stdout=installed_json), times=1)
    runner.expect(SHOW_S, FakeResponse(stdout=installed_json), times=1)
    runner.expect(SHOW_C, FakeResponse(stdout=cleaned_json))
    runner.expect(SHOW_S, FakeResponse(stdout=cleaned_json))


def make_netem(runner: FakeRunner, profile: NetworkProfile) -> NetemController:
    return NetemController(runner, make_manager(runner), profile)


def test_netem_enter_exit_exact_argv_both_ends() -> None:
    runner = FakeRunner()
    script_netem(runner, tc_netem_json(delay_s=0.025, loss=0.01))
    profile = NetworkProfile(50, loss_pct=1)
    with make_netem(runner, profile) as netem:
        assert netem.configured_rtt_ms == 50.0
        assert netem.per_direction_delay_ms == 25.0
        assert netem.e2e_loss_pct == pytest.approx(1.99)
        assert netem.loss_model == "per_direction"
        assert netem.delay_model == "rtt_split_half_per_direction"
        assert netem.reorder_guard is None
        assert runner.calls == [
            ("tc", "-n", "ns_client", "qdisc", "replace", "dev", "veth-c", "root", "netem", "limit", "1000", "delay", "25000us", "loss", "random", "1%"),
            ("tc", "-n", "ns_server", "qdisc", "replace", "dev", "veth-s", "root", "netem", "limit", "1000", "delay", "25000us", "loss", "random", "1%"),
            tuple(SHOW_C),
            tuple(SHOW_S),
        ]
    assert runner.calls[4:] == [tuple(DEL_C), tuple(DEL_S), tuple(SHOW_C), tuple(SHOW_S)]
    client_args = runner.calls[0][runner.calls[0].index("netem") + 1 :]
    server_args = runner.calls[1][runner.calls[1].index("netem") + 1 :]
    assert client_args == server_args  # same half-delay and loss on both directions


def test_netem_zero_profile_still_installs_netem() -> None:
    runner = FakeRunner()
    script_netem(runner, tc_netem_json(delay_s=None))
    with make_netem(runner, NetworkProfile(0)) as netem:
        assert netem.configured_rtt_ms == 0.0
        assert runner.calls[0] == ("tc", "-n", "ns_client", "qdisc", "replace", "dev", "veth-c", "root", "netem", "limit", "1000")
        assert runner.calls[1] == ("tc", "-n", "ns_server", "qdisc", "replace", "dev", "veth-s", "root", "netem", "limit", "1000")


def test_netem_jitter_and_bandwidth_verification_and_reorder_guard() -> None:
    runner = FakeRunner()
    script_netem(runner, tc_netem_json(delay_s=0.025, jitter_s=0.002, rate_bps=125_000_000))
    with make_netem(runner, NetworkProfile(50, jitter_ms=4)) as netem:
        assert netem.reorder_guard == "netem_rate:1gbit"
    runner = FakeRunner()
    script_netem(runner, tc_netem_json(delay_s=0.025, rate_bps=1_250_000))
    with make_netem(runner, NetworkProfile(50, bandwidth_mbit=10)) as netem:
        assert netem.reorder_guard == "netem_rate:10mbit"
    runner = FakeRunner()
    script_netem(runner, tc_netem_json(delay_s=0.025, rate_bps=1_000_000))
    with pytest.raises(NetemVerificationError, match="rate"):
        with make_netem(runner, NetworkProfile(50, bandwidth_mbit=10)):
            pass


def test_netem_verify_catches_the_rtt_doubling_trap() -> None:
    # tc reports 50 ms of delay per end for a 50 ms RTT profile -> RTT would be 100 ms.
    runner = FakeRunner()
    script_netem(runner, tc_netem_json(delay_s=0.050))
    with pytest.raises(NetemVerificationError, match="delay 50.000 ms != per-direction 25.000 ms"):
        with make_netem(runner, NetworkProfile(50)):
            pass
    # the failed install was removed again (teardown in the failure path) ...
    assert tuple(DEL_C) in runner.calls and tuple(DEL_S) in runner.calls
    assert runner.calls.index(tuple(DEL_C)) > runner.calls.index(tuple(SHOW_S))


@pytest.mark.parametrize(
    ("installed", "match"),
    [
        (TC_NOQUEUE_JSON, "kind 'noqueue' != 'netem'"),
        (tc_netem_json(delay_s=0.025, loss=0.02), "loss 2% != 1%"),
        (tc_netem_json(delay_s=0.025), "loss 0% != 1%"),
        (tc_netem_json(delay_s=None, loss=0.01), "delay 0.000 ms != per-direction 25.000"),
    ],
)
def test_netem_verify_mismatches(installed: str, match: str) -> None:
    runner = FakeRunner()
    script_netem(runner, installed)
    with pytest.raises(NetemVerificationError, match=match):
        with make_netem(runner, NetworkProfile(50, loss_pct=1)):
            pass


def test_netem_verify_accepts_tc_float_rounding() -> None:
    runner = FakeRunner()
    # tc prints the u32 loss fraction and float seconds; tiny rounding must pass
    script_netem(runner, tc_netem_json(delay_s=0.0250000001, loss=0.0099999999))
    with make_netem(runner, NetworkProfile(50, loss_pct=1)):
        pass


def test_netem_handle_of_zero_tolerated_on_delete() -> None:
    runner = FakeRunner()
    script_netem(runner, tc_netem_json())
    runner.expect(DEL_C, FakeResponse(returncode=2, stderr="Error: Cannot delete qdisc with handle of zero."))
    runner.expect(DEL_S, FakeResponse(returncode=2, stderr="Error: Cannot delete qdisc with handle of zero."))
    with make_netem(runner, NetworkProfile(50)):
        pass
    assert runner.calls[4:6] == [tuple(DEL_C), tuple(DEL_S)]


def test_netem_leak_after_removal_raises() -> None:
    runner = FakeRunner()
    script_netem(runner, tc_netem_json(), cleaned_json=tc_netem_json())
    with pytest.raises(NetemVerificationError, match="LEAKED"):
        with make_netem(runner, NetworkProfile(50)):
            pass


def test_netem_exit_removes_even_when_body_raises() -> None:
    runner = FakeRunner()
    script_netem(runner, tc_netem_json())
    with pytest.raises(KeyError):
        with make_netem(runner, NetworkProfile(50)):
            raise KeyError("boom")
    assert runner.calls[4:] == [tuple(DEL_C), tuple(DEL_S), tuple(SHOW_C), tuple(SHOW_S)]


def _netns_error_records(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "pqbench.netns" and r.levelno == logging.ERROR]


def test_netem_exit_leak_while_body_raises_keeps_the_body_exception(caplog: pytest.LogCaptureFixture) -> None:
    runner = FakeRunner()
    script_netem(runner, tc_netem_json(), cleaned_json=tc_netem_json())  # the qdisc survives removal (leak)
    caplog.set_level(logging.ERROR, logger="pqbench.netns")
    with pytest.raises(KeyError, match="boom"):
        with make_netem(runner, NetworkProfile(50)):
            raise KeyError("boom")
    errors = _netns_error_records(caplog)
    assert len(errors) == 1 and "netem teardown failed" in errors[0] and "LEAKED" in errors[0] and "boom" in errors[0]
    # removal and the leak check both still ran
    assert runner.calls[4:] == [tuple(DEL_C), tuple(DEL_S), tuple(SHOW_C), tuple(SHOW_S)]


def test_netem_exit_remove_failure_while_body_raises_keeps_the_body_exception(caplog: pytest.LogCaptureFixture) -> None:
    runner = FakeRunner()
    script_netem(runner, tc_netem_json())
    runner.expect(DEL_C, FakeResponse(returncode=2, stderr="RTNETLINK answers: Device or resource busy"))
    caplog.set_level(logging.ERROR, logger="pqbench.netns")
    with pytest.raises(KeyError, match="boom"):
        with make_netem(runner, NetworkProfile(50)):
            raise KeyError("boom")
    errors = _netns_error_records(caplog)
    assert len(errors) == 1 and "netem teardown failed" in errors[0] and "resource busy" in errors[0]
    # the server end is still attempted after the client end failed, and the leak check still runs
    assert runner.calls[4:] == [tuple(DEL_C), tuple(DEL_S), tuple(SHOW_C), tuple(SHOW_S)]


def test_netem_exit_remove_failure_without_body_exception_propagates() -> None:
    runner = FakeRunner()
    script_netem(runner, tc_netem_json())
    runner.expect(DEL_C, FakeResponse(returncode=2, stderr="RTNETLINK answers: Device or resource busy"))
    with pytest.raises(NetnsError, match="resource busy"):
        with make_netem(runner, NetworkProfile(50)):
            pass
    assert runner.calls[4:] == [tuple(DEL_C), tuple(DEL_S), tuple(SHOW_C), tuple(SHOW_S)]


def test_netem_exit_leak_error_wins_over_remove_error_and_chains_it() -> None:
    runner = FakeRunner()
    script_netem(runner, tc_netem_json(), cleaned_json=tc_netem_json())
    runner.expect(DEL_C, FakeResponse(returncode=2, stderr="RTNETLINK answers: Device or resource busy"))
    with pytest.raises(NetemVerificationError, match="LEAKED") as excinfo:
        with make_netem(runner, NetworkProfile(50)):
            pass
    assert isinstance(excinfo.value.__context__, NetnsError)
    assert "resource busy" in str(excinfo.value.__context__)


def test_netem_remove_tolerates_vanished_namespace() -> None:
    runner = FakeRunner()
    runner.expect(["tc", "-n"], FakeResponse(returncode=1, stderr='Cannot open network namespace "ns_client": No such file or directory'))
    netem = make_netem(runner, NetworkProfile(50))
    netem.remove()
    netem.assert_clean()  # nothing to leak when the namespace is gone


def test_netem_missing_kernel_module_is_explained() -> None:
    runner = FakeRunner()
    runner.expect(["tc", "-n", "ns_client", "qdisc", "replace"], FakeResponse(returncode=2, stderr="Error: Specified qdisc kind is unknown."))
    with pytest.raises(NetnsError, match="sch_netem"):
        with make_netem(runner, NetworkProfile(50)):
            pass


def test_netem_not_permitted() -> None:
    runner = FakeRunner()
    runner.expect(["tc"], FakeResponse(returncode=2, stderr="RTNETLINK answers: Operation not permitted"))
    with pytest.raises(NotRootError):
        with make_netem(runner, NetworkProfile(50)):
            pass


def test_netem_read_counters() -> None:
    runner = FakeRunner()
    runner.expect(SHOW_C, FakeResponse(stdout=tc_netem_json(packets=97, drops=1, nbytes=123456)))
    runner.expect(SHOW_S, FakeResponse(stdout=tc_netem_json(packets=60, drops=0, nbytes=70000)))
    c2s, s2c = make_netem(runner, NetworkProfile(50)).read_counters()
    assert c2s == NetemCounters(packets=97, drops=1, bytes=123456)
    assert s2c == NetemCounters(packets=60, drops=0, bytes=70000)
    assert runner.calls == [tuple(SHOW_C), tuple(SHOW_S)]


def test_netem_describe_contents() -> None:
    runner = FakeRunner()
    runner.expect(SHOW_C, FakeResponse(stdout=tc_netem_json(delay_s=0.025, loss=0.01)))
    runner.expect(SHOW_S, FakeResponse(stdout=tc_netem_json(delay_s=0.025, loss=0.01)))
    d = make_netem(runner, NetworkProfile(50, loss_pct=1)).describe()
    assert d["configured_rtt_ms"] == 50.0 and d["per_direction_delay_ms"] == 25.0
    assert d["delay_model"] == "rtt_split_half_per_direction" and d["loss_model"] == "per_direction"
    assert d["netem_args"] == ["limit", "1000", "delay", "25000us", "loss", "random", "1%"]
    assert d["argv"]["client"][:3] == ["tc", "-n", "ns_client"] and d["argv"]["server"][:3] == ["tc", "-n", "ns_server"]
    assert d["tc"]["client"]["kind"] == "netem" and d["tc"]["server"]["options"]["loss-random"]["loss"] == 0.01
    assert d["e2e_loss_pct"] == pytest.approx(1.99)
    json.dumps(d)  # storable as netem_json


def test_netem_nested_in_namespace_manager_full_sequence() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    script_netem(runner, tc_netem_json(delay_s=0.01))
    with make_manager(runner) as ns:
        with NetemController(runner, ns, NetworkProfile(20)) as netem:
            assert netem.configured_rtt_ms == 20.0
    tc_calls = [c for c in runner.calls if c[0] == "tc"]
    assert tc_calls == [
        ("tc", "-n", "ns_client", "qdisc", "replace", "dev", "veth-c", "root", "netem", "limit", "1000", "delay", "10000us"),
        ("tc", "-n", "ns_server", "qdisc", "replace", "dev", "veth-s", "root", "netem", "limit", "1000", "delay", "10000us"),
        tuple(SHOW_C), tuple(SHOW_S), tuple(DEL_C), tuple(DEL_S), tuple(SHOW_C), tuple(SHOW_S),
    ]  # fmt: skip
    # netem is removed BEFORE the namespaces are deleted
    assert runner.calls.index(tuple(SHOW_S)) < runner.calls.index(CLEANUP_ARGV[0], 1)
    assert runner.calls[-4:] == CLEANUP_ARGV


# --------------------------------------------------------------------------------------
# PingCommand / RttVerifier
# --------------------------------------------------------------------------------------

PING_20 = PingCommand.build("ns_client", "10.0.0.2", 20, 0.1)
PING_LOSS_PROBE = PingCommand.build("ns_client", "10.0.0.2", 1000, 0.005, deadline_s=RttVerifier.LOSS_PROBE_DEADLINE_S)


def test_ping_command_argv_has_no_quiet_and_no_deadline_for_the_rtt_check() -> None:
    assert PING_20 == ["ip", "netns", "exec", "ns_client", "ping", "-n", "-c", "20", "-i", "0.1", "-W", "2", "10.0.0.2"]
    # -w on the RTT check would make -c count replies instead of sends, so `transmitted` would stop
    # being `count` for the one probe whose retry logic is written in terms of count.
    assert "-q" not in PING_20 and "-w" not in PING_20
    assert PingCommand.build("ns_client", "10.0.0.2", 1000, 0.005) == ["ip", "netns", "exec", "ns_client", "ping", "-n", "-c", "1000", "-i", "0.005", "-W", "2", "10.0.0.2"]
    assert PingCommand.build("x", "10.0.0.9", 5, 0.2, wait_s=1.5)[-3:] == ["-W", "1.5", "10.0.0.9"]


def test_ping_command_deadline_flag_carries_the_value_and_precedes_the_target() -> None:
    assert RttVerifier.LOSS_PROBE_DEADLINE_S == 12.0
    assert PING_LOSS_PROBE == [
        "ip", "netns", "exec", "ns_client", "ping", "-n",
        "-c", "1000", "-i", "0.005", "-W", "2", "-w", "12", "10.0.0.2",
    ]  # fmt: skip
    assert PingCommand.build("ns", "10.0.0.2", 10, 0.01, 1.0, 2.5)[-5:] == ["-W", "1", "-w", "2.5", "10.0.0.2"]


def test_ping_timeout_formula_budgets_pings_send_overhead() -> None:
    # `-i` is only honoured while nothing is outstanding, so the send phase is budgeted at twice the
    # measured effective interval (interval + 5 ms) instead of count * interval.
    assert PingCommand.send_budget_s(20, 0.1) == pytest.approx(2 * 19 * 0.105)
    assert PingCommand.send_budget_s(1, 0.1) == 0.0
    assert PingCommand.timeout_s(20, 0.1, 50) == pytest.approx(2 * 19 * 0.105 + 0.1 + 2 + 3)
    # the 200 ms blocks had the least headroom: 20 and 23 (5 % loss) pings at -i 0.1 measure ~2.4 s
    # of sending plus up to 2 s of final linger, comfortably inside these widened bounds.
    assert PingCommand.timeout_s(20, 0.1, 200) == pytest.approx(9.39)
    assert PingCommand.timeout_s(23, 0.1, 200) == pytest.approx(10.02)
    assert PingCommand.timeout_s(20, 0.1, 200) > 19 * 0.1 + 0.4 + 2 + 3  # strictly wider than before


def test_ping_timeout_comes_from_the_deadline_when_there_is_one() -> None:
    """A ``-w`` run self-terminates, so count / interval / RTT must not enter its timeout at all."""
    assert PingCommand.timeout_s(1000, 0.005, 200, deadline_s=12.0) == pytest.approx(15.0)
    assert PingCommand.timeout_s(99_999, 5.0, 5_000, deadline_s=12.0) == pytest.approx(15.0)
    # the old bound for the 1000-packet probe was 10.03 s while the probe needs ~9.8 s of sending at
    # any RTT above a few ms: that arithmetic is what aborted the first full sweep.
    assert 999 * 0.005 + 0.04 + 2 + 3 == pytest.approx(10.035)


@pytest.mark.parametrize(("loss", "expected"), [(0, 20), (0.5, 21), (1, 21), (2, 21), (5, 23), (20, 32), (50, 80)])
def test_ping_count_under_loss(loss: float, expected: int) -> None:
    assert RttVerifier.ping_count(loss) == expected


def make_verifier(runner: FakeRunner) -> RttVerifier:
    return RttVerifier(runner, make_manager(runner))


class SpyRunner(FakeRunner):
    """FakeRunner that also records the subprocess timeout each call was given."""

    def __init__(self) -> None:
        super().__init__()
        self.timeouts: list[float | None] = []

    def run(self, argv, *, check=False, capture=True, timeout=None, input=None, env=None):  # type: ignore[override] # noqa: A002
        self.timeouts.append(timeout)
        return super().run(argv, check=check, capture=capture, timeout=timeout, input=input, env=env)


def test_measure_parses_full_ping_output_with_median() -> None:
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(stdout=PING_50MS))
    m = make_verifier(runner).measure(count=20, expected_rtt_ms=50)
    assert runner.calls == [tuple(PING_20)]
    assert (m.transmitted, m.received, m.loss_pct) == (20, 20, 0.0)
    assert (m.min_ms, m.avg_ms, m.max_ms, m.mdev_ms) == (50.081, 50.142, 50.301, 0.061)
    assert len(m.samples_ms) == 20 and m.samples_ms == tuple(sorted(m.samples_ms))
    assert m.median_ms == pytest.approx(50.1)
    assert m.p95_ms == pytest.approx(50.2, abs=0.11)
    assert m.ok_replies
    assert m.raw_output == PING_50MS


def test_measure_quiet_output_has_no_order_statistics() -> None:
    """No reply lines -> no median/p95 and no quantum: the mean is not relabelled as a median."""
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(stdout=PING_50MS_QUIET))
    m = make_verifier(runner).measure()
    assert m.samples_ms == ()
    assert math.isnan(m.median_ms) and math.isnan(m.p95_ms) and math.isnan(m.quantum_ms)
    assert (m.min_ms, m.avg_ms, m.max_ms, m.mdev_ms) == (50.081, 50.142, 50.301, 0.061)  # summary kept
    assert m.order_statistics_consistent


def test_verify_quiet_output_falls_back_to_the_mean_and_says_so() -> None:
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(stdout=PING_50MS_QUIET))
    verdict = make_verifier(runner).verify(50)
    assert verdict.ok is True
    assert "mean RTT 50.142 ms within" in verdict.reason and "median" not in verdict.reason
    assert "no per-reply lines" in verdict.reason and "p95 n/a" in verdict.reason


def test_measure_parses_duplicates_loss_and_pipe_suffix() -> None:
    runner = FakeRunner()
    runner.expect(["ip", "netns", "exec", "ns_client", "ping"], FakeResponse(stdout=PING_LOSSY_PIPE))
    m = make_verifier(runner).measure(count=21, expected_rtt_ms=200)
    assert (m.transmitted, m.received) == (21, 19)
    assert m.loss_pct == pytest.approx(9.52381)
    assert (m.min_ms, m.avg_ms, m.max_ms, m.mdev_ms) == (200.102, 200.512, 201.030, 0.261)
    assert m.median_ms == pytest.approx(200.4)


def test_measure_no_replies_exit_1_yields_nan_statistics() -> None:
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(returncode=1, stdout=PING_NO_REPLIES))
    m = make_verifier(runner).measure()
    assert (m.transmitted, m.received, m.loss_pct) == (20, 0, 100.0)
    assert math.isnan(m.min_ms) and math.isnan(m.avg_ms) and math.isnan(m.median_ms) and math.isnan(m.p95_ms)
    assert m.samples_ms == () and not m.ok_replies


def test_measure_exit_1_with_garbage_output_is_zero_replies() -> None:
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(returncode=1, stdout="", stderr="ping: sendmsg: Network is unreachable\n"))
    m = make_verifier(runner).measure()
    assert m.received == 0 and m.transmitted == 20 and math.isnan(m.median_ms)


def test_measure_exit_2_or_unparsable_or_timeout_raise() -> None:
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(returncode=2, stderr="ping: connect: Network is unreachable"))
    with pytest.raises(RttVerificationError, match="unreachable"):
        make_verifier(runner).measure()
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(returncode=0, stdout="PING 10.0.0.2 ...\nsomething odd\n"))
    with pytest.raises(RttVerificationError, match="statistics line"):
        make_verifier(runner).measure()
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(raise_timeout=True))
    with pytest.raises(RttVerificationError, match="did not finish"):
        make_verifier(runner).measure()
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(returncode=2, stderr="ping: socket: Operation not permitted"))
    with pytest.raises(NotRootError):
        make_verifier(runner).measure()


def test_measure_uses_timeout_formula() -> None:
    seen: list[float | None] = []

    class SpyRunner(FakeRunner):
        def run(self, argv, *, check=False, capture=True, timeout=None, input=None, env=None):  # type: ignore[override]
            seen.append(timeout)
            return super().run(argv, check=check, capture=capture, timeout=timeout, input=input, env=env)

    runner = SpyRunner()
    runner.expect(PING_20, FakeResponse(stdout=PING_50MS))
    make_verifier(runner).measure(20, 0.1, expected_rtt_ms=50)
    assert seen == [pytest.approx(PingCommand.timeout_s(20, 0.1, 50))]


def test_verify_accepts_50_14_for_configured_50() -> None:
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(stdout=PING_50MS))
    verdict = make_verifier(runner).verify(50)
    assert verdict.ok is True
    assert verdict.configured_rtt_ms == 50 and verdict.tolerance_ms == 5.0  # max(2.0, 0.10*50)
    assert verdict.measured.median_ms == pytest.approx(50.1)
    assert "within" in verdict.reason
    assert runner.calls == [tuple(PING_20)]


def test_verify_rejects_25_for_configured_50_without_raising() -> None:
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(stdout=PING_50MS))
    verdict = make_verifier(runner).verify(25)
    assert verdict.ok is False
    assert "deviates" in verdict.reason and "25.1" in verdict.reason
    assert verdict.tolerance_ms == 2.5


def test_verify_rejects_configured_100_when_only_50_measured() -> None:
    # the RTT-doubling trap in the other direction: netem installed on one side only
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(stdout=PING_50MS))
    verdict = make_verifier(runner).verify(100)
    assert verdict.ok is False
    assert "deviates" in verdict.reason and "below the netem floor" in verdict.reason


def test_verify_zero_profile_uses_absolute_tolerance_and_no_floor() -> None:
    output = (
        "PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n"
        + "".join(f"64 bytes from 10.0.0.2: icmp_seq={i} ttl=64 time=0.{50 + i:03d} ms\n" for i in range(1, 21))
        + "\n--- 10.0.0.2 ping statistics ---\n"
        "20 packets transmitted, 20 received, 0% packet loss, time 1910ms\n"
        "rtt min/avg/max/mdev = 0.051/0.061/0.070/0.006 ms\n"
    )
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(stdout=output))
    verdict = make_verifier(runner).verify(0)
    assert verdict.ok and verdict.tolerance_ms == 2.0


def test_verify_tolerance_widens_with_jitter_and_custom_tolerance() -> None:
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(stdout=PING_50MS))
    v = make_verifier(runner)
    assert v.verify(50, RttTolerance(abs_ms=1.0, rel=0.05), per_direction_jitter_ms=2.0).tolerance_ms == pytest.approx(2.5 + 4.0)
    runner.expect(PING_20, FakeResponse(stdout=PING_50MS))
    # |50.1 - 54| = 3.9 <= max(1, 2.7) + 2*2 = 6.7 and min 50.081 >= 54 - 4 - 0.5 = 49.5
    assert v.verify(54, RttTolerance(abs_ms=1.0, rel=0.05), per_direction_jitter_ms=2.0).ok is True
    runner.expect(PING_20, FakeResponse(stdout=PING_50MS))
    assert v.verify(54, RttTolerance(abs_ms=1.0, rel=0.05)).ok is False  # 3.9 > 2.7 without the jitter allowance
    runner.expect(PING_20, FakeResponse(stdout=PING_50MS))
    # median fits (|50.1-56| = 5.9 <= 6.8) but min 50.081 < floor 56 - 4 - 0.5 = 51.5 -> the floor rule rejects it
    verdict = v.verify(56, RttTolerance(abs_ms=1.0, rel=0.05), per_direction_jitter_ms=2.0)
    assert verdict.ok is False and "below the netem floor" in verdict.reason


def test_verify_retries_with_double_count_when_too_few_replies() -> None:
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(returncode=1, stdout=PING_NO_REPLIES))
    ping_40 = PingCommand.build("ns_client", "10.0.0.2", 40, 0.1)
    runner.expect(ping_40, FakeResponse(returncode=1, stdout=PING_NO_REPLIES.replace("20 packets", "40 packets")))
    verdict = make_verifier(runner).verify(50)
    assert runner.calls == [tuple(PING_20), tuple(ping_40)]
    assert verdict.ok is False
    assert "only 0 of 40" in verdict.reason
    assert math.isnan(verdict.measured.median_ms)


def test_verify_retry_succeeds_on_second_attempt() -> None:
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(returncode=1, stdout=PING_NO_REPLIES))
    runner.expect(PingCommand.build("ns_client", "10.0.0.2", 40, 0.1), FakeResponse(stdout=PING_50MS))
    verdict = make_verifier(runner).verify(50)
    assert verdict.ok is True and len(runner.calls) == 2


def test_verify_custom_count_and_namespace_target() -> None:
    runner = FakeRunner()
    runner.expect(["ip", "netns", "exec", "pqb_st_c", "ping", "-n", "-c", "23", "-i", "0.1", "-W", "2", "10.99.0.2"], FakeResponse(stdout=PING_50MS))
    ns = make_manager(runner, client_ns="pqb_st_c", server_ns="pqb_st_s", client_ip="10.99.0.1", server_ip="10.99.0.2")
    verdict = RttVerifier(runner, ns).verify(50, count=RttVerifier.ping_count(5))
    assert verdict.ok
    assert runner.calls[0][-1] == "10.99.0.2" and runner.calls[0][3] == "pqb_st_c"


def test_measure_loss_uses_1000_fast_pings_under_a_hard_deadline() -> None:
    runner = FakeRunner()
    runner.expect(PING_LOSS_PROBE, FakeResponse(stdout=PING_LOSSY_PIPE))
    m = make_verifier(runner).measure_loss()
    assert runner.calls == [tuple(PING_LOSS_PROBE)]
    assert isinstance(m, RttMeasurement) and m.loss_pct == pytest.approx(9.52381)


def test_measure_loss_timeout_is_the_deadline_plus_margin() -> None:
    """The probe's subprocess timeout follows its -w deadline, never count * interval."""
    runner = SpyRunner()
    runner.expect(PING_LOSS_PROBE, FakeResponse(stdout=PING_LOSSY_PIPE))
    make_verifier(runner).measure_loss()
    assert runner.timeouts == [pytest.approx(RttVerifier.LOSS_PROBE_DEADLINE_S + 3.0)]

    runner = SpyRunner()
    argv = PingCommand.build("ns_client", "10.0.0.2", 1000, 0.005, deadline_s=4.0)
    runner.expect(argv, FakeResponse(stdout=PING_LOSSY_PIPE))
    make_verifier(runner).measure_loss(deadline_s=4.0)
    assert runner.calls == [tuple(argv)] and runner.timeouts == [pytest.approx(7.0)]


def test_measure_loss_truncated_by_the_deadline_reports_honest_counts(caplog: pytest.LogCaptureFixture) -> None:
    """Fewer packets than requested is a normal outcome: the counts are ping's, not the request's."""
    runner = FakeRunner()
    # exit 1 is what a deadline-truncated run returns (fewer replies than -c) -- data, not a failure
    runner.expect(PING_LOSS_PROBE, FakeResponse(returncode=1, stdout=PING_TRUNCATED_BY_DEADLINE))
    with caplog.at_level(logging.WARNING, logger="pqbench.netns"):
        m = make_verifier(runner).measure_loss()
    assert (m.transmitted, m.received) == (204, 158)
    assert m.transmitted < 1000  # the deadline cut the burst short, and that is fine
    assert m.loss_pct == pytest.approx(100.0 * (204 - 158) / 204, abs=1e-3)  # ping's own arithmetic
    assert "truncated" in caplog.text and "204 of 1000" in caplog.text
    assert m.order_statistics_consistent and m.quantum_ms == 1.0


def test_measure_loss_may_transmit_more_than_requested_under_loss() -> None:
    """Under -w, -c bounds replies, so a lossy probe oversends; `transmitted` stays the truth."""
    runner = FakeRunner()
    argv = PingCommand.build("ns_client", "10.0.0.2", 200, 0.005, deadline_s=RttVerifier.LOSS_PROBE_DEADLINE_S)
    runner.expect(argv, FakeResponse(stdout=PING_OVERSENT_UNDER_LOSS))
    m = make_verifier(runner).measure_loss(count=200)
    assert m.transmitted == 210 and m.received == 200
    assert m.loss_pct == pytest.approx(4.7619)


def test_measure_loss_timeout_or_garbage_raises_for_the_caller_to_downgrade() -> None:
    runner = FakeRunner()
    runner.expect(PING_LOSS_PROBE, FakeResponse(raise_timeout=True))
    with pytest.raises(RttVerificationError, match="did not finish within 15.0 s"):
        make_verifier(runner).measure_loss()

    # exit 1 + unparsable output must NOT become a synthetic "1000 transmitted, 0 received": under a
    # deadline the requested count is not what ping sent, so there is nothing honest to record.
    runner = FakeRunner()
    runner.expect(PING_LOSS_PROBE, FakeResponse(returncode=1, stderr="ping: sendmsg: No buffer space available\n"))
    with pytest.raises(RttVerificationError, match="statistics line"):
        make_verifier(runner).measure_loss()

    # the deadline-free RTT check keeps its synthetic zero-reply measurement (count IS what it sent)
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(returncode=1, stderr="ping: sendmsg: Network is unreachable\n"))
    assert make_verifier(runner).measure().transmitted == 20


def test_measure_loss_refuses_a_probe_that_transmitted_nothing() -> None:
    runner = FakeRunner()
    runner.expect(PING_LOSS_PROBE, FakeResponse(
        returncode=1,
        stdout="PING 10.0.0.2 (10.0.0.2) 56(84) bytes of data.\n\n--- 10.0.0.2 ping statistics ---\n"
               "0 packets transmitted, 0 received, 0% packet loss, time 0ms\n",
    ))
    with pytest.raises(RttVerificationError, match="transmitted no packets"):
        make_verifier(runner).measure_loss()


def test_rtt_measurement_ok_replies_threshold() -> None:
    def m(received: int) -> RttMeasurement:
        return RttMeasurement(20, received, 0.0, 1, 1, 1, 0, 1, 1, (), "")

    assert m(10).ok_replies and not m(9).ok_replies


# --------------------------------------------------------------------------------------
# reply-line quantisation (the median-below-minimum bug of smoke run 1)
# --------------------------------------------------------------------------------------

QUANTISED_CAPTURES = (
    ("sub-ms/3dp", PING_SUB_MS_REAL, 0.0, 0.001),
    ("20ms/1dp", PING_20MS_REAL, 20.0, 0.1),
    ("100ms/0dp", PING_100MS_REAL, 100.0, 1.0),
    ("200ms/0dp", PING_200MS_REAL_SHAPE, 200.0, 1.0),
    ("100ms/mixed", PING_100MS_MIXED_PRECISION, 100.0, 1.0),
)


@pytest.mark.parametrize(("name", "output", "configured", "quantum"), QUANTISED_CAPTURES)
def test_reply_quantum_comes_from_the_printed_decimals(name: str, output: str, configured: float, quantum: float) -> None:
    """The resolution is derived from the reply text, never from the configured RTT (mixed bursts: coarsest wins)."""
    assert RttVerifier.parse(output).quantum_ms == quantum


@pytest.mark.parametrize(("name", "output", "configured", "quantum"), QUANTISED_CAPTURES)
def test_order_statistics_never_leave_the_measured_range(name: str, output: str, configured: float, quantum: float) -> None:
    """min <= median <= p95 <= max for every printed precision: what a stored row may be read as."""
    m = RttVerifier.parse(output)
    assert m.min_ms <= m.median_ms <= m.p95_ms <= m.max_ms
    assert m.order_statistics_consistent
    # the reconciliation never moves an order statistic by more than one quantum
    raw_median = _percentile_linear(m.samples_ms, 50.0)
    raw_p95 = _percentile_linear(m.samples_ms, 95.0)
    assert abs(m.median_ms - raw_median) <= quantum and abs(m.p95_ms - raw_p95) <= quantum


def test_whole_millisecond_replies_no_longer_report_a_median_below_the_minimum() -> None:
    """Smoke run 1: every reply printed `time=100 ms` while the summary said min 100.057."""
    m = RttVerifier.parse(PING_100MS_REAL)
    assert m.samples_ms == (100.0,) * 20  # the raw record keeps the quantised replies verbatim
    assert (m.min_ms, m.avg_ms, m.max_ms, m.mdev_ms) == (100.057, 100.126, 100.228, 0.047)  # 3 dp, untouched
    assert m.quantum_ms == 1.0
    assert m.median_ms == 100.057 and m.p95_ms == 100.057  # projected onto the measured support, not 100.0
    assert m.median_ms >= m.min_ms and m.p95_ms <= m.max_ms


def test_sub_millisecond_and_one_decimal_captures_are_untouched() -> None:
    """Where the reply lines are fine enough, the order statistics are exactly the old ones."""
    fine = RttVerifier.parse(PING_SUB_MS_REAL)
    assert fine.quantum_ms == 0.001
    assert fine.median_ms == pytest.approx(0.0325) and fine.p95_ms == pytest.approx(0.1063)
    coarse = RttVerifier.parse(PING_20MS_REAL)
    assert coarse.quantum_ms == 0.1
    assert coarse.median_ms == pytest.approx(20.1) and coarse.p95_ms == pytest.approx(20.205)


@pytest.mark.parametrize(("name", "output", "configured", "quantum"), QUANTISED_CAPTURES)
def test_verdicts_are_unchanged_by_quantisation(name: str, output: str, configured: float, quantum: float) -> None:
    """The tolerance rule stays max(2 ms, 10 %): far coarser than the widest quantum, so every block passes."""
    runner = FakeRunner()
    runner.expect(["ip", "netns", "exec", "ns_client", "ping"], FakeResponse(stdout=output))
    verdict = make_verifier(runner).verify(configured)
    assert verdict.ok is True, verdict.reason
    assert verdict.tolerance_ms == pytest.approx(max(2.0, 0.1 * configured))
    assert f"reply-line resolution {quantum:g} ms" in verdict.reason
    assert "median RTT" in verdict.reason


def test_no_summary_line_falls_back_to_the_samples_and_stays_consistent() -> None:
    """The `elif samples:` path: min/avg/max/mdev are derived from the same quantised samples."""
    output = "\n".join(line for line in PING_100MS_REAL.splitlines() if not line.startswith("rtt min")) + "\n"
    m = RttVerifier.parse(output)
    assert (m.min_ms, m.avg_ms, m.max_ms, m.mdev_ms) == (100.0, 100.0, 100.0, 0.0)
    assert m.median_ms == 100.0 and m.p95_ms == 100.0 and m.quantum_ms == 1.0
    assert m.order_statistics_consistent
    # a spread-out burst without the summary line keeps the plain percentiles
    output = "\n".join(line for line in PING_SUB_MS_REAL.splitlines() if not line.startswith("rtt min")) + "\n"
    fine = RttVerifier.parse(output)
    assert (fine.min_ms, fine.max_ms) == (0.026, 0.606) and fine.median_ms == pytest.approx(0.0325)
    assert fine.quantum_ms == 0.001 and fine.order_statistics_consistent


def test_identical_quantised_samples_still_satisfy_min_replies_and_the_tolerance_check() -> None:
    """20 identical replies: enough replies, zero sample spread, and the verdict still comes from the summary."""
    m = RttVerifier.parse(PING_100MS_REAL)
    assert m.received == 20 >= RttVerifier.MIN_REPLIES and m.ok_replies
    assert len(set(m.samples_ms)) == 1  # the samples carry no distribution information at 1 ms resolution
    assert m.mdev_ms == 0.047  # the summary line still shows the real spread
    runner = FakeRunner()
    runner.expect(PING_20, FakeResponse(stdout=PING_100MS_REAL))
    verdict = make_verifier(runner).verify(100)
    assert verdict.ok and runner.calls == [tuple(PING_20)]  # no MIN_REPLIES re-run
    assert "100.057" in verdict.reason and "100.000" not in verdict.reason


def test_loss_percentage_is_single_sourced_from_the_statistics_line() -> None:
    """`ping_loss_pct` / the loss probe never mix sources: loss comes from the summary line alone."""
    m = RttVerifier.parse(PING_LOSSY_PIPE)
    assert m.loss_pct == pytest.approx(9.52381)  # ping's own figure, not 1 - len(samples)/transmitted
    assert len(m.samples_ms) == 3 and m.received == 19  # reply lines are a partial record; loss is not derived from them
    quantised = PING_100MS_REAL.replace(
        "20 packets transmitted, 20 received, 0% packet loss", "22 packets transmitted, 20 received, 9.09091% packet loss"
    )
    assert RttVerifier.parse(quantised).loss_pct == pytest.approx(9.09091)


def test_measure_loss_records_the_resolution_too() -> None:
    runner = FakeRunner()
    argv = PING_LOSS_PROBE
    runner.expect(argv, FakeResponse(stdout=PING_200MS_REAL_SHAPE))
    m = make_verifier(runner).measure_loss()
    assert m.quantum_ms == 1.0 and m.order_statistics_consistent and m.loss_pct == 0.0


# --------------------------------------------------------------------------------------
# set_mtu: the MTU is a sweep axis (the packet-boundary experiment)
# --------------------------------------------------------------------------------------


def _script_mtu_change(runner: FakeRunner, before: int, after: int) -> None:
    """Read-backs that report ``before`` once per device, then ``after`` for the rest of the test."""
    for ns, dev, mac in (("ns_client", "veth-c", CLIENT_MAC), ("ns_server", "veth-s", SERVER_MAC)):
        runner.expect(
            NetnsCommands.link_show_json(ns, dev),
            FakeResponse(stdout=link_json(dev, mac, mtu=before)),
            times=1,
        )
    for ns, dev, mac in (("ns_client", "veth-c", CLIENT_MAC), ("ns_server", "veth-s", SERVER_MAC)):
        runner.expect(NetnsCommands.link_show_json(ns, dev), FakeResponse(stdout=link_json(dev, mac, mtu=after)))
    script_healthy_namespace(runner)


def test_set_mtu_changes_both_ends_and_verifies_the_read_back() -> None:
    """A block boundary is also an MTU boundary; a wrong MTU silently applied invalidates the block."""
    runner = FakeRunner()
    _script_mtu_change(runner, 1500, 1400)
    with make_manager(runner) as ns:
        assert ns.mtu == 1500
        before = len(runner.calls)
        assert ns.set_mtu(1400) == 1400
        issued = [c for c in runner.calls[before:] if "mtu" in c and c[:2] == ("ip", "-n")]
        assert issued == [
            ("ip", "-n", "ns_client", "link", "set", "dev", "veth-c", "mtu", "1400"),
            ("ip", "-n", "ns_server", "link", "set", "dev", "veth-s", "mtu", "1400"),
        ], "both ends, or the two directions disagree about the MSS"
        assert ns.mtu == 1400 and ns.spec.mtu == 1400
        # the read-back went through verify(), so the new MTU was confirmed off the devices
        assert ("ip", "-n", "ns_client", "-j", "link", "show", "dev", "veth-c") in runner.calls[before:]


def test_set_mtu_reverifies_even_when_the_mtu_does_not_change() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    with make_manager(runner) as ns:
        before = len(runner.calls)
        assert ns.set_mtu(1500) == 1500
        after = runner.calls[before:]
        assert not [c for c in after if "mtu" in c and c[:2] == ("ip", "-n")], "no-op must not rewrite the MTU"
        assert ("ip", "-n", "ns_server", "-j", "link", "show", "dev", "veth-s") in after, "but it must re-verify"


def test_set_mtu_raises_when_the_device_reports_a_different_mtu() -> None:
    """The failure mode this guard exists for: the write is accepted but the device keeps the old MTU."""
    runner = FakeRunner()
    _script_mtu_change(runner, 1500, 1500)  # the change never takes
    with make_manager(runner) as ns:
        with pytest.raises(NetnsError, match="mtu 1500 != 1400"):
            ns.set_mtu(1400)


@pytest.mark.parametrize("mtu", [1279, 1501, 0, -1, 9000])
def test_set_mtu_rejects_anything_outside_the_supported_range(mtu: int) -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    with make_manager(runner) as ns:
        with pytest.raises(NetnsError, match=r"\[1280, 1500\]"):
            ns.set_mtu(mtu)


def test_set_mtu_outside_the_namespace_context_is_an_error() -> None:
    runner = FakeRunner()
    script_healthy_namespace(runner)
    manager = make_manager(runner)
    with pytest.raises(NetnsError, match="entered NamespaceManager"):
        manager.set_mtu(1400)


@pytest.mark.parametrize("mtu", [1280, 1360, 1400, 1450, 1500])
def test_manager_accepts_every_mtu_on_the_axis_at_construction(mtu: int) -> None:
    runner = FakeRunner()
    _script_mtu_change(runner, mtu, mtu)
    with make_manager(runner, mtu=mtu) as ns:
        assert ns.mtu == mtu and ns.spec.mtu == mtu
    create = runner.assert_called(["ip", "link", "add"])
    assert create.count(str(mtu)) == 2, "the MTU is passed for BOTH ends at creation"


@pytest.mark.parametrize("mtu", [1279, 1501, 9000])
def test_manager_rejects_an_out_of_range_mtu_at_construction(mtu: int) -> None:
    with pytest.raises(NetnsError, match=r"\[1280, 1500\]"):
        make_manager(FakeRunner(), mtu=mtu)


def _gemodel_json(p: float, r: float, h: float = 1.0, k: float = 0.0) -> str:
    data = json.loads(tc_netem_json(delay_s=0.025))
    data[0]["options"]["loss-gemodel"] = {"p": p, "r": r, "1-h": h, "1-k": k}
    return json.dumps(data)


def test_bursty_netem_args_and_describe() -> None:
    """DESIGN §13.37: loss_burst_packets switches `loss random` to `loss gemodel p r` at the same mean."""
    from pqbench.netns import NetemCommands
    from pqbench.profiles import gemodel_params

    profile = NetworkProfile(50, loss_pct=2)
    p_pct, r_pct = gemodel_params(2.0, 2.0)
    assert NetemCommands.netem_args(profile, 2.0) == [
        "limit", "1000", "delay", "25000us", "loss", "gemodel", f"{p_pct:.6g}%", f"{r_pct:.6g}%",
    ]
    assert NetemCommands.netem_args(profile) == ["limit", "1000", "delay", "25000us", "loss", "random", "2%"]
    assert NetemCommands.netem_args(NetworkProfile(50), 2.0) == ["limit", "1000", "delay", "25000us"]  # no loss, no model
    runner = FakeRunner()
    for show in (SHOW_C, SHOW_S):
        runner.expect(show, FakeResponse(stdout=_gemodel_json(p_pct / 100, r_pct / 100)))
    ctl = NetemController(runner, make_manager(runner), profile, 2.0)
    d = ctl.describe()
    assert d["loss_model"] == "gilbert_elliott_burst2_per_direction" and "gemodel" in d["argv"]["client"]


@pytest.mark.parametrize(
    ("gemodel", "match"),
    [
        (None, "expected, tc shows none"),                      # random loss installed instead
        ((0.02 / 0.98 * 0.5, 0.5, 1.0, 0.0), None),             # exact: 2 % mean, bursts of 2
        ((0.03, 0.5, 1.0, 0.0), "mean loss"),                   # wrong mean loss
        ((0.02 / 0.98 * 0.25, 0.25, 1.0, 0.0), "mean burst"),   # right mean, bursts of 4
        ((0.02 / 0.98 * 0.5, 0.5, 0.5, 0.0), "1-h/1-k"),        # not the simple Gilbert model
    ],
)
def test_bursty_verify_reads_back_mean_loss_and_burst(gemodel: tuple | None, match: str | None) -> None:
    runner = FakeRunner()
    body = tc_netem_json(delay_s=0.025, loss=0.02) if gemodel is None else _gemodel_json(*gemodel)
    for show in (SHOW_C, SHOW_S):
        runner.expect(show, FakeResponse(stdout=body))
    ctl = NetemController(runner, make_manager(runner), NetworkProfile(50, loss_pct=2), 2.0)
    if match is None:
        ctl.verify()
    else:
        with pytest.raises(NetemVerificationError, match=match):
            ctl.verify()


def test_random_run_rejects_a_stray_gemodel() -> None:
    runner = FakeRunner()
    for show in (SHOW_C, SHOW_S):
        runner.expect(show, FakeResponse(stdout=_gemodel_json(0.01, 0.5)))
    with pytest.raises(NetemVerificationError, match="unexpected Gilbert-Elliott"):
        make_netem(runner, NetworkProfile(50, loss_pct=2)).verify()
