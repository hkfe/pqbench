"""Network emulation layer: namespaces + veth pair, netem, and the RTT check.

Everything here is root-only at runtime, so every system command goes through
an injected :class:`~pqbench.commands.CommandRunner` and every argv is built by
a pure builder (:class:`NetnsCommands`, :class:`NetemCommands`,
:class:`PingCommand`) that tests can assert exactly.

Topology (SPEC section 2)::

      ns_client                              ns_server
     +-----------+        veth pair         +-----------+
     | veth-c    |<------------------------>| veth-s    |
     | 10.0.0.1  |                          | 10.0.0.2  |
     +-----------+                          +-----------+
       netem on egress                        netem on egress
       (client -> server direction)           (server -> client direction)

Half-delay arithmetic (the RTT-doubling trap) -- see :meth:`NetemCommands.netem_args`.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Any, ClassVar, Final

from pqbench import PqbenchError
from pqbench.commands import CommandRunner, CommandTimeout, CompletedCommand
from pqbench.profiles import (
    DELAY_MODEL,
    JITTER_MODEL,
    LOSS_MODEL,
    MTU_RANGE,
    NetworkProfile,
    gemodel_params,
    loss_model_name,
)

#: the kernel's initial congestion window when a route carries no ``initcwnd`` metric
DEFAULT_INITCWND: Final[int] = 10
#: upper bound accepted for a route ``initcwnd`` (the kernel takes far more; nothing here needs it)
MAX_INITCWND: Final[int] = 1000
_INITCWND_RE = re.compile(r"\binitcwnd (\d+)")

__all__ = [
    "BOTTLENECK_BURST_BYTES",
    "CLIENT_MAC",
    "GSO_LINK_FIELDS",
    "REQUIRED_GSO_MAX_SEGS",
    "REQUIRED_TCP_SYSCTLS",
    "SEGMENTATION_GUARD_ID",
    "NamespaceManager",
    "NamespaceSpec",
    "NetemCommands",
    "NetemController",
    "NetemCounters",
    "NetemVerificationError",
    "NetnsCommands",
    "NetnsError",
    "NotRootError",
    "PingCommand",
    "RttMeasurement",
    "RttTolerance",
    "RttVerdict",
    "RttVerificationError",
    "RttVerifier",
    "SERVER_MAC",
    "SYSCTL_OVERRIDE_KEYS",
    "TCP_SYSCTL_KEYS",
]

log = logging.getLogger("pqbench.netns")

CLIENT_MAC: Final[str] = "02:50:51:00:00:01"
SERVER_MAC: Final[str] = "02:50:51:00:00:02"

#: Per-namespace TCP sysctls recorded per run (netns-netem.md section 9).
TCP_SYSCTL_KEYS: Final[tuple[str, ...]] = (
    "net.ipv4.tcp_congestion_control",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_fastopen",
    "net.ipv4.tcp_timestamps",
    "net.ipv4.tcp_sack",
    "net.ipv4.tcp_window_scaling",
    "net.ipv4.tcp_no_metrics_save",
    "net.ipv4.tcp_no_ssthresh_metrics_save",
    "net.ipv4.tcp_ecn",
    "net.ipv4.tcp_early_retrans",
    "net.ipv4.tcp_recovery",
    "net.ipv4.tcp_autocorking",
    "net.ipv4.tcp_min_tso_segs",
    "net.ipv4.tcp_rto_min_us",
    "net.ipv4.tcp_syn_retries",
    "net.ipv4.tcp_reordering",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.ipv4.tcp_pacing_ss_ratio",
    "net.ipv4.tcp_mtu_probing",
)

#: Per-namespace sysctls the setup path **SETS** (:data:`TCP_SYSCTL_KEYS` are only recorded),
#: because the kernel default silently breaks the measurement.
#:
#: ``net.ipv4.tcp_min_tso_segs`` is a FLOOR on how many segments TCP puts in one skb::
#:
#:     tcp_tso_autosize():  segs = max(pacing_bytes / mss_now, min_tso_segs)
#:     tcp_tso_segs():      return min_t(u32, segs, sk->sk_gso_max_segs)
#:
#: The kernel default on this box is 2, so every skb the sender built carried TWO MSS.  netem
#: enqueues (and drops) whole skbs — the qdisc runs BEFORE ``validate_xmit_skb()`` segments a GSO
#: skb — so one configured "per-packet" drop removed 2 MSS from the stream while the pcap still
#: showed correct 1514-byte wire frames (segmentation happens after the qdisc), which is why the
#: ``ethtool -k`` check in :func:`NamespaceManager.verify_offloads` passed throughout.  See
#: docs/IMPLEMENTATION-NOTES.md "netem dropped 2-MSS super-packets".
REQUIRED_TCP_SYSCTLS: Final[tuple[tuple[str, str], ...]] = (("net.ipv4.tcp_min_tso_segs", "1"),)

#: Per-namespace TCP sysctls a sweep may OVERRIDE (``client_sysctls`` / ``server_sysctls``, DESIGN.md
#: §13.39) for an ablation or safety cell -- e.g. ``net.ipv4.tcp_early_retrans=0`` disables the tail
#: loss probe in the client namespace.  A closed list on purpose: every key here changes ONE
#: loss-recovery mechanism the arms are about, and none can undo the one-segment-per-skb guard
#: (:data:`REQUIRED_TCP_SYSCTLS`).
SYSCTL_OVERRIDE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "net.ipv4.tcp_early_retrans",
        "net.ipv4.tcp_dsack",
        "net.ipv4.tcp_sack",
        "net.ipv4.tcp_recovery",
    }
)

#: ``dev->gso_max_segs`` both veth ends are pinned to.  This is the hard clamp of
#: ``tcp_tso_segs()`` (``min_t(u32, segs, sk->sk_gso_max_segs)``, with ``sk_gso_max_segs =
#: max(dev->gso_max_segs, 1)`` from ``sk_setup_caps``), which no pacing rate can raise — the
#: sysctl only removes the floor.  ``gso_max_size`` is deliberately NOT touched: see
#: :meth:`NamespaceManager.verify_segmentation`.
REQUIRED_GSO_MAX_SEGS: Final[int] = 1

#: Identifier of the one-segment-per-skb guard, recorded in ``netem_json`` (and in ``runs.notes``)
#: so a dataset produced with the guard can be told apart from one produced before it existed.
SEGMENTATION_GUARD_ID: Final[str] = "one_segment_per_skb/v1"

#: ``ip -d -j link show`` fields recorded as evidence of what the segmentation knobs really are.
GSO_LINK_FIELDS: Final[tuple[str, ...]] = (
    "gso_max_segs",
    "gso_max_size",
    "gso_ipv4_max_size",
    "tso_max_segs",
    "tso_max_size",
    "gro_max_size",
)

#: The four top-level ``ethtool -k`` features that must read ``off`` on both veth ends.
REQUIRED_OFF_FEATURES: Final[tuple[str, ...]] = (
    "tcp-segmentation-offload",
    "generic-segmentation-offload",
    "generic-receive-offload",
    "tx-checksumming",
)
OFFLOAD_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^(?P<name>[a-z0-9-]+): (?P<state>on|off)", re.M)

# stderr substrings (iproute2 / kernel extack text, see netns-netem.md section 1.3 and 3.6)
_NOT_PERMITTED: Final[str] = "Operation not permitted"
_NO_SUCH_FILE: Final[str] = "No such file or directory"
_DEVICE_MISSING: Final[str] = "Cannot find device"
_FILE_EXISTS: Final[str] = "File exists"
_HANDLE_OF_ZERO: Final[str] = "handle of zero"
_NS_GONE: Final[str] = "Cannot open network namespace"
_QDISC_UNKNOWN: Final[str] = "Specified qdisc kind is unknown"
#: ``sysctl -w net.ipv6...`` on a kernel built/booted without IPv6: the /proc files do not exist.
#: Deliberately narrower than the bare "No such file or directory", which also appears when the
#: sysctl binary itself is missing or the namespace has vanished (neither may be tolerated).
_IPV6_ABSENT: Final[str] = "cannot stat /proc/sys/net/ipv6"

#: Upper bound for any single ip/tc/ethtool/sysctl invocation.
_CMD_TIMEOUT_S: Final[float] = 30.0


class NetnsError(PqbenchError):
    """Base class for namespace / netem / RTT-verification failures."""


class NotRootError(NetnsError):
    """The operation needs root (``RTNETLINK answers: Operation not permitted`` or euid != 0)."""


class NetemVerificationError(NetnsError):
    """The installed qdisc does not match the profile, or a qdisc leaked after removal."""


class RttVerificationError(NetnsError):
    """``ping`` could not be run or its output could not be parsed."""


# ----------------------------------------------------------------------------------------
# Namespaces
# ----------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NamespaceSpec:
    """Names and addresses of the two namespaces and the veth pair."""

    client_ns: str = "ns_client"
    server_ns: str = "ns_server"
    veth_client: str = "veth-c"
    veth_server: str = "veth-s"
    client_ip: str = "10.0.0.1"
    server_ip: str = "10.0.0.2"
    prefix_len: int = 24
    mtu: int = 1500
    client_mac: str = CLIENT_MAC
    server_mac: str = SERVER_MAC


class NetnsCommands:
    """Pure argv builders for ``ip`` / ``sysctl`` / ``ethtool`` (no I/O)."""

    @staticmethod
    def netns_del(ns: str) -> list[str]:
        """Delete a namespace (destroys every device inside it, veth peers included)."""
        return ["ip", "netns", "del", ns]

    @staticmethod
    def netns_add(ns: str) -> list[str]:
        """Create a namespace."""
        return ["ip", "netns", "add", ns]

    @staticmethod
    def link_del_root(dev: str) -> list[str]:
        """Delete a (stale) device from the root namespace."""
        return ["ip", "link", "del", dev]

    @staticmethod
    def veth_add_in_ns(spec: NamespaceSpec) -> list[str]:
        """Create the veth pair with both ends placed directly in their namespaces (primary form)."""
        return [
            "ip", "link", "add", spec.veth_client,
            "address", spec.client_mac, "mtu", str(spec.mtu), "netns", spec.client_ns,
            "type", "veth", "peer", "name", spec.veth_server,
            "address", spec.server_mac, "mtu", str(spec.mtu), "netns", spec.server_ns,
        ]  # fmt: skip

    @staticmethod
    def veth_add_root(spec: NamespaceSpec) -> list[str]:
        """Create the veth pair in the root namespace (fallback when peer ``netns`` is rejected)."""
        return [
            "ip", "link", "add", spec.veth_client, "address", spec.client_mac,
            "type", "veth", "peer", "name", spec.veth_server, "address", spec.server_mac,
        ]  # fmt: skip

    @staticmethod
    def link_set_netns(dev: str, ns: str) -> list[str]:
        """Move a root-namespace device into ``ns`` (fallback path)."""
        return ["ip", "link", "set", "dev", dev, "netns", ns]

    @staticmethod
    def link_set_mtu(ns: str, dev: str, mtu: int) -> list[str]:
        """Set the MTU explicitly — the single most important line of the network setup."""
        return ["ip", "-n", ns, "link", "set", "dev", dev, "mtu", str(mtu)]

    @staticmethod
    def sysctl_write(ns: str, settings: Sequence[tuple[str, str]]) -> list[str]:
        """Set sysctls inside ``ns`` (``-q``: procps must not echo the assignments)."""
        return ["ip", "netns", "exec", ns, "sysctl", "-q", "-w", *(f"{key}={value}" for key, value in settings)]

    @staticmethod
    def disable_ipv6(ns: str) -> list[str]:
        """Disable IPv6 in ``ns`` so no DAD/MLD/RS frames pollute captures or netem counters."""
        return NetnsCommands.sysctl_write(
            ns, (("net.ipv6.conf.all.disable_ipv6", "1"), ("net.ipv6.conf.default.disable_ipv6", "1"))
        )

    @staticmethod
    def set_required_sysctls(ns: str) -> list[str]:
        """Set :data:`REQUIRED_TCP_SYSCTLS` inside ``ns`` (one segment per skb)."""
        return NetnsCommands.sysctl_write(ns, REQUIRED_TCP_SYSCTLS)

    @staticmethod
    def link_set_gso_max_segs(ns: str, dev: str, segs: int = REQUIRED_GSO_MAX_SEGS) -> list[str]:
        """Pin ``dev->gso_max_segs`` so the TCP stack cannot build a multi-segment skb."""
        return ["ip", "-n", ns, "link", "set", "dev", dev, "gso_max_segs", str(segs)]

    @staticmethod
    def link_up(ns: str, dev: str) -> list[str]:
        """Bring a device up."""
        return ["ip", "-n", ns, "link", "set", "dev", dev, "up"]

    @staticmethod
    def addr_add(ns: str, dev: str, ip: str, prefix: int) -> list[str]:
        """Assign an IPv4 address."""
        return ["ip", "-n", ns, "addr", "add", f"{ip}/{prefix}", "dev", dev]

    @staticmethod
    def offloads_off(ns: str, dev: str) -> list[str]:
        """Disable TSO/GSO/GRO/tx-checksumming so every skb is one wire packet <= MTU."""
        return ["ip", "netns", "exec", ns, "ethtool", "-K", dev, "tso", "off", "gso", "off", "gro", "off", "tx", "off"]

    @staticmethod
    def offloads_show(ns: str, dev: str) -> list[str]:
        """Read the offload feature table."""
        return ["ip", "netns", "exec", ns, "ethtool", "-k", dev]

    @staticmethod
    def neigh_replace(ns: str, ip: str, mac: str, dev: str) -> list[str]:
        """Install a permanent neighbour entry (no ARP round trip before the SYN)."""
        return ["ip", "-n", ns, "neigh", "replace", ip, "lladdr", mac, "dev", dev, "nud", "permanent"]

    @staticmethod
    def link_show_json(ns: str, dev: str) -> list[str]:
        """``ip -j link show`` for one device."""
        return ["ip", "-n", ns, "-j", "link", "show", "dev", dev]

    @staticmethod
    def link_show_detail_json(ns: str, dev: str) -> list[str]:
        """``ip -d -j link show`` for one device: the only form that prints ``gso_max_segs``."""
        return ["ip", "-n", ns, "-d", "-j", "link", "show", "dev", dev]

    @staticmethod
    def addr_show_json(ns: str, dev: str) -> list[str]:
        """``ip -j addr show`` for one device."""
        return ["ip", "-n", ns, "-j", "addr", "show", "dev", dev]

    @staticmethod
    def route_replace_initcwnd(ns: str, subnet: str, dev: str, src: str, initcwnd: int | None) -> list[str]:
        """Re-install the connected route with ``initcwnd N`` (``None``: no metric, the kernel default of 10)."""
        argv = ["ip", "-n", ns, "route", "replace", subnet, "dev", dev, "proto", "kernel", "scope", "link", "src", src]
        if initcwnd is not None:
            argv += ["initcwnd", str(int(initcwnd))]
        return argv

    @staticmethod
    def route_show(ns: str, subnet: str) -> list[str]:
        """``ip route show`` of one prefix (the read-back of :meth:`route_replace_initcwnd`)."""
        return ["ip", "-n", ns, "route", "show", subnet]

    @staticmethod
    def netns_list() -> list[str]:
        """List namespaces."""
        return ["ip", "netns", "list"]

    @staticmethod
    def tcp_metrics_flush(ns: str) -> list[str]:
        """Flush the per-peer TCP metrics cache (cached RTT would seed the next connection's RTO)."""
        return ["ip", "-n", ns, "tcp_metrics", "flush"]

    @staticmethod
    def sysctl_read(ns: str, keys: Sequence[str]) -> list[str]:
        """Read sysctl values inside ``ns``."""
        return ["ip", "netns", "exec", ns, "sysctl", "-n", *keys]

    @staticmethod
    def exec_prefix(ns: str) -> list[str]:
        """Prefix that runs a command inside ``ns``."""
        return ["ip", "netns", "exec", ns]


def _format_failure(argv: Sequence[str], result: CompletedCommand) -> str:
    detail = result.stderr.strip() or result.stdout.strip()
    return f"`{' '.join(argv)}` failed (exit {result.returncode}): {detail or '<no output>'}"


def _looks_like_missing_tool(stderr: str, tool: str) -> bool:
    text = stderr.lower()
    return (
        f'exec of "{tool}" failed' in text
        or f"{tool}: not found" in text
        or f"{tool}: no such file" in text
        or (tool in text and "no such file or directory" in text)
        or f"{tool}: command not found" in text
    )


class NamespaceManager:
    """Context manager owning the two namespaces and the veth pair.

    ``__enter__`` first removes stale state by name (idempotent), then creates
    everything, sets the configured MTU explicitly on BOTH ends, disables IPv6, assigns
    addresses, disables offloads (mandatory unless ``disable_offloads=False``),
    pins both ends to one TCP segment per skb (:meth:`_limit_segmentation`,
    always — it is what makes netem's per-packet loss a per-*segment* loss),
    pre-populates neighbours and verifies the result.  Any failure during setup
    tears down whatever was created before the exception propagates; ``__exit__``
    always tears down.
    """

    def __init__(
        self,
        runner: CommandRunner,
        client_ns: str = "ns_client",
        server_ns: str = "ns_server",
        veth_client: str = "veth-c",
        veth_server: str = "veth-s",
        client_ip: str = "10.0.0.1",
        server_ip: str = "10.0.0.2",
        prefix_len: int = 24,
        mtu: int = 1500,
        *,
        disable_offloads: bool = True,
        require_root: bool = True,
    ) -> None:
        self._runner = runner
        low, high = MTU_RANGE
        if isinstance(mtu, bool) or int(mtu) != mtu or not low <= int(mtu) <= high:
            raise NetnsError(f"mtu must be an integer within [{low}, {high}] (got {mtu!r})")
        self.spec = NamespaceSpec(
            client_ns=client_ns,
            server_ns=server_ns,
            veth_client=veth_client,
            veth_server=veth_server,
            client_ip=client_ip,
            server_ip=server_ip,
            prefix_len=int(prefix_len),
            mtu=int(mtu),
        )
        self.client_ns = self.spec.client_ns
        self.server_ns = self.spec.server_ns
        self.veth_client = self.spec.veth_client
        self.veth_server = self.spec.veth_server
        self.client_ip = self.spec.client_ip
        self.server_ip = self.spec.server_ip
        self.prefix_len = self.spec.prefix_len
        self.mtu = self.spec.mtu
        self.disable_offloads = disable_offloads
        self.require_root = require_root
        self._active = False
        self._segmentation: dict[str, Any] = {"guard": SEGMENTATION_GUARD_ID, "applied": False, "verified": False}

    # -- helpers -------------------------------------------------------------------
    @property
    def client_exec_prefix(self) -> list[str]:
        """``["ip","netns","exec",client_ns]``."""
        return NetnsCommands.exec_prefix(self.client_ns)

    @property
    def server_exec_prefix(self) -> list[str]:
        """``["ip","netns","exec",server_ns]``."""
        return NetnsCommands.exec_prefix(self.server_ns)

    def exec_in_client(self, argv: Sequence[str]) -> list[str]:
        """Wrap ``argv`` so it runs inside the client namespace."""
        return self.client_exec_prefix + [str(a) for a in argv]

    def exec_in_server(self, argv: Sequence[str]) -> list[str]:
        """Wrap ``argv`` so it runs inside the server namespace."""
        return self.server_exec_prefix + [str(a) for a in argv]

    def _run(self, argv: Sequence[str], *, tolerate: Sequence[str] = ()) -> CompletedCommand:
        """Run one command; tolerate listed stderr substrings; map the rest to NetnsError/NotRootError."""
        result = self._runner.run(argv, timeout=_CMD_TIMEOUT_S)
        if result.ok:
            return result
        if _NOT_PERMITTED in result.stderr:
            raise NotRootError(f"{_format_failure(argv, result)} — namespace and tc operations require root")
        if any(token in result.stderr for token in tolerate):
            log.debug("tolerated: %s", _format_failure(argv, result))
            return result
        raise NetnsError(_format_failure(argv, result))

    # -- lifecycle -----------------------------------------------------------------
    def __enter__(self) -> NamespaceManager:
        if self.require_root and os.geteuid() != 0:
            raise NotRootError(
                f"creating namespaces {self.client_ns}/{self.server_ns} requires root (euid {os.geteuid()}); "
                "run the sweep through sudo"
            )
        try:
            self._setup()
        except BaseException:
            # Partial setup must never leak: tear down, then re-raise the original error.
            try:
                self.cleanup()
            except Exception as cleanup_exc:  # noqa: BLE001 - reported, never masks the cause
                log.error("cleanup after failed setup also failed: %s", cleanup_exc)
            raise
        self._active = True
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self._active = False
        try:
            self.cleanup()
        except Exception as cleanup_exc:
            if exc is not None:
                # Do not mask the exception already propagating out of the with-block.
                log.error("namespace cleanup failed while handling %r: %s", exc, cleanup_exc)
                return
            raise

    def _setup(self) -> None:
        spec = self.spec
        c = NetnsCommands
        # 1. idempotent removal of stale state by name
        self.cleanup()
        # 2. namespaces + veth pair
        self._netns_add(spec.client_ns)
        self._netns_add(spec.server_ns)
        self._create_veth()
        # 3. MTU on BOTH ends — ALWAYS, even though creation already passed mtu.
        #    This is "the single most important line in the network setup" (SPEC section 2).
        self._run(c.link_set_mtu(spec.client_ns, spec.veth_client, spec.mtu))
        self._run(c.link_set_mtu(spec.server_ns, spec.veth_server, spec.mtu))
        # IPv6 off (only a kernel without IPv6 is tolerated; a missing sysctl binary is a loud error)
        self._disable_ipv6(spec.client_ns)
        self._disable_ipv6(spec.server_ns)
        # lo is DOWN in a fresh namespace
        self._run(c.link_up(spec.client_ns, "lo"))
        self._run(c.link_up(spec.server_ns, "lo"))
        self._run(c.addr_add(spec.client_ns, spec.veth_client, spec.client_ip, spec.prefix_len))
        self._run(c.addr_add(spec.server_ns, spec.veth_server, spec.server_ip, spec.prefix_len))
        self._run(c.link_up(spec.client_ns, spec.veth_client))
        self._run(c.link_up(spec.server_ns, spec.veth_server))
        # 4. offloads (each end is the sender of one direction, so BOTH)
        if self.disable_offloads:
            self._offloads_off(spec.client_ns, spec.veth_client)
            self._offloads_off(spec.server_ns, spec.veth_server)
            self.verify_offloads()
        else:
            log.warning("offload disabling skipped (disable_offloads=False): frames may exceed the MTU")
        # 4b. one TCP segment per skb, in BOTH namespaces and on BOTH ends.  netem drops whole
        #     skbs, so this — not the ethtool features — is what makes the configured per-packet
        #     loss apply to ONE segment.  Always done, even with disable_offloads=False.
        self._limit_segmentation()
        # 5. static neighbours in both directions (no ARP round trip before the SYN)
        self._run(c.neigh_replace(spec.client_ns, spec.server_ip, spec.server_mac, spec.veth_client))
        self._run(c.neigh_replace(spec.server_ns, spec.client_ip, spec.client_mac, spec.veth_server))
        # 6. read back and assert
        self.verify()

    def _netns_add(self, ns: str) -> None:
        result = self._run(NetnsCommands.netns_add(ns), tolerate=(_FILE_EXISTS,))
        if not result.ok:
            # Stale namespace file: delete it and retry once.
            log.warning("namespace %s already exists; deleting and retrying", ns)
            self._run(NetnsCommands.netns_del(ns), tolerate=(_NO_SUCH_FILE,))
            self._run(NetnsCommands.netns_add(ns))

    def _create_veth(self) -> None:
        """Create the veth pair: primary peer-netns form, 'File exists' retry, then the root-ns fallback."""
        spec = self.spec
        c = NetnsCommands
        argv = c.veth_add_in_ns(spec)
        result = self._runner.run(argv, timeout=_CMD_TIMEOUT_S)
        if result.ok:
            return
        if _NOT_PERMITTED in result.stderr:
            raise NotRootError(f"{_format_failure(argv, result)} — namespace and tc operations require root")
        if _FILE_EXISTS in result.stderr:
            # Name clash with a stale device: clean up once and retry the primary form once.
            log.warning("veth creation hit 'File exists'; cleaning up stale state and retrying once")
            self.cleanup()
            self._netns_add(spec.client_ns)
            self._netns_add(spec.server_ns)
            result = self._runner.run(argv, timeout=_CMD_TIMEOUT_S)
            if result.ok:
                return
            if _NOT_PERMITTED in result.stderr:
                raise NotRootError(f"{_format_failure(argv, result)} — namespace and tc operations require root")
            if _FILE_EXISTS in result.stderr:
                raise NetnsError(_format_failure(argv, result))
        # The peer-`netns` syntax was rejected by this ip/kernel combination:
        # create the pair in the root namespace and move both ends (3-command fallback).
        log.warning("peer-netns veth creation rejected (%s); using the root-namespace fallback", result.stderr.strip())
        self._run(c.veth_add_root(spec))
        self._run(c.link_set_netns(spec.veth_client, spec.client_ns))
        self._run(c.link_set_netns(spec.veth_server, spec.server_ns))

    def _disable_ipv6(self, ns: str) -> None:
        """Disable IPv6 in ``ns``; tolerate ONLY a kernel without IPv6, never a missing ``sysctl``.

        With IPv6 left enabled the namespace emits DAD/MLD/RS frames that are
        counted in the netem ``packets`` deltas (which the analysis cross-checks
        against pcap packet counts), so silently skipping this step would skew
        data.  The IPv6-absent test must run BEFORE the missing-tool test:
        ``sysctl: cannot stat /proc/sys/net/ipv6/...: No such file or directory``
        also satisfies :func:`_looks_like_missing_tool`'s generic clause.
        """
        argv = NetnsCommands.disable_ipv6(ns)
        result = self._runner.run(argv, timeout=_CMD_TIMEOUT_S)
        if result.ok:
            return
        if _NOT_PERMITTED in result.stderr:
            raise NotRootError(f"{_format_failure(argv, result)} — namespace and tc operations require root")
        if _IPV6_ABSENT in result.stderr:  # must come before the missing-tool test
            log.info("IPv6 is not present in this kernel; nothing to disable in %s", ns)
            return
        if _looks_like_missing_tool(result.stderr, "sysctl"):
            raise NetnsError(
                "sysctl (package procps) is not installed or not on PATH inside the namespace: "
                f"{_format_failure(argv, result)}. It is required to disable IPv6 in the namespaces so DAD/MLD/RS "
                "frames do not pollute the netem counters; install it (apt install procps) and re-run."
            )
        raise NetnsError(_format_failure(argv, result))

    def _offloads_off(self, ns: str, dev: str) -> None:
        argv = NetnsCommands.offloads_off(ns, dev)
        result = self._runner.run(argv, timeout=_CMD_TIMEOUT_S)
        if result.ok:
            return
        if _NOT_PERMITTED in result.stderr:
            raise NotRootError(_format_failure(argv, result))
        if _looks_like_missing_tool(result.stderr, "ethtool"):
            raise NetnsError(
                "ethtool is NOT installed (or not on PATH inside the namespace): "
                f"{_format_failure(argv, result)}. ethtool is REQUIRED to disable TSO/GSO/GRO on the veth pair; "
                "without it the kernel emits 64 KB GSO super-frames, a whole TLS flight shows up as ONE packet "
                "and netem loss drops entire flights — every packet-boundary measurement would be wrong. "
                "Install it (apt install ethtool) and re-run."
            )
        raise NetnsError(f"disabling offloads on {dev} in {ns} failed: {_format_failure(argv, result)}")

    def _limit_segmentation(self) -> None:
        """Pin both namespaces and both veth ends to one TCP segment per skb, then read both back.

        netem enqueues — and therefore drops — whole skbs: the qdisc runs BEFORE
        ``validate_xmit_skb()`` splits a GSO skb, so a two-segment skb is ONE
        netem packet and one drop removes 2 MSS from the stream.  Two knobs are
        needed and neither alone is enough:

        * ``net.ipv4.tcp_min_tso_segs=1`` (per netns) removes the *floor* of
          ``tcp_tso_autosize()``: with the kernel's default 2 every skb carried
          two segments no matter what the pacing rate said.
        * ``gso_max_segs 1`` (per device) removes the *ceiling*: the clamp
          ``min_t(u32, segs, sk->sk_gso_max_segs)`` in ``tcp_tso_segs()`` holds
          whatever ``pacing_bytes / mss_now`` works out to, which on an
          unthrottled veth in slow start (``tcp_pacing_ss_ratio`` 200 %) is more
          than one segment.

        The ``ethtool -K … tso off gso off`` check is NOT a substitute: it passed
        on this kernel while netem was still dropping 2-MSS units, because
        segmentation happens after the qdisc and the pcap therefore still showed
        correct 1514-byte wire frames.
        """
        spec = self.spec
        self._set_required_sysctls(spec.client_ns)
        self._set_required_sysctls(spec.server_ns)
        self._run(NetnsCommands.link_set_gso_max_segs(spec.client_ns, spec.veth_client))
        self._run(NetnsCommands.link_set_gso_max_segs(spec.server_ns, spec.veth_server))
        self.verify_segmentation()

    def _set_required_sysctls(self, ns: str) -> None:
        """Set :data:`REQUIRED_TCP_SYSCTLS` in ``ns``; nothing here is tolerated."""
        argv = NetnsCommands.set_required_sysctls(ns)
        result = self._runner.run(argv, timeout=_CMD_TIMEOUT_S)
        if result.ok:
            return
        if _NOT_PERMITTED in result.stderr:
            raise NotRootError(f"{_format_failure(argv, result)} — namespace and tc operations require root")
        if _looks_like_missing_tool(result.stderr, "sysctl"):
            raise NetnsError(
                "sysctl (package procps) is not installed or not on PATH inside the namespace: "
                f"{_format_failure(argv, result)}. It is required to set "
                f"{', '.join(f'{k}={v}' for k, v in REQUIRED_TCP_SYSCTLS)} in both namespaces; with the kernel "
                "default (tcp_min_tso_segs=2) TCP builds two-segment skbs and netem drops both segments as one "
                "packet, so the configured per-packet loss would apply to 2 MSS at a time. "
                "Install it (apt install procps) and re-run."
            )
        raise NetnsError(
            f"{_format_failure(argv, result)} — "
            f"{', '.join(f'{k}={v}' for k, v in REQUIRED_TCP_SYSCTLS)} could not be set in {ns}. This is not "
            "optional: with tcp_min_tso_segs=2 every skb carries two segments and one netem drop removes 2 MSS, "
            "so the emulated loss is not the configured per-packet loss."
        )

    def set_mtu(self, mtu: int) -> int:
        """Change the MTU of BOTH veth ends mid-session and verify the read-back.

        The MTU is a sweep axis (the packet-boundary experiment moves the one-segment threshold
        underneath a fixed ClientHello), so it has to change between profile blocks without
        recreating the namespaces -- recreating them would also reset the sysctls, the offloads and
        the neighbour table, i.e. throw away the very state that makes netem's loss a per-segment
        loss.  Setting the link MTU is enough: it is a pure device property, independent of the
        qdisc, the addresses and the offload settings.

        A wrong MTU silently applied would invalidate every number in the block, so this method
        never trusts the write: it re-runs :meth:`verify` (which asserts the MTU read back off both
        devices, plus UP / MAC / no leaked qdisc), :meth:`verify_offloads` and
        :meth:`verify_segmentation`.  ``verify`` requires ``qdisc == noqueue``, so this MUST be
        called BEFORE netem is attached for the block, never inside the netem context.

        Returns the MTU now in force.  A call for the MTU already in force still re-verifies.
        """
        low, high = MTU_RANGE
        mtu = int(mtu)
        if not low <= mtu <= high:
            raise NetnsError(f"mtu must be within [{low}, {high}] (got {mtu})")
        if not self._active:
            raise NetnsError("set_mtu() requires an entered NamespaceManager")
        spec = self.spec
        if mtu != spec.mtu:
            log.info("changing veth MTU %d -> %d on both ends", spec.mtu, mtu)
            self._run(NetnsCommands.link_set_mtu(spec.client_ns, spec.veth_client, mtu))
            self._run(NetnsCommands.link_set_mtu(spec.server_ns, spec.veth_server, mtu))
            self.spec = replace(spec, mtu=mtu)
            self.mtu = mtu
        # Read-back verification ALWAYS, even for a no-op call: it is the only thing standing
        # between a rejected `ip link set mtu` and a block of quietly wrong packet counts.
        self.verify()
        if self.disable_offloads:
            self.verify_offloads()
        self.verify_segmentation()
        return self.mtu

    def cleanup(self) -> None:
        """Remove namespaces and any stale root-namespace veth ends by name (idempotent, tolerant)."""
        c = NetnsCommands
        self._run(c.netns_del(self.client_ns), tolerate=(_NO_SUCH_FILE,))
        self._run(c.netns_del(self.server_ns), tolerate=(_NO_SUCH_FILE,))
        self._run(c.link_del_root(self.veth_client), tolerate=(_DEVICE_MISSING,))
        self._run(c.link_del_root(self.veth_server), tolerate=(_DEVICE_MISSING,))

    # -- verification --------------------------------------------------------------
    def _link_json(self, ns: str, dev: str, *, detail: bool = False) -> dict[str, Any]:
        argv = NetnsCommands.link_show_detail_json(ns, dev) if detail else NetnsCommands.link_show_json(ns, dev)
        result = self._run(argv)
        try:
            parsed = json.loads(result.stdout or "null")
        except json.JSONDecodeError as exc:
            raise NetnsError(f"`{' '.join(argv)}` returned invalid JSON: {result.stdout[:200]!r}") from exc
        if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
            raise NetnsError(f"`{' '.join(argv)}` returned no device object: {result.stdout[:200]!r}")
        return parsed[0]

    def verify(self) -> dict[str, Any]:
        """Read both veth ends back; assert MTU, UP, MAC and ``noqueue`` (no leaked qdisc)."""
        spec = self.spec
        results: dict[str, Any] = {}
        problems: list[str] = []
        for ns, dev, mac in (
            (spec.client_ns, spec.veth_client, spec.client_mac),
            (spec.server_ns, spec.veth_server, spec.server_mac),
        ):
            info = self._link_json(ns, dev)
            results[dev] = info
            if info.get("mtu") != spec.mtu:
                problems.append(f"{dev}: mtu {info.get('mtu')!r} != {spec.mtu}")
            flags = info.get("flags") or []
            if "UP" not in flags:
                problems.append(f"{dev}: not UP (flags {flags!r})")
            if str(info.get("address", "")).lower() != mac.lower():
                problems.append(f"{dev}: address {info.get('address')!r} != {mac}")
            if info.get("qdisc") != "noqueue":
                problems.append(f"{dev}: qdisc {info.get('qdisc')!r} != 'noqueue' (leaked qdisc?)")
        if problems:
            raise NetnsError("namespace verification failed: " + "; ".join(problems))
        return results

    def verify_segmentation(self) -> dict[str, Any]:
        """Read the one-segment-per-skb knobs back in both namespaces and fail loudly if they did not take.

        ``sysctl -n`` per namespace for :data:`REQUIRED_TCP_SYSCTLS`, and
        ``ip -d -j link show`` per device for ``gso_max_segs`` (the plain
        ``ip -j link show`` of :meth:`verify` does not print it; only ``-d`` does).

        ``gso_max_size`` is recorded but deliberately left at the kernel default.
        It is a byte cap, not a segment cap: for IPv4 the kernel reads
        ``dev->gso_ipv4_max_size`` (>= 6.3) and subtracts ``1 + MAX_TCP_HEADER``,
        so bounding it to the MTU puts ``sk_gso_max_size - 1 - MAX_TCP_HEADER``
        *below* one MSS — the regime where only ``max(size_goal, mss_now)`` in
        ``tcp_xmit_size_goal()`` keeps the sender emitting full segments at all.
        A sub-MSS sender would corrupt the packet-count measurement in a new way,
        so the segment-count knob (``gso_max_segs``) is the one that is set.
        """
        spec = self.spec
        problems: list[str] = []
        sysctls: dict[str, dict[str, str]] = {}
        links: dict[str, dict[str, Any]] = {}
        for ns, dev in ((spec.client_ns, spec.veth_client), (spec.server_ns, spec.veth_server)):
            values: dict[str, str] = {}
            for key, wanted in REQUIRED_TCP_SYSCTLS:
                result = self._run(NetnsCommands.sysctl_read(ns, [key]))
                got = result.stdout.strip()
                values[key] = got
                if got != wanted:
                    problems.append(f"{ns}: {key} reads {got!r}, not {wanted!r} (sysctl -w did not take)")
            sysctls[ns] = values
            info = self._link_json(ns, dev, detail=True)
            links[dev] = {field: info[field] for field in GSO_LINK_FIELDS if field in info}
            raw = info.get("gso_max_segs")
            if raw is None:
                problems.append(
                    f"{dev}: `{' '.join(NetnsCommands.link_show_detail_json(ns, dev))}` did not report "
                    "gso_max_segs, so the clamp cannot be verified"
                )
            else:
                try:
                    segs = int(raw)
                except (TypeError, ValueError):
                    problems.append(f"{dev}: gso_max_segs {raw!r} is not a number")
                else:
                    if segs != REQUIRED_GSO_MAX_SEGS:
                        problems.append(f"{dev}: gso_max_segs {segs} != {REQUIRED_GSO_MAX_SEGS}")
        self._segmentation = {
            "guard": SEGMENTATION_GUARD_ID,
            "applied": True,
            "verified": not problems,
            "sysctl_set": {key: value for key, value in REQUIRED_TCP_SYSCTLS},
            "sysctl_readback": sysctls,
            "gso_max_segs_requested": REQUIRED_GSO_MAX_SEGS,
            "gso_max_size_changed": False,
            "link_readback": links,
            "argv": [
                NetnsCommands.set_required_sysctls(spec.client_ns),
                NetnsCommands.set_required_sysctls(spec.server_ns),
                NetnsCommands.link_set_gso_max_segs(spec.client_ns, spec.veth_client),
                NetnsCommands.link_set_gso_max_segs(spec.server_ns, spec.veth_server),
            ],
        }
        if problems:
            raise NetnsError(
                "the one-segment-per-skb guard did not take — netem drops whole skbs, so multi-segment "
                "super-packets would make every 'per-packet' loss remove several MSS at once (byte loss above "
                "the configured rate, drops correlated in runs, loss exposure quantised to more than one "
                "segment): " + "; ".join(problems)
            )
        log.info(
            "segmentation guard %s: %s, gso_max_segs=%d on %s and %s",
            SEGMENTATION_GUARD_ID,
            ", ".join(f"{key}={value}" for key, value in REQUIRED_TCP_SYSCTLS),
            REQUIRED_GSO_MAX_SEGS,
            spec.veth_client,
            spec.veth_server,
        )
        return self._segmentation

    def segmentation_metadata(self) -> dict[str, Any]:
        """What the one-segment-per-skb guard applied and what the kernel read back (for ``netem_json``)."""
        return dict(self._segmentation)

    def verify_offloads(self) -> None:
        """Parse ``ethtool -k`` on both ends; the four top-level offload lines must be ``off``."""
        spec = self.spec
        problems: list[str] = []
        for ns, dev in ((spec.client_ns, spec.veth_client), (spec.server_ns, spec.veth_server)):
            argv = NetnsCommands.offloads_show(ns, dev)
            result = self._runner.run(argv, timeout=_CMD_TIMEOUT_S)
            if not result.ok:
                if _looks_like_missing_tool(result.stderr, "ethtool"):
                    raise NetnsError(f"ethtool is NOT installed; cannot verify offloads: {_format_failure(argv, result)}")
                raise NetnsError(_format_failure(argv, result))
            states = {m.group("name"): m.group("state") for m in OFFLOAD_LINE_RE.finditer(result.stdout)}
            for feature in REQUIRED_OFF_FEATURES:
                state = states.get(feature)
                if state is None:
                    problems.append(f"{dev}: '{feature}' not reported by ethtool -k")
                elif state != "off":
                    problems.append(f"{dev}: {feature} is {state} (kernel refused to disable it?)")
        if problems:
            raise NetnsError(
                "offloads still enabled — frames may exceed the MTU and netem loss would drop whole flights: "
                + "; ".join(problems)
            )

    def apply_sysctl_overrides(self, ns: str, settings: Sequence[tuple[str, str]]) -> dict[str, str]:
        """Write sweep-requested sysctl overrides into ``ns`` and return what the namespace READS BACK.

        Called at the start of every profile block (idempotent), so each block re-proves its own
        setting and the read-back is what every trial of the block stores (``trials.*_sysctls``).
        Only :data:`SYSCTL_OVERRIDE_KEYS` are accepted; a value that does not read back as written is
        a ``NetnsError`` -- an ablation cell that silently ran with the default would invert its
        conclusion.  ``{}`` (and no command at all) for an empty ``settings``.
        """
        if not settings:
            return {}
        unknown = sorted(key for key, _ in settings if key not in SYSCTL_OVERRIDE_KEYS)
        if unknown:
            raise NetnsError(f"sysctl overrides not allowed: {unknown}; allowed: {sorted(SYSCTL_OVERRIDE_KEYS)}")
        self._run(NetnsCommands.sysctl_write(ns, settings))
        values: dict[str, str] = {}
        problems: list[str] = []
        for key, wanted in settings:
            got = self._run(NetnsCommands.sysctl_read(ns, [key])).stdout.strip()
            values[key] = got
            if got != str(wanted):
                problems.append(f"{ns}: {key} reads {got!r}, not {wanted!r}")
        if problems:
            raise NetnsError("sysctl override did not take: " + "; ".join(problems))
        log.info("%s sysctl overrides: %s", ns, ", ".join(f"{k}={v}" for k, v in values.items()))
        return values

    def set_server_initcwnd(self, initcwnd: int | None) -> int:
        """Set ``initcwnd`` on the SERVER's route to the client and return what the route READS BACK.

        ``None`` re-installs the route without the metric (kernel default, reported as
        :data:`DEFAULT_INITCWND`).  The receive side needs no metric: the client's initial receive
        window is its ~64 KB default, far above any first flight (checked per pcap by the
        experiment's manipulation check).  A read-back that differs is a ``NetnsError``.
        """
        if initcwnd is not None and not 1 <= int(initcwnd) <= MAX_INITCWND:
            raise NetnsError(f"initcwnd must be within [1, {MAX_INITCWND}] (got {initcwnd!r})")
        subnet = str(ipaddress.ip_network(f"{self.server_ip}/{self.prefix_len}", strict=False))
        self._run(NetnsCommands.route_replace_initcwnd(self.server_ns, subnet, self.veth_server, self.server_ip, initcwnd))
        shown = self._run(NetnsCommands.route_show(self.server_ns, subnet)).stdout
        match = _INITCWND_RE.search(shown)
        got = int(match.group(1)) if match else DEFAULT_INITCWND
        want = DEFAULT_INITCWND if initcwnd is None else int(initcwnd)
        if got != want:
            raise NetnsError(f"{self.server_ns}: route initcwnd reads {got}, not {want} ({shown.strip()!r})")
        return got

    # -- per-trial / per-run helpers -----------------------------------------------
    def flush_tcp_metrics(self) -> None:
        """``ip tcp_metrics flush`` in both namespaces (called before every trial)."""
        self._run(NetnsCommands.tcp_metrics_flush(self.client_ns))
        self._run(NetnsCommands.tcp_metrics_flush(self.server_ns))

    def snapshot_tcp_sysctls(self) -> dict[str, str]:
        """Best-effort read of the TCP sysctls in the client namespace (``{}`` on total failure).

        One ``sysctl -n`` per key: a key missing on this kernel would otherwise
        shift every following value in a multi-key read.
        """
        values: dict[str, str] = {}
        for key in TCP_SYSCTL_KEYS:
            try:
                result = self._runner.run(NetnsCommands.sysctl_read(self.client_ns, [key]), timeout=_CMD_TIMEOUT_S)
            except PqbenchError as exc:
                log.debug("sysctl %s failed: %s", key, exc)
                continue
            if result.ok and result.stdout.strip():
                values[key] = result.stdout.strip()
        return values


# ----------------------------------------------------------------------------------------
# netem
# ----------------------------------------------------------------------------------------


#: Token-bucket burst of the bottleneck (about four full frames): small, so the limiter really queues a burst
#: instead of letting it through (a large bucket would make the bottleneck invisible to an initial window).
BOTTLENECK_BURST_BYTES: Final[int] = 6000


class NetemCommands:
    """Pure argv builders for ``tc``."""

    @staticmethod
    def netem_args(profile: NetworkProfile, loss_burst_packets: float = 0.0) -> list[str]:
        """The netem option list for one veth EGRESS (identical on both ends).

        HALF-DELAY ARITHMETIC — READ BEFORE CHANGING
        ---------------------------------------------
        ``profile.latency_ms`` is the target ROUND-TRIP time.  netem is applied
        to the egress of BOTH veth ends (client->server on veth-c, server->client
        on veth-s), and each netem instance delays every packet that passes it.
        A request therefore pays the veth-c delay and its response pays the
        veth-s delay, so::

            configured RTT = delay(veth-c) + delay(veth-s) = 2 * per_direction_delay

        Hence each end gets ``per_direction_delay = latency_ms / 2``
        (``round(latency_ms * 500)`` microseconds) and ``configured_rtt_ms ==
        latency_ms``.  THE TRAP: installing ``latency_ms`` on each end silently
        DOUBLES every RTT in the dataset (50 -> 100 ms) while the numbers still
        look plausible; installing it on one end only breaks the symmetric
        per-direction loss/jitter model.  :class:`RttVerifier` pings through both
        qdiscs and must measure ``latency_ms`` — that check is what catches this.

        Jitter follows the same split (``jitter_ms / 2`` per end, uniform).
        Loss is the per-direction probability as configured (``loss_model =
        'per_direction'``; round-trip loss ~ 2p is recorded alongside).  With
        ``loss_burst_packets`` > 0 the same MEAN loss is delivered in bursts by netem's
        Gilbert-Elliott model (``loss gemodel p r``, DESIGN §13.37); 0 keeps ``loss random``.

        Units are ALWAYS explicit (``25000us``): ``tc`` treats a bare number as
        NANOSECONDS for netem delay.  ``rate`` is added when bandwidth is set, or
        as a non-binding ``1gbit`` reorder guard whenever jitter > 0 (without a
        rate, netem re-orders packets whose random delays differ).
        """
        args = ["limit", "1000"]
        if profile.latency_ms > 0 or profile.jitter_ms > 0:
            args += ["delay", f"{round(profile.per_direction_delay_ms * 1000)}us"]
            if profile.jitter_ms > 0:
                args.append(f"{round(profile.per_direction_jitter_ms * 1000)}us")
        if profile.loss_pct > 0 and loss_burst_packets:
            p_pct, r_pct = gemodel_params(profile.loss_pct, loss_burst_packets)
            args += ["loss", "gemodel", f"{p_pct:.6g}%", f"{r_pct:.6g}%"]
        elif profile.loss_pct > 0:
            args += ["loss", "random", f"{profile.loss_pct:g}%"]
        if profile.bandwidth_mbit is not None:
            args += ["rate", f"{profile.bandwidth_mbit:g}mbit"]
        elif profile.jitter_ms > 0:
            args += ["rate", "1gbit"]
        return args

    @staticmethod
    def replace(ns: str, dev: str, profile: NetworkProfile, loss_burst_packets: float = 0.0,
                *, handle: bool = False) -> list[str]:
        """Create-or-replace the root netem qdisc of ``dev`` in ``ns`` (``handle``: name it ``1:`` so a
        child qdisc can be attached, the bottleneck of DESIGN.md §13.50)."""
        return ["tc", "-n", ns, "qdisc", "replace", "dev", dev, "root", *(["handle", "1:"] if handle else []),
                "netem", *NetemCommands.netem_args(profile, loss_burst_packets)]

    @staticmethod
    def bottleneck_add(ns: str, dev: str, profile: NetworkProfile) -> list[str]:
        """The bottleneck: a token-bucket filter (rate, small burst) with a byte-limited FIFO, as the child of
        the ``1:`` netem on the SERVER's egress (DESIGN.md §13.50).  The queue therefore sits AFTER the netem
        delay, like a router buffer at the far end of a long path."""
        assert profile.bottleneck_mbit is not None and profile.bottleneck_queue_bytes is not None
        return ["tc", "-n", ns, "qdisc", "add", "dev", dev, "parent", "1:1", "handle", "10:", "tbf",
                "rate", f"{profile.bottleneck_mbit:g}mbit", "burst", str(BOTTLENECK_BURST_BYTES),
                "limit", str(profile.bottleneck_queue_bytes)]

    @staticmethod
    def show_all_json(ns: str, dev: str) -> list[str]:
        """Show every qdisc of ``dev`` (root and children) with statistics, as JSON."""
        return ["tc", "-n", ns, "-s", "-j", "qdisc", "show", "dev", dev]

    @staticmethod
    def delete(ns: str, dev: str) -> list[str]:
        """Delete the root qdisc (fails with 'handle of zero' when already back on noqueue)."""
        return ["tc", "-n", ns, "qdisc", "del", "dev", dev, "root"]

    @staticmethod
    def show_json(ns: str, dev: str) -> list[str]:
        """Show the qdisc of ``dev`` with statistics, as JSON."""
        return ["tc", "-n", ns, "-s", "-j", "qdisc", "show", "dev", dev]


@dataclass(frozen=True, slots=True)
class NetemCounters:
    """Egress counters of one netem instance (``tc -s`` ``packets``/``drops``/``bytes``)."""

    packets: int
    drops: int
    bytes: int


#: bytes/s per mbit (tc JSON reports ``rate`` in bytes per second).
_BYTES_PER_MBIT: Final[int] = 125_000
_ONE_GBIT_BYTES_PER_S: Final[int] = 125_000_000


class NetemController:
    """Context manager applying one :class:`NetworkProfile` to both veth ends.

    Installs ``latency_ms / 2`` of delay (plus jitter/loss/rate) on the egress
    of veth-c in the client namespace AND veth-s in the server namespace, so the
    configured round trip equals ``latency_ms`` (see
    :meth:`NetemCommands.netem_args` for the arithmetic).  netem is installed
    even for the all-zero profile so every cell traverses the same qdisc path.
    ``__exit__`` removes both qdiscs and asserts that both devices are back on
    ``noqueue`` — a leaked netem contaminating a later profile is the worst
    failure mode of the whole harness.
    """

    loss_model: ClassVar[str] = LOSS_MODEL
    delay_model: ClassVar[str] = DELAY_MODEL
    jitter_model: ClassVar[str] = JITTER_MODEL

    def __init__(self, runner: CommandRunner, namespaces: NamespaceManager, profile: NetworkProfile,
                 loss_burst_packets: float = 0.0) -> None:
        self._runner = runner
        self._ns = namespaces
        self.profile = profile
        self._installed = False
        self.loss_burst_packets = float(loss_burst_packets)
        # instance value shadows the class default: bursty runs describe themselves as such
        self.loss_model = loss_model_name(self.loss_burst_packets)

    # -- derived quantities --------------------------------------------------------
    @property
    def configured_rtt_ms(self) -> float:
        """The RTT the two half-delays add up to (== ``profile.latency_ms``)."""
        return self.profile.latency_ms

    @property
    def per_direction_delay_ms(self) -> float:
        """Delay installed on EACH veth egress."""
        return self.profile.per_direction_delay_ms

    @property
    def e2e_loss_pct(self) -> float:
        """Round-trip loss implied by the per-direction ``loss_pct``."""
        return self.profile.loss_pct_e2e_roundtrip

    @property
    def reorder_guard(self) -> str | None:
        """``netem_rate:<x>mbit`` / ``netem_rate:1gbit`` when a rate keeps departures monotonic, else None."""
        if self.profile.bandwidth_mbit is not None:
            return f"netem_rate:{self.profile.bandwidth_mbit:g}mbit"
        if self.profile.jitter_ms > 0:
            return "netem_rate:1gbit"
        return None

    @property
    def netem_args(self) -> list[str]:
        """The netem option list installed on each end."""
        return NetemCommands.netem_args(self.profile, self.loss_burst_packets)

    def _ends(self) -> tuple[tuple[str, str], tuple[str, str]]:
        return ((self._ns.client_ns, self._ns.veth_client), (self._ns.server_ns, self._ns.veth_server))

    def _run(self, argv: Sequence[str], *, tolerate: Sequence[str] = ()) -> CompletedCommand:
        result = self._runner.run(argv, timeout=_CMD_TIMEOUT_S)
        if result.ok:
            return result
        if _NOT_PERMITTED in result.stderr:
            raise NotRootError(f"{_format_failure(argv, result)} — tc operations require root")
        if _QDISC_UNKNOWN in result.stderr:
            raise NetnsError(
                f"{_format_failure(argv, result)} — the kernel has no netem support (sch_netem missing); "
                "see SPEC section 1.1"
            )
        if any(token in result.stderr for token in tolerate):
            log.debug("tolerated: %s", _format_failure(argv, result))
            return result
        raise NetnsError(_format_failure(argv, result))

    # -- lifecycle -----------------------------------------------------------------
    def __enter__(self) -> NetemController:
        try:
            bneck = self.profile.bottleneck_mbit is not None
            for i, (ns, dev) in enumerate(self._ends()):
                self._run(NetemCommands.replace(ns, dev, self.profile, self.loss_burst_packets,
                                                handle=bneck and i == 1))
            if bneck:
                (_, _), (sns, sdev) = self._ends()
                self._run(NetemCommands.bottleneck_add(sns, sdev, self.profile))
            self._installed = True
            self.verify()
        except BaseException:
            try:
                self.remove()
            except Exception as cleanup_exc:  # noqa: BLE001
                log.error("netem removal after failed install also failed: %s", cleanup_exc)
            raise
        log.info("netem installed: %s on both ends (configured RTT %.3f ms)", " ".join(self.netem_args), self.configured_rtt_ms)
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        # The leak check runs even when remove() fails (that is what the inner try/finally buys);
        # when both fail, assert_clean()'s LEAKED error is raised with remove()'s chained as __context__
        # because the leak is the more important diagnostic.  A cleanup error must never replace an
        # exception already propagating out of the with-block (mirrors NamespaceManager.__exit__).
        try:
            try:
                self.remove()
            finally:
                self.assert_clean()
        except Exception as cleanup_exc:  # noqa: BLE001
            if exc is not None:
                # Do not mask the exception already propagating out of the with-block.
                log.error("netem teardown failed while handling %r: %s", exc, cleanup_exc)
                return
            raise

    def remove(self) -> None:
        """Delete the root qdisc on both ends; 'handle of zero' (already noqueue) is not an error.

        Both ends are always attempted: a failure on one end must not leave the
        other end's netem installed.  The first error is re-raised afterwards.
        """
        first_error: NetnsError | None = None
        for ns, dev in self._ends():
            try:
                self._run(NetemCommands.delete(ns, dev), tolerate=(_HANDLE_OF_ZERO, _NS_GONE, _DEVICE_MISSING))
            except NetnsError as exc:
                if first_error is None:
                    first_error = exc
                log.warning("removing netem from %s in %s failed (re-raised after the other end): %s", dev, ns, exc)
        if first_error is not None:
            raise first_error
        self._installed = False

    # -- inspection ----------------------------------------------------------------
    def _show(self, ns: str, dev: str, *, tolerate_missing: bool = False) -> dict[str, Any] | None:
        argv = NetemCommands.show_json(ns, dev)
        result = self._run(argv, tolerate=(_NS_GONE, _DEVICE_MISSING) if tolerate_missing else ())
        if not result.ok:
            return None
        try:
            parsed = json.loads(result.stdout or "null")
        except json.JSONDecodeError as exc:
            raise NetemVerificationError(f"`{' '.join(argv)}` returned invalid JSON: {result.stdout[:200]!r}") from exc
        if not isinstance(parsed, list) or not parsed:
            raise NetemVerificationError(f"`{' '.join(argv)}` returned no qdisc: {result.stdout[:200]!r}")
        for entry in parsed:
            if isinstance(entry, dict) and entry.get("root"):
                return entry
        first = parsed[0]
        if not isinstance(first, dict):
            raise NetemVerificationError(f"`{' '.join(argv)}` returned an unexpected shape: {result.stdout[:200]!r}")
        return first

    def verify(self) -> None:
        """Assert the installed qdisc on both ends matches the profile (kind, delay, loss, rate)."""
        p = self.profile
        problems: list[str] = []
        for ns, dev in self._ends():
            q = self._show(ns, dev)
            assert q is not None  # _show raises unless tolerate_missing
            if q.get("kind") != "netem":
                problems.append(f"{dev}: qdisc kind {q.get('kind')!r} != 'netem'")
                continue
            if not q.get("root", False):
                problems.append(f"{dev}: netem is not the root qdisc")
            options = q.get("options") or {}
            delay_obj = options.get("delay")
            delay_ms = float(delay_obj.get("delay", 0.0)) * 1000.0 if isinstance(delay_obj, dict) else 0.0
            if p.per_direction_delay_ms > 0 or delay_ms > 0:
                if abs(delay_ms - p.per_direction_delay_ms) >= 0.001:
                    problems.append(
                        f"{dev}: netem delay {delay_ms:.3f} ms != per-direction {p.per_direction_delay_ms:.3f} ms "
                        f"(target RTT {p.latency_ms:g} ms must be split in half per end)"
                    )
                if p.jitter_ms > 0 and isinstance(delay_obj, dict):
                    jitter_ms = float(delay_obj.get("jitter", 0.0)) * 1000.0
                    if abs(jitter_ms - p.per_direction_jitter_ms) >= 0.001:
                        problems.append(f"{dev}: netem jitter {jitter_ms:.3f} ms != {p.per_direction_jitter_ms:.3f} ms")
            ge_obj = options.get("loss-gemodel")
            if self.loss_burst_packets and p.loss_pct > 0:
                problems += self._verify_gemodel(dev, ge_obj)
            else:
                if ge_obj:
                    problems.append(f"{dev}: unexpected Gilbert-Elliott loss installed: {ge_obj}")
                loss_obj = options.get("loss-random")
                loss_pct = float(loss_obj.get("loss", 0.0)) * 100.0 if isinstance(loss_obj, dict) else 0.0
                if abs(loss_pct - p.loss_pct) >= 1e-6:
                    problems.append(f"{dev}: netem loss {loss_pct:g}% != {p.loss_pct:g}%")
            rate_obj = options.get("rate")
            rate_bps = int(rate_obj.get("rate", 0)) if isinstance(rate_obj, dict) else 0
            if p.bandwidth_mbit is not None:
                expected = round(p.bandwidth_mbit * _BYTES_PER_MBIT)
                if rate_bps != expected:
                    problems.append(f"{dev}: netem rate {rate_bps} B/s != {expected} B/s ({p.bandwidth_mbit:g} mbit)")
            elif p.jitter_ms > 0 and rate_bps != _ONE_GBIT_BYTES_PER_S:
                problems.append(f"{dev}: reorder guard rate {rate_bps} B/s != 1gbit")
        problems += self._verify_bottleneck()
        if problems:
            raise NetemVerificationError("netem verification failed: " + "; ".join(problems))

    def _children(self, ns: str, dev: str) -> list[dict[str, Any]]:
        """Every non-root qdisc of ``dev`` (the bottleneck lives here), with statistics."""
        result = self._run(NetemCommands.show_all_json(ns, dev))
        try:
            parsed = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise NetemVerificationError(f"tc qdisc show returned invalid JSON: {result.stdout[:200]!r}") from exc
        return [e for e in parsed if isinstance(e, dict) and not e.get("root")]

    def _verify_bottleneck(self) -> list[str]:
        """The bottleneck's tbf is on the SERVER end only, with the declared rate and byte limit; no child elsewhere."""
        p = self.profile
        if p.bottleneck_mbit is None:
            return []  # every profile before §13.50: exactly the checks it always had
        problems: list[str] = []
        (cns, cdev), (sns, sdev) = self._ends()
        if self._children(cns, cdev):
            problems.append(f"{cdev}: unexpected child qdisc on the client end")
        kids = self._children(sns, sdev)
        tbf = [k for k in kids if k.get("kind") == "tbf"]
        if len(tbf) != 1:
            return [f"{sdev}: expected exactly one tbf bottleneck, found {[k.get('kind') for k in kids]}"]
        options = tbf[0].get("options") or {}
        rate = int(options.get("rate", 0) or 0)
        limit = int(options.get("limit", 0) or 0)
        want_rate = round(p.bottleneck_mbit * _BYTES_PER_MBIT)
        if rate != want_rate:
            problems.append(f"{sdev}: tbf rate {rate} B/s != {want_rate} B/s ({p.bottleneck_mbit:g} mbit)")
        if limit != p.bottleneck_queue_bytes:
            problems.append(f"{sdev}: tbf limit {limit} B != {p.bottleneck_queue_bytes} B")
        return problems

    def bottleneck_stats(self) -> dict[str, int] | None:
        """The bottleneck queue's counters (packets, bytes, drops, overlimits, backlog); ``None`` without one."""
        if self.profile.bottleneck_mbit is None:
            return None
        _, (sns, sdev) = self._ends()
        tbf = [k for k in self._children(sns, sdev) if k.get("kind") == "tbf"]
        if not tbf:
            return None
        k = tbf[0]
        return {name: int(k.get(name, 0) or 0) for name in ("packets", "bytes", "drops", "overlimits", "backlog")}

    def _verify_gemodel(self, dev: str, ge: Any) -> list[str]:
        """Read back ``loss-gemodel`` and check the implied mean loss and burst length (DESIGN §13.37)."""
        if not isinstance(ge, dict):
            return [f"{dev}: Gilbert-Elliott loss expected, tc shows none"]
        p_frac, r_frac = float(ge.get("p", 0.0)), float(ge.get("r", 0.0))
        bad_loss, good_loss = float(ge.get("1-h", 1.0)), float(ge.get("1-k", 0.0))
        problems: list[str] = []
        if abs(bad_loss - 1.0) > 1e-9 or abs(good_loss) > 1e-9:
            problems.append(f"{dev}: gemodel 1-h/1-k {bad_loss:g}/{good_loss:g} != 1/0 (simple Gilbert model)")
        if p_frac <= 0 or r_frac <= 0:
            return [*problems, f"{dev}: gemodel p/r {p_frac:g}/{r_frac:g} must be > 0"]
        mean_loss_pct = 100.0 * p_frac / (p_frac + r_frac)
        burst = 1.0 / r_frac
        # tc stores p and r as 32-bit fractions and prints 6 significant digits: 1e-3 % / packet slack
        if abs(mean_loss_pct - self.profile.loss_pct) >= 1e-3:
            problems.append(f"{dev}: gemodel mean loss {mean_loss_pct:.5f}% != {self.profile.loss_pct:g}%")
        if abs(burst - self.loss_burst_packets) >= 1e-3:
            problems.append(f"{dev}: gemodel mean burst {burst:.5f} != {self.loss_burst_packets:g} packets")
        return problems

    def assert_clean(self) -> None:
        """Both devices must be back on ``noqueue`` (a leaked netem = the worst failure mode)."""
        leaked: list[str] = []
        for ns, dev in self._ends():
            q = self._show(ns, dev, tolerate_missing=True)
            if q is None:
                continue  # namespace/device already gone: nothing can leak
            if q.get("kind") != "noqueue":
                leaked.append(f"{dev} in {ns}: qdisc kind {q.get('kind')!r} still installed")
        if leaked:
            raise NetemVerificationError("netem LEAKED after removal — later profiles would be contaminated: " + "; ".join(leaked))

    def read_counters(self) -> tuple[NetemCounters, NetemCounters]:
        """(client egress = c2s, server egress = s2c) packet/drop/byte counters."""
        counters: list[NetemCounters] = []
        for ns, dev in self._ends():
            q = self._show(ns, dev)
            assert q is not None
            counters.append(
                NetemCounters(
                    packets=int(q.get("packets", 0) or 0),
                    drops=int(q.get("drops", 0) or 0),
                    bytes=int(q.get("bytes", 0) or 0),
                )
            )
        return counters[0], counters[1]

    def describe(self) -> dict[str, Any]:
        """Everything worth storing about this emulation (argv used, tc JSON of both ends, models).

        ``segmentation`` carries the one-segment-per-skb guard the namespaces
        applied (:meth:`NamespaceManager.segmentation_metadata`), so a dataset
        produced with the guard can be told apart from one produced before it
        existed — no schema change: this dict is stored verbatim as
        ``profile_verifications.netem_json``.
        """
        tc_state: dict[str, Any] = {}
        for label, (ns, dev) in zip(("client", "server"), self._ends(), strict=True):
            try:
                tc_state[label] = self._show(ns, dev, tolerate_missing=True)
            except NetnsError as exc:
                tc_state[label] = {"error": str(exc)}
        (cns, cdev), (sns, sdev) = self._ends()
        reader = getattr(self._ns, "segmentation_metadata", None)
        segmentation: dict[str, Any] = (
            reader() if callable(reader) else {"guard": SEGMENTATION_GUARD_ID, "applied": None, "verified": None}
        )
        return {
            "profile": self.profile.to_dict(),
            "profile_id": self.profile.profile_id,
            "delay_model": self.delay_model,
            "loss_model": self.loss_model,
            "jitter_model": self.jitter_model,
            "configured_rtt_ms": self.configured_rtt_ms,
            "per_direction_delay_ms": self.per_direction_delay_ms,
            "per_direction_jitter_ms": self.profile.per_direction_jitter_ms,
            "rtt_jitter_std_ms": self.profile.rtt_jitter_std_ms,
            "loss_pct": self.profile.loss_pct,
            "e2e_loss_pct": self.e2e_loss_pct,
            "reorder_guard": self.reorder_guard,
            "netem_limit": 1000,
            "netem_args": self.netem_args,
            "segmentation": segmentation,
            "argv": {
                "client": NetemCommands.replace(cns, cdev, self.profile, self.loss_burst_packets),
                "server": NetemCommands.replace(sns, sdev, self.profile, self.loss_burst_packets,
                                                handle=self.profile.bottleneck_mbit is not None),
            },
            "tc": tc_state,
            **({"bottleneck": {
                "mbit": self.profile.bottleneck_mbit, "queue_bdp": self.profile.bottleneck_queue_bdp,
                "queue_bytes": self.profile.bottleneck_queue_bytes, "burst_bytes": BOTTLENECK_BURST_BYTES,
                "argv": NetemCommands.bottleneck_add(sns, sdev, self.profile),
                "qdisc": self._children(sns, sdev),
            }} if self.profile.bottleneck_mbit is not None else {}),
        }


# ----------------------------------------------------------------------------------------
# RTT verification
# ----------------------------------------------------------------------------------------

_MIN_REPLIES: Final[int] = 10
"""Replies a burst needs before an order statistic of its reply lines means anything; exposed as
:attr:`RttVerifier.MIN_REPLIES` and used by :attr:`RttMeasurement.ok_replies` (one number, not two)."""

_REPLY_QUANTA: Final[tuple[float, ...]] = (1.0, 0.1, 0.01, 0.001)
"""``time=`` print resolution in ms, indexed by the number of decimals printed: iputils prints whole
milliseconds from ~100 ms up, 1 dp from ~10 ms, 2 dp from 1 ms and 3 dp below it (``ping_common.c``)."""


def _reply_quantum_ms(decimals: Sequence[int]) -> float:
    """Resolution of a set of reply lines: the coarsest line's (fewest decimals); NaN when there are none."""
    if not decimals:
        return math.nan
    dp = min(decimals)
    return _REPLY_QUANTA[dp] if dp < len(_REPLY_QUANTA) else 10.0**-dp


def _project(value: float, low: float, high: float) -> float:
    """``value`` moved into ``[low, high]``; unchanged when it is already inside or a bound is not usable."""
    if not math.isfinite(value) or not math.isfinite(low) or not math.isfinite(high) or low > high:
        return value
    return min(max(value, low), high)


def _fmt_resolution(quantum_ms: float) -> str:
    """Human phrase for a verdict reason: the reply-line resolution, or that there were no reply lines."""
    return f"reply-line resolution {quantum_ms:g} ms" if math.isfinite(quantum_ms) else "no per-reply lines"


_PING_SEND_OVERHEAD_S: Final[float] = 0.005
"""Per-packet cost ``ping`` adds on top of ``-i`` once replies are in flight.

``-i`` is only honoured while nothing is outstanding.  As soon as replies are arriving, iputils'
main loop handles one event per iteration and the send rate settles at ``interval + ~4.8 ms`` per
packet.  The penalty is **flat in the RTT**, not proportional to it (measured, iputils 20250605)::

    target RTT        -i      packets / elapsed     effective interval
    0 ms (loopback)   5 ms    200 / 0.995 s          4.98 ms   (-i honoured)
    27 ms             5 ms    400 / 3.91  s          9.79 ms
    210 ms            5 ms    250 / 2.442 s          9.77 ms
    363 ms            5 ms    235 / 2.303 s          9.80 ms
    210 ms           10 ms    128 / 1.870 s         14.6  ms
    210 ms          100 ms     24 / 2.324 s         ~97    ms  (-i honoured)

So a 1000-packet ``-i 0.005`` burst needs ~9.8 s of sending, not the 5 s that ``count * interval``
predicts — the arithmetic that aborted the first full sweep (DESIGN §13 decision #30).  The 5 ms
constant is the rounded-up penalty, and it is used as a *budget*, never as a prediction.
"""

_PING_TIMEOUT_SLACK_S: Final[float] = 3.0
"""Fixed slack on every derived subprocess timeout (``ip netns exec`` + ping start/teardown)."""


class PingCommand:
    """Pure argv builder for the RTT probe."""

    @staticmethod
    def build(
        ns: str,
        target_ip: str,
        count: int,
        interval_s: float,
        wait_s: float = 2.0,
        deadline_s: float | None = None,
    ) -> list[str]:
        """``ping`` inside ``ns``: NO ``-q`` (per-reply lines are parsed); ``-w`` only on request.

        ``deadline_s`` adds ``-w``, so ping self-terminates after that many seconds *and still
        prints* its ``N packets transmitted, M received, P% packet loss`` summary and its
        ``rtt min/avg/max/mdev`` line (verified: ``-w 2`` returned in 2.00 s with 204/158 and both
        lines intact, exit status 1).  It comes at a price, which is why the RTT check does not ask
        for one: with a deadline ``-c`` bounds *replies*, not sends (iputils' ``pinger()`` ignores
        ``npackets`` while ``rts->deadline`` is set), so a lossy run transmits **more** than
        ``count`` and a truncated one fewer.  Only a caller that reads
        :attr:`RttMeasurement.transmitted` back out — never ``count`` — may pass a deadline.
        """
        argv = [
            "ip", "netns", "exec", ns, "ping", "-n",
            "-c", str(int(count)), "-i", f"{interval_s:g}", "-W", f"{wait_s:g}",
        ]  # fmt: skip
        if deadline_s is not None:
            argv += ["-w", f"{float(deadline_s):g}"]
        argv.append(target_ip)
        return argv

    @staticmethod
    def send_budget_s(count: int, interval_s: float) -> float:
        """Wall-clock budget for sending ``count`` packets at ``-i interval_s``.

        Twice the measured effective interval ``interval_s + _PING_SEND_OVERHEAD_S`` (see there):
        the measurements were taken on an idle box and hour three of a sweep is not an idle box.
        Being generous is free — this feeds a *timeout*, not an estimate or a deadline.
        """
        return 2.0 * max(0, int(count) - 1) * (interval_s + _PING_SEND_OVERHEAD_S)

    @staticmethod
    def timeout_s(
        count: int,
        interval_s: float,
        rtt_ms: float,
        wait_s: float = 2.0,
        deadline_s: float | None = None,
    ) -> float:
        """Wall-clock bound for the ping subprocess.

        With ``deadline_s`` (``-w``) ping terminates *itself*, so the bound is the deadline plus
        slack — ``count``, ``interval_s`` and ``rtt_ms`` do not enter it, which is the point: the
        cost is then predictable at every RTT, and the ``-W`` linger cannot push past the deadline.
        Without one it is the send budget (:meth:`send_budget_s`) + two RTTs + the final ``-W``
        linger + slack.
        """
        if deadline_s is not None:
            return float(deadline_s) + _PING_TIMEOUT_SLACK_S
        return PingCommand.send_budget_s(count, interval_s) + 2 * rtt_ms / 1000.0 + wait_s + _PING_TIMEOUT_SLACK_S


@dataclass(frozen=True, slots=True)
class RttMeasurement:
    """Parsed result of one ``ping`` run (statistics are NaN when nothing was received).

    ``ping`` reports the same burst at two different precisions, so a measurement carries its
    precision with the numbers:

    * ``min_ms`` / ``avg_ms`` / ``max_ms`` / ``mdev_ms`` come from the ``rtt min/avg/max/mdev``
      summary line, which always keeps 3 decimals;
    * ``median_ms`` / ``p95_ms`` are order statistics of the per-reply ``time=`` lines, and iputils
      *drops decimals as the RTT grows* (3 dp below 1 ms, 2 dp below ~10 ms, 1 dp below ~100 ms,
      whole milliseconds above it).  :attr:`quantum_ms` is that printed resolution, derived from the
      digits the replies actually carried, and the two order statistics are only exact to within it.

    :meth:`RttVerifier.parse` reconciles the two sources, so ``min_ms <= median_ms <= p95_ms <=
    max_ms`` always holds (:attr:`order_statistics_consistent`); a 100 ms profile can therefore no
    longer record a median of 100.0 beside a minimum of 100.057.  ``samples_ms`` stays exactly as
    printed -- it is the raw record, quantisation included.
    """

    transmitted: int
    received: int
    loss_pct: float
    min_ms: float
    avg_ms: float
    max_ms: float
    mdev_ms: float
    median_ms: float
    p95_ms: float
    samples_ms: tuple[float, ...]
    raw_output: str
    quantum_ms: float = math.nan
    """Printed resolution of the reply lines in ms (1.0, 0.1, 0.01 or 0.001); NaN without reply lines."""

    @property
    def ok_replies(self) -> bool:
        """Enough replies for the median to mean something."""
        return self.received >= _MIN_REPLIES

    @property
    def order_statistics_consistent(self) -> bool:
        """``min <= median <= p95 <= max``, ignoring NaNs: the invariant a stored row must satisfy."""
        for value in (self.median_ms, self.p95_ms):
            if math.isnan(value):
                continue
            if math.isfinite(self.min_ms) and value < self.min_ms:
                return False
            if math.isfinite(self.max_ms) and value > self.max_ms:
                return False
        if math.isnan(self.median_ms) or math.isnan(self.p95_ms):
            return True
        return self.median_ms <= self.p95_ms


@dataclass(frozen=True, slots=True)
class RttTolerance:
    """Accepted deviation of the measured RTT: ``max(abs_ms, rel * configured)`` (+ jitter allowance)."""

    abs_ms: float = 2.0
    rel: float = 0.10


@dataclass(frozen=True, slots=True)
class RttVerdict:
    """Outcome of :meth:`RttVerifier.verify`."""

    ok: bool
    reason: str
    configured_rtt_ms: float
    measured: RttMeasurement
    tolerance_ms: float


def _percentile_linear(sorted_values: Sequence[float], q: float) -> float:
    """numpy's default ('linear') percentile on an already sorted sequence."""
    n = len(sorted_values)
    if n == 0:
        return math.nan
    pos = (n - 1) * (q / 100.0)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(sorted_values[lo])
    return float(sorted_values[lo]) + (float(sorted_values[hi]) - float(sorted_values[lo])) * (pos - lo)


class RttVerifier:
    """Pings server from client through both netem instances and compares with the configured RTT."""

    STATS_RE: ClassVar[re.Pattern[str]] = re.compile(
        r"^(?P<tx>\d+) packets transmitted, (?P<rx>\d+) received"
        r"(?:, \+(?P<dup>\d+) duplicates)?(?:, \+(?P<corrupt>\d+) corrupted)?(?:, \+(?P<err>\d+) errors)?"
        r", (?P<loss>[\d.]+(?:e[+-]?\d+)?)% packet loss, time (?P<time_ms>\d+)ms\s*$",
        re.M,
    )
    RTT_RE: ClassVar[re.Pattern[str]] = re.compile(
        r"^rtt min/avg/max/mdev = (?P<min>[\d.]+)/(?P<avg>[\d.]+)/(?P<max>[\d.]+)/(?P<mdev>[\d.]+) ms"
        r"(?:, pipe \d+)?(?:, ipg/ewma [\d.]+/[\d.]+ ms)?\s*$",
        re.M,
    )
    #: ``time=`` on a reply line.  ``frac`` captures the decimals *as printed*, which is the only
    #: evidence of how precise the reply lines are (iputils prints fewer digits as the RTT grows).
    REPLY_RE: ClassVar[re.Pattern[str]] = re.compile(r"time=(?P<ms>\d+(?:\.(?P<frac>\d+))?) ms")

    #: Minimum replies for a trustworthy median.
    MIN_REPLIES: ClassVar[int] = _MIN_REPLIES

    #: Hard ``-w`` deadline of the loss probe in seconds; see :meth:`measure_loss` for the
    #: accuracy-versus-time arithmetic behind the number.
    LOSS_PROBE_DEADLINE_S: ClassVar[float] = 12.0

    def __init__(self, runner: CommandRunner, namespaces: NamespaceManager) -> None:
        self._runner = runner
        self._ns = namespaces

    @staticmethod
    def ping_count(loss_pct: float, base: int = 20) -> int:
        """Requests to send so that ~``base`` replies are expected under per-direction loss ``loss_pct``."""
        if loss_pct <= 0:
            return base
        survive = (1.0 - loss_pct / 100.0) ** 2
        return max(base, math.ceil(base / survive))

    @classmethod
    def parse(cls, output: str) -> RttMeasurement:
        """Parse ``ping`` output (summary + per-reply lines); :class:`RttVerificationError` if unparsable.

        The two sources have different precision, and the reply lines are the coarse one (see
        :class:`RttMeasurement`), so the order statistics are reconciled with the summary line's
        full-precision support here -- the one place both are in hand.
        """
        stats = cls.STATS_RE.search(output)
        if stats is None:
            raise RttVerificationError(f"could not find the ping statistics line in: {output.strip()[-400:]!r}")
        transmitted = int(stats.group("tx"))
        received = int(stats.group("rx"))
        loss_pct = float(stats.group("loss"))
        replies = tuple(cls.REPLY_RE.finditer(output))
        samples = tuple(sorted(float(m.group("ms")) for m in replies))
        quantum_ms = _reply_quantum_ms([len(m.group("frac") or "") for m in replies])
        rtt = cls.RTT_RE.search(output)
        if rtt is not None:
            min_ms, avg_ms, max_ms, mdev_ms = (float(rtt.group(k)) for k in ("min", "avg", "max", "mdev"))
        elif samples:
            min_ms, max_ms = samples[0], samples[-1]
            avg_ms = sum(samples) / len(samples)
            mdev_ms = math.sqrt(sum((s - avg_ms) ** 2 for s in samples) / len(samples))
        else:
            min_ms = avg_ms = max_ms = mdev_ms = math.nan
        if samples:
            # The reply lines are quantised to `quantum_ms` while the summary keeps 3 dp, so a raw order
            # statistic can fall outside the measured range: a 100 ms profile prints `time=100 ms` for
            # every reply (median 100.0) next to `rtt min/avg/max = 100.057/100.126/100.228`.  Projecting
            # the order statistics onto [min, max] moves them by at most one quantum, keeps every stored
            # number inside what was actually measured, and `quantum_ms` says how exact they really are.
            median_ms = _project(_percentile_linear(samples, 50.0), min_ms, max_ms)
            p95_ms = _project(_percentile_linear(samples, 95.0), min_ms, max_ms)
        else:
            # `-q` style output without reply lines: there is no order statistic, and the mean is not a
            # median, so nothing is substituted here; `verify()` falls back to the mean and says so.
            median_ms = p95_ms = math.nan
            if rtt is not None:
                log.warning("ping output has no per-reply lines: no median/p95 (the verdict falls back to the mean)")
        return RttMeasurement(
            transmitted=transmitted,
            received=received,
            loss_pct=loss_pct,
            min_ms=min_ms,
            avg_ms=avg_ms,
            max_ms=max_ms,
            mdev_ms=mdev_ms,
            median_ms=median_ms,
            p95_ms=p95_ms,
            samples_ms=samples,
            raw_output=output,
            quantum_ms=quantum_ms,
        )

    def measure(
        self,
        count: int = 20,
        interval_s: float = 0.1,
        expected_rtt_ms: float = 0.0,
        *,
        deadline_s: float | None = None,
    ) -> RttMeasurement:
        """Run one ping burst from the client namespace to the server IP and parse it.

        Exit 0 (replies) and 1 are both data — 1 means "no replies" without a deadline and
        "fewer replies than ``-c``" with one, which is exactly what a truncated probe looks like.
        Exit 2 (usage / network error), a timeout or unparsable output raise
        :class:`RttVerificationError`.

        ``deadline_s`` passes ``-w`` (see :meth:`PingCommand.build`) and bounds the wall clock at the
        cost of ``-c`` no longer bounding the sends.  The synthetic "zero replies" fallback for
        unparsable exit-1 output is therefore **not** taken under a deadline: it would have to invent
        ``transmitted = count``, and under a deadline ``count`` is not what ping transmitted.  The
        error propagates instead, and the caller decides (the loss probe downgrades itself).
        """
        argv = PingCommand.build(self._ns.client_ns, self._ns.server_ip, count, interval_s, deadline_s=deadline_s)
        timeout = PingCommand.timeout_s(count, interval_s, expected_rtt_ms, deadline_s=deadline_s)
        try:
            result = self._runner.run(argv, timeout=timeout)
        except CommandTimeout as exc:
            raise RttVerificationError(f"ping did not finish within {timeout:.1f} s: {exc}") from exc
        if _NOT_PERMITTED in result.stderr:
            raise NotRootError(_format_failure(argv, result))
        if result.returncode not in (0, 1):
            raise RttVerificationError(_format_failure(argv, result))
        output = result.stdout if result.stdout.strip() else result.stderr
        try:
            measurement = self.parse(output)
        except RttVerificationError:
            if result.returncode == 1 and deadline_s is None:
                # No replies and ping printed nothing parsable: still a measurement (zero replies).
                return RttMeasurement(count, 0, 100.0, math.nan, math.nan, math.nan, math.nan, math.nan, math.nan, (), output)
            raise
        log.info(
            "ping %s -> %s: %d/%d replies, median %.3f ms (min %.3f avg %.3f max %.3f mdev %.3f, reply resolution %g ms)",
            self._ns.client_ns, self._ns.server_ip, measurement.received, measurement.transmitted,
            measurement.median_ms, measurement.min_ms, measurement.avg_ms, measurement.max_ms, measurement.mdev_ms,
            measurement.quantum_ms,
        )
        return measurement

    def verify(
        self,
        configured_rtt_ms: float,
        tolerance: RttTolerance = RttTolerance(),
        *,
        per_direction_jitter_ms: float = 0.0,
        count: int = 20,
    ) -> RttVerdict:
        """Measure and compare against ``configured_rtt_ms``; never raises for a tolerance miss.

        Rule (unchanged): ``tol = max(abs_ms, rel * configured) + 2 * J`` where ``J`` is the
        per-direction jitter; ok iff ``|median - configured| <= tol`` and
        (``configured == 0`` or ``min >= configured - 2*J - 0.5``).  Fewer than
        10 replies triggers one re-run with ``2 * count``.

        The compared statistic is the median; only if ping printed no per-reply lines at all (``-q``
        output, which :class:`PingCommand` never asks for) is there no median, and the mean stands in
        -- named as the mean in the reason, not relabelled.  The reason always ends with the
        reply-line resolution, because the median is a quantised number (see :class:`RttMeasurement`)
        and the tolerance (>= 2 ms) is far coarser than the widest quantum (1 ms).
        """
        j2 = 2.0 * per_direction_jitter_ms
        tol = max(tolerance.abs_ms, tolerance.rel * configured_rtt_ms) + j2
        measurement = self.measure(count, expected_rtt_ms=configured_rtt_ms)
        if measurement.received < self.MIN_REPLIES:
            log.warning("only %d replies of %d; re-running ping with %d requests", measurement.received, count, 2 * count)
            measurement = self.measure(2 * count, expected_rtt_ms=configured_rtt_ms)
            if measurement.received < self.MIN_REPLIES:
                return RttVerdict(
                    ok=False,
                    reason=(
                        f"only {measurement.received} of {measurement.transmitted} pings answered "
                        f"(need >= {self.MIN_REPLIES}); the emulated link is broken or loss is far above the profile"
                    ),
                    configured_rtt_ms=configured_rtt_ms,
                    measured=measurement,
                    tolerance_ms=tol,
                )
        # The median is the statistic of record; the mean only stands in when ping printed no reply
        # lines, and then it is called a mean (nothing is relabelled, in the data model or here).
        if math.isnan(measurement.median_ms):
            central_ms, central_name = measurement.avg_ms, "mean"
        else:
            central_ms, central_name = measurement.median_ms, "median"
        resolution = _fmt_resolution(measurement.quantum_ms)
        deviation = abs(central_ms - configured_rtt_ms)
        problems: list[str] = []
        if not deviation <= tol:  # NaN-safe: NaN comparisons are False
            problems.append(
                f"{central_name} RTT {central_ms:.3f} ms deviates from configured {configured_rtt_ms:g} ms "
                f"by {deviation:.3f} ms (tolerance {tol:.3f} ms)"
            )
        floor = configured_rtt_ms - j2 - 0.5
        if configured_rtt_ms != 0 and not measurement.min_ms >= floor:
            problems.append(
                f"min RTT {measurement.min_ms:.3f} ms is below the netem floor {floor:.3f} ms "
                "(netem never delivers early: is the delay installed on both ends?)"
            )
        if problems:
            return RttVerdict(False, f"{'; '.join(problems)} [{resolution}]", configured_rtt_ms, measurement, tol)
        p95_txt = f"{measurement.p95_ms:.3f}" if math.isfinite(measurement.p95_ms) else "n/a"
        reason = (
            f"{central_name} RTT {central_ms:.3f} ms within ±{tol:.3f} ms of configured {configured_rtt_ms:g} ms "
            f"({measurement.received}/{measurement.transmitted} replies, min {measurement.min_ms:.3f}, "
            f"p95 {p95_txt}, mdev {measurement.mdev_ms:.3f}, {resolution})"
        )
        return RttVerdict(True, reason, configured_rtt_ms, measurement, tol)

    def measure_loss(
        self,
        count: int = 1000,
        interval_s: float = 0.005,
        *,
        deadline_s: float | None = None,
    ) -> RttMeasurement:
        """Long, fast ping burst for loss profiles, bounded by a hard ``-w`` deadline.

        The 20-ping RTT check is statistically useless for loss (0.5 % of 20 packets is 0.1 drops),
        hence ~1000 packets: at the finest grid loss, 0.5 % per direction ≈ 1 % round trip, that is
        ~10 expected drops with σ ≈ 3.1, so the probe pins the round-trip loss to roughly ±30 %
        relative — enough for what it is, a cross-check that netem's loss is present, on both ends
        and of the right order, not a measurement of it.

        The deadline is what makes the cost predictable: at the measured 9.8 ms/packet (see
        :data:`_PING_SEND_OVERHEAD_S`, flat in the RTT) 1000 sends need 9.8 s, and because ``-c``
        counts *replies* under ``-w``, the worst grid profile (5 % per direction ≈ 9.75 % round trip)
        must send ~1108 packets to collect 1000 replies — 10.9 s.  :attr:`LOSS_PROBE_DEADLINE_S`
        = 12 s covers that with ~1 s to spare and caps the probe at 12 s at *every* latency, 200 ms
        included — where the old ``count * interval`` arithmetic budgeted 5 s of sending, timed the
        subprocess out at 10.03 s and aborted the sweep.  It is a cap, not a floor: a 0 ms block's
        probe still finishes in ~5 s, because there ``-i`` *is* honoured.

        A deadline that truncates the burst is a normal outcome, not an error: the returned
        :attr:`RttMeasurement.transmitted` is then what ping really sent (fewer, or more under loss)
        and :attr:`RttMeasurement.loss_pct` is ping's own ``(transmitted - received) / transmitted``.
        Callers must store ``transmitted``, never ``count``.
        """
        deadline = self.LOSS_PROBE_DEADLINE_S if deadline_s is None else deadline_s
        measurement = self.measure(count, interval_s, deadline_s=deadline)
        if measurement.transmitted <= 0:
            raise RttVerificationError(
                f"the loss probe transmitted no packets within its {deadline:g} s deadline: {measurement.raw_output.strip()[-300:]!r}"
            )
        if measurement.transmitted < count:
            log.warning(
                "loss probe truncated by its %g s deadline: %d of %d requested packets sent (%d received, "
                "%.3f%% loss); the stored sample size is the %d actually sent",
                deadline, measurement.transmitted, count, measurement.received, measurement.loss_pct,
                measurement.transmitted,
            )
        return measurement
