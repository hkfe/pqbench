"""scripts/realserver/: the standalone root-netns loader and the client's block order (no root needed)."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "realserver"))

import rs_client  # noqa: E402
import rs_drive  # noqa: E402
import rs_tc  # noqa: E402

from pqbench.tcbpf import ACK_HOLD_FRESH_MS, TcConfig  # noqa: E402


def test_base_observes_and_never_holds() -> None:
    cfg = rs_tc.config_for("base", 18443)
    assert cfg.observe and not cfg.ack_hold and cfg.fresh_ms == 0 and cfg.port == 18443
    assert cfg.is_idle


def test_ack_hold2_holds_one_ack_with_the_fresh_head_gate() -> None:
    cfg = rs_tc.config_for("ack_hold2", 18443)
    assert cfg == TcConfig(ack_hold=True, port=18443, hold_max=1, hold_window_ms=200, observe=True,
                           fresh_ms=ACK_HOLD_FRESH_MS)
    assert cfg.fresh_ms == 50


@pytest.mark.parametrize(("arm", "port"), [("ack_hold", 1), ("base", 0), ("base", 70000)])
def test_bad_arm_or_port_is_refused(arm: str, port: int) -> None:
    with pytest.raises(ValueError):
        rs_tc.config_for(arm, port)


def test_attach_and_detach_touch_only_our_filters() -> None:
    pin = Path("/sys/fs/bpf/x")
    plan = rs_tc.attach_plan("tailscale0", pin, create_clsact=False)
    assert [p[5] for p in plan] == ["ingress", "egress"]
    assert all(p[6:8] == ["pref", str(rs_tc.PREF)] for p in plan)
    assert plan[0][-1].endswith("s_ingress") and plan[1][-1].endswith("s_egress")
    assert not any("c_egress" in " ".join(p) for p in plan)
    assert rs_tc.attach_plan("tailscale0", pin, create_clsact=True)[0][1:] == ["qdisc", "add", "dev", "tailscale0",
                                                                                "clsact"]
    det = rs_tc.detach_plan("tailscale0", remove_clsact=False)
    assert all(p[1:3] == ["filter", "del"] and p[-2:] == ["pref", str(rs_tc.PREF)] for p in det)
    assert rs_tc.detach_plan("tailscale0", remove_clsact=True)[-1][1:3] == ["qdisc", "del"]


def test_block_order_is_balanced_and_reproducible() -> None:
    a = rs_client.condition_order(10, 10, 20270101, 3)
    assert sorted(a) == ["C"] * 10 + ["D"] * 10
    assert a == rs_client.condition_order(10, 10, 20270101, 3)
    assert a != rs_client.condition_order(10, 10, 20270101, 4)


def test_arms_alternate_by_block_base_first() -> None:
    assert [rs_drive.arm_of(k) for k in range(4)] == ["base", "ack_hold2", "base", "ack_hold2"]


def test_the_l3_build_reads_the_ip_header_at_offset_zero() -> None:
    src = (ROOT / "bpf" / "pqtc.bpf.c").read_text()
    l3 = re.search(r"#ifdef PQTC_L3\n#define L2_LEN 0\n#else\n#define L2_LEN \(\(__u32\)sizeof\(struct ethhdr\)\)", src)
    assert l3, "L2_LEN must be 0 under PQTC_L3 and the Ethernet header otherwise"
    assert "sizeof(eth) + ihl" not in src  # every offset goes through L2_LEN
    assert "bpf_skb_load_bytes(skb, L2_LEN, &ip" in src
    assert "skb->protocol != bpf_htons(ETH_P_IP)" in src
    assert "-DPQTC_L3" in (ROOT / "Makefile").read_text()
