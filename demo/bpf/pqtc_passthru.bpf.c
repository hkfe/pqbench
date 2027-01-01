// SPDX-License-Identifier: GPL-2.0
/*
 * The demo's build of bpf/pqtc.bpf.c (ack_hold2), unchanged except for ONE thing: wherever the
 * original returns TC_ACT_OK ("let this packet through, stop classifying"), this build returns
 * TC_ACT_UNSPEC ("not mine: let the next filter decide").
 *
 * Why: the demo shares its interface with other experiments (e.g. test 1's filters at pref 4915 on
 * the devbox's tailscale0). With direct-action filters, TC_ACT_OK from the first filter ends the
 * chain, so a second filter would never see a packet. This build is attached at a LOWER preference
 * (it runs first), acts only on its own port, and hands every other packet on, untouched, to the
 * next filter; with no next filter the kernel's default is to pass the packet. TC_ACT_STOLEN (the
 * withheld ACK) is unchanged.
 */
#include <linux/pkt_cls.h>
#undef TC_ACT_OK
#define TC_ACT_OK TC_ACT_UNSPEC
#include "../../bpf/pqtc.bpf.c"
