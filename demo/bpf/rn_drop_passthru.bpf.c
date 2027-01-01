// SPDX-License-Identifier: GPL-2.0
/*
 * The demo's build of scripts/realnet/rn_drop.bpf.c (the deliberate drop), unchanged except that
 * TC_ACT_OK becomes TC_ACT_UNSPEC, so that packets it does not act on continue to the next filter
 * on the interface (e.g. another experiment's rn_drop at pref 4917 on the Mac VM's lima0). See
 * pqtc_passthru.bpf.c for the reasoning. TC_ACT_STOLEN (the one deliberate drop) is unchanged.
 */
#include <linux/pkt_cls.h>
#undef TC_ACT_OK
#define TC_ACT_OK TC_ACT_UNSPEC
#include "../../scripts/realnet/rn_drop.bpf.c"
