// SPDX-License-Identifier: GPL-2.0
/*
 * rn_drop.bpf.c -- real-internet measurement (scripts/realnet/): drop exactly ONE packet, our own,
 * locally: the FIRST transmission of the ClientHello's tail segment of ONE connection.
 *
 * Attached as a clsact EGRESS filter on the VM's real uplink interface. Derived from c_egress in
 * bpf/pqtc.bpf.c (drop target ch_seg2), with the scope narrowed for a shared interface:
 *
 *   - only IPv4/TCP packets FROM the configured local source port (cfg.cport) TO cfg.dport (443)
 *     are even looked at; every other packet on the interface returns TC_ACT_OK unparsed beyond
 *     the TCP header; cfg.cport = 0 disables the program entirely (control connections);
 *   - the flow is learned from its SYN (client ISN); the ClientHello record end from the 5-byte TLS
 *     record header of the data segment at ISN+1;
 *   - the tail = the data segment that starts inside the record, after its head, and reaches the
 *     record end. Its FIRST transmission is stolen; flag 2 makes every later packet of the flow
 *     (the TLP / RTO retransmission of the same bytes included) pass untouched;
 *   - a one-segment ClientHello has no tail: nothing is dropped.
 *
 * TC_ACT_STOLEN, not SHOT, for the reason recorded in pqtc.bpf.c: SHOT reports NET_XMIT_DROP to TCP
 * (local congestion, CWR); STOLEN reports success, so the stack believes the segment left -- exactly
 * a path loss. clsact egress runs before the capture tap, so the stolen packet is absent from the
 * pcap (as a real path loss would be at the far end).
 *
 * One skb is assumed to be one TCP segment (GSO/TSO must be off on the interface; checked by the
 * orchestrator; a GSO skb is passed untouched and counted in stats.gso_skipped).
 */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define TLS_HANDSHAKE 0x16
#define F_SYN 0x02
#define F_RST 0x04
#define F_ACK 0x10

struct cfg {
	__u32 cport; /* local source port of the ONE connection to act on; 0 = do nothing */
	__u32 dport; /* remote port (443) */
};

struct cflow {
	__u32 isn;
	__u32 ch_end;
	__u32 flags; /* 1 = have_isn, 2 = dropped (done), 4 = have_ch */
	__u32 seg1_len;
};

struct stats {
	__u64 drops_done;
	__u64 drop_seq_rel;  /* relative seq of the stolen segment (from ISN+1) */
	__u64 drop_len;      /* its payload length */
	__u64 ch_record_len; /* ClientHello record length (header excluded) */
	__u64 seg1_len;      /* payload length of the head segment */
	__u64 gso_skipped;
	__u64 non_tls_head;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cfg);
} rn_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct stats);
} rn_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cflow);
} rn_flow SEC(".maps"); /* one connection at a time, by design */

SEC("tc")
int rn_egress(struct __sk_buff *skb)
{
	__u32 zero = 0;
	struct cfg *cfg = bpf_map_lookup_elem(&rn_cfg, &zero);
	struct stats *st = bpf_map_lookup_elem(&rn_stats, &zero);
	struct cflow *f = bpf_map_lookup_elem(&rn_flow, &zero);
	struct ethhdr eth;
	struct iphdr ip;
	struct tcphdr tcp;

	if (!cfg || !st || !f || cfg->cport == 0)
		return TC_ACT_OK;
	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0 || eth.h_proto != bpf_htons(ETH_P_IP))
		return TC_ACT_OK;
	if (bpf_skb_load_bytes(skb, sizeof(eth), &ip, sizeof(ip)) < 0 || ip.protocol != IPPROTO_TCP)
		return TC_ACT_OK;
	if (ip.frag_off & bpf_htons(0x3fff))
		return TC_ACT_OK;
	__u32 ihl = ip.ihl * 4;
	if (ihl < sizeof(ip))
		return TC_ACT_OK;
	__u32 l4 = sizeof(eth) + ihl;
	if (bpf_skb_load_bytes(skb, l4, &tcp, sizeof(tcp)) < 0)
		return TC_ACT_OK;
	if (bpf_ntohs(tcp.source) != cfg->cport || bpf_ntohs(tcp.dest) != cfg->dport)
		return TC_ACT_OK; /* not the connection under test: untouched */
	if (skb->gso_segs > 1) {
		__sync_fetch_and_add(&st->gso_skipped, 1);
		return TC_ACT_OK;
	}
	__u32 doff = tcp.doff * 4;
	__u32 tot = bpf_ntohs(ip.tot_len);
	if (doff < sizeof(tcp) || tot < ihl + doff)
		return TC_ACT_OK;
	__u8 flags = ((__u8 *)&tcp)[13];
	__u32 seq = bpf_ntohl(tcp.seq);
	__u32 plen = tot - ihl - doff;
	__u32 poff = l4 + doff;

	if ((flags & F_SYN) && !(flags & F_ACK)) {
		f->isn = seq;
		f->ch_end = 0;
		f->flags = 1;
		f->seg1_len = 0;
		return TC_ACT_OK;
	}
	if (plen == 0 || (flags & (F_SYN | F_RST)) || !(f->flags & 1) || (f->flags & 2))
		return TC_ACT_OK;
	__s32 rel = (__s32)(seq - (f->isn + 1));
	if (rel == 0 && !(f->flags & 4)) {
		__u8 hdr[5];
		if (plen >= 5 && bpf_skb_load_bytes(skb, poff, hdr, sizeof(hdr)) == 0 && hdr[0] == TLS_HANDSHAKE) {
			__u32 len = ((__u32)hdr[3] << 8) | hdr[4];
			f->ch_end = f->isn + 1 + 5 + len;
			f->flags |= 4;
			f->seg1_len = plen;
			st->ch_record_len = len;
			st->seg1_len = plen;
		} else {
			__sync_fetch_and_add(&st->non_tls_head, 1);
			f->flags |= 2; /* not a TLS ClientHello: never drop anything on this flow */
		}
		return TC_ACT_OK;
	}
	if (!(f->flags & 4))
		return TC_ACT_OK;
	int is_tail = rel > 0 && (__s32)(seq - f->ch_end) < 0 && (__s32)(seq + plen - f->ch_end) >= 0;
	if (!is_tail)
		return TC_ACT_OK;
	f->flags |= 2;
	__sync_fetch_and_add(&st->drops_done, 1);
	st->drop_seq_rel = (__u64)(__u32)rel;
	st->drop_len = plen;
	return TC_ACT_STOLEN;
}

char LICENSE[] SEC("license") = "GPL";
