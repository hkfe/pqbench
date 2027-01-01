// SPDX-License-Identifier: GPL-2.0
/*
 * pqtc.bpf.c -- the tc (clsact) programs of the ack_hold arm and the forced-drop cells
 * (docs/swarm/WAVE1-IDEATION.md Spec 1; DESIGN.md §13.40).
 *
 * Three programs, one object, maps shared (loaded once with `bpftool prog loadall ... pinmaps`):
 *
 *   c_egress  -- veth-c clsact EGRESS (client -> server, in ns_client). Forced drops of a chosen
 *                ClientHello segment: ch_seg1 (the first client data segment, at ISN+1) or ch_seg2
 *                (the ClientHello TAIL: the segment that completes the record, when it is not also
 *                the first one; a one-segment ClientHello has no tail and nothing is dropped), or
 *                ch_all_probe (DESIGN §13.46: the head's FIRST transmission and the tail's first TWO
 *                transmissions -- the original and the tail-loss probe -- so the client must RTO-resend
 *                the head; the ack_hold double-loss regression, reproduced deterministically).
 *   s_ingress -- veth-s clsact INGRESS (client -> server, in ns_server). Learns, per flow, the
 *                client ISN from the SYN and the ClientHello record end from the 5-byte TLS record
 *                header of the data segment at ISN+1.
 *   s_egress  -- veth-s clsact EGRESS (server -> client, in ns_server). The ack_hold arm (withhold
 *                the server's pure, SACK-free partial ACK of the ClientHello) and the srv_tail
 *                forced drop (the server's first data segment carrying PSH = the end of the
 *                single writev of its first flight).
 *
 * Every drop returns TC_ACT_STOLEN, never TC_ACT_SHOT. On clsact egress SHOT makes
 * __dev_queue_xmit() return NET_XMIT_DROP; TCP then sees err > 0, enters CWR, and does not count
 * the segment as sent (tcp_write_xmit breaks out), which is local back-pressure and not path loss.
 * STOLEN returns NET_XMIT_SUCCESS: the sender's stack believes the packet left, exactly as with a
 * netem drop. clsact runs in sch_handle_egress() BEFORE the root qdisc (netem) and before the
 * capture tap (dev_queue_xmit_nit, after the qdisc), so a stolen packet is neither counted as
 * netem loss nor seen in the pcap -- the same visibility a netem drop has.
 *
 * Nothing is dropped unless the cfg map asks for it: with cfg = {0} every program returns TC_ACT_OK
 * after parsing (the base arm's packets are untouched). cfg.observe = 1 (set by the orchestrator
 * on EVERY arm of a sweep that attaches the programs) only COUNTS the server's partial ACKs of the
 * ClientHello and timestamps the first one, so base / delack_srv / ack_hold can be compared on what
 * their partial ACK did; it never changes a packet.
 *
 * One skb is assumed to be one TCP segment. That holds because the harness turns segmentation
 * offloads off on both veths; a GSO skb (gso_segs > 1) is passed untouched and counted in
 * stats.gso_skipped, which must be 0 in every trial.
 *
 * Link layer: by default every skb starts with an Ethernet header (the veths). Built with
 * -DPQTC_L3 the object is for an L3 device with no link-layer header at all (a TUN such as
 * tailscale0, where skb->data starts at the IPv4 header): the IPv4 check then uses skb->protocol
 * and the IP version nibble instead of h_proto. Without this a TUN's packets would never parse and
 * every program would silently pass everything (docs/swarm/PREREG-DEVBOX-REALSERVER.md).
 */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* bytes before the IPv4 header: an Ethernet header, or none on an L3 (TUN) device */
#ifdef PQTC_L3
#define L2_LEN 0
#else
#define L2_LEN ((__u32)sizeof(struct ethhdr))
#endif

#define DT_NONE 0
#define DT_CH_SEG1 1
#define DT_CH_SEG2 2
#define DT_SRV_TAIL 3
#define DT_CH_ALL_PROBE 4

#define TLS_HANDSHAKE 0x16
#define TCPOPT_EOL 0
#define TCPOPT_NOP 1
#define TCPOPT_TIMESTAMP 8
#define MAX_TCP_OPTS 40

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10
#define F_URG 0x20
#define F_ECE 0x40
#define F_CWR 0x80

struct cfg {
	__u32 drop_target;    /* DT_* */
	__u32 ack_hold;       /* 1 = withhold the partial ACK (ack_hold arm) */
	__u32 port;           /* server TCP port, host order; 0 = any */
	__u32 hold_max;       /* ACKs withheld per connection at most (1) */
	__u32 hold_window_ms; /* never withhold later than this after the ClientHello head arrived */
	__u32 observe;        /* 1 = count partial ACKs and time the first one (every arm; no drops) */
	__u32 fresh_ms;       /* ack_hold2 (DESIGN §13.45): 0 = off; else withhold only if the ClientHello
			       * head arrived < fresh_ms after the handshake-completing ACK (a head the
			       * client re-sent by RTO, or one whose ACK was never seen, is never held) */
};

struct flow_key { /* always client -> server orientation, network byte order */
	__u32 caddr;
	__u32 saddr;
	__u16 cport;
	__u16 sport;
};

struct cflow {
	__u32 isn;
	__u32 ch_end;   /* seq one past the ClientHello record; valid only with flag 4 */
	__u32 flags;    /* 1 = have_isn, 2 = dropped (all drops done), 4 = have_ch (ch_end parsed from the record
			 * head); ch_all_probe only: 8 = head dropped, 16 = tail dropped once, 32 = tail dropped twice */
};

struct sflow {
	__u32 isn;      /* the CLIENT's ISN (from its SYN) */
	__u32 ch_end;
	__u64 t0_ns;
	__u32 held;
	__u32 flags;    /* 1 = have_isn, 2 = have_ch, 4 = done (ClientHello fully ACKed), 8 = tail dropped,
			 * 16 = first partial ACK timed, 32 = have_sisn, 64 = handshake ACK seen */
	__u32 sisn;     /* the SERVER's ISN (from its SYN-ACK), for srv_tail's drop_seq_rel */
	__u32 pad;
	__u64 tack_ns;  /* arrival of the client's handshake-completing pure ACK (flag 64) */
};

struct stats {
	__u64 drops_done;          /* forced drops performed (0 or 1 per trial; 3 for ch_all_probe) */
	__u64 drop_seq_rel;        /* relative seq of the dropped segment (from the sender's ISN+1) */
	__u64 acks_withheld;       /* server_acks_withheld */
	__u64 acks_passed_partial; /* partial ACKs seen but NOT withheld (bound reached, SACK, window) */
	__u64 hold_expired;        /* partial ACKs passed because hold_window_ms had elapsed */
	__u64 ch_records_seen;     /* ClientHello record headers parsed at the server ingress */
	__u64 ch_record_len;       /* the record length (5-byte header excluded) of the last one */
	__u64 non_tls_head;        /* a first client data segment that was not a TLS handshake record */
	__u64 partial_acks_seen;   /* (observe) every pure partial ACK of the ClientHello, held or not */
	__u64 first_partial_ack_ns; /* (observe) first partial ACK minus ClientHello head arrival */
	__u64 gso_skipped;         /* skbs with gso_segs > 1, passed untouched (must stay 0) */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cfg);
} pq_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct stats);
} pq_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct flow_key);
	__type(value, struct cflow);
} pq_cflows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct flow_key);
	__type(value, struct sflow);
} pq_sflows SEC(".maps");

struct pkt {
	__u32 saddr, daddr;
	__u16 sport, dport; /* host order */
	__u32 seq, ack;     /* host order */
	__u8 flags;
	__u32 payload_off;
	__u32 payload_len;
	__u32 opt_off;
	__u32 opt_len;
};

/* 0 = parsed IPv4/TCP, -1 = not ours */
static __always_inline int parse(struct __sk_buff *skb, struct pkt *p)
{
	struct iphdr ip;
	struct tcphdr tcp;

#ifdef PQTC_L3
	if (skb->protocol != bpf_htons(ETH_P_IP))
		return -1;
#else
	struct ethhdr eth;
	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
		return -1;
	if (eth.h_proto != bpf_htons(ETH_P_IP))
		return -1;
#endif
	if (bpf_skb_load_bytes(skb, L2_LEN, &ip, sizeof(ip)) < 0)
		return -1;
	if (ip.version != 4 || ip.protocol != IPPROTO_TCP)
		return -1;
	if (ip.frag_off & bpf_htons(0x3fff)) /* MF or a fragment offset */
		return -1;
	__u32 ihl = ip.ihl * 4;
	if (ihl < sizeof(ip))
		return -1;
	__u32 l4 = L2_LEN + ihl;
	if (bpf_skb_load_bytes(skb, l4, &tcp, sizeof(tcp)) < 0)
		return -1;
	__u32 doff = tcp.doff * 4;
	if (doff < sizeof(tcp))
		return -1;
	__u32 tot = bpf_ntohs(ip.tot_len);
	if (tot < ihl + doff)
		return -1;
	p->saddr = ip.saddr;
	p->daddr = ip.daddr;
	p->sport = bpf_ntohs(tcp.source);
	p->dport = bpf_ntohs(tcp.dest);
	p->seq = bpf_ntohl(tcp.seq);
	p->ack = bpf_ntohl(tcp.ack_seq);
	p->flags = ((__u8 *)&tcp)[13];
	p->opt_off = l4 + sizeof(tcp);
	p->opt_len = doff - sizeof(tcp);
	p->payload_off = l4 + doff;
	p->payload_len = tot - ihl - doff;
	return 0;
}

static __always_inline struct cfg *get_cfg(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&pq_cfg, &zero);
}

static __always_inline struct stats *get_stats(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&pq_stats, &zero);
}

/* 1 when the skb carries more than one segment (GSO): every decision below assumes one skb is one
 * segment, so such an skb is passed untouched and counted. */
static __always_inline int gso_skip(struct __sk_buff *skb)
{
	if (skb->gso_segs <= 1)
		return 0;
	struct stats *st = get_stats();
	if (st)
		__sync_fetch_and_add(&st->gso_skipped, 1);
	return 1;
}

/* 1 and *end_out = the ClientHello record end (seq one past it), from the 5-byte TLS record header
 * at the start of the segment at ISN+1; 0 when that segment is not a TLS handshake record. The
 * status is separate from the value because 0 is a legal sequence number for the record end. */
static __always_inline int record_end(struct __sk_buff *skb, const struct pkt *p, __u32 isn, __u32 *end_out,
				      __u32 *len_out)
{
	__u8 hdr[5];

	if (p->payload_len < 5)
		return 0;
	if (bpf_skb_load_bytes(skb, p->payload_off, hdr, sizeof(hdr)) < 0)
		return 0;
	if (hdr[0] != TLS_HANDSHAKE)
		return 0;
	__u32 len = ((__u32)hdr[3] << 8) | hdr[4];
	*len_out = len;
	*end_out = isn + 1 + 5 + len;
	return 1;
}

/* 1 when the TCP options are only NOP / EOL / 10-byte timestamps (no SACK, MPTCP, MD5, AO, ...); the
 * walk stops at EOL. Mirrored by tcbpf.only_timestamp_options (tested). */
static __always_inline int only_timestamp_options(struct __sk_buff *skb, const struct pkt *p)
{
	__u8 opts[MAX_TCP_OPTS] = {};
	__u32 n = p->opt_len;

	if (n == 0)
		return 1;
	if (n > MAX_TCP_OPTS)
		return 0;
	if (bpf_skb_load_bytes(skb, p->opt_off, opts, n & 0x3f) < 0)
		return 0;
	__u32 i = 0;
	for (int iter = 0; iter < MAX_TCP_OPTS; iter++) {
		if (i >= n || i >= MAX_TCP_OPTS)
			break;
		__u8 kind = opts[i];
		if (kind == TCPOPT_EOL)
			break;
		if (kind == TCPOPT_NOP) {
			i += 1;
			continue;
		}
		if (kind != TCPOPT_TIMESTAMP)
			return 0;
		if (i + 1 >= n || i + 1 >= MAX_TCP_OPTS)
			return 0; /* a truncated option: malformed, never withhold */
		__u8 len = opts[i + 1];
		if (len != 10)
			return 0;
		i += len;
	}
	return 1;
}

SEC("tc")
int c_egress(struct __sk_buff *skb)
{
	struct pkt p = {};
	struct cfg *cfg = get_cfg();

	if (!cfg || parse(skb, &p) < 0)
		return TC_ACT_OK;
	if (cfg->port && p.dport != cfg->port)
		return TC_ACT_OK;
	if (gso_skip(skb))
		return TC_ACT_OK;
	struct flow_key key = {.caddr = p.saddr, .saddr = p.daddr, .cport = p.sport, .sport = p.dport};

	if ((p.flags & F_SYN) && !(p.flags & F_ACK)) {
		struct cflow fresh = {.isn = p.seq, .flags = 1};
		bpf_map_update_elem(&pq_cflows, &key, &fresh, BPF_ANY);
		return TC_ACT_OK;
	}
	if (p.payload_len == 0 || (p.flags & (F_SYN | F_RST)))
		return TC_ACT_OK;
	struct cflow *f = bpf_map_lookup_elem(&pq_cflows, &key);
	if (!f || !(f->flags & 1))
		return TC_ACT_OK;
	__s32 rel = (__s32)(p.seq - (f->isn + 1));
	if (rel == 0 && !(f->flags & 4)) {
		__u32 len = 0, end = 0;
		if (record_end(skb, &p, f->isn, &end, &len)) { /* a non-TLS head leaves the flag clear (a retransmitted head is parsed again) */
			f->ch_end = end;
			f->flags |= 4;
		}
	}
	if (f->flags & 2)
		return TC_ACT_OK; /* once per connection */
	int drop = 0;
	int is_tail = (f->flags & 4) && rel > 0 && (__s32)(p.seq - f->ch_end) < 0 &&
		      (__s32)(p.seq + p.payload_len - f->ch_end) >= 0; /* starts inside the record, after its head, and reaches its end */
	if (cfg->drop_target == DT_CH_SEG1 && rel == 0)
		drop = 1;
	else if (cfg->drop_target == DT_CH_SEG2 && is_tail)
		drop = 1;
	else if (cfg->drop_target == DT_CH_ALL_PROBE) {
		if (rel == 0 && !(f->flags & 8)) {
			f->flags |= 8;
			drop = 1;
		} else if (is_tail && !(f->flags & 32)) {
			f->flags |= (f->flags & 16) ? 32 : 16;
			drop = 1;
		}
		if (drop && (f->flags & 8) && (f->flags & 32))
			f->flags |= 2; /* head once + tail twice: done */
	}
	if (!drop)
		return TC_ACT_OK;
	if (cfg->drop_target != DT_CH_ALL_PROBE)
		f->flags |= 2;
	struct stats *st = get_stats();
	if (st) {
		__sync_fetch_and_add(&st->drops_done, 1);
		st->drop_seq_rel = (__u64)(__u32)rel;
	}
	return TC_ACT_STOLEN;
}

SEC("tc")
int s_ingress(struct __sk_buff *skb)
{
	struct pkt p = {};
	struct cfg *cfg = get_cfg();

	if (!cfg || parse(skb, &p) < 0)
		return TC_ACT_OK;
	if (cfg->port && p.dport != cfg->port)
		return TC_ACT_OK;
	if (gso_skip(skb))
		return TC_ACT_OK;
	struct flow_key key = {.caddr = p.saddr, .saddr = p.daddr, .cport = p.sport, .sport = p.dport};

	if ((p.flags & F_SYN) && !(p.flags & F_ACK)) {
		struct sflow fresh = {.isn = p.seq, .flags = 1};
		bpf_map_update_elem(&pq_sflows, &key, &fresh, BPF_ANY);
		return TC_ACT_OK;
	}
	struct sflow *f = bpf_map_lookup_elem(&pq_sflows, &key);
	if (!f || !(f->flags & 1) || (f->flags & 2))
		return TC_ACT_OK;
	if (p.payload_len == 0) {
		/* the first pure ACK before the record head: the handshake-completing ACK (ack_hold2) */
		if (p.flags == F_ACK && !(f->flags & 64)) {
			f->tack_ns = bpf_ktime_get_ns();
			f->flags |= 64;
		}
		return TC_ACT_OK;
	}
	/* Only the segment at ISN+1 starts the record. If the head was lost, the tail arrives first and
	 * is NOT parsed (its first byte is mid-record); the head's retransmission is parsed later. */
	if (p.seq != f->isn + 1)
		return TC_ACT_OK;
	__u32 len = 0, end = 0;
	int is_tls = record_end(skb, &p, f->isn, &end, &len);
	struct stats *st = get_stats();
	if (!is_tls) {
		if (st)
			__sync_fetch_and_add(&st->non_tls_head, 1);
		f->flags |= 4; /* not TLS: never hold anything on this flow */
		return TC_ACT_OK;
	}
	f->ch_end = end;
	f->t0_ns = bpf_ktime_get_ns();
	f->flags |= 2;
	if (st) {
		__sync_fetch_and_add(&st->ch_records_seen, 1);
		st->ch_record_len = len;
	}
	return TC_ACT_OK;
}

SEC("tc")
int s_egress(struct __sk_buff *skb)
{
	struct pkt p = {};
	struct cfg *cfg = get_cfg();

	if (!cfg || parse(skb, &p) < 0)
		return TC_ACT_OK;
	if (cfg->port && p.sport != cfg->port)
		return TC_ACT_OK;
	if (!cfg->ack_hold && cfg->drop_target != DT_SRV_TAIL && !cfg->observe)
		return TC_ACT_OK;
	if (gso_skip(skb))
		return TC_ACT_OK;
	struct flow_key key = {.caddr = p.daddr, .saddr = p.saddr, .cport = p.dport, .sport = p.sport};
	struct sflow *f = bpf_map_lookup_elem(&pq_sflows, &key);
	if (!f || !(f->flags & 1))
		return TC_ACT_OK;
	struct stats *st = get_stats();

	if ((p.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK)) {
		f->sisn = p.seq; /* the server's ISN: srv_tail reports its drop relative to ISN+1 */
		f->flags |= 32;
		return TC_ACT_OK;
	}
	/* forced drop: the server's first data segment with PSH, i.e. the tail of its first flight */
	if (cfg->drop_target == DT_SRV_TAIL && p.payload_len > 0 && (p.flags & F_PSH) && !(f->flags & 8)) {
		f->flags |= 8;
		if (st) {
			__sync_fetch_and_add(&st->drops_done, 1);
			if (f->flags & 32)
				st->drop_seq_rel = (__u64)(__u32)(p.seq - (f->sisn + 1));
		}
		return TC_ACT_STOLEN;
	}
	/* a pure ACK: no payload, ACK set, nothing else (PSH/URG/ECE/CWR/SYN/FIN/RST all excluded) */
	if (p.payload_len != 0 || p.flags != F_ACK)
		return TC_ACT_OK;
	if (!(f->flags & 2) || (f->flags & 4))
		return TC_ACT_OK;
	if ((__s32)(p.ack - f->ch_end) >= 0) {
		f->flags |= 4; /* the whole ClientHello is acknowledged: this flow is finished */
		return TC_ACT_OK;
	}
	if ((__s32)(p.ack - (f->isn + 1)) <= 0)
		return TC_ACT_OK; /* acknowledges nothing of the ClientHello (e.g. a dup ACK) */
	/* strictly inside the ClientHello record: a partial ACK. Observed on every arm. */
	__u64 age_ns = bpf_ktime_get_ns() - f->t0_ns;
	if (cfg->observe && st) {
		__sync_fetch_and_add(&st->partial_acks_seen, 1);
		if (!(f->flags & 16)) {
			f->flags |= 16;
			st->first_partial_ack_ns = age_ns;
		}
	}
	if (!cfg->ack_hold)
		return TC_ACT_OK;
	/* ack_hold2: a head that did not follow the handshake ACK within fresh_ms was re-sent by RTO
	 * (or its ACK was lost): the client is in loss recovery with cwnd 1 and needs this ACK to send
	 * the tail, so withholding it would only force a second, backed-off RTO. */
	int stale = cfg->fresh_ms &&
		    (!(f->flags & 64) || f->t0_ns - f->tack_ns >= (__u64)cfg->fresh_ms * 1000000ULL);
	if (stale || !only_timestamp_options(skb, &p) || f->held >= cfg->hold_max) {
		if (st)
			__sync_fetch_and_add(&st->acks_passed_partial, 1);
		return TC_ACT_OK;
	}
	if (age_ns >= (__u64)cfg->hold_window_ms * 1000000ULL) {
		if (st) {
			__sync_fetch_and_add(&st->hold_expired, 1);
			__sync_fetch_and_add(&st->acks_passed_partial, 1);
		}
		return TC_ACT_OK;
	}
	f->held += 1;
	if (st)
		__sync_fetch_and_add(&st->acks_withheld, 1);
	return TC_ACT_STOLEN;
}

char LICENSE[] SEC("license") = "GPL";
