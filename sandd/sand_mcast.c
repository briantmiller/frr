// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * SAND v2 - multicast: PIM control-packet relay
 *
 * pimd runs unmodified PIM over SAND interfaces.  Its link-local control
 * packets (Hello, Join/Prune, Assert, Graft, ...) cannot reach a router
 * on the far side of a link that only carries traffic toward us, so
 * sandd carries them back:
 *
 *  capture  An AF_PACKET socket per SAND interface sees each PIM packet
 *           pimd sends out of it.
 *  relay    The packet goes, inside a unicast SAND Relay packet over the
 *           normal forward routes, to every router we hear on that
 *           interface that does not hear us there itself.
 *  inject   The receiving sandd checks the relay against its LSDB and
 *           hands the packet to pimd through zebra, naming the
 *           interface the sender hears.  pimd treats it as received
 *           there (pimd/pim_sand.c).
 *
 * Silent routers send nothing, so the upstream side replays the last
 * Hello and Join/Prune packets it injected for them until their silent
 * hold runs out.
 *
 * The multicast RPF routes (reverse SPF) live in sand_spf.c.
 */

#include <zebra.h>

#include <linux/if_packet.h>
#include <linux/filter.h>
#include <net/ethernet.h>
#include <netinet/ip.h>

#include "log.h"
#include "network.h"
#include "command.h"
#include "json.h"
#include "vrf.h"

#include "sandd/sandd.h"
#include "sandd/sand_pim.h"

DEFINE_MTYPE_STATIC(SANDD, SAND_REPLAY, "SAND silent replay entry");
DEFINE_MTYPE_STATIC(SANDD, SAND_REPLAY_PKT, "SAND silent replay packet");

#define ALL_PIM_ROUTERS 0xe000000d /* 224.0.0.13 */

#define PIM_TYPE_HELLO	    0
#define PIM_TYPE_JOIN_PRUNE 3

/*
 * Silent replay (design: Silent routers).  Packets are re-injected every
 * third of the holdtime they carry, so the state never times out whatever
 * PIM timers are configured.
 */
#define SAND_REPLAY_JP_MAX	 16  /* Join/Prune packets kept per sender */
#define SAND_REPLAY_JP_AGE	 90  /* older ones are dropped (1.5 x 60 s) */
#define SAND_REPLAY_PERIOD_MAX	 60
#define SAND_REPLAY_TICK	 1
#define SAND_REPLAY_FORGET	 300 /* entries idle this long are dropped */

struct sand_replay_pkt {
	time_t when;
	uint16_t len;
	uint16_t period; /* replay every this many seconds */
	uint8_t *data;
};

/* What one downstream router last sent us on one of our interfaces */
struct sand_replay {
	struct sand_replay *next;
	uint32_t rid;	   /* the downstream router */
	ifindex_t ifindex; /* our interface it hears */
	time_t last_rx;
	struct sand_replay_pkt hello;
	struct sand_replay_pkt jp[SAND_REPLAY_JP_MAX];
	uint8_t n_jp;
	time_t last_hello_replay, last_jp_replay;
	bool replaying;
};

static struct sand_replay *replays;

/* ------------------------------------------------------------------ */
/* Helpers                                                              */
/* ------------------------------------------------------------------ */

/* PIM message type of an IPv4 packet already checked to be PIM */
static int pim_type(const uint8_t *pkt, size_t len)
{
	size_t hl = (pkt[0] & 0x0f) * 4;

	if (hl < 20 || hl >= len)
		return -1;
	return pkt[hl] & 0x0f;
}

/*
 * Holdtime carried by a Hello (option 1) or Join/Prune (fixed field), in
 * seconds; 0 if absent.
 */
static uint16_t pim_holdtime(const uint8_t *pkt, size_t len, int type)
{
	size_t hl = (pkt[0] & 0x0f) * 4;
	const uint8_t *p = pkt + hl + 4, *end = pkt + len;

	if (type == PIM_TYPE_JOIN_PRUNE) {
		/* encoded unicast upstream (6 for IPv4), reserved,
		 * number of groups, holdtime */
		if (end - p < 10 || p[0] != 1 /* IPv4 */)
			return 0;
		return sand_get16(p + 8);
	}
	while (end - p >= 4) {
		uint16_t t = sand_get16(p), l = sand_get16(p + 2);

		if (end - p < 4 + l)
			break;
		if (t == 1 && l == 2)
			return sand_get16(p + 4);
		p += 4 + l;
	}
	return 0;
}

static uint16_t replay_period(uint16_t holdtime)
{
	uint16_t period;

	if (!holdtime || holdtime == 0xffff)
		return SAND_REPLAY_PERIOD_MAX;
	period = holdtime / 3;
	if (period < 1)
		period = 1;
	if (period > SAND_REPLAY_PERIOD_MAX)
		period = SAND_REPLAY_PERIOD_MAX;
	return period;
}

/* Basic IPv4 + PIM sanity; returns false if malformed */
static bool pim_pkt_ok(const uint8_t *pkt, size_t len)
{
	const struct ip *ip = (const struct ip *)pkt;
	size_t hl;

	if (len < sizeof(struct ip) + 4 || ip->ip_v != 4 ||
	    ip->ip_p != IPPROTO_PIM)
		return false;
	hl = ip->ip_hl * 4;
	if (hl < sizeof(struct ip) || hl + 4 > len ||
	    ntohs(ip->ip_len) > len)
		return false;
	return true;
}

/* ------------------------------------------------------------------ */
/* Relay transmit                                                       */
/* ------------------------------------------------------------------ */

static void sand_relay_send(struct sand_if *sif, uint32_t to_rid,
			    uint16_t to_if, struct in_addr to_addr,
			    const uint8_t *pkt, size_t plen, bool ucast)
{
	uint8_t buf[SAND_HDR_LEN + SAND_RELAY_HDR_LEN + SAND_PIM_MAX_PKT];
	size_t len = SAND_HDR_LEN + SAND_RELAY_HDR_LEN + plen;
	struct sockaddr_in dst = {};
	char rb[INET_ADDRSTRLEN];

	if (plen > SAND_PIM_MAX_PKT || sand->sock < 0)
		return;

	buf[0] = SAND_VERSION;
	buf[1] = SAND_PKT_RELAY;
	sand_put16(buf + 2, len);
	sand_put32(buf + 4, sand->rid);
	sand_put16(buf + 8, sif->idx);
	buf[10] = 0; /* auth type: none */
	buf[11] = 0;
	sand_put32(buf + 12, 0);
	sand_put16(buf + SAND_HDR_LEN, to_if);
	sand_put16(buf + SAND_HDR_LEN + 2, 0);
	memcpy(buf + SAND_HDR_LEN + SAND_RELAY_HDR_LEN, pkt, plen);

	dst.sin_family = AF_INET;
	dst.sin_port = htons(sand->port);
	dst.sin_addr = to_addr;

	if (sendto(sand->sock, buf, len, 0, (struct sockaddr *)&dst,
		   sizeof(dst)) < 0) {
		SAND_DBG(SAND_DEBUG_MCAST, "relay to %s/%u (%pI4) failed: %s",
			 sand_rid2str(to_rid, rb, sizeof(rb)), to_if, &to_addr,
			 safe_strerror(errno));
		return;
	}
	sif->relay_tx_pkts++;
	if (ucast)
		sif->relay_tx_ucast++;
	sand->tx_type_pkts[SAND_PKT_RELAY]++;
	sand->tx_type_bytes[SAND_PKT_RELAY] += len;
	SAND_DBG(SAND_DEBUG_MCAST, "relayed %zu-byte PIM packet from %s to %s/%u (%pI4)",
		 plen, sif->ifp->name, sand_rid2str(to_rid, rb, sizeof(rb)),
		 to_if, &to_addr);
}

/*
 * pimd sent pkt out of sif.  Relay it to every router we hear on sif
 * that does not hear us there (those got it directly).  A unicast packet
 * goes only to the router it is addressed to.
 */
static void sand_relay_out(struct sand_if *sif, const uint8_t *pkt,
			   size_t len)
{
	const struct ip *ip = (const struct ip *)pkt;
	uint32_t dst = ntohl(ip->ip_dst.s_addr);
	bool mcast = (dst == ALL_PIM_ROUTERS);
	struct sand_nbr *n, *m;

	if (!mcast && IN_MULTICAST(dst))
		return; /* some other group: not link-local PIM */

	for (n = sif->nbrs; n; n = n->next) {
		struct sand_spf_node *node = sand_spf_lookup(n->rid);
		struct in_addr v4;
		struct in6_addr v6;
		uint8_t mac[32], ml;
		bool dup = false;

		/* one copy per (router, interface) heard */
		for (m = sif->nbrs; m != n; m = m->next)
			if (m->rid == n->rid && m->ifidx == n->ifidx)
				dup = true;
		if (dup || !node || !node->live)
			continue;
		if (sand_rtr_hears_if(n->rid, sand->rid, sif->idx))
			continue; /* heard us directly */
		if (!sand_iface_lookup(n->rid, n->ifidx, &v4, &v6, mac, &ml) ||
		    !v4.s_addr)
			continue;
		if (!mcast && v4.s_addr != ip->ip_dst.s_addr)
			continue;
		sand_relay_send(sif, n->rid, n->ifidx, v4, pkt, len, !mcast);
	}
}

/* ------------------------------------------------------------------ */
/* Capture                                                              */
/* ------------------------------------------------------------------ */

static void sand_cap_read(struct event *t)
{
	struct sand_if *sif = EVENT_ARG(t);
	uint8_t buf[SAND_PIM_MAX_PKT];
	struct sockaddr_ll sll;
	socklen_t sl;
	ssize_t n;
	int i;

	event_add_read(master, sand_cap_read, sif, sif->cap_sock, &sif->t_cap);

	/* drain what is queued, a few at a time */
	for (i = 0; i < 32; i++) {
		sl = sizeof(sll);
		n = recvfrom(sif->cap_sock, buf, sizeof(buf), 0,
			     (struct sockaddr *)&sll, &sl);
		if (n <= 0)
			return;
		if (sll.sll_pkttype != PACKET_OUTGOING ||
		    sll.sll_protocol != htons(ETH_P_IP))
			continue;
		if (!pim_pkt_ok(buf, n))
			continue;
		sif->cap_pkts++;
		if (!sand->running || sand->silent || !sif->running)
			continue;
		sand_relay_out(sif, buf, n);
	}
}

void sand_mcast_if_start(struct sand_if *sif)
{
	/* keep IPv4 PIM packets we send; everything else is dropped in
	 * the kernel.  Outgoing packets reach only ETH_P_ALL taps, so the
	 * socket takes every protocol and the filter checks for IPv4. */
	struct sock_filter code[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_PKTTYPE),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_OUTGOING, 0, 5),
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IP, 0, 3),
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9), /* IPv4 protocol */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_PIM, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, 0xffff),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	struct sock_fprog prog = { .len = array_size(code), .filter = code };
	struct sockaddr_ll sll = {};
	int fd = -1;

	if (!sand->mcast || !sif->running || sif->cap_sock >= 0)
		return;

	frr_with_privs (&sandd_privs) {
		fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	}
	if (fd < 0) {
		zlog_warn("SAND: capture socket on %s: %s", sif->ifp->name,
			  safe_strerror(errno));
		return;
	}
	if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog,
		       sizeof(prog)) < 0) {
		zlog_warn("SAND: capture filter on %s: %s", sif->ifp->name,
			  safe_strerror(errno));
		close(fd);
		return;
	}
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ALL);
	sll.sll_ifindex = sif->ifp->ifindex;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		zlog_warn("SAND: capture bind on %s: %s", sif->ifp->name,
			  safe_strerror(errno));
		close(fd);
		return;
	}
	set_nonblocking(fd);
	sif->cap_sock = fd;
	event_add_read(master, sand_cap_read, sif, fd, &sif->t_cap);
	SAND_DBG(SAND_DEBUG_MCAST, "capturing PIM on %s", sif->ifp->name);
}

void sand_mcast_if_stop(struct sand_if *sif)
{
	event_cancel(&sif->t_cap);
	if (sif->cap_sock >= 0)
		close(sif->cap_sock);
	sif->cap_sock = -1;
}

/* ------------------------------------------------------------------ */
/* Silent replay                                                        */
/* ------------------------------------------------------------------ */

static void sand_replay_pkt_set(struct sand_replay_pkt *rp, const uint8_t *pkt,
				size_t len, int type, time_t now)
{
	XFREE(MTYPE_SAND_REPLAY_PKT, rp->data);
	rp->data = XMALLOC(MTYPE_SAND_REPLAY_PKT, len);
	memcpy(rp->data, pkt, len);
	rp->len = len;
	rp->when = now;
	rp->period = replay_period(pim_holdtime(pkt, len, type));
}

static void sand_replay_free(struct sand_replay *r)
{
	uint8_t i;

	XFREE(MTYPE_SAND_REPLAY_PKT, r->hello.data);
	for (i = 0; i < r->n_jp; i++)
		XFREE(MTYPE_SAND_REPLAY_PKT, r->jp[i].data);
	XFREE(MTYPE_SAND_REPLAY, r);
}

static void sand_replay_tick(struct event *t);

static void sand_replay_schedule(void)
{
	if (replays && !sand->t_replay)
		event_add_timer(master, sand_replay_tick, NULL,
				SAND_REPLAY_TICK, &sand->t_replay);
}

/* Remember the last Hello and recent Join/Prunes injected for rid */
static void sand_replay_note(uint32_t rid, ifindex_t ifindex,
			     const uint8_t *pkt, size_t len)
{
	int type = pim_type(pkt, len);
	time_t now = monotime(NULL);
	struct sand_replay *r;
	uint8_t i, w;

	if (type != PIM_TYPE_HELLO && type != PIM_TYPE_JOIN_PRUNE)
		return;

	for (r = replays; r; r = r->next)
		if (r->rid == rid && r->ifindex == ifindex)
			break;
	if (!r) {
		r = XCALLOC(MTYPE_SAND_REPLAY, sizeof(*r));
		r->rid = rid;
		r->ifindex = ifindex;
		r->next = replays;
		replays = r;
	}
	r->last_rx = now;
	r->replaying = false;

	if (type == PIM_TYPE_HELLO) {
		sand_replay_pkt_set(&r->hello, pkt, len, type, now);
	} else {
		/* age out, then append (dropping the oldest when full) */
		for (i = 0, w = 0; i < r->n_jp; i++) {
			if (now - r->jp[i].when > SAND_REPLAY_JP_AGE)
				XFREE(MTYPE_SAND_REPLAY_PKT, r->jp[i].data);
			else
				r->jp[w++] = r->jp[i];
		}
		r->n_jp = w;
		if (r->n_jp == SAND_REPLAY_JP_MAX) {
			XFREE(MTYPE_SAND_REPLAY_PKT, r->jp[0].data);
			memmove(&r->jp[0], &r->jp[1],
				(SAND_REPLAY_JP_MAX - 1) * sizeof(r->jp[0]));
			r->n_jp--;
		}
		memset(&r->jp[r->n_jp], 0, sizeof(r->jp[0]));
		sand_replay_pkt_set(&r->jp[r->n_jp], pkt, len, type, now);
		r->n_jp++;
	}
	sand_replay_schedule();
}

static void sand_inject(ifindex_t ifindex, const uint8_t *pkt, size_t len)
{
	sand_zebra_pim_inject(ifindex, pkt, len);
	sand->inject_pkts++;
}

/*
 * For a downstream router that went silent, keep its PIM state alive at
 * pimd by re-injecting what it last sent, each packet every third of its
 * holdtime, until its records lose the silent flag or expire (the
 * silent hold).
 */
static void sand_replay_tick(struct event *t)
{
	struct sand_replay *r, **pp;
	time_t now = monotime(NULL);
	char rb[INET_ADDRSTRLEN];
	uint8_t i;

	for (pp = &replays; (r = *pp);) {
		struct sand_spf_node *node = sand_spf_lookup(r->rid);
		bool silent = node && node->live && node->silent;

		if (!silent) {
			if (r->replaying)
				SAND_DBG(SAND_DEBUG_MCAST,
					 "stop replaying for %s",
					 sand_rid2str(r->rid, rb, sizeof(rb)));
			r->replaying = false;
			if (now - r->last_rx > SAND_REPLAY_FORGET ||
			    !if_lookup_by_index(r->ifindex, VRF_DEFAULT)) {
				*pp = r->next;
				sand_replay_free(r);
				continue;
			}
			pp = &r->next;
			continue;
		}

		if (!r->replaying) {
			SAND_DBG(SAND_DEBUG_MCAST,
				 "%s is silent: replaying its PIM state",
				 sand_rid2str(r->rid, rb, sizeof(rb)));
			r->replaying = true;
			r->last_hello_replay = r->last_jp_replay = 0;
		}
		if (r->hello.data &&
		    now - r->last_hello_replay >= r->hello.period) {
			sand_inject(r->ifindex, r->hello.data, r->hello.len);
			sand->replay_pkts++;
			r->last_hello_replay = now;
		}
		if (r->n_jp && now - r->last_jp_replay >= r->jp[0].period) {
			for (i = 0; i < r->n_jp; i++) {
				sand_inject(r->ifindex, r->jp[i].data,
					    r->jp[i].len);
				sand->replay_pkts++;
			}
			r->last_jp_replay = now;
		}
		pp = &r->next;
	}

	sand->t_replay = NULL;
	sand_replay_schedule();
}

/* ------------------------------------------------------------------ */
/* Relay receive and inject                                             */
/* ------------------------------------------------------------------ */

void sand_mcast_relay_rx(const uint8_t *buf, size_t len)
{
	uint16_t plen, sender_if, to_if;
	uint32_t sender;
	const uint8_t *pkt;
	size_t pktlen;
	struct sand_if *sif;
	struct in_addr v4;
	struct in6_addr v6;
	uint8_t mac[32], ml;
	const struct ip *ip;
	char rb[INET_ADDRSTRLEN];

	if (!sand || !sand->running || !sand->mcast)
		return;
	plen = sand_get16(buf + 2);
	if (plen < SAND_HDR_LEN + SAND_RELAY_HDR_LEN || plen > len)
		goto drop;
	if (buf[10] != 0) /* authentication not implemented yet */
		goto drop;
	sender = sand_get32(buf + 4);
	sender_if = sand_get16(buf + 8);
	to_if = sand_get16(buf + SAND_HDR_LEN);
	pkt = buf + SAND_HDR_LEN + SAND_RELAY_HDR_LEN;
	pktlen = plen - SAND_HDR_LEN - SAND_RELAY_HDR_LEN;
	if (sender == 0 || sender == sand->rid)
		goto drop;

	sand->relay_rx_pkts++;

	sif = sand_if_by_idx(to_if);
	if (!sif || !sif->running)
		goto drop;
	if (!pim_pkt_ok(pkt, pktlen))
		goto drop;

	/* The sender must report hearing this interface of ours, and the
	 * packet must come from its address on the interface it hears on */
	if (!sand_rtr_hears_if(sender, sand->rid, to_if))
		goto drop;
	ip = (const struct ip *)pkt;
	if (!sand_iface_lookup(sender, sender_if, &v4, &v6, mac, &ml) ||
	    v4.s_addr != ip->ip_src.s_addr)
		goto drop;

	SAND_DBG(SAND_DEBUG_MCAST, "inject %zu-byte PIM packet from %s/%u on %s",
		 pktlen, sand_rid2str(sender, rb, sizeof(rb)), sender_if,
		 sif->ifp->name);
	sand_inject(sif->ifp->ifindex, pkt, pktlen);
	sand_replay_note(sender, sif->ifp->ifindex, pkt, pktlen);
	return;

drop:
	sand->relay_rx_drops++;
	SAND_DBG(SAND_DEBUG_MCAST, "dropped relay from %s",
		 sand_rid2str(sand_get32(buf + 4), rb, sizeof(rb)));
}

/* ------------------------------------------------------------------ */
/* On and off                                                           */
/* ------------------------------------------------------------------ */

void sand_mcast_stop(void)
{
	struct sand_replay *r;

	event_cancel(&sand->t_replay);
	while ((r = replays)) {
		replays = r->next;
		sand_replay_free(r);
	}
}

void sand_mcast_set(bool on)
{
	int i;

	if (sand->mcast == on)
		return;
	sand->mcast = on;
	for (i = 0; i < SAND_MAX_IFACES; i++) {
		struct sand_if *sif = sand_if_by_idx(i);

		if (!sif)
			continue;
		if (on)
			sand_mcast_if_start(sif);
		else
			sand_mcast_if_stop(sif);
	}
	if (!on)
		sand_mcast_stop();
	/* (re)compute or withdraw the multicast RPF routes */
	sand_spf_schedule();
}

/* ------------------------------------------------------------------ */
/* Commands                                                             */
/* ------------------------------------------------------------------ */

DEFUN (sand_multicast,
       sand_multicast_cmd,
       "[no] multicast",
       NO_STR
       "Multicast: install RPF routes and relay PIM over one-way links\n")
{
	sand_mcast_set(!strmatch(argv[0]->text, "no"));
	return CMD_SUCCESS;
}

DEFUN (show_sand_multicast_rpf,
       show_sand_multicast_rpf_cmd,
       "show sand multicast rpf [json]",
       SHOW_STR
       "SAND information\n"
       "Multicast\n"
       "Multicast RPF routes (reverse SPF)\n"
       JSON_STR)
{
	bool uj = use_json(argc, argv);
	json_object *json = NULL;
	struct sand_route *rt;
	char pbuf[PREFIX_STRLEN];

	if (uj)
		json = json_object_new_object();
	else if (!sand->mcast)
		vty_out(vty, "Multicast is not enabled\n");

	frr_each (sand_rt, &sand->mroutes, rt) {
		struct interface *ifp = NULL;
		const char *ifn = "-";

		if (!rt->blackhole && rt->n_nh) {
			ifp = if_lookup_by_index(rt->nh[0].ifindex, VRF_DEFAULT);
			ifn = ifp ? ifp->name : "?";
		}
		if (uj) {
			json_object *j = json_object_new_object();

			json_object_int_add(j, "cost", rt->cost);
			json_object_boolean_add(j, "blackhole", rt->blackhole);
			if (!rt->blackhole && rt->n_nh) {
				json_object_string_add(j, "interface", ifn);
				json_object_string_addf(j, "neighbor", "%pI4",
							&rt->nh[0].gate.ipv4);
			}
			prefix2str(&rt->p, pbuf, sizeof(pbuf));
			json_object_object_add(json, pbuf, j);
		} else if (rt->blackhole)
			vty_out(vty, "%-24pFX no reverse path (blackhole)\n",
				&rt->p);
		else
			vty_out(vty, "%-24pFX cost %u  via %pI4 on %s\n", &rt->p,
				rt->cost, &rt->nh[0].gate.ipv4, ifn);
	}
	if (uj)
		return vty_json(vty, json);
	return CMD_SUCCESS;
}

DEFUN (show_sand_multicast_relay,
       show_sand_multicast_relay_cmd,
       "show sand multicast relay [json]",
       SHOW_STR
       "SAND information\n"
       "Multicast\n"
       "PIM control-packet relay\n"
       JSON_STR)
{
	bool uj = use_json(argc, argv);
	json_object *json = NULL, *jifs = NULL, *jrep = NULL;
	struct sand_replay *r;
	char rb[INET_ADDRSTRLEN];
	int i;

	if (uj) {
		json = json_object_new_object();
		jifs = json_object_new_object();
		jrep = json_object_new_array();
		json_object_boolean_add(json, "enabled", sand->mcast);
		json_object_int_add(json, "relaysReceived", sand->relay_rx_pkts);
		json_object_int_add(json, "relaysDropped", sand->relay_rx_drops);
		json_object_int_add(json, "packetsInjected", sand->inject_pkts);
		json_object_int_add(json, "packetsReplayed", sand->replay_pkts);
		json_object_object_add(json, "interfaces", jifs);
		json_object_object_add(json, "silentReplay", jrep);
	} else {
		vty_out(vty, "Multicast relay %s\n",
			sand->mcast ? "enabled" : "disabled");
		vty_out(vty,
			"  relays received %" PRIu64 ", dropped %" PRIu64
			", packets injected %" PRIu64 ", replayed %" PRIu64 "\n",
			sand->relay_rx_pkts, sand->relay_rx_drops,
			sand->inject_pkts, sand->replay_pkts);
	}

	for (i = 0; i < SAND_MAX_IFACES; i++) {
		struct sand_if *sif = sand_if_by_idx(i);
		struct sand_nbr *n;
		json_object *ji = NULL, *jt = NULL;

		if (!sif || !sif->running)
			continue;
		if (uj) {
			ji = json_object_new_object();
			jt = json_object_new_array();
			json_object_boolean_add(ji, "capturing", sif->cap_sock >= 0);
			json_object_int_add(ji, "captured", sif->cap_pkts);
			json_object_int_add(ji, "relayed", sif->relay_tx_pkts);
			json_object_int_add(ji, "relayedUnicast", sif->relay_tx_ucast);
			json_object_object_add(ji, "relayTo", jt);
			json_object_object_add(jifs, sif->ifp->name, ji);
		} else
			vty_out(vty,
				"  %s: %s, captured %" PRIu64 ", relayed %" PRIu64
				" (%" PRIu64 " unicast)\n",
				sif->ifp->name,
				sif->cap_sock >= 0 ? "capturing" : "not capturing",
				sif->cap_pkts, sif->relay_tx_pkts, sif->relay_tx_ucast);
		for (n = sif->nbrs; n; n = n->next) {
			if (sand_rtr_hears_if(n->rid, sand->rid, sif->idx))
				continue;
			sand_rid2str(n->rid, rb, sizeof(rb));
			if (uj) {
				json_object *jn = json_object_new_object();

				json_object_string_add(jn, "router", rb);
				json_object_int_add(jn, "interface", n->ifidx);
				json_object_array_add(jt, jn);
			} else
				vty_out(vty, "    relay to %s/%u\n", rb, n->ifidx);
		}
	}

	for (r = replays; r; r = r->next) {
		struct interface *ifp = if_lookup_by_index(r->ifindex,
							   VRF_DEFAULT);

		sand_rid2str(r->rid, rb, sizeof(rb));
		if (uj) {
			json_object *jr = json_object_new_object();

			json_object_string_add(jr, "router", rb);
			json_object_string_add(jr, "interface",
					       ifp ? ifp->name : "?");
			json_object_boolean_add(jr, "replaying", r->replaying);
			json_object_int_add(jr, "joinPrunes", r->n_jp);
			json_object_array_add(jrep, jr);
		} else
			vty_out(vty, "  %s on %s: %u join/prune%s cached%s\n",
				rb, ifp ? ifp->name : "?", r->n_jp,
				r->n_jp == 1 ? "" : "s",
				r->replaying ? ", replaying (silent)" : "");
	}

	if (uj)
		return vty_json(vty, json);
	return CMD_SUCCESS;
}

void sand_mcast_vty_init(void)
{
	install_element(SAND_NODE, &sand_multicast_cmd);
	install_element(VIEW_NODE, &show_sand_multicast_rpf_cmd);
	install_element(VIEW_NODE, &show_sand_multicast_relay_cmd);
}
