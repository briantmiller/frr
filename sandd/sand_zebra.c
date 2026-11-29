// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * SAND v2 - zebra client and permanent neighbor entries
 */

#include <zebra.h>

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/neighbour.h>

#include "log.h"
#include "zclient.h"
#include "stream.h"
#include "network.h"
#include "routemap.h"

#include "sandd/sandd.h"
#include "sandd/sand_pim.h"

DEFINE_MTYPE_STATIC(SANDD, SAND_XPFX, "SAND local prefix");

static struct zclient *sand_zclient;
static int sand_nl_sock = -1;

int sand_xpfx_cmp(const struct sand_xpfx *a, const struct sand_xpfx *b)
{
	return prefix_cmp(&a->p, &b->p);
}

/* ------------------------------------------------------------------ */
/* Routes                                                               */
/* ------------------------------------------------------------------ */

void sand_zebra_route(bool add, struct sand_route *rt, safi_t safi)
{
	struct zapi_route api;
	uint8_t i;

	if (!sand_zclient || sand_zclient->sock < 0)
		return;

	zapi_route_init(&api);
	api.vrf_id = VRF_DEFAULT;
	api.type = ZEBRA_ROUTE_SAND;
	api.safi = safi;
	api.prefix = rt->p;

	if (add && rt->blackhole) {
		/* multicast RPF with no reverse path: fail the RPF lookup
		 * here instead of letting it fall back to the unicast route,
		 * which points the wrong way */
		SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);
		SET_FLAG(api.message, ZAPI_MESSAGE_METRIC);
		api.metric = rt->cost;
		zapi_nexthop_init(&api.nexthops[0]);
		api.nexthops[0].vrf_id = VRF_DEFAULT;
		api.nexthops[0].type = NEXTHOP_TYPE_BLACKHOLE;
		api.nexthops[0].bh_type = BLACKHOLE_NULL;
		api.nexthop_num = 1;
	} else if (add) {
		SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);
		SET_FLAG(api.message, ZAPI_MESSAGE_METRIC);
		api.metric = rt->cost;
		for (i = 0; i < rt->n_nh; i++) {
			struct zapi_nexthop *nh = &api.nexthops[i];

			zapi_nexthop_init(nh);
			nh->vrf_id = VRF_DEFAULT;
			nh->ifindex = rt->nh[i].ifindex;
			nh->gate = rt->nh[i].gate;
			nh->type = rt->p.family == AF_INET
					   ? NEXTHOP_TYPE_IPV4_IFINDEX
					   : NEXTHOP_TYPE_IPV6_IFINDEX;
			/* one-way links: the next hop never answers ARP/ND,
			 * so it is reachable only "onlink" (11.3) */
			SET_FLAG(nh->flags, ZAPI_NEXTHOP_FLAG_ONLINK);
		}
		api.nexthop_num = rt->n_nh;
	}

	zclient_route_send(add ? ZEBRA_ROUTE_ADD : ZEBRA_ROUTE_DELETE,
			   sand_zclient, &api);
}

/* Hand a relayed PIM packet to pimd, as received on ifindex */
void sand_zebra_pim_inject(ifindex_t ifindex, const uint8_t *pkt, size_t len)
{
	uint8_t buf[SAND_PIM_HDR_LEN + SAND_PIM_MAX_PKT];

	if (!sand_zclient || sand_zclient->sock < 0 || len > SAND_PIM_MAX_PKT)
		return;
	buf[0] = SAND_PIM_MSG_VERSION;
	buf[1] = 0;
	sand_put16(buf + 2, len);
	sand_put32(buf + 4, ifindex);
	sand_put32(buf + 8, VRF_DEFAULT);
	memcpy(buf + SAND_PIM_HDR_LEN, pkt, len);
	zclient_send_opaque(sand_zclient, SAND_PIM_OPAQUE_TYPE, buf,
			    SAND_PIM_HDR_LEN + len);
}

/* ------------------------------------------------------------------ */
/* Permanent neighbor entries (zebra's neighbor API carries no MAC)    */
/* ------------------------------------------------------------------ */

static void nl_addattr(struct nlmsghdr *n, size_t max, int type,
		       const void *data, size_t len)
{
	struct rtattr *rta;
	size_t rlen = RTA_LENGTH(len);

	if (NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(rlen) > max)
		return;
	rta = (struct rtattr *)(((char *)n) + NLMSG_ALIGN(n->nlmsg_len));
	rta->rta_type = type;
	rta->rta_len = rlen;
	memcpy(RTA_DATA(rta), data, len);
	n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(rlen);
}

int sand_neigh_set(bool add, struct sand_neigh *ne)
{
	struct {
		struct nlmsghdr n;
		struct ndmsg ndm;
		char buf[256];
	} req = {};
	struct sockaddr_nl snl = { .nl_family = AF_NETLINK };
	int ret;

	if (sand_nl_sock < 0) {
		frr_with_privs (&sandd_privs) {
			sand_nl_sock = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC,
					      NETLINK_ROUTE);
		}
		if (sand_nl_sock < 0) {
			zlog_err("SAND: netlink socket: %s",
				 safe_strerror(errno));
			return -1;
		}
	}

	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.n.nlmsg_type = add ? RTM_NEWNEIGH : RTM_DELNEIGH;
	req.n.nlmsg_flags = NLM_F_REQUEST;
	if (add)
		req.n.nlmsg_flags |= NLM_F_CREATE | NLM_F_REPLACE;
	req.ndm.ndm_family = ne->family;
	req.ndm.ndm_ifindex = ne->ifindex;
	req.ndm.ndm_state = NUD_PERMANENT;
	req.ndm.ndm_type = RTN_UNICAST;
	nl_addattr(&req.n, sizeof(req), NDA_DST, &ne->addr,
		   ne->family == AF_INET ? 4 : 16);
	if (add && ne->mac_len)
		nl_addattr(&req.n, sizeof(req), NDA_LLADDR, ne->mac,
			   ne->mac_len);

	frr_with_privs (&sandd_privs) {
		ret = sendto(sand_nl_sock, &req, req.n.nlmsg_len, 0,
			     (struct sockaddr *)&snl, sizeof(snl));
	}
	if (ret < 0)
		zlog_warn("SAND: neighbor %s: %s", add ? "add" : "delete",
			  safe_strerror(errno));

	/* drain any error replies */
	{
		char junk[1024];

		while (recv(sand_nl_sock, junk, sizeof(junk), MSG_DONTWAIT) > 0)
			;
	}
	SAND_DBG(SAND_DEBUG_ZEBRA, "%s neighbor %s on ifindex %d",
		 add ? "set" : "removed",
		 ne->family == AF_INET ? "v4" : "v6", ne->ifindex);
	return ret < 0 ? -1 : 0;
}

/* ------------------------------------------------------------------ */
/* Locally originated prefixes: network statements and redistribution  */
/* ------------------------------------------------------------------ */

DEFINE_MTYPE_STATIC(SANDD, SAND_XSRC, "SAND redistribution sources");
DEFINE_MTYPE_STATIC(SANDD, SAND_RMAP_NAME, "SAND route-map name");

static struct sand_redist_cfg redist_cfg[AFI_MAX][ZEBRA_ROUTE_MAX];

uint16_t sand_xpfx_metric(const struct sand_xpfx *x)
{
	uint16_t m = UINT16_MAX;
	uint8_t i;

	if (x->src & SAND_XP_NETWORK)
		return x->net_metric;
	for (i = 0; i < x->n_redist; i++)
		if (x->redist[i].metric < m)
			m = x->redist[i].metric;
	return x->n_redist ? m : 0;
}

static void sand_xpfx_free(struct sand_xpfx *x)
{
	sand_xpfx_del(&sand->xpfx, x);
	XFREE(MTYPE_SAND_XSRC, x->redist);
	XFREE(MTYPE_SAND_XPFX, x);
}

static struct sand_xpfx *sand_xpfx_get(const struct prefix *p, bool create)
{
	struct sand_xpfx ref = {}, *x;

	ref.p = *p;
	apply_mask(&ref.p);
	x = sand_xpfx_find(&sand->xpfx, &ref);
	if (!x && create) {
		x = XCALLOC(MTYPE_SAND_XPFX, sizeof(*x));
		x->p = ref.p;
		sand_xpfx_add(&sand->xpfx, x);
	}
	return x;
}

void sand_network_set(const struct prefix *p, bool on, uint16_t metric)
{
	struct sand_xpfx *x = sand_xpfx_get(p, on);

	if (!x)
		return;
	if (on) {
		x->src |= SAND_XP_NETWORK;
		x->net_metric = metric;
	} else {
		x->src &= ~SAND_XP_NETWORK;
		x->net_metric = 0;
		if (!x->n_redist)
			sand_xpfx_free(x);
	}
	sand_schedule_orig();
}

/* Add, update or remove one redistribution source of a prefix */
static void sand_redist_source(const struct prefix *p, int type, bool on,
			       uint16_t metric)
{
	struct sand_xpfx *x = sand_xpfx_get(p, on);
	afi_t afi = family2afi(p->family);
	uint8_t i;

	if (!x)
		return;
	for (i = 0; i < x->n_redist; i++)
		if (x->redist[i].type == type)
			break;

	if (on) {
		if (i == x->n_redist) {
			x->redist = XREALLOC(MTYPE_SAND_XSRC, x->redist,
					     (x->n_redist + 1) *
						     sizeof(*x->redist));
			x->redist[i].type = type;
			x->n_redist++;
			redist_cfg[afi][type].count++;
		} else if (x->redist[i].metric == metric)
			return; /* nothing changed */
		x->redist[i].metric = metric;
	} else {
		if (i == x->n_redist)
			return;
		x->redist[i] = x->redist[x->n_redist - 1];
		x->n_redist--;
		if (redist_cfg[afi][type].count)
			redist_cfg[afi][type].count--;
		if (!x->n_redist && !(x->src & SAND_XP_NETWORK))
			sand_xpfx_free(x);
	}
	sand_schedule_orig();
}

/* Forget every prefix one source supplied */
static void sand_redist_drop_type(afi_t afi, int type)
{
	struct sand_xpfx *x;

	frr_each_safe (sand_xpfx, &sand->xpfx, x) {
		uint8_t i;

		if (family2afi(x->p.family) != afi)
			continue;
		for (i = 0; i < x->n_redist; i++)
			if (x->redist[i].type == type) {
				sand_redist_source(&x->p, type, false, 0);
				break;
			}
	}
	redist_cfg[afi][type].count = 0;
}

void sand_xpfx_flush(void)
{
	struct sand_xpfx *x;

	while ((x = sand_xpfx_pop(&sand->xpfx))) {
		XFREE(MTYPE_SAND_XSRC, x->redist);
		XFREE(MTYPE_SAND_XPFX, x);
	}
}

static int sand_zebra_read_route(ZAPI_CALLBACK_ARGS)
{
	struct zapi_route api;
	struct sand_redist_cfg *cfg;
	struct sand_rmap_obj obj = {};
	afi_t afi;

	if (zapi_route_decode(zclient->ibuf, &api) < 0)
		return -1;
	if (CHECK_FLAG(api.message, ZAPI_MESSAGE_SRCPFX))
		return 0;
	if (api.prefix.family == AF_INET6 &&
	    IN6_IS_ADDR_LINKLOCAL(&api.prefix.u.prefix6))
		return 0;
	if (api.type >= ZEBRA_ROUTE_MAX || api.type == ZEBRA_ROUTE_SAND)
		return 0;
	afi = family2afi(api.prefix.family);
	if (afi != AFI_IP && afi != AFI_IP6)
		return 0;
	cfg = &redist_cfg[afi][api.type];

	if (cmd == ZEBRA_REDISTRIBUTE_ROUTE_DEL || !cfg->on) {
		sand_redist_source(&api.prefix, api.type, false, 0);
		return 0;
	}

	obj.src_metric = CHECK_FLAG(api.message, ZAPI_MESSAGE_METRIC)
				 ? api.metric
				 : 0;
	obj.tag = CHECK_FLAG(api.message, ZAPI_MESSAGE_TAG) ? api.tag : 0;
	obj.metric = cfg->metric_set ? cfg->metric : 0;

	if (cfg->rmap_name) {
		/* a route-map that is named but not defined denies all,
		 * as in the other FRR daemons */
		if (!cfg->rmap ||
		    route_map_apply(cfg->rmap, &api.prefix, &obj) ==
			    RMAP_DENYMATCH) {
			SAND_DBG(SAND_DEBUG_ZEBRA,
				 "redistribute %s %pFX denied by route-map %s",
				 zebra_route_string(api.type), &api.prefix,
				 cfg->rmap_name);
			sand_redist_source(&api.prefix, api.type, false, 0);
			return 0;
		}
	}
	if (obj.metric > SAND_METRIC_MAX)
		obj.metric = SAND_METRIC_MAX;
	SAND_DBG(SAND_DEBUG_ZEBRA, "redistribute %s %pFX metric %u",
		 zebra_route_string(api.type), &api.prefix, obj.metric);
	sand_redist_source(&api.prefix, api.type, true, obj.metric);
	return 0;
}

const struct sand_redist_cfg *sand_redist_cfg_get(afi_t afi, int type)
{
	return &redist_cfg[afi][type];
}

/* Make zebra resend every route of one type, so new metric or route-map
 * settings apply to all of them */
static void sand_redist_resync(afi_t afi, int type)
{
	sand_redist_drop_type(afi, type);
	if (!sand_zclient)
		return;
	zclient_redistribute(ZEBRA_REDISTRIBUTE_DELETE, sand_zclient, afi, type,
			     0, VRF_DEFAULT);
	if (redist_cfg[afi][type].on)
		zclient_redistribute(ZEBRA_REDISTRIBUTE_ADD, sand_zclient, afi,
				     type, 0, VRF_DEFAULT);
}

void sand_zebra_redistribute(afi_t afi, int type, bool on, bool metric_set,
			     uint16_t metric, const char *rmap_name)
{
	struct sand_redist_cfg *cfg = &redist_cfg[afi][type];
	bool was_on = cfg->on;

	if (cfg->rmap_name) {
		route_map_counter_decrement(cfg->rmap);
		XFREE(MTYPE_SAND_RMAP_NAME, cfg->rmap_name);
		cfg->rmap = NULL;
	}
	cfg->on = on;
	cfg->metric_set = on && metric_set;
	cfg->metric = metric;
	if (on && rmap_name) {
		cfg->rmap_name = XSTRDUP(MTYPE_SAND_RMAP_NAME, rmap_name);
		cfg->rmap = route_map_lookup_by_name(rmap_name);
		route_map_counter_increment(cfg->rmap);
	}

	if (on && !was_on) {
		if (sand_zclient)
			zclient_redistribute(ZEBRA_REDISTRIBUTE_ADD,
					     sand_zclient, afi, type, 0,
					     VRF_DEFAULT);
	} else if (!on && was_on) {
		sand_redist_drop_type(afi, type);
		if (sand_zclient)
			zclient_redistribute(ZEBRA_REDISTRIBUTE_DELETE,
					     sand_zclient, afi, type, 0,
					     VRF_DEFAULT);
	} else if (on)
		sand_redist_resync(afi, type);
}

/* A route-map was added, deleted or changed */
void sand_redist_rmap_update(const char *name)
{
	afi_t afi;
	int t;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		for (t = 0; t < ZEBRA_ROUTE_MAX; t++) {
			struct sand_redist_cfg *cfg = &redist_cfg[afi][t];

			if (!cfg->on || !cfg->rmap_name ||
			    (name && strcmp(name, cfg->rmap_name)))
				continue;
			cfg->rmap = route_map_lookup_by_name(cfg->rmap_name);
			sand_redist_resync(afi, t);
		}
}

/* Access-lists and prefix-lists can change what a route-map matches */
void sand_redist_filter_update(struct access_list *al)
{
	sand_redist_rmap_update(NULL);
}

void sand_redist_plist_update(struct prefix_list *pl)
{
	sand_redist_rmap_update(NULL);
}

void sand_redist_flush(void)
{
	afi_t afi;
	int t;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		for (t = 0; t < ZEBRA_ROUTE_MAX; t++)
			XFREE(MTYPE_SAND_RMAP_NAME, redist_cfg[afi][t].rmap_name);
}

/* ------------------------------------------------------------------ */
/* Interfaces, addresses, router-id                                     */
/* ------------------------------------------------------------------ */

static int sand_zebra_if_addr(ZAPI_CALLBACK_ARGS)
{
	struct connected *ifc;

	ifc = zebra_interface_address_read(cmd, zclient->ibuf, vrf_id);
	if (!ifc)
		return 0;
	sand_if_update(ifc->ifp);
	if (cmd == ZEBRA_INTERFACE_ADDRESS_DELETE)
		connected_free(&ifc);
	return 0;
}

static int sand_zebra_router_id(ZAPI_CALLBACK_ARGS)
{
	struct prefix p;

	if (zebra_router_id_update_read(zclient->ibuf, &p) < 0)
		return -1;
	if (p.family != AF_INET)
		return 0;
	sand->rid_zebra = p.u.prefix4;
	sand_rid_update();
	return 0;
}

static void sand_zebra_connected(struct zclient *zclient)
{
	zclient_send_reg_requests(zclient, VRF_DEFAULT);
	zclient_send_router_id_update(zclient, ZEBRA_ROUTER_ID_ADD, AFI_IP,
				      VRF_DEFAULT);
	/* routes and redistribution are resent on (re)connect */
	if (sand && sand->running) {
		struct sand_route *rt;

		frr_each (sand_rt, &sand->routes, rt)
			sand_zebra_route(true, rt, SAFI_UNICAST);
		frr_each (sand_rt, &sand->mroutes, rt)
			sand_zebra_route(true, rt, SAFI_MULTICAST);
	}
}

static zclient_handler *const sand_handlers[] = {
	[ZEBRA_INTERFACE_ADDRESS_ADD] = sand_zebra_if_addr,
	[ZEBRA_INTERFACE_ADDRESS_DELETE] = sand_zebra_if_addr,
	[ZEBRA_ROUTER_ID_UPDATE] = sand_zebra_router_id,
	[ZEBRA_REDISTRIBUTE_ROUTE_ADD] = sand_zebra_read_route,
	[ZEBRA_REDISTRIBUTE_ROUTE_DEL] = sand_zebra_read_route,
};

void sand_zebra_init(void)
{
	sand_zclient = zclient_new(master, &zclient_options_default,
				   sand_handlers, array_size(sand_handlers));
	zclient_init(sand_zclient, ZEBRA_ROUTE_SAND, 0, &sandd_privs);
	sand_zclient->zebra_connected = sand_zebra_connected;
}

void sand_zebra_stop(void)
{
	if (sand_zclient) {
		zclient_stop(sand_zclient);
		zclient_free(sand_zclient);
		sand_zclient = NULL;
	}
	if (sand_nl_sock >= 0)
		close(sand_nl_sock);
	sand_nl_sock = -1;
}
