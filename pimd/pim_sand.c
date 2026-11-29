// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PIM packets injected by sandd (SAND multicast support)
 *
 * On networks with one-way links, a PIM router's link-local control
 * packets (Hello, Join/Prune, Assert, Graft...) cannot reach routers on
 * the far side of a link that only carries traffic toward it.  sandd
 * carries those packets back over its own forward paths and hands each
 * one to pimd through zebra, naming the interface it should be treated
 * as arriving on.  This file is the only pimd code that knows about it:
 * it decodes the message and calls pim_pim_packet(), so the PIM state
 * machines see an ordinary received packet.
 */

#include <zebra.h>

#include "log.h"
#include "stream.h"
#include "vrf.h"
#include "if.h"
#include "zclient.h"

#include "pimd.h"
#include "pim_instance.h"
#include "pim_iface.h"
#include "pim_pim.h"
#include "pim_sand.h"

#include "sandd/sand_pim.h"

int pim_sand_opaque_handler(ZAPI_CALLBACK_ARGS)
{
	static uint8_t pkt[SAND_PIM_MAX_PKT];
	struct stream *s = zclient->ibuf;
	struct zapi_opaque_msg info;
	uint8_t hdr[SAND_PIM_HDR_LEN];
	uint16_t len;
	ifindex_t ifindex;
	vrf_id_t pkt_vrf;
	struct vrf *vrf;
	struct interface *ifp;
	struct ip *ip;
	pim_sgaddr sg;
	bool is_mcast;

	if (zclient_opaque_decode(s, &info) != 0)
		return -1;
	if (info.type != SAND_PIM_OPAQUE_TYPE)
		return 0;

	if (STREAM_READABLE(s) < SAND_PIM_HDR_LEN)
		return 0;
	stream_get(hdr, s, SAND_PIM_HDR_LEN);
	if (hdr[0] != SAND_PIM_MSG_VERSION)
		return 0;
	len = (hdr[2] << 8) | hdr[3];
	ifindex = ((uint32_t)hdr[4] << 24) | ((uint32_t)hdr[5] << 16) |
		  ((uint32_t)hdr[6] << 8) | hdr[7];
	pkt_vrf = ((uint32_t)hdr[8] << 24) | ((uint32_t)hdr[9] << 16) |
		  ((uint32_t)hdr[10] << 8) | hdr[11];

	if (len < sizeof(struct ip) || len > sizeof(pkt) ||
	    len > STREAM_READABLE(s))
		return 0;
	stream_get(pkt, s, len);

	vrf = vrf_lookup_by_id(pkt_vrf);
	if (!vrf || !vrf->info)
		return 0;
	ifp = if_lookup_by_index(ifindex, pkt_vrf);
	if (!ifp || !ifp->info) {
		if (PIM_DEBUG_PIM_PACKETS)
			zlog_debug("%s: SAND relayed packet for ifindex %d: PIM not enabled there",
				   __func__, ifindex);
		return 0;
	}

	ip = (struct ip *)pkt;
	if (ip->ip_v != 4 || ip->ip_p != IPPROTO_PIM ||
	    (size_t)(ip->ip_hl << 2) >= len)
		return 0;

	sg.src = ip->ip_src;
	sg.grp = ip->ip_dst;
	is_mcast = IN_MULTICAST(ntohl(ip->ip_dst.s_addr));

	if (PIM_DEBUG_PIM_PACKETS)
		zlog_debug("%s: SAND relayed PIM packet %pI4 -> %pI4 on %s (%u bytes)",
			   __func__, &ip->ip_src, &ip->ip_dst, ifp->name, len);

	pim_pim_packet(ifp, pkt, len, sg, is_mcast);
	return 0;
}

void pim_sand_zebra_connected(struct zclient *zclient)
{
	zclient_register_opaque(zclient, SAND_PIM_OPAQUE_TYPE);
}
