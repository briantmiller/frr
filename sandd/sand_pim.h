// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * SAND <-> pimd message format
 *
 * sandd relays PIM control packets backwards across one-way links and
 * hands each one to pimd through zebra as an opaque message.  pimd
 * then processes the packet as if it had arrived on the interface the
 * message names.  This header is shared by sandd and pimd.
 */

#ifndef _SAND_PIM_H
#define _SAND_PIM_H

/*
 * Private zapi opaque message type.  Deliberately not listed in
 * enum zapi_opaque_registry (lib/zclient.h) so lib needs no change;
 * the value is far above the registry's small numbers.
 */
#define SAND_PIM_OPAQUE_TYPE 0x53414e01

#define SAND_PIM_MSG_VERSION 1

/*
 * Message layout, all fields in network byte order:
 *
 *   0  version   (1)  SAND_PIM_MSG_VERSION
 *   1  flags     (1)  reserved, 0
 *   2  length    (2)  length of the packet that follows
 *   4  ifindex   (4)  kernel interface index to inject on
 *   8  vrf_id    (4)  VRF of that interface
 *  12  packet         the original IPv4 packet, header included
 */
#define SAND_PIM_HDR_LEN 12
#define SAND_PIM_MAX_PKT 9000

#endif /* _SAND_PIM_H */
