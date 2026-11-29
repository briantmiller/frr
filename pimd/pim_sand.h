// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PIM packets injected by sandd (SAND multicast support)
 */

#ifndef PIM_SAND_H
#define PIM_SAND_H

#include "zclient.h"

/* ZEBRA_OPAQUE_MESSAGE handler: inject a PIM packet relayed by sandd */
int pim_sand_opaque_handler(ZAPI_CALLBACK_ARGS);

/* Register for sandd's opaque messages (on every zebra connect) */
void pim_sand_zebra_connected(struct zclient *zclient);

#endif /* PIM_SAND_H */
