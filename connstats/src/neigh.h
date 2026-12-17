/* SPDX-License-Identifier: ISC */
#ifndef CS_NEIGH_H
#define CS_NEIGH_H

#include <stdint.h>

/* IPv4 address (host order) to MAC via the kernel neighbour table */
int neigh_lookup(uint32_t ip, uint8_t mac[6]);

#endif
