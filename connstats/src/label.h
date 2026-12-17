/* SPDX-License-Identifier: ISC */
#ifndef CS_LABEL_H
#define CS_LABEL_H

#include <stdint.h>
#include <time.h>

#include "addr.h"

/*
 * The name a destination (an address of either family) is labelled with, in
 * this order. `client` is the device identity (see dnsmap.h):
 *   1. the name the device itself looked up (DNS maps: the device's own, then
 *      the global one),
 *   2. the TLS server name (SNI) seen on a flow of that device to the address
 *      (its own map, then the global one),
 *   3. the well-known public resolver the address belongs to (IPv4 or IPv6).
 * NULL when none applies: the row then carries the bare address. A reverse
 * DNS (PTR) name is never a label, see ptr.h. `now` is monotonic seconds.
 */
const char *label_lookup(uint64_t client, const struct cs_addr *addr, time_t now);

#endif
