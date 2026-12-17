/* SPDX-License-Identifier: ISC */
#ifndef CS_LEARN_H
#define CS_LEARN_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

#include "addr.h"

/*
 * What the packet readers (nflog.c) do with what they found: remember the name
 * in the maps (dnsmap.h) and rename the rows that still carry the bare
 * address. `client` is the device identity of the LAN side of the exchange,
 * whatever family it used, or 0 when the device is not known (then the name
 * only goes to the global map). No sockets here, so host tests can drive it.
 */

/* A DNS reply (UDP payload) that went to `client`: every A and AAAA record
 * is remembered under the question name. Returns the number of addresses. */
int learn_dns(uint64_t client, const uint8_t *dns, size_t len, time_t now);

/* A TLS ClientHello of `client` to `server` with the server name `name`. The
 * rows that are still bare get the best label (DNS names win over SNI). */
void learn_sni(uint64_t client, const struct cs_addr *server, const char *name, time_t now);

#endif
