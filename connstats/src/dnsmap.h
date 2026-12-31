/* SPDX-License-Identifier: ISC */
#ifndef CS_DNSMAP_H
#define CS_DNSMAP_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

#include "addr.h"

#define DNSMAP_MAX_ENTRIES	4096
#define DNSMAP_MAX_AGE		(24 * 3600)
#define DNSMAP_SAVE_MAX		2048	/* entries saved per global table */
#define LABEL_MAX		64

/* A client is a device identity (see ident.h: a MAC as a 48 bit number, or an
 * ID_IPFLAG / ID_V6BUCKET id), not an address: whichever family a device used
 * for its lookup, its flows of either family find the name. client 0 stands
 * for "unknown device": the name is kept in the global table only.
 * Addresses are 16 bytes (IPv4 v4-mapped, see addr.h). */

/* Remember that `addr` was looked up as `name` by `client`. Updates a
 * per-client and a global table. `now` is monotonic seconds. */
void dnsmap_add(uint64_t client, const struct cs_addr *addr, const char *name, time_t now);

/* The same for the server name a client sent in a TLS ClientHello (SNI):
 * kept apart from the DNS names so that the label priority can tell them. */
void dnsmap_add_sni(uint64_t client, const struct cs_addr *addr, const char *name, time_t now);
const char *dnsmap_lookup_sni(uint64_t client, const struct cs_addr *addr, time_t now);
size_t dnsmap_count_sni(void);
size_t dnsmap_count_sni_global(void);

/* label the client asked for, else the global one, else NULL. A hit (either
 * lookup) counts as use: the entry's age starts again. Only call it for real
 * traffic. A full per-client table evicts from the client holding the most. */
const char *dnsmap_lookup(uint64_t client, const struct cs_addr *addr, time_t now);

/* Save / load every map (DNS and SNI) with absolute wall-clock expiry times.
 * `mono` is the monotonic clock the entries are stamped with, `wall` the unix
 * time. save returns the number of entries written (every per-client entry,
 * at most DNSMAP_SAVE_MAX per global table, the most recent ones) or -errno;
 * load returns the number loaded, expired and malformed lines dropped, or
 * -errno (-ENOENT: no file). */
int dnsmap_save(const char *path, time_t mono, time_t wall);
int dnsmap_load(const char *path, time_t mono, time_t wall);

/* A file written by 0.1.0-r14 and older keys the per-client entries by IPv4
 * address (host order); this turns one into a device identity. Without it
 * (NULL) those entries are dropped on load, the global ones are kept. */
extern uint64_t (*dnsmap_legacy_client)(uint32_t ip);

size_t dnsmap_count_client(void);
size_t dnsmap_count_global(void);
size_t dnsmap_mem(void);
void dnsmap_clear(void);

#endif
