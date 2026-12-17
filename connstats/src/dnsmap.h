/* SPDX-License-Identifier: ISC */
#ifndef CS_DNSMAP_H
#define CS_DNSMAP_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

#define DNSMAP_MAX_ENTRIES	4096
#define DNSMAP_MAX_AGE		(24 * 3600)
#define LABEL_MAX		64

/* Remember that `addr` (IPv4 host order, or 16-byte v6) was looked up as
 * `name` by `client` (IPv4 host order). Updates a per-client and a global
 * table. `now` is monotonic seconds. */
void dnsmap_add4(uint32_t client, uint32_t addr, const char *name, time_t now);
void dnsmap_add6(uint32_t client, const uint8_t addr[16], const char *name, time_t now);

/* label the client asked for, else the global one, else NULL */
const char *dnsmap_lookup4(uint32_t client, uint32_t addr, time_t now);

size_t dnsmap_count_client(void);
size_t dnsmap_count_global(void);
size_t dnsmap_mem(void);
void dnsmap_clear(void);

#endif
