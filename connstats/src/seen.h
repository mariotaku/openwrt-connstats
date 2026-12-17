/* SPDX-License-Identifier: ISC */
#ifndef CS_SEEN_H
#define CS_SEEN_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>

/*
 * Presence map: for every LAN device, tracked or not, when it was last seen
 * (unix time) and under which address. Nothing but this timestamp is kept for
 * a device that is not selected. The key is the device id of ident_resolve()
 * (its MAC, or ID_IPFLAG | ip for a device without one).
 *
 * 16 bytes per entry in an open addressing table of twice the capacity
 * (SEEN_MAX entries, SEEN_SLOTS slots, allocated on first use).
 */
#define SEEN_MAX	1024
#define SEEN_SLOTS	(2 * SEEN_MAX)
#define SEEN_TTL	(30 * 86400)

/* Device `id` (address `ip`, host order) was seen at `when` (unix time). The
 * newer time wins; the address follows it. When the table is full the oldest
 * entry makes room, unless `when` is older than all of them. A device with a
 * MAC identity absorbs the address-keyed entry of the same address. */
void seen_touch(uint64_t id, uint32_t ip, time_t when);

/* false if unknown */
bool seen_get(uint64_t id, time_t *last, uint32_t *ip);

size_t seen_count(void);
size_t seen_mem(void);

/* drop entries last seen before now - SEEN_TTL, and those for which
 * `drop(ip)` is true (NULL: none); returns the number dropped */
int seen_expire(time_t now, bool (*drop)(uint32_t ip));

void seen_clear(void);

void seen_foreach(void (*cb)(uint64_t id, uint32_t ip, time_t last, void *arg), void *arg);

/* state file lines: "S <id> <ip> <last>" */
void seen_format(char *buf, size_t len, uint64_t id, uint32_t ip, time_t last);
bool seen_parse_line(const char *line);

#endif
