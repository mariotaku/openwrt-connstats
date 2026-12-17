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
#define SEEN_NAME_MAX	63	/* bytes, without the NUL */
#define SEEN_TTL	(30 * 86400)

/* Device `id` (address `ip`, host order) was seen at `when` (unix time). The
 * newer time wins; the address follows it. When the table is full the oldest
 * entry makes room, unless `when` is older than all of them. A device with a
 * MAC identity absorbs the address-keyed entry of the same address. */
void seen_touch(uint64_t id, uint32_t ip, time_t when);

/* Same, and `name` (the device's current name, NULL if it has none) is
 * remembered: sanitised like a hostname (control characters, quote and
 * backslash become '_', UTF-8 is kept, cut at SEEN_NAME_MAX bytes on a
 * character boundary). A device without a name now keeps the last one it had.
 * Each name is a separate allocation, freed with its entry.
 *
 * An address-keyed id (ID_IPFLAG) for address `ip` is folded into the MAC
 * entry whose last address is `ip` when there is one: an address without a
 * lease that still answers where a MAC device last was is, in practice, that
 * device (a new device would get a lease and a MAC identity). */
void seen_touch_name(uint64_t id, uint32_t ip, time_t when, const char *name);

/* the last known name of `id`, NULL if none (valid until the map changes) */
const char *seen_name(uint64_t id);
size_t seen_names(void);

/* false if unknown */
bool seen_get(uint64_t id, time_t *last, uint32_t *ip);

size_t seen_count(void);
size_t seen_mem(void);

/* drop entries last seen before now - SEEN_TTL, and those for which
 * `drop(ip)` is true (NULL: none), and fold address-keyed entries into the MAC
 * entry that last held their address; returns the number dropped or folded */
int seen_expire(time_t now, bool (*drop)(uint32_t ip));

void seen_clear(void);

void seen_foreach(void (*cb)(uint64_t id, uint32_t ip, time_t last, const char *name, void *arg), void *arg);

/* state file lines: "S <id> <ip> <last>" or "S <id> <ip> <last> <name>": the
 * name is the rest of the line (it may hold spaces and UTF-8, never a
 * newline); a reader that knows only the first form ignores it */
void seen_format(char *buf, size_t len, uint64_t id, uint32_t ip, time_t last, const char *name);
bool seen_parse_line(const char *line);

#endif
