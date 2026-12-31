/* SPDX-License-Identifier: ISC */
#ifndef CS_PTR_H
#define CS_PTR_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <time.h>

#include "addr.h"

/*
 * Reverse DNS hint for destinations that are still a bare address. The
 * answer is never a label and never a merge key: it is a separate, unverified
 * field (anyone who controls the reverse zone of an address can claim any
 * name). Queries go to the router's own resolver, one per second at most and
 * a bounded number per day, and every answer, positive or negative, is cached.
 *
 * ptr.c is the core (no sockets, all times passed in, for host tests);
 * ptr_io.c is the UDP socket and the timer.
 */

#define PTR_CACHE_MAX	512
#define PTR_NAME_MAX	120		/* longer names are cut */
#define PTR_PER_DAY	500
#define PTR_SHARE_MIN	20		/* a device's share of PTR_PER_DAY is never less */
#define PTR_SHARE_SLOTS	256		/* devices counted apart; the rest share one */
#define PTR_MIN_GAP	1		/* seconds between two queries */
#define PTR_TIMEOUT	3		/* seconds before a query is given up */
#define PTR_TTL_MIN	43200		/* a PTR name is only a hint: no re-asking for short TTLs */
#define PTR_TTL_MAX	86400
#define PTR_NEG_TTL	21600		/* no name / NXDOMAIN */
#define PTR_FAIL_TTL	600		/* timeout, SERVFAIL, garbage */
#define PTR_MAX_INFLIGHT 4
#define PTR_QUERY_MAX	96		/* room for an ip6.arpa name (90 bytes) */

/* `now` is monotonic seconds throughout */

/* Ask for the name of ip (either family) for the device `dev` unless it is
 * cached (positive or negative, not yet expired) or already asked for; those
 * cost nothing. A new request is charged to the device, and refused without
 * taking a slot once it has had its share of the 24 h window:
 * max(PTR_SHARE_MIN, PTR_PER_DAY / devices). */
void ptr_want(const struct cs_addr *ip, uint64_t dev, time_t now);

/* how many devices share the daily budget (0: no sharing) */
void ptr_set_devices(unsigned n);

/* The cached name of ip, or NULL (unknown, negative, expired). The pointer
 * is valid until the next call into this module. */
const char *ptr_lookup(const struct cs_addr *ip, time_t now);

/* Build the next query to send, if the rate limits allow: writes the packet to
 * buf (at least PTR_QUERY_MAX bytes) and returns its length, or 0. */
size_t ptr_next_query(time_t now, uint8_t *buf, size_t bufsz);

/* Give up on queries older than PTR_TIMEOUT (their address is cached as
 * failed for PTR_FAIL_TTL). */
void ptr_expire(time_t now);

/* Process a reply. Returns true if it answered one of our queries. */
bool ptr_handle_reply(const uint8_t *pkt, size_t len, time_t now);

/* true if there is anything left to send or to wait for */
bool ptr_busy(void);

void ptr_clear(void);
size_t ptr_mem(void);
size_t ptr_count(void);			/* cache entries holding a name */
extern unsigned long ptr_stat_sent, ptr_stat_answers, ptr_stat_names, ptr_stat_negative,
                     ptr_stat_timeouts, ptr_stat_budget_denied,
                     ptr_stat_share_denied;
/* queries still allowed in the current 24 h window */
unsigned ptr_budget_left(time_t now);

/* for tests: the packet for a query, and the reverse name it asks for
 * ("d.c.b.a.in-addr.arpa", or 32 nibbles and "ip6.arpa"; `len` at least 73) */
size_t ptr_build_query(const struct cs_addr *ip, uint16_t id, uint8_t *buf, size_t bufsz);
void ptr_rev_name(const struct cs_addr *ip, char *name, size_t len);

#endif
