/* SPDX-License-Identifier: ISC */
#ifndef CS_FLOWSET_H
#define CS_FLOWSET_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/*
 * Which conntrack entries have been counted as a connection already.
 *
 * A connection is counted on its NEW event. A flow that never had one seen
 * (it predates the daemon, its NEW was lost to a netlink overflow, or the
 * table was reset while it lived) still shows up in the counter dumps, so it
 * is counted once, the first time a dump (or its DESTROY) carries bytes for
 * it. For that the daemon remembers the conntrack id (32 bit) of the flows it
 * has counted: 5 bytes per slot, an open addressing table of at most
 * FLOWSET_MAX entries. Ids are dropped on DESTROY; a dump is complete, so ids
 * it did not list are swept when it ends (a lost DESTROY).
 */

#define FLOWSET_MAX	8192

enum flow_kind { FLOW_NEW, FLOW_DESTROY, FLOW_DUMP };

/* How many connections this event adds (0 or 1); updates the set.
 * `has_bytes`: the event carries a byte count. */
unsigned flowset_event(enum flow_kind kind, uint32_t id, bool has_bytes);

/* Bracket one complete counter dump. Ids not seen between begin and a
 * successful end are forgotten; after a failed dump nothing is swept. */
void flowset_dump_begin(void);
void flowset_dump_end(bool complete);

/* While set, a dumped flow that is unknown is remembered but not counted:
 * the first dump after a start with saved state (they were counted before
 * the restart). */
void flowset_adopt(bool on);

/* forget everything (table reset: live flows are counted again, once) */
void flowset_clear(void);

size_t flowset_count(void);
size_t flowset_mem(void);

#endif
