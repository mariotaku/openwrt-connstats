/* SPDX-License-Identifier: ISC */
#ifndef DOHLIST_H
#define DOHLIST_H

#include <stdint.h>
#include <stdbool.h>

#define DOH_MAX_EXTRA 64
#define DOH_NAME_MAX 64		/* including the NUL */

/* Start a new list: the built-in well-known resolvers if builtin, and no
 * extra entries. */
void doh_reset(bool builtin);

/* Add a resolver from "<IP>" or "<IP> <name>", an IPv4 or IPv6 address (blank
 * separated; the name
 * is what rows to that address are labelled with). An invalid address (or a
 * full list) is ignored and logged at info level; false is returned then. An
 * invalid name is dropped and logged, the address is kept. */
bool doh_add(const char *text);

/* true if ip (host order) is on the list */
bool doh_match(uint32_t ip);

/* the resolver's name for ip (host order), or NULL if the address is not on
 * the list or has no name; the pointer stays valid until doh_reset() */
const char *doh_label(uint32_t ip);

/* The same for a 16 byte address (IPv4 as ::ffff:a.b.c.d): the table holds
 * IPv4 and IPv6 resolvers alike. */
bool doh_match_addr(const uint8_t ip[16]);
const char *doh_label_addr(const uint8_t ip[16]);

/* number of extra entries, for tests */
int doh_extra_count(void);

#endif
