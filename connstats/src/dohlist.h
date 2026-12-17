/* SPDX-License-Identifier: ISC */
#ifndef DOHLIST_H
#define DOHLIST_H

#include <stdint.h>
#include <stdbool.h>

#define DOH_MAX_EXTRA 64

/* Start a new list: the built-in well-known resolvers if builtin, and no
 * extra entries. */
void doh_reset(bool builtin);

/* Add a resolver from its dotted-quad text. An invalid address (or a full
 * list) is ignored and logged at info level; false is returned then. */
bool doh_add(const char *text);

/* true if ip (host order) is on the list */
bool doh_match(uint32_t ip);

/* number of extra entries, for tests */
int doh_extra_count(void);

#endif
