/* SPDX-License-Identifier: ISC */
#include <stddef.h>

#include "dnsmap.h"
#include "dohlist.h"
#include "label.h"

const char *
label_lookup(uint64_t client, const struct cs_addr *addr, time_t now)
{
	const char *n = dnsmap_lookup(client, addr, now);

	if (!n)
		n = dnsmap_lookup_sni(client, addr, now);

	if (!n)
		n = doh_label_addr(addr->b);

	return n;
}
