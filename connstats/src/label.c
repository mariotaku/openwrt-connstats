/* SPDX-License-Identifier: ISC */
#include <stddef.h>

#include "dnsmap.h"
#include "dohlist.h"
#include "label.h"

const char *
label_lookup(uint32_t client, uint32_t ip, time_t now)
{
	const char *n = dnsmap_lookup4(client, ip, now);

	if (!n)
		n = dnsmap_lookup_sni4(client, ip, now);

	if (!n)
		n = doh_label(ip);

	return n;
}
