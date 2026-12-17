/* SPDX-License-Identifier: ISC */
#include <string.h>

#include "dnsmap.h"
#include "dnsparse.h"
#include "label.h"
#include "learn.h"
#include "store.h"

int
learn_dns(uint64_t client, const uint8_t *dns, size_t len, time_t now)
{
	static struct dns_result res;
	int i;

	if (dns_parse_reply(dns, len, &res) <= 0)
		return 0;

	for (i = 0; i < res.n; i++) {
		const struct dns_addr *a = &res.a[i];
		struct cs_addr ip;

		if (a->family == 4) {
			uint32_t v = ((uint32_t)a->addr[0] << 24) | ((uint32_t)a->addr[1] << 16) |
			             ((uint32_t)a->addr[2] << 8) | a->addr[3];

			addr_from4(&ip, v);
		}
		else {
			addr_from6(&ip, a->addr);
		}

		dnsmap_add(client, &ip, res.qname, now);

		/* rows opened before this answer was seen carry the bare address */
		if (client)
			store_relabel_ip(client, &ip, res.qname);
	}

	return res.n;
}

void
learn_sni(uint64_t client, const struct cs_addr *server, const char *name, time_t now)
{
	const char *label;

	dnsmap_add_sni(client, server, name, now);

	label = label_lookup(client, server, now);
	if (label && client)
		store_relabel_ip(client, server, label);
}
