/* SPDX-License-Identifier: ISC */
/* One conntrack flow in, one row of the store out (see flow.h). */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "connstats.h"
#include "addr.h"
#include "flow.h"
#include "flowset.h"
#include "ident.h"
#include "dohlist.h"
#include "label.h"
#include "neigh.h"
#include "store.h"
#include "seen.h"

#define IP4(a, b, c, d) (((uint32_t)(a) << 24) | ((b) << 16) | ((c) << 8) | (d))

/* not LAN, private, loopback, link-local, multicast, broadcast/reserved */
static bool
is_remote(uint32_t ip)
{
	if ((ip >> 24) == 0 || (ip >> 24) == 10 || (ip >> 24) == 127)
		return false;

	if ((ip >> 16) == IP4(169, 254, 0, 0) >> 16 || (ip >> 20) == IP4(172, 16, 0, 0) >> 20 ||
	    (ip >> 16) == IP4(192, 168, 0, 0) >> 16)
		return false;

	if ((ip >> 28) >= 0xe)		/* 224/4 multicast, 240/4 reserved + broadcast */
		return false;

	return !cs_is_lan(ip);
}

static bool
v6_global(const uint8_t *ip)
{
	return (ip[0] & 0xe0) == 0x20;
}

/* an address a LAN host can have as its source: global or unique local */
static bool
v6_source_scope(const uint8_t *ip)
{
	return v6_global(ip) || (ip[0] & 0xfe) == 0xfc;
}

/* an address a DNS query can go to: global, unique local or link-local */
static bool
v6_unicast_scope(const uint8_t *ip)
{
	return v6_source_scope(ip) || (ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80);
}

bool
flow_remote6(const uint8_t ip[16])
{
	uint8_t mac[6];

	return v6_global(ip) && !cs_is_router6(ip) && !neigh6_find(ip, mac);
}

/* The IPv6 bucket of an extender is selected like the extender's own MAC. */
bool
cs_selected(uint64_t id)
{
	int i;

	id &= ~ID_V6BUCKET;

	for (i = 0; i < cfg.n_sel; i++)
		if (cfg.sel[i] == id)
			return cfg.include_mode;

	return !cfg.include_mode;
}

/* Hostnames: a static host entry of /etc/config/dhcp, else the lease file;
 * both are held by ident.c. A user alias is not stored in the row: ubus looks
 * it up when it answers, so a changed or removed alias takes effect at once. */
void
cs_apply_hostname(struct device *d)
{
	const char *h = ident_dhcp_name(d->id, d->ip);

	if (h)
		snprintf(d->hostname, sizeof(d->hostname), "%s", h);
}

static void
add_bypass(struct device *d, uint32_t flag, const char *kind, const struct cs_addr *ip)
{
	char buf[64], ipb[INET6_ADDRSTRLEN];

	if (d->bypass & flag)
		return;

	addr_str(ip, ipb, sizeof(ipb));
	snprintf(buf, sizeof(buf), "%s:%s", kind, ipb);
	store_bypass(d, flag, buf);
}

void
flow_event(const struct ct_flow *f)
{
	bool tcpudp = (f->proto == 6 || f->proto == 17);
	bool dns = tcpudp && f->dport == 53;
	bool dot = f->proto == 6 && f->dport == 853;
	bool doh = tcpudp && f->dport == 443 && doh_match_addr(f->dst.b);
	bool v6 = f->v6, remote, bypass_dns;
	uint32_t src4 = 0, dst4 = 0;
	unsigned conns;
	uint64_t id = 0, via = 0;
	struct device *d;
	bool created;
	time_t wall;

	if (!v6) {
		src4 = addr_v4(&f->src);
		dst4 = addr_v4(&f->dst);

		/* cheapest checks first: local side must be LAN */
		if (!cs_is_lan(src4))
			return;

		/* the router's own traffic is out of scope (what leaves from a LAN
		 * address of the router is mostly its own daemons' probes) */
		if (cs_is_router(src4))
			return;

		remote = is_remote(dst4);
		bypass_dns = dns && !cs_is_router(dst4);
	}
	else {
		if (!v6_source_scope(f->src.b) || cs_is_router6(f->src.b))
			return;

		remote = flow_remote6(f->dst.b);
		bypass_dns = dns && v6_unicast_scope(f->dst.b) && !cs_is_router6(f->dst.b);
	}

	if (!remote && !bypass_dns)
		return;

	/* An IPv6 source is a LAN device when it is a neighbour on a LAN
	 * interface; that also tells which device it is. */
	if (v6) {
		id = ident_resolve6(f->src.b, &via);
		if (!id)
			return;
	}

	/* 1 for a NEW event, or for a flow whose NEW was never seen (it predates
	 * the daemon, the table was reset since, or the event was lost) the
	 * first time bytes show up; else 0 */
	conns = f->id ? flowset_event(f->kind, f->id, f->out_bytes || f->in_bytes) :
	        f->kind == FLOW_NEW;

	/* a dump or DESTROY with no new bytes adds nothing (its NEW counted the
	 * connection, and flagged any bypass): no device, row or last_seen */
	if (!conns && !f->out_bytes && !f->in_bytes)
		return;

	/* lease MAC, else unique ARP MAC, else the address (hash lookup) */
	if (!v6)
		id = ident_resolve(src4, &via);

	/* unselected devices are dropped here and never stored */
	/* presence of every LAN device, selected or not: a timestamp only; the
	 * per-extender IPv6 bucket is not a device */
	wall = time(NULL);
	if (!(id & ID_V6BUCKET))
		seen_touch_name(id, src4, wall, ident_name(id, src4));

	if (!cs_selected(id))
		return;

	d = store_get(store_main(), id, src4, wall, &created);
	if (!d)
		return;

	/* an IPv6 flow says nothing about the IPv4 side of the device */
	if (!v6 || via)
		d->via = via;

	if (created)
		cs_apply_hostname(d);

	if (bypass_dns)
		add_bypass(d, BYP_DNS, "dns", &f->dst);

	if (dot)
		add_bypass(d, BYP_DOT, "dot", &f->dst);

	if (doh)
		add_bypass(d, BYP_DOH, "doh", &f->dst);

	if (remote) {
		const char *label = v6 ? doh_label_addr(f->dst.b) :
		                    label_lookup(src4, dst4, cs_mono());
		char ipb[INET6_ADDRSTRLEN];

		if (!label) {
			addr_str(&f->dst, ipb, sizeof(ipb));
			label = ipb;
		}

		store_account_addr(d, label, f->proto, f->dport, &f->dst,
		                   conns, f->out_bytes, f->in_bytes, wall);
	}
}
