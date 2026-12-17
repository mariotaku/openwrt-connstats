/* SPDX-License-Identifier: ISC */
/* Host test of flow_event(): IPv4 and IPv6 flows, LAN detection through the
 * neighbour table, device identity of IPv6 sources (incl. EUI-64 and the
 * per-extender bucket), mixed rows, flowset with IPv6. Test data only:
 * 2001:db8::/32 (RFC 3849), 192.0.2.0/24 and 198.51.100.0/24 (RFC 5737),
 * MACs 02:00:00:xx. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <arpa/inet.h>

#include "connstats.h"
#include "addr.h"
#include "dnsmap.h"
#include "dohlist.h"
#include "flow.h"
#include "flowset.h"
#include "neigh.h"
#include "store.h"
#include "seen.h"
#include "ident.h"

struct cs_config cfg;
void cs_log_info(const char *fmt, ...) { (void)fmt; }

static time_t now_mono = 1000;
time_t cs_mono(void) { return now_mono; }

/* LAN: 192.0.2.0/24, the router is .1 and has 2001:db8:0:1::1 */
bool cs_is_lan(uint32_t ip) { return (ip >> 8) == 0xc00002; }
bool cs_is_router(uint32_t ip) { return ip == 0xc0000201; }
static uint8_t router6[16];
bool cs_is_router6(const uint8_t ip[16]) { return !memcmp(ip, router6, 16); }
bool cs_is_lan_if(int ifindex) { return ifindex == 2; }

/* ---- fake neighbour tables ---------------------------------------- */

static struct { uint32_t ip; uint8_t mac[6]; } arp[16];
static int n_arp;
static struct { uint8_t ip[16]; uint8_t mac[6]; } nd6[32], pend6[8];
static int n_nd6, n_pend6;
static unsigned int gen = 1;
static int polls;

static void
mac_of(uint8_t mac[6], int hi, int lo)
{
	memcpy(mac, (uint8_t[]){ 0x02, 0x00, 0x00, 0x00, hi, lo }, 6);
}

static void
set_arp(const char *ip, int hi, int lo)
{
	struct in_addr a;

	inet_pton(AF_INET, ip, &a);
	arp[n_arp].ip = ntohl(a.s_addr);
	mac_of(arp[n_arp].mac, hi, lo);
	n_arp++;
}

static void
set_nd6(const char *ip, int hi, int lo, bool pending)
{
	if (pending) {
		inet_pton(AF_INET6, ip, pend6[n_pend6].ip);
		mac_of(pend6[n_pend6].mac, hi, lo);
		n_pend6++;
	}
	else {
		inet_pton(AF_INET6, ip, nd6[n_nd6].ip);
		mac_of(nd6[n_nd6].mac, hi, lo);
		n_nd6++;
	}
}

void neigh_poll(int min_age)
{
	(void)min_age;
	polls++;
	gen++;

	/* the re-dump finds what was not there before */
	while (n_pend6) {
		nd6[n_nd6++] = pend6[--n_pend6];
	}
}
unsigned int neigh_generation(void) { return gen; }
size_t neigh_count(void) { return n_arp; }
void neigh_foreach(void (*cb)(uint32_t, const uint8_t[6], void *), void *a)
{
	int i;

	for (i = 0; i < n_arp; i++)
		cb(arp[i].ip, arp[i].mac, a);
}
bool neigh6_find(const uint8_t ip[16], uint8_t mac[6])
{
	int i;

	for (i = 0; i < n_nd6; i++) {
		if (!memcmp(nd6[i].ip, ip, 16)) {
			memcpy(mac, nd6[i].mac, 6);
			return true;
		}
	}

	return false;
}
void neigh6_foreach(void (*cb)(const uint8_t[16], const uint8_t[6], void *), void *a)
{
	int i;

	for (i = 0; i < n_nd6; i++)
		cb(nd6[i].ip, nd6[i].mac, a);
}

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

#define MAC(a, b) (0x020000000000ULL | ((uint64_t)(a) << 8) | (b))

static char leasepath[400];

static void
write_leases(const char *text)
{
	FILE *f = fopen(leasepath, "w");

	fputs(text, f);
	fclose(f);
}

/* ---- helpers -------------------------------------------------------- */

static uint32_t next_id = 5000;

static struct ct_flow
flow(const char *src, const char *dst, uint16_t port, enum flow_kind kind,
     uint64_t out, uint64_t in, uint32_t id)
{
	struct ct_flow f;

	memset(&f, 0, sizeof(f));
	CHECK(addr_parse(src, &f.src));
	CHECK(addr_parse(dst, &f.dst));
	f.v6 = !addr_is4(&f.src);
	f.proto = 6;
	f.dport = port;
	f.out_bytes = out;
	f.in_bytes = in;
	f.kind = kind;
	f.id = id ? id : next_id++;

	return f;
}

static void
fire(const char *src, const char *dst, uint16_t port, enum flow_kind kind,
     uint64_t out, uint64_t in, uint32_t id)
{
	struct ct_flow f = flow(src, dst, port, kind, out, in, id);

	flow_event(&f);
}

static void
reset_all(void)
{
	store_reset(store_main(), true, 0);
	flowset_clear();
	seen_clear();
}

static struct device *
dev(uint64_t id)
{
	return store_find(store_main(), id);
}

static const struct dest *
dest_of(struct device *d, const char *label)
{
	int i;

	for (i = 0; d && i < d->ndest; i++)
		if (!strcmp(d->dest[i].label, label))
			return &d->dest[i];

	return NULL;
}

static bool
has_ip(const struct dest *e, const char *text)
{
	struct cs_addr want, a;
	int k;

	addr_parse(text, &want);
	for (k = 0; e && k < e->nips; k++) {
		dest_ip(e, k, &a);
		if (addr_eq(&a, &want))
			return true;
	}

	return false;
}

/* ---- tests ---------------------------------------------------------- */

static void
test_v6_basic(void)
{
	struct device *d;
	const struct dest *e;
	uint64_t via;

	reset_all();

	/* device A has a lease and an IPv4 address; its IPv6 address is a
	 * neighbour with the same MAC */
	set_arp("192.0.2.10", 0xaa, 0x01);
	set_nd6("2001:db8:0:1::10", 0xaa, 0x01, false);
	write_leases("9999 02:00:00:00:aa:01 192.0.2.10 devA *\n");
	ident_set_lease_path(leasepath);
	ident_poll();

	/* IPv4 flow, then IPv6: one device row, one table */
	fire("192.0.2.10", "198.51.100.7", 443, FLOW_NEW, 100, 1000, 0);
	fire("2001:db8:0:1::10", "2001:db8:ffff::7", 443, FLOW_NEW, 200, 2000, 0);

	CHECK(store_main()->ndev == 1);
	d = dev(MAC(0xaa, 0x01));
	CHECK(d != NULL);
	CHECK(d && d->conns == 2 && d->bytes_out == 300 && d->bytes_in == 3000);
	CHECK(d && d->ndest == 2);
	CHECK(d && d->ip == 0xc000020a);	/* an IPv6 flow leaves the IPv4 address alone */

	e = dest_of(d, "198.51.100.7");
	CHECK(e && e->conns == 1 && e->bytes_out == 100 && !e->wide);
	e = dest_of(d, "2001:db8:ffff::7");
	CHECK(e && e->conns == 1 && e->bytes_out == 200 && e->wide && e->nips == 1);
	CHECK(has_ip(e, "2001:db8:ffff::7"));

	/* ICMPv6 has its own name */
	{
		char pn[16];

		CHECK(!strcmp(proto_name(58, pn, sizeof(pn)), "icmpv6"));
	}

	/* the same device on the same row, by its MAC, also for ident */
	CHECK(ident_resolve6((uint8_t[16]){ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x10 }, &via) == MAC(0xaa, 0x01));
	CHECK(via == 0);
	CHECK(seen_get(MAC(0xaa, 0x01), NULL, NULL));
}

static void
test_v6_filters(void)
{
	long before;

	reset_all();
	set_arp("192.0.2.10", 0xaa, 0x01);
	set_nd6("2001:db8:0:1::10", 0xaa, 0x01, false);
	set_nd6("2001:db8:0:1::11", 0xaa, 0x02, false);
	set_nd6("fd00:db8::10", 0xaa, 0x03, false);
	ident_poll();

	/* not a neighbour: from outside, or the router's own */
	fire("2001:db8:eeee::1", "2001:db8:ffff::7", 443, FLOW_NEW, 1, 1, 0);
	fire("2001:db8:0:1::1", "2001:db8:ffff::7", 443, FLOW_NEW, 1, 1, 0);
	/* link-local source */
	fire("fe80::10", "2001:db8:ffff::7", 443, FLOW_NEW, 1, 1, 0);
	CHECK(store_main()->ndev == 0);

	/* to the router, to a LAN neighbour, to ULA, link-local, multicast */
	fire("2001:db8:0:1::10", "2001:db8:0:1::1", 443, FLOW_NEW, 1, 1, 0);
	fire("2001:db8:0:1::10", "2001:db8:0:1::11", 443, FLOW_NEW, 1, 1, 0);
	fire("2001:db8:0:1::10", "fd00:db8::99", 443, FLOW_NEW, 1, 1, 0);
	fire("2001:db8:0:1::10", "fe80::99", 443, FLOW_NEW, 1, 1, 0);
	fire("2001:db8:0:1::10", "ff02::fb", 5353, FLOW_NEW, 1, 1, 0);
	fire("2001:db8:0:1::10", "::", 443, FLOW_NEW, 1, 1, 0);
	CHECK(store_main()->ndev == 0);

	/* a ULA LAN host reaching the Internet counts */
	fire("fd00:db8::10", "2001:db8:ffff::7", 443, FLOW_NEW, 5, 5, 0);
	CHECK(store_main()->ndev == 1 && dev(MAC(0xaa, 0x03)));

	/* a miss re-dumps the neighbour table, at most once a second */
	now_mono += 2;
	before = polls;
	fire("2001:db8:0:1::50", "2001:db8:ffff::7", 443, FLOW_NEW, 1, 1, 0);
	CHECK(polls == before + 1);
	fire("2001:db8:0:1::51", "2001:db8:ffff::7", 443, FLOW_NEW, 1, 1, 0);
	CHECK(polls == before + 1);
	now_mono += 2;
	set_nd6("2001:db8:0:1::52", 0xaa, 0x04, true);
	fire("2001:db8:0:1::52", "2001:db8:ffff::7", 443, FLOW_NEW, 7, 7, 0);
	CHECK(polls == before + 2);
	CHECK(dev(MAC(0xaa, 0x04)) && dev(MAC(0xaa, 0x04))->bytes_out == 7);
}

static void
test_dns_bypass(void)
{
	struct device *d;

	reset_all();
	ident_poll();

	/* port 53 to something other than the router: counted, flagged */
	fire("2001:db8:0:1::10", "2001:db8:ffff::53", 53, FLOW_NEW, 10, 10, 0);
	d = dev(MAC(0xaa, 0x01));
	CHECK(d && (d->bypass & BYP_DNS));
	CHECK(d && !strcmp(d->reason[0], "dns:2001:db8:ffff::53"));

	/* to the router (its global or link-local address): nothing */
	reset_all();
	fire("2001:db8:0:1::10", "2001:db8:0:1::1", 53, FLOW_NEW, 10, 10, 0);
	CHECK(store_main()->ndev == 0);
}

/* what nflog.c learns from a DNS answer to the device `id` */
static void
name_for(uint64_t id, const char *ip, const char *name)
{
	struct cs_addr a;

	CHECK(addr_parse(ip, &a));
	dnsmap_add(id, &a, name, cs_mono());
}

static void
sni_for(uint64_t id, const char *ip, const char *name)
{
	struct cs_addr a;

	CHECK(addr_parse(ip, &a));
	dnsmap_add_sni(id, &a, name, cs_mono());
}

/* IPv6 destinations are named like IPv4 ones: by what the device looked up
 * (over either transport: the key is the device), by the server name it sent,
 * by the resolver table; DNS before SNI before resolver */
static void
test_names6(void)
{
	struct device *d;
	const struct dest *e;

	reset_all();
	dnsmap_clear();
	doh_reset(true);
	ident_poll();

	/* the device's lookup of a name (its answer carried an AAAA record) */
	name_for(MAC(0xaa, 0x01), "2001:db8:ffff::10", "dns6.example.com");
	fire("2001:db8:0:1::10", "2001:db8:ffff::10", 443, FLOW_NEW, 5, 6, 0);
	d = dev(MAC(0xaa, 0x01));
	e = d ? dest_of(d, "dns6.example.com") : NULL;
	CHECK(e && e->conns == 1 && has_ip(e, "2001:db8:ffff::10") && d->ndest == 1);

	/* the same device's flow from its IPv4 side finds the same maps; another
	 * device does not see a per-client name, only the global one */
	fire("192.0.2.10", "198.51.100.10", 443, FLOW_NEW, 1, 1, 0);
	CHECK(d->ndest == 2 && dest_of(d, "198.51.100.10"));
	name_for(MAC(0xaa, 0x01), "198.51.100.10", "dns6.example.com");
	fire("192.0.2.10", "198.51.100.10", 443, FLOW_NEW, 1, 1, 0);
	e = dest_of(d, "dns6.example.com");
	CHECK(e && e->conns == 2 && e->nips == 2);

	/* SNI names an address nothing looked up; DNS wins over it */
	sni_for(MAC(0xaa, 0x01), "2001:db8:ffff::11", "tls6.example.com");
	fire("2001:db8:0:1::10", "2001:db8:ffff::11", 443, FLOW_NEW, 1, 1, 0);
	CHECK(dest_of(d, "tls6.example.com") && !dest_of(d, "2001:db8:ffff::11"));
	sni_for(MAC(0xaa, 0x01), "2001:db8:ffff::10", "ignored.example.com");
	fire("2001:db8:0:1::10", "2001:db8:ffff::10", 443, FLOW_NEW, 1, 1, 0);
	CHECK(!dest_of(d, "ignored.example.com") && dest_of(d, "dns6.example.com")->conns == 3);

	/* nothing known: the bare address */
	fire("2001:db8:0:1::10", "2001:db8:ffff::12", 443, FLOW_NEW, 1, 1, 0);
	CHECK(dest_of(d, "2001:db8:ffff::12"));
}

/* plain DNS or DoH to a well-known resolver over IPv6: the bypass flag with an
 * IPv6 reason, and the resolver's name as the label */
static void
test_resolvers6(void)
{
	struct device *d;
	struct ct_flow f;

	reset_all();
	dnsmap_clear();
	doh_reset(true);
	ident_poll();

	fire("2001:db8:0:1::10", "2001:4860:4860::8888", 443, FLOW_NEW, 10, 10, 0);
	d = dev(MAC(0xaa, 0x01));
	CHECK(d && (d->bypass & BYP_DOH) && !strcmp(d->reason[2], "doh:2001:4860:4860::8888"));
	CHECK(d && dest_of(d, "dns.google"));
	CHECK(d && !(d->bypass & BYP_DNS));

	/* port 53 over UDP to a v6 resolver: DNS bypass, named as the resolver */
	f = flow("2001:db8:0:1::10", "2606:4700:4700::1111", 53, FLOW_NEW, 3, 3, 0);
	f.proto = 17;
	flow_event(&f);
	CHECK((d->bypass & BYP_DNS) && !strcmp(d->reason[0], "dns:2606:4700:4700::1111"));
	CHECK(dest_of(d, "one.one.one.one"));

	/* 443 to an address that is no resolver: no flag */
	reset_all();
	fire("2001:db8:0:1::10", "2001:db8:ffff::99", 443, FLOW_NEW, 1, 1, 0);
	d = dev(MAC(0xaa, 0x01));
	CHECK(d && !d->bypass);

	/* a configured v6 resolver counts too; without the built-in list the others do not */
	reset_all();
	doh_reset(false);
	CHECK(doh_add("2001:db8:d0d::53 doh.example.com"));
	fire("2001:db8:0:1::10", "2001:db8:d0d::53", 443, FLOW_NEW, 1, 1, 0);
	fire("2001:db8:0:1::10", "2001:4860:4860::8888", 443, FLOW_NEW, 1, 1, 0);
	d = dev(MAC(0xaa, 0x01));
	CHECK(d && (d->bypass & BYP_DOH) && !strcmp(d->reason[2], "doh:2001:db8:d0d::53"));
	CHECK(d && dest_of(d, "doh.example.com") && dest_of(d, "2001:4860:4860::8888"));
	doh_reset(true);
}

static void
test_mixed_row(void)
{
	struct device *d;
	const struct dest *e;

	reset_all();
	ident_poll();

	/* one name, an IPv4 and an IPv6 address: one row holding both */
	name_for(MAC(0xaa, 0x01), "198.51.100.53", "dns.example");
	name_for(MAC(0xaa, 0x01), "2001:db8:53::53", "dns.example");
	fire("192.0.2.10", "198.51.100.53", 443, FLOW_NEW, 1, 1, 0);
	fire("2001:db8:0:1::10", "2001:db8:53::53", 443, FLOW_NEW, 2, 2, 0);

	d = dev(MAC(0xaa, 0x01));
	CHECK(d && d->ndest == 1);
	e = dest_of(d, "dns.example");
	CHECK(e && e->conns == 2 && e->nips == 2 && e->wide);
	CHECK(has_ip(e, "198.51.100.53") && has_ip(e, "2001:db8:53::53"));
}

static void
test_flowset6(void)
{
	struct device *d;
	const struct dest *e;

	reset_all();
	ident_poll();

	/* NEW counts the connection, a later dump only adds bytes */
	fire("2001:db8:0:1::10", "2001:db8:ffff::9", 443, FLOW_NEW, 0, 0, 7001);
	fire("2001:db8:0:1::10", "2001:db8:ffff::9", 443, FLOW_DUMP, 100, 200, 7001);
	fire("2001:db8:0:1::10", "2001:db8:ffff::9", 443, FLOW_DUMP, 10, 20, 7001);
	fire("2001:db8:0:1::10", "2001:db8:ffff::9", 443, FLOW_DESTROY, 1, 2, 7001);
	d = dev(MAC(0xaa, 0x01));
	e = dest_of(d, "2001:db8:ffff::9");
	CHECK(e && e->conns == 1 && e->bytes_out == 111 && e->bytes_in == 222);
	CHECK(flowset_count() == 0);

	/* a flow whose NEW was never seen: counted once, on its first bytes */
	fire("2001:db8:0:1::10", "2001:db8:ffff::a", 443, FLOW_DUMP, 0, 0, 7002);	/* idle: nothing */
	CHECK(!dest_of(d, "2001:db8:ffff::a"));
	fire("2001:db8:0:1::10", "2001:db8:ffff::a", 443, FLOW_DUMP, 5, 5, 7002);
	fire("2001:db8:0:1::10", "2001:db8:ffff::a", 443, FLOW_DUMP, 5, 5, 7002);
	e = dest_of(d, "2001:db8:ffff::a");
	CHECK(e && e->conns == 1 && e->bytes_out == 10);
	CHECK(flowset_count() == 1);

	/* after a restart with state, an IPv6 flow found by the first dump is
	 * remembered, not counted again */
	flowset_clear();
	flowset_adopt(true);
	fire("2001:db8:0:1::10", "2001:db8:ffff::a", 443, FLOW_DUMP, 5, 5, 7002);
	flowset_adopt(false);
	CHECK(flowset_count() == 1);
	e = dest_of(d, "2001:db8:ffff::a");
	CHECK(e && e->conns == 1 && e->bytes_out == 15);
}

static void
test_extender(void)
{
	struct device *d;
	uint64_t via, bucket = ID_V6BUCKET | MAC(0xed, 0x48);
	char s[32];

	reset_all();
	n_arp = n_nd6 = 0;
	memset(arp, 0, sizeof(arp));

	/* leased devices behind an extender show the extender's MAC in the
	 * neighbour table: phone (bb:01) and a TV (bb:02) */
	set_arp("192.0.2.3", 0xed, 0x40);
	set_arp("192.0.2.20", 0xed, 0x48);
	set_arp("192.0.2.21", 0xed, 0x48);
	now_mono += 5;
	write_leases("9999 02:00:00:00:ed:40 192.0.2.3 extender *\n"
	             "9999 02:00:00:00:bb:01 192.0.2.20 phone *\n"
	             "9999 02:00:00:00:bb:02 192.0.2.21 tv *\n");
	ident_poll();
	CHECK(ident_resolve(0xc0000214, &via) == MAC(0xbb, 0x01) && via == MAC(0xed, 0x48));

	/* IPv6 addresses of those devices, all on the extender's MAC:
	 *  - EUI-64 of the phone's MAC (02:00:00:00:bb:01 -> 00:00:00:ff:fe:00:bb:01)
	 *  - EUI-64 of a MAC nobody knows
	 *  - a privacy address */
	set_nd6("2001:db8:0:1:0:ff:fe00:bb01", 0xed, 0x48, false);
	set_nd6("2001:db8:0:1:0:ff:fe00:cc09", 0xed, 0x48, false);
	set_nd6("2001:db8:0:1:6f3b:9a66:8626:dc88", 0xed, 0x48, false);
	/* and a device with its own MAC on the LAN, known only to the
	 * neighbour table */
	set_nd6("2001:db8:0:1:1111:2222:3333:4444", 0xdd, 0x07, false);

	fire("2001:db8:0:1:0:ff:fe00:bb01", "2001:db8:ffff::1", 443, FLOW_NEW, 10, 100, 0);
	fire("2001:db8:0:1:0:ff:fe00:cc09", "2001:db8:ffff::2", 443, FLOW_NEW, 20, 200, 0);
	fire("2001:db8:0:1:6f3b:9a66:8626:dc88", "2001:db8:ffff::3", 443, FLOW_NEW, 40, 400, 0);
	fire("2001:db8:0:1:1111:2222:3333:4444", "2001:db8:ffff::4", 443, FLOW_NEW, 80, 800, 0);

	/* the phone: its own row, via the extender */
	d = dev(MAC(0xbb, 0x01));
	CHECK(d && d->conns == 1 && d->bytes_out == 10 && d->via == MAC(0xed, 0x48));
	/* unknown EUI-64 and privacy address: one bucket for the extender */
	d = dev(bucket);
	CHECK(d && d->conns == 2 && d->bytes_out == 60 && d->bytes_in == 600 && d->ndest == 2);
	store_id_str(bucket, s, sizeof(s));
	CHECK(!strcmp(s, "v6:02:00:00:00:ed:48"));
	{
		uint64_t back;

		CHECK(store_id_parse(s, &back) && back == bucket);
		CHECK(!store_id_parse("v6:192.0.2.1", &back));
		CHECK(store_id_parse("02:00:00:00:ed:48", &back) && back == MAC(0xed, 0x48));
	}
	/* the extender's own row was not touched, and the bucket is no device
	 * of the presence map */
	CHECK(!dev(MAC(0xed, 0x40)) && !dev(MAC(0xed, 0x48)));
	CHECK(!seen_get(bucket, NULL, NULL));
	CHECK(seen_get(MAC(0xbb, 0x01), NULL, NULL));
	/* a device behind no extender: its neighbour MAC */
	d = dev(MAC(0xdd, 0x07));
	CHECK(d && d->bytes_out == 80 && d->via == 0);
	CHECK(store_main()->ndev == 3);

	/* the phone's global IPv6 addresses: only the EUI-64 one */
	{
		uint8_t out[4][16];

		CHECK(ident_ip6s(MAC(0xbb, 0x01), out, 4) == 1);
		CHECK(ident_ip6s(bucket, out, 4) == 2);
	}

	/* selection applies to the resolved identity; the bucket follows the
	 * extender's MAC */
	cfg.include_mode = true;
	cfg.n_sel = 1;
	cfg.sel[0] = MAC(0xbb, 0x01);
	CHECK(cs_selected(MAC(0xbb, 0x01)) && !cs_selected(MAC(0xbb, 0x02)));
	CHECK(!cs_selected(bucket));
	cfg.sel[0] = MAC(0xed, 0x48);
	CHECK(cs_selected(bucket) && !cs_selected(MAC(0xbb, 0x01)));
	cfg.include_mode = false;
	CHECK(!cs_selected(bucket) && cs_selected(MAC(0xbb, 0x01)));
	cfg.n_sel = 0;
	cfg.include_mode = false;

	/* an unselected identity is dropped before the store */
	reset_all();
	cfg.include_mode = true;
	cfg.n_sel = 1;
	cfg.sel[0] = MAC(0xbb, 0x01);
	fire("2001:db8:0:1:6f3b:9a66:8626:dc88", "2001:db8:ffff::3", 443, FLOW_NEW, 40, 400, 0);
	CHECK(store_main()->ndev == 0);
	fire("2001:db8:0:1:0:ff:fe00:bb01", "2001:db8:ffff::1", 443, FLOW_NEW, 10, 100, 0);
	CHECK(store_main()->ndev == 1 && dev(MAC(0xbb, 0x01)));
	cfg.n_sel = 0;
	cfg.include_mode = false;
}

int
main(void)
{
	char dir[256];
	const char *tmp = getenv("TMPDIR");

	snprintf(dir, sizeof(dir), "%s/cs_flow_XXXXXX", tmp ? tmp : "/tmp");

	if (!mkdtemp(dir))
		return 1;

	snprintf(leasepath, sizeof(leasepath), "%s/leases", dir);
	inet_pton(AF_INET6, "2001:db8:0:1::1", router6);
	cfg.max_devices = 64;
	cfg.max_dest = 64;
	write_leases("");

	test_v6_basic();
	test_v6_filters();
	test_dns_bypass();
	test_mixed_row();
	test_names6();
	test_resolvers6();
	test_flowset6();
	test_extender();

	store_free(store_main());
	flowset_clear();
	seen_clear();
	unlink(leasepath);
	rmdir(dir);

	printf("flow: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
