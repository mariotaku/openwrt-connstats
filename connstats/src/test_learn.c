/* SPDX-License-Identifier: ISC */
/* Host test of what the NFLOG readers do with a packet: DNS replies (A and
 * AAAA, over IPv4 or IPv6 transport) and TLS ClientHellos (IPv4 or IPv6) end
 * up in the name maps under the device, and rename the bare rows. The device
 * identity of the client comes from ident.c in the daemon; here it is given.
 * Test data: 2001:db8::/32, 192.0.2.x, 02:00:00:xx MACs, example.com names. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "connstats.h"
#include "addr.h"
#include "dnsmap.h"
#include "dohlist.h"
#include "label.h"
#include "learn.h"
#include "pkt.h"
#include "sni.h"
#include "store.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

void cs_log_info(const char *fmt, ...) { (void)fmt; }
struct cs_config cfg = { .max_devices = 256, .max_dest = 512 };
static uint64_t unselected;
bool cs_selected(uint64_t id) { return id != unselected; }

#define DEV	0x020000000001ULL	/* one device: 192.0.2.10 and 2001:db8:0:1::10 */
#define OTHER	0x020000000002ULL

static struct cs_addr
A(const char *s)
{
	struct cs_addr a;

	if (!addr_parse(s, &a))
		abort();

	return a;
}

static void put16(uint8_t *p, unsigned v) { p[0] = v >> 8; p[1] = v; }

/* ---- DNS reply builder ---------------------------------------------- */

struct msg {
	uint8_t b[1400];
	size_t n;
};

static size_t
qname(struct msg *m, const char *name)
{
	size_t off = m->n;
	const char *s = name, *e;

	while (*s) {
		e = strchr(s, '.');
		if (!e)
			e = s + strlen(s);
		m->b[m->n++] = e - s;
		memcpy(m->b + m->n, s, e - s);
		m->n += e - s;
		s = *e ? e + 1 : e;
	}

	m->b[m->n++] = 0;
	return off;
}

/* a reply to a query for `name` with the given addresses (text), A or AAAA each */
static void
mkreply(struct msg *m, const char *name, const char *const *ips, int n, int qtype)
{
	int i;
	size_t q;

	memset(m, 0, sizeof(*m));
	put16(m->b, 0x1234);
	put16(m->b + 2, 0x8180);
	put16(m->b + 4, 1);
	put16(m->b + 6, n);
	m->n = 12;
	q = qname(m, name);
	put16(m->b + m->n, qtype); put16(m->b + m->n + 2, 1);
	m->n += 4;

	for (i = 0; i < n; i++) {
		struct cs_addr a = A(ips[i]);
		bool v4 = addr_is4(&a);

		put16(m->b + m->n, 0xc000 | q);
		put16(m->b + m->n + 2, v4 ? 1 : 28);
		put16(m->b + m->n + 4, 1);		/* IN */
		put16(m->b + m->n + 6, 0);		/* TTL 60 */
		put16(m->b + m->n + 8, 60);
		put16(m->b + m->n + 10, v4 ? 4 : 16);
		m->n += 12;
		memcpy(m->b + m->n, v4 ? a.b + 12 : a.b, v4 ? 4 : 16);
		m->n += v4 ? 4 : 16;
	}
}

/* the DNS reply as an IP packet from `src` (port 53) to `dst`, as NFLOG hands it over */
static size_t
wrap(uint8_t *out, const char *src, const char *dst, const struct msg *m)
{
	struct cs_addr s = A(src), d = A(dst);
	size_t ul = 8 + m->n;

	if (addr_is4(&s)) {
		memset(out, 0, 28);
		out[0] = 0x45;
		put16(out + 2, 20 + ul);
		out[9] = 17;
		memcpy(out + 12, s.b + 12, 4);
		memcpy(out + 16, d.b + 12, 4);
		put16(out + 20, 53);
		put16(out + 22, 33333);
		put16(out + 24, ul);
		memcpy(out + 28, m->b, m->n);
		return 20 + ul;
	}

	memset(out, 0, 48);
	out[0] = 0x60;
	put16(out + 4, ul);
	out[6] = 17;
	memcpy(out + 8, s.b, 16);
	memcpy(out + 24, d.b, 16);
	put16(out + 40, 53);
	put16(out + 42, 33333);
	put16(out + 44, ul);
	memcpy(out + 48, m->b, m->n);
	return 40 + ul;
}

/* nflog.c handle_packet() without the client lookup */
static int
feed_dns(uint64_t client, const uint8_t *ip, size_t len, time_t now)
{
	struct cs_addr dst;
	const uint8_t *dns;
	size_t dlen;

	if (!pkt_dns_reply(ip, len, &dst, &dns, &dlen))
		return -1;

	return learn_dns(client, dns, dlen, now);
}

static const struct dest *
find_dest(struct device *d, const char *label)
{
	int i;

	for (i = 0; i < d->ndest; i++)
		if (!strcmp(d->dest[i].label, label))
			return &d->dest[i];

	return NULL;
}

static void
test_dns(void)
{
	struct table *t = store_main();
	struct device *d;
	const struct dest *e;
	uint8_t p[1500];
	struct msg m;
	size_t n;
	time_t now = 100;
	struct cs_addr x6 = A("2001:db8:ffff::10"), y6 = A("2001:db8:ffff::11"), x4 = A("198.51.100.10");
	const char *both[] = { "198.51.100.10", "2001:db8:ffff::10" };
	const char *six[] = { "2001:db8:ffff::11", "2001:db8:ffff::12" };

	dnsmap_clear();
	doh_reset(true);
	store_reset(t, true, 0);

	d = store_get(t, DEV, 0xc000020a, now, NULL);

	/* bare rows of both families, opened before the answers */
	store_account_addr(d, "198.51.100.10", 6, 443, &x4, 1, 1, 1, now);
	store_account_addr(d, "2001:db8:ffff::10", 6, 443, &x6, 1, 2, 2, now);
	store_account_addr(d, "2001:db8:ffff::11", 6, 443, &y6, 1, 4, 4, now);

	/* an AAAA answer over an IPv6 transport (the reply came from a v6 resolver to a v6 client) */
	mkreply(&m, "www.example.com", six, 2, 28);
	n = wrap(p, "2001:db8:53::53", "2001:db8:0:1::10", &m);
	CHECK(feed_dns(DEV, p, n, now) == 2);
	CHECK(!strcmp(label_lookup(DEV, &y6, now), "www.example.com"));
	CHECK(find_dest(d, "www.example.com") && !find_dest(d, "2001:db8:ffff::11"));
	CHECK(find_dest(d, "www.example.com")->conns == 1);

	/* the same device asked over IPv4 for a dual-stack name: the A and the AAAA record name
	 * the v4 and the v6 row at once */
	mkreply(&m, "dual.example.com", both, 2, 1);
	n = wrap(p, "192.0.2.1", "192.0.2.10", &m);
	CHECK(feed_dns(DEV, p, n, now) == 2);
	CHECK(!strcmp(label_lookup(DEV, &x4, now), "dual.example.com"));
	CHECK(!strcmp(label_lookup(DEV, &x6, now), "dual.example.com"));
	e = find_dest(d, "dual.example.com");
	CHECK(e && e->conns == 2 && !find_dest(d, "198.51.100.10") && !find_dest(d, "2001:db8:ffff::10"));

	/* another device: the global name, no per-client entry, its rows are not touched */
	CHECK(!strcmp(label_lookup(OTHER, &x6, now), "dual.example.com"));
	CHECK(dnsmap_count_client() == 4 && dnsmap_count_global() == 4);

	/* an unknown device (client 0): the global map only, nothing renamed */
	{
		const char *one[] = { "2001:db8:ffff::20" };
		struct cs_addr z = A("2001:db8:ffff::20");

		store_account_addr(d, "2001:db8:ffff::20", 6, 443, &z, 1, 1, 1, now);
		mkreply(&m, "ll.example.com", one, 1, 28);
		n = wrap(p, "2001:db8:53::53", "fe80::1234", &m);
		CHECK(feed_dns(0, p, n, now) == 1);
		CHECK(!strcmp(label_lookup(DEV, &z, now), "ll.example.com"));
		CHECK(find_dest(d, "2001:db8:ffff::20"));
		CHECK(dnsmap_count_client() == 4 && dnsmap_count_global() == 5);
	}

	/* garbage and non-replies change nothing */
	CHECK(feed_dns(DEV, p, 10, now) == -1);
	m.b[2] = 0;		/* a query */
	n = wrap(p, "2001:db8:53::53", "2001:db8:0:1::10", &m);
	CHECK(feed_dns(DEV, p, n, now) == 0);
	CHECK(dnsmap_count_global() == 5);

	store_reset(t, true, 0);
	dnsmap_clear();
}

/* ---- ClientHello ---------------------------------------------------- */

static size_t
hello(uint8_t *out, const char *sni)
{
	uint8_t ext[300], body[400];
	size_t el = 0, bl = 0, n = strlen(sni), pos = 0;

	put16(ext + el, 0); el += 2;			/* server_name */
	put16(ext + el, n + 5); el += 2;
	put16(ext + el, n + 3); el += 2;
	ext[el++] = 0;
	put16(ext + el, n); el += 2;
	memcpy(ext + el, sni, n); el += n;

	put16(body + bl, 0x0303); bl += 2;		/* version */
	memset(body + bl, 0x42, 32); bl += 32;		/* random */
	body[bl++] = 0;					/* session id */
	put16(body + bl, 2); bl += 2;
	put16(body + bl, 0x1301); bl += 2;		/* one cipher suite */
	body[bl++] = 1; body[bl++] = 0;			/* compression */
	put16(body + bl, el); bl += 2;
	memcpy(body + bl, ext, el); bl += el;

	out[pos++] = 0x16; out[pos++] = 3; out[pos++] = 1;
	put16(out + pos, bl + 4); pos += 2;
	out[pos++] = 1;
	out[pos++] = 0;
	put16(out + pos, bl); pos += 2;
	memcpy(out + pos, body, bl);
	return pos + bl;
}

static size_t
tcp_wrap(uint8_t *out, const char *src, const char *dst, const uint8_t *pl, size_t plen)
{
	struct cs_addr s = A(src), d = A(dst);
	size_t base;

	if (addr_is4(&s)) {
		memset(out, 0, 40);
		out[0] = 0x45;
		put16(out + 2, 40 + plen);
		out[9] = 6;
		memcpy(out + 12, s.b + 12, 4);
		memcpy(out + 16, d.b + 12, 4);
		base = 20;
	}
	else {
		memset(out, 0, 60);
		out[0] = 0x60;
		put16(out + 4, 20 + plen);
		out[6] = 6;
		memcpy(out + 8, s.b, 16);
		memcpy(out + 24, d.b, 16);
		base = 40;
	}

	put16(out + base, 40000);
	put16(out + base + 2, 443);
	out[base + 12] = 0x50;
	out[base + 13] = 0x18;
	memcpy(out + base + 20, pl, plen);
	return base + 20 + plen;
}

/* nflog.c handle_sni_packet() without the client lookup */
static int
feed_sni(uint64_t client, const uint8_t *ip, size_t len, time_t now)
{
	static struct sni_hit hit;

	if (!sni_packet(ip, len, now, &hit))
		return 0;

	learn_sni(client, &hit.key.dst, hit.name, now);
	return 1;
}

static void
test_sni(void)
{
	struct table *t = store_main();
	struct device *d;
	uint8_t h[600], p[900];
	size_t hn, n;
	time_t now = 200;
	struct cs_addr s6 = A("2001:db8:ffff::30"), s4 = A("198.51.100.30"), r6 = A("2001:4860:4860::8888");

	dnsmap_clear();
	doh_reset(true);
	store_reset(t, true, 0);
	sni_clear();
	d = store_get(t, DEV, 0xc000020a, now, NULL);

	/* over IPv6: the bare row is renamed, the name goes to the SNI map */
	store_account_addr(d, "2001:db8:ffff::30", 6, 443, &s6, 1, 1, 1, now);
	hn = hello(h, "tls6.example.com");
	n = tcp_wrap(p, "2001:db8:0:1::10", "2001:db8:ffff::30", h, hn);
	CHECK(feed_sni(DEV, p, n, now) == 1);
	CHECK(!strcmp(dnsmap_lookup_sni(DEV, &s6, now), "tls6.example.com"));
	CHECK(find_dest(d, "tls6.example.com") && !find_dest(d, "2001:db8:ffff::30"));
	CHECK(dnsmap_lookup(DEV, &s6, now) == NULL);

	/* over IPv4, same device */
	store_account_addr(d, "198.51.100.30", 6, 443, &s4, 1, 1, 1, now);
	hn = hello(h, "tls4.example.com");
	n = tcp_wrap(p, "192.0.2.10", "198.51.100.30", h, hn);
	CHECK(feed_sni(DEV, p, n, now) == 1);
	CHECK(find_dest(d, "tls4.example.com") && !find_dest(d, "198.51.100.30"));

	/* a DNS name the device looked up wins over a later SNI for the same v6 address */
	{
		struct cs_addr y = A("2001:db8:ffff::31");

		dnsmap_add(DEV, &y, "dns.example.com", now);
		store_account_addr(d, "dns.example.com", 6, 443, &y, 1, 1, 1, now);
		hn = hello(h, "other.example.com");
		n = tcp_wrap(p, "2001:db8:0:1::10", "2001:db8:ffff::31", h, hn);
		CHECK(feed_sni(DEV, p, n, now) == 1);
		CHECK(!strcmp(label_lookup(DEV, &y, now), "dns.example.com"));
		CHECK(!find_dest(d, "other.example.com"));
	}

	/* a resolver's own address: the SNI of a DoH connection beats the resolver table */
	store_account_addr(d, "dns.google", 6, 443, &r6, 1, 1, 1, now);
	hn = hello(h, "dns.google.example.com");
	n = tcp_wrap(p, "2001:db8:0:1::10", "2001:4860:4860::8888", h, hn);
	CHECK(feed_sni(DEV, p, n, now) == 1);
	CHECK(!strcmp(label_lookup(DEV, &r6, now), "dns.google.example.com"));
	CHECK(!strcmp(label_lookup(OTHER, &r6, now), "dns.google.example.com"));	/* global fallback */

	/* a truncated or odd IPv6 packet: no name, no crash */
	n = tcp_wrap(p, "2001:db8:0:1::10", "2001:db8:ffff::32", h, hn);
	CHECK(feed_sni(DEV, p, 50, now) == 0);
	p[6] = 44;				/* a fragment header where the TCP header is */
	CHECK(feed_sni(DEV, p, n, now) == 0);

	store_reset(t, true, 0);
	dnsmap_clear();
	sni_clear();
}

static void
test_untracked(void)
{
	struct cs_addr a = A("198.51.100.77");
	time_t now = 1000;

	/* an unselected device keeps no per-client names, the global pool still learns */
	dnsmap_clear();
	unselected = OTHER;
	dnsmap_add(OTHER, &a, "other.example.com", now);
	dnsmap_add_sni(OTHER, &a, "sni.example.com", now);
	CHECK(dnsmap_count_client() == 0 && dnsmap_count_sni() == 0);
	CHECK(dnsmap_count_global() == 1 && dnsmap_count_sni_global() == 1);
	CHECK(!strcmp(dnsmap_lookup(DEV, &a, now), "other.example.com"));
	CHECK(!strcmp(dnsmap_lookup_sni(DEV, &a, now), "sni.example.com"));

	/* a selected one still gets its own entry, which wins over the global one */
	dnsmap_add(DEV, &a, "dev.example.com", now);
	CHECK(dnsmap_count_client() == 1);
	CHECK(!strcmp(dnsmap_lookup(DEV, &a, now), "dev.example.com"));
	CHECK(!strcmp(dnsmap_lookup(OTHER, &a, now), "dev.example.com"));	/* global, newest */

	unselected = 0;
	dnsmap_clear();
}

int main(void)
{
	test_untracked();
	test_dns();
	test_sni();

	printf("test_learn: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
