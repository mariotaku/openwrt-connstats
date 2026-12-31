/* SPDX-License-Identifier: ISC */
/* Host test of the label priority (DNS name, TLS server name, resolver name),
 * the bare-row relabelling it feeds, and the save/load of the name maps.
 * Test data: RFC 5737 / 10.0.0.x addresses, example.com names. */
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>

#include "connstats.h"
#include "addr.h"
#include "dnsmap.h"
#include "dohlist.h"
#include "label.h"
#include "store.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

void cs_log_info(const char *fmt, ...) { (void)fmt; }

/* store.c needs these from the daemon */
struct cs_config cfg = { .max_devices = 256, .max_dest = 512 };
static uint64_t unselected;	/* a device with no per-client names */
bool cs_selected(uint64_t id) { return id != unselected; }

static uint32_t
ip(const char *s)
{
	struct in_addr a;

	inet_pton(AF_INET, s, &a);
	return ntohl(a.s_addr);
}

/* the old IPv4 view of the API: a client is "the device that has this address" */
static uint64_t cid(uint32_t c) { return ID_IPFLAG | c; }

static struct cs_addr
a4(uint32_t v)
{
	struct cs_addr a;

	addr_from4(&a, v);
	return a;
}

static struct cs_addr
a6(const char *s)
{
	struct cs_addr a;

	if (!addr_parse(s, &a))
		abort();

	return a;
}

static void add4(uint32_t c, uint32_t x, const char *n, time_t t) { struct cs_addr a = a4(x); dnsmap_add(cid(c), &a, n, t); }
static void sni4(uint32_t c, uint32_t x, const char *n, time_t t) { struct cs_addr a = a4(x); dnsmap_add_sni(cid(c), &a, n, t); }
static const char *lookup4(uint32_t c, uint32_t x, time_t t) { struct cs_addr a = a4(x); return dnsmap_lookup(cid(c), &a, t); }
static const char *lookup_sni4(uint32_t c, uint32_t x, time_t t) { struct cs_addr a = a4(x); return dnsmap_lookup_sni(cid(c), &a, t); }
static const char *label4(uint32_t c, uint32_t x, time_t t) { struct cs_addr a = a4(x); return label_lookup(cid(c), &a, t); }
static int relabel4(uint32_t c, uint32_t x, const char *n) { struct cs_addr a = a4(x); return store_relabel_ip(cid(c), &a, n); }

#define A ip("10.0.0.2")
#define B ip("10.0.0.3")
#define X ip("192.0.2.10")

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
test_priority(void)
{
	time_t now = 100;

	dnsmap_clear();
	doh_reset(true);

	/* nothing known */
	CHECK(label4(A, X, now) == NULL);

	/* 3: resolver table */
	CHECK(!strcmp(label4(A, ip("8.8.8.8"), now), "dns.google"));

	/* 2: SNI beats the resolver name */
	sni4(A, ip("8.8.8.8"), "sni.example.com", now);
	CHECK(!strcmp(label4(A, ip("8.8.8.8"), now), "sni.example.com"));

	/* 1: DNS beats SNI */
	add4(A, ip("8.8.8.8"), "dns.example.com", now);
	CHECK(!strcmp(label4(A, ip("8.8.8.8"), now), "dns.example.com"));

	/* another device: its own DNS map is empty, the global one has the name */
	CHECK(!strcmp(label4(B, ip("8.8.8.8"), now), "dns.example.com"));

	/* SNI alone: own map, then global (weaker than DNS, same shape) */
	sni4(A, X, "tls.example.com", now);
	CHECK(!strcmp(label4(A, X, now), "tls.example.com"));
	CHECK(!strcmp(label4(B, X, now), "tls.example.com"));
	sni4(B, X, "other.example.com", now);
	CHECK(!strcmp(label4(B, X, now), "other.example.com"));
	CHECK(!strcmp(label4(A, X, now), "tls.example.com"));

	/* DNS and SNI are separate maps */
	CHECK(dnsmap_count_sni() == 3 && dnsmap_count_client() == 1);
	CHECK(lookup4(A, X, now) == NULL);

	/* age: both expire after DNSMAP_MAX_AGE */
	CHECK(label4(A, X, now + DNSMAP_MAX_AGE + 1) == NULL);
	CHECK(!strcmp(label4(A, ip("8.8.4.4"), now + DNSMAP_MAX_AGE + 1), "dns.google"));

	/* a reverse name is never a label: nothing in label_lookup reads ptr.c */
	dnsmap_clear();
}

static void
test_relabel(void)
{
	struct table *t = store_main();
	struct device *d;
	time_t now = 100;
	const struct dest *e;

	dnsmap_clear();
	doh_reset(true);
	store_reset(t, true, 0);

	d = store_get(t, cid(A), A, now, NULL);

	/* a row created bare, then the SNI arrives: renamed at once */
	store_account(d, "192.0.2.10", 6, 443, X, 1, 0, 0, now);
	CHECK(find_dest(d, "192.0.2.10"));
	sni4(A, X, "tls.example.com", now);
	CHECK(relabel4(A, X, label4(A, X, now)) == 1);
	e = find_dest(d, "tls.example.com");
	CHECK(e && e->conns == 1 && !find_dest(d, "192.0.2.10"));

	/* a row with a DNS name is not touched by a later SNI: priority 1 */
	store_account(d, "dns.example.com", 6, 443, ip("192.0.2.11"), 1, 0, 0, now);
	add4(A, ip("192.0.2.11"), "dns.example.com", now);
	sni4(A, ip("192.0.2.11"), "tls2.example.com", now);
	CHECK(relabel4(A, ip("192.0.2.11"), label4(A, ip("192.0.2.11"), now)) == 0);
	CHECK(find_dest(d, "dns.example.com") && !find_dest(d, "tls2.example.com"));

	store_reset(t, true, 0);
}

static const char *
lookup_cb(uint64_t client, const struct cs_addr *rip, void *ctx)
{
	(void)ctx;
	return label_lookup(client, rip, 100);
}

static int hooked;
static struct cs_addr hooked_ip;
static uint64_t hooked_dev;

static void
hook(const struct cs_addr *rip, uint64_t devid)
{
	hooked++;
	hooked_ip = *rip;
	hooked_dev = devid;
}

static void
test_sweep(void)
{
	struct table *t = store_main();
	struct device *d;
	const struct dest *e;
	time_t now = 100;

	dnsmap_clear();
	doh_reset(true);
	store_reset(t, true, 0);

	d = store_get(t, cid(A), A, now, NULL);
	store_account(d, "8.8.8.8", 17, 53, ip("8.8.8.8"), 2, 10, 20, now);
	store_account(d, "dns.google", 17, 53, ip("8.8.4.4"), 1, 5, 5, now);
	store_account(d, "192.0.2.20", 6, 443, ip("192.0.2.20"), 1, 7, 7, now);
	store_account(d, "192.0.2.21", 6, 443, ip("192.0.2.21"), 1, 7, 7, now);
	sni4(A, ip("192.0.2.20"), "tls.example.com", now);
	add4(A, ip("192.0.2.21"), "named.example.com", now);
	sni4(A, ip("192.0.2.21"), "ignored.example.com", now);

	CHECK(store_relabel_sweep(t, lookup_cb, NULL) == 3);
	CHECK(!find_dest(d, "8.8.8.8"));
	e = find_dest(d, "dns.google");
	CHECK(e && e->conns == 3 && e->bytes_out == 15 && e->bytes_in == 25);
	CHECK(find_dest(d, "tls.example.com"));
	CHECK(find_dest(d, "named.example.com") && !find_dest(d, "ignored.example.com"));

	/* a row created now for an address with a resolver name never goes bare */
	store_account(d, label4(A, ip("1.1.1.1"), now), 6, 443, ip("1.1.1.1"), 1, 1, 1, now);
	CHECK(find_dest(d, "one.one.one.one"));

	/* still-bare rows are offered to the hook, once per sweep */
	store_account(d, "192.0.2.99", 6, 443, ip("192.0.2.99"), 1, 1, 1, now);
	store_bare_hook = hook;
	hooked = 0;
	store_relabel_sweep(t, lookup_cb, NULL);
	{ struct cs_addr x = a4(ip("192.0.2.99")); CHECK(hooked == 1 && addr_eq(&hooked_ip, &x)); }
	CHECK(hooked_dev == cid(A));
	store_bare_hook = NULL;

	store_reset(t, true, 0);
}

/* Is the name in the device's own table? The global one, which would answer
 * too, gets another name from a device that has none of its own. A hit is a
 * use of the entry: check after the evictions under test. */
static bool
has_own(uint64_t c, uint32_t x, time_t t)
{
	const char *n;

	unselected = cid(ip("10.0.0.99"));
	add4(ip("10.0.0.99"), x, "global.example.com", t);
	unselected = 0;
	n = lookup4(c, x, t);

	return n && strcmp(n, "global.example.com");
}

#define C ip("10.0.0.4")

/* n names of the device c, from address `base` up */
static void
fill(uint32_t c, uint32_t base, int n, time_t t)
{
	int i;

	for (i = 0; i < n; i++)
		add4(c, base + i, "n.example.com", t);
}

static void
test_in_use(void)
{
	time_t t = 1000, h;
	const char *g;

	/* used every hour: stays past a day; unused: gone */
	dnsmap_clear();
	add4(A, X, "used.example.com", t);
	sni4(A, ip("192.0.2.11"), "usedsni.example.com", t);
	add4(A, ip("192.0.2.12"), "idle.example.com", t);
	for (h = 1; h <= 50; h++) {
		CHECK(lookup4(A, X, t + h * 3600) != NULL);
		CHECK(lookup_sni4(A, ip("192.0.2.11"), t + h * 3600) != NULL);
	}
	CHECK(lookup4(A, ip("192.0.2.12"), t + 50 * 3600) == NULL);

	/* an older clock does not take the stamp back */
	CHECK(lookup4(A, X, t) != NULL);
	CHECK(lookup4(A, X, t + 50 * 3600 + DNSMAP_MAX_AGE) != NULL);

	/* a global hit stays alive too, and is not copied to the asker */
	dnsmap_clear();
	add4(A, X, "global.example.com", t);
	sni4(A, X, "globalsni.example.com", t);
	for (h = 1; h <= 50; h++) {
		g = lookup4(B, X, t + h * 3600);
		CHECK(g && !strcmp(g, "global.example.com"));
		CHECK(lookup_sni4(B, X, t + h * 3600) != NULL);
	}
	CHECK(dnsmap_count_client() == 1 && dnsmap_count_sni() == 1);
}

static void
test_eviction(void)
{
	const uint32_t NA = 0xc6336400u, NB = 0xcb007100u, NC = 0x0a640000u;
	const int M = DNSMAP_MAX_ENTRIES;
	time_t t = 1000;
	size_t empty;
	int i, r, own;

	dnsmap_clear();
	empty = dnsmap_mem();

	/* a used entry is not the least recently used one any more */
	fill(A, NA, M, t);
	CHECK(lookup4(A, NA, t) != NULL);
	fill(A, NA + M, 1, t);
	CHECK(has_own(A, NA, t));
	CHECK(!has_own(A, NA + 1, t));
	CHECK(has_own(A, NA + 2, t));

	/* a flooder loses its own oldest, not another device's few */
	dnsmap_clear();
	CHECK(dnsmap_mem() == empty);
	fill(B, NB, 3, t);
	fill(A, NA, M + 100, t);
	CHECK(dnsmap_count_client() == (size_t)M);
	CHECK(!has_own(A, NA, t));
	CHECK(!has_own(A, NA + 102, t));
	CHECK(has_own(A, NA + 103, t));
	for (i = 0; i < 3; i++)
		CHECK(has_own(B, NB + i, t));

	/* a tie: the device that is adding gives up its own, though the
	 * other's are older */
	dnsmap_clear();
	fill(B, NB, M / 2, t);
	fill(A, NA, M / 2, t);
	fill(A, NA + M / 2, 1, t);
	CHECK(!has_own(A, NA, t));
	CHECK(has_own(B, NB, t));

	/* the counts follow replaced names: A has 1000 entries however often
	 * they are renamed, so it is B that makes room for a third device */
	dnsmap_clear();
	fill(B, NB, M - 1000, t);
	fill(A, NA, 1000, t);
	for (r = 0; r < 5; r++)
		for (i = 0; i < 1000; i++)
			add4(A, NA + i, r & 1 ? "a.example.com" : "bb.example.com", t);
	fill(C, NC, 1, t);
	CHECK(has_own(A, NA, t));
	CHECK(!has_own(B, NB, t));

	/* and expired ones */
	dnsmap_clear();
	for (r = 0; r < 5; r++) {
		time_t at = t + r * 2 * DNSMAP_MAX_AGE;

		fill(A, NA, 1000, at);
		for (i = 0; i < 1000; i++)
			CHECK(lookup4(A, NA + i, at + DNSMAP_MAX_AGE + 1) == NULL);
	}
	CHECK(dnsmap_count_client() == 0);
	fill(B, NB, M - 1000, t);
	fill(A, NA, 1000, t);
	fill(C, NC, 1, t);
	CHECK(has_own(A, NA, t));
	CHECK(!has_own(B, NB, t));

	/* and a clear */
	fill(A, NA, M, t);
	dnsmap_clear();
	CHECK(dnsmap_mem() == empty);
	fill(B, NB, M - 1000, t);
	fill(A, NA, 1000, t);
	fill(C, NC, 1, t);
	CHECK(has_own(A, NA, t));
	CHECK(!has_own(B, NB, t));

	/* many devices: every one keeps its entries while one floods */
	dnsmap_clear();
	for (i = 0; i < 40; i++)
		fill(NC + i, NB + i, 1, t);
	fill(A, NA, M, t);
	for (own = 0, i = 0; i < 40; i++)
		own += has_own(NC + i, NB + i, t);
	CHECK(own == 40);

	dnsmap_clear();
}

static void
test_persist(void)
{
	char path[256];
	time_t mono = 50000, wall = 1800000000;
	int fd, n, i;
	char line[256];
	FILE *f;

	snprintf(path, sizeof(path), "%s/test_label_XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(path);

	close(fd);
	dnsmap_clear();

	add4(A, X, "dns.example.com", mono - 100);
	add4(B, X, "dns2.example.com", mono - 200);
	sni4(A, ip("192.0.2.11"), "tls.example.com", mono - 300);
	sni4(B, ip("192.0.2.12"), "old.example.com", mono - DNSMAP_MAX_AGE + 60);

	n = dnsmap_save(path, mono, wall);
	CHECK(n == 7);			/* 2 + 2 client, 1 + 2 global: both lookups of X share a global slot */

	/* load into an empty daemon some time later: still valid entries only */
	{
		size_t c = dnsmap_count_client(), g = dnsmap_count_global();
		size_t s = dnsmap_count_sni(), sg = dnsmap_count_sni_global();

		dnsmap_clear();
		CHECK(dnsmap_count_client() == 0 && dnsmap_count_sni() == 0);

		/* the monotonic clock restarted: mono 20 now */
		n = dnsmap_load(path, 20, wall + 30);
		CHECK(n == 7);
		CHECK(dnsmap_count_client() == c && dnsmap_count_global() == g);
		CHECK(dnsmap_count_sni() == s && dnsmap_count_sni_global() == sg);
		CHECK(!strcmp(lookup4(A, X, 20), "dns.example.com"));
		CHECK(!strcmp(lookup4(B, X, 20), "dns2.example.com"));
		CHECK(!strcmp(lookup_sni4(A, ip("192.0.2.11"), 20), "tls.example.com"));
		CHECK(!strcmp(lookup_sni4(B, ip("192.0.2.12"), 20), "old.example.com"));

		/* absolute expiry survived the clock change: the same instant */
		dnsmap_clear();
		CHECK(dnsmap_load(path, 20, wall + 30) == 7);
		CHECK(lookup_sni4(B, ip("192.0.2.12"), 20 + 31) == NULL);
		CHECK(lookup4(A, X, 20 + DNSMAP_MAX_AGE - 120) == NULL);
		dnsmap_clear();
		CHECK(dnsmap_load(path, 20, wall + 30) == 7);
		CHECK(lookup_sni4(B, ip("192.0.2.12"), 20 + 29) != NULL);
		CHECK(lookup4(A, X, 20 + DNSMAP_MAX_AGE - 140) != NULL);
	}

	/* load much later: expired entries dropped */
	dnsmap_clear();
	n = dnsmap_load(path, 20, wall + DNSMAP_MAX_AGE - 150);
	CHECK(n > 0 && n < 7);
	CHECK(lookup_sni4(B, ip("192.0.2.12"), 20) == NULL);
	CHECK(lookup4(A, X, 20) != NULL);
	dnsmap_clear();
	CHECK(dnsmap_load(path, 20, wall + 2 * DNSMAP_MAX_AGE) == 0);
	CHECK(dnsmap_count_global() == 0);

	/* LRU order survives: the most recent entry is evicted last */
	dnsmap_clear();
	for (i = 0; i < DNSMAP_MAX_ENTRIES; i++)
		add4(A, 0xc0000200u + 0x10000 * 0 + i, "n.example.com", mono + i);
	n = dnsmap_save(path, mono + DNSMAP_MAX_ENTRIES, wall);
	/* per-client in full, of the global table the newest */
	CHECK(n == DNSMAP_MAX_ENTRIES + DNSMAP_SAVE_MAX);
	dnsmap_clear();
	CHECK(dnsmap_load(path, mono, wall) == DNSMAP_MAX_ENTRIES + DNSMAP_SAVE_MAX);
	CHECK(dnsmap_count_client() == DNSMAP_MAX_ENTRIES);
	CHECK(dnsmap_count_global() == DNSMAP_SAVE_MAX);
	CHECK(lookup4(A, 0xc0000200u + DNSMAP_MAX_ENTRIES - 1, mono + DNSMAP_MAX_ENTRIES) != NULL);
	CHECK(lookup4(A, 0xc0000200u, mono + DNSMAP_MAX_ENTRIES) != NULL);

	/* a quiet device's old name survives a restart behind a busy one */
	dnsmap_clear();
	add4(B, X, "quiet.example.com", mono - 80000);
	for (i = 1; i < DNSMAP_MAX_ENTRIES; i++)
		add4(A, 0xc6336400u + i, "n.example.com", mono);
	CHECK(dnsmap_save(path, mono, wall) == DNSMAP_MAX_ENTRIES + DNSMAP_SAVE_MAX);
	dnsmap_clear();
	CHECK(dnsmap_load(path, mono, wall) == DNSMAP_MAX_ENTRIES + DNSMAP_SAVE_MAX);
	CHECK(has_own(B, X, mono));

	/* missing file */
	CHECK(dnsmap_load("/nonexistent/test_label", mono, wall) == -ENOENT);

	/* damaged files: dropped lines, no crash, nothing absurd */
	f = fopen(path, "w");
	fputs("connstats-dnsmap 2\n", f);
	fputs("D 281475144482818 00000000000000000000ffffc000020a 1800000100 good.example.com\n", f);
	fputs("D 281475144482818 00000000000000000000ffffc000020b 1800000100 \n", f);			/* no name */
	fputs("D 281475144482818 zz000000000000000000ffffc000020c 1800000100 bad.example.com\n", f);	/* hex */
	fputs("D 281475144482818 00000000000000000000ffffc000020d 17 expired.example.com\n", f);
	fputs("d 281475144482818 00000000000000000000ffffc000020e 1800000100 client-in-global.example.com\n", f);
	fputs("X 0 00000000000000000000ffffc000020f 1800000100 kind.example.com\n", f);
	fputs("D 281475144482818 00000000000000000000ffffc0000210 99999999999 forever.example.com\n", f);
	fputs("D 281475144482818 00000000000000000000ffffc0000211 1800000100 tab\tname\n", f);
	fputs("D 281475144482818 00000000000000000000ffffc0000212 1800000100 nonl.example.com", f);	/* cut */
	fclose(f);
	dnsmap_clear();
	CHECK(dnsmap_load(path, mono, wall) == 2);
	CHECK(lookup4(ip("10.0.0.2"), ip("192.0.2.10"), mono) != NULL);
	CHECK(lookup4(ip("10.0.0.2"), ip("192.0.2.16"), mono) != NULL);
	CHECK(lookup4(ip("10.0.0.2"), ip("192.0.2.16"), mono + DNSMAP_MAX_AGE + 1) == NULL);

	/* wrong header, empty file, binary junk, long lines */
	f = fopen(path, "w");
	fputs("something else\n", f);
	fclose(f);
	CHECK(dnsmap_load(path, mono, wall) == -EINVAL);
	f = fopen(path, "w");
	fclose(f);
	CHECK(dnsmap_load(path, mono, wall) == -EINVAL);
	f = fopen(path, "w");
	fputs("connstats-dnsmap 1\n", f);
	for (i = 0; i < 400; i++)
		fputc('D', f);
	fputc('\n', f);
	for (i = 0; i < 4096; i++)
		fputc(i * 7, f);
	fclose(f);
	CHECK(dnsmap_load(path, mono, wall) >= 0);

	/* names with blanks or control characters are never written */
	dnsmap_clear();
	add4(A, X, "has space", mono);
	add4(A, ip("192.0.2.2"), "ctl\x01x", mono);
	add4(A, ip("192.0.2.3"), "ok.example.com", mono);
	CHECK(dnsmap_save(path, mono, wall) == 2);
	f = fopen(path, "r");
	fgets(line, sizeof(line), f);
	n = 0;
	while (fgets(line, sizeof(line), f))
		n++;
	CHECK(n == 2);
	fclose(f);

	unlink(path);
	dnsmap_clear();
}

static uint64_t
legacy_map(uint32_t c)
{
	return c == ip("10.0.0.2") ? 0x020000000001ULL : 0;	/* the other one is not known */
}

/* IPv6: the same maps, keyed by device identity: a lookup over either
 * transport names the flows of either family */
static void
test_v6(void)
{
	struct table *t = store_main();
	struct device *d;
	const struct dest *e;
	time_t now = 100, mono = 50000, wall = 1800000000;
	const uint64_t DEV = 0x020000000001ULL, OTHER = 0x020000000002ULL;
	struct cs_addr x6 = a6("2001:db8::10"), y6 = a6("2001:db8::11"), w6 = a6("2001:db8::12"), g6 = a6("2001:4860:4860::8888");
	struct cs_addr c1 = a6("2606:4700:4700::1111"), q9 = a6("2620:fe::fe"), x4 = a4(X);
	char path[256];
	FILE *f;
	int fd;

	dnsmap_clear();
	doh_reset(true);
	store_reset(t, true, 0);

	/* resolver table: v6 names */
	CHECK(!strcmp(label_lookup(DEV, &g6, now), "dns.google"));
	CHECK(!strcmp(label_lookup(DEV, &c1, now), "one.one.one.one"));
	CHECK(!strcmp(label_lookup(DEV, &q9, now), "dns.quad9.net"));
	CHECK(label_lookup(DEV, &x6, now) == NULL);

	/* 2: SNI; 1: DNS (an AAAA answer) */
	dnsmap_add_sni(DEV, &g6, "sni6.example.com", now);
	CHECK(!strcmp(label_lookup(DEV, &g6, now), "sni6.example.com"));
	dnsmap_add(DEV, &g6, "dns6.example.com", now);
	CHECK(!strcmp(label_lookup(DEV, &g6, now), "dns6.example.com"));

	/* other device: the global name */
	CHECK(!strcmp(label_lookup(OTHER, &g6, now), "dns6.example.com"));

	/* a name for the v4 address does not name a v6 one and vice versa */
	dnsmap_add(DEV, &x4, "v4only.example.com", now);
	CHECK(label_lookup(DEV, &x6, now) == NULL);
	dnsmap_add(DEV, &x6, "v6only.example.com", now);
	CHECK(!strcmp(label_lookup(DEV, &x4, now), "v4only.example.com"));
	CHECK(!strcmp(label_lookup(DEV, &x6, now), "v6only.example.com"));

	/* the device is the key, not the address: unknown client 0 goes global only */
	dnsmap_add(0, &y6, "global.example.com", now);
	CHECK(!strcmp(label_lookup(DEV, &y6, now), "global.example.com"));
	CHECK(dnsmap_count_client() == 3 && dnsmap_count_global() == 4);

	/* a bare v6 row is renamed at once, merged into an existing named row */
	d = store_get(t, DEV, A, now, NULL);
	store_account_addr(d, "2001:db8::10", 6, 443, &x6, 1, 10, 20, now);
	store_account_addr(d, "v6only.example.com", 6, 443, &y6, 1, 1, 1, now);
	CHECK(find_dest(d, "2001:db8::10"));
	CHECK(store_relabel_ip(OTHER, &x6, "wrong.example.com") == 0);
	CHECK(store_relabel_ip(DEV, &x6, "v6only.example.com") == 1);
	e = find_dest(d, "v6only.example.com");
	CHECK(e && e->conns == 2 && e->bytes_out == 11 && !find_dest(d, "2001:db8::10"));

	/* the sweep names v6 rows from the maps and offers the rest to the hook */
	dnsmap_add(0, &w6, "global2.example.com", now);
	store_account_addr(d, "2001:db8::12", 6, 80, &w6, 1, 3, 3, now);
	{ struct cs_addr z9 = a6("2001:db8::99"); store_account_addr(d, "2001:db8::99", 6, 80, &z9, 1, 3, 3, now); }
	store_bare_hook = hook;
	hooked = 0;
	CHECK(store_relabel_sweep(t, lookup_cb, NULL) == 1);
	CHECK(find_dest(d, "global2.example.com") && !find_dest(d, "2001:db8::12"));
	{ struct cs_addr z = a6("2001:db8::99"); CHECK(hooked == 1 && addr_eq(&hooked_ip, &z)); }
	CHECK(hooked_dev == DEV);
	store_bare_hook = NULL;

	/* IPv6 entries survive save and load, with a 64-bit client */
	snprintf(path, sizeof(path), "%s/test_label6_XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(path);
	close(fd);
	CHECK(dnsmap_save(path, mono, wall) > 0);
	dnsmap_clear();
	CHECK(dnsmap_load(path, mono, wall) > 0);
	CHECK(!strcmp(dnsmap_lookup(DEV, &x6, mono), "v6only.example.com"));
	CHECK(!strcmp(dnsmap_lookup(DEV, &x4, mono), "v4only.example.com"));
	CHECK(!strcmp(dnsmap_lookup(OTHER, &y6, mono), "global.example.com"));

	/* a file of the previous format: per-client entries are re-keyed through
	 * the hook, or dropped without one; global ones stay */
	f = fopen(path, "w");
	fputs("connstats-dnsmap 1\n", f);
	fputs("D 167772162 00000000000000000000ffffc000020a 1800000100 old.example.com\n", f);
	fputs("D 167772163 00000000000000000000ffffc000020b 1800000100 unknown.example.com\n", f);
	fputs("d 0 00000000000000000000ffffc000020c 1800000100 oldglobal.example.com\n", f);
	fclose(f);
	dnsmap_clear();
	dnsmap_legacy_client = legacy_map;
	CHECK(dnsmap_load(path, mono, wall) == 2);
	{
		struct cs_addr o = a4(ip("192.0.2.10")), u = a4(ip("192.0.2.11")), g = a4(ip("192.0.2.12"));

		CHECK(!strcmp(dnsmap_lookup(DEV, &o, mono), "old.example.com"));
		CHECK(dnsmap_lookup(OTHER, &o, mono) == NULL);
		CHECK(dnsmap_lookup(DEV, &u, mono) == NULL);
		CHECK(!strcmp(dnsmap_lookup(OTHER, &g, mono), "oldglobal.example.com"));
	}
	dnsmap_clear();
	dnsmap_legacy_client = NULL;
	CHECK(dnsmap_load(path, mono, wall) == 1);
	CHECK(dnsmap_count_client() == 0 && dnsmap_count_global() == 1);

	unlink(path);
	dnsmap_clear();
	store_reset(t, true, 0);
}

int main(void)
{
	test_priority();
	test_in_use();
	test_eviction();
	test_relabel();
	test_sweep();
	test_persist();
	test_v6();

	printf("test_label: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
