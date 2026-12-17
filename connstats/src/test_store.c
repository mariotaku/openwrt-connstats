/* SPDX-License-Identifier: ISC */
/* Host test of the device/destination tables: bounds, eviction, persistence,
 * daily history files, merging and retention. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>

#include "connstats.h"
#include "store.h"
#include "history.h"

struct cs_config cfg;
bool cs_selected(uint64_t id) { (void)id; return true; }
size_t dnsmap_mem(void) { return 0; }

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static struct dest *find_dest(struct device *d, const char *label)
{
	int i;

	for (i = 0; i < d->ndest; i++)
		if (!strcmp(d->dest[i].label, label))
			return &d->dest[i];

	return NULL;
}

static void test_bounds_and_roundtrip(const char *tmpdir)
{
	struct table *t = store_main();
	struct device *d;
	char path[300], day[9];
	int i;

	cfg.max_devices = 4;
	cfg.max_dest = 8;

	/* destination bound: a busy old entry survives, quiet ones go */
	d = store_get(t, 0x001122334455ULL, 0x0a000001, 1000, NULL);
	store_account(d, "busy.example", 6, 443, 0x01010101, 1, 1000000, 5000000, 1000);
	for (i = 0; i < 20; i++) {
		char l[32];

		snprintf(l, sizeof(l), "h%d.example", i);
		store_account(d, l, 6, 443, 0x02020200 + i, 1, 10, 10, 1001 + i);
	}
	CHECK(d->ndest == 8);
	CHECK(d->conns == 21);
	CHECK(find_dest(d, "busy.example"));

	/* IP list is capped at 4 and de-duplicated */
	for (i = 0; i < 10; i++)
		store_account(d, "cdn.example", 6, 443, 0x03030300 + i, 0, 1, 1, 2000);
	store_account(d, "cdn.example", 6, 443, 0x03030309, 0, 1, 1, 2000);
	{
		struct dest *e = find_dest(d, "cdn.example");

		CHECK(e && e->nips == DEST_IPS && e->ips[3] == 0x03030309);
	}

	for (i = 1; i < 10; i++)
		store_get(t, 0x001122334400ULL + i, 0x0a000010 + i, 1000 + i, NULL);
	CHECK(t->ndev == 4);

	d = store_find(t, 0x001122334455ULL);
	if (!d)
		d = store_get(t, 0x001122334455ULL, 0x0a000001, 3000, NULL);
	store_bypass(d, BYP_DNS, "dns:8.8.8.8");
	store_account(d, "x y\"z", 17, 53, 1, 1, 1, 1, 3000);

	snprintf(path, sizeof(path), "%s/state", tmpdir);
	CHECK(store_save(t, path, "20260101") == 0);
	{
		uint64_t out = d->bytes_out, id = d->id;
		int nd = d->ndest;

		store_reset(t, true, 0);
		CHECK(t->ndev == 0);
		cfg.max_devices = 16;
		CHECK(store_load(t, path, day) > 0);
		CHECK(!strcmp(day, "20260101"));
		d = store_find(t, id);
		CHECK(d != NULL);
		if (d) {
			CHECK(d->bytes_out == out);
			CHECK(d->ndest == nd);
			CHECK(d->bypass == BYP_DNS && !strcmp(d->reason[0], "dns:8.8.8.8"));
			CHECK(d->nports > 0);
		}
	}
	unlink(path);
	store_reset(t, true, 0);

	{
		uint64_t id;
		char s[32];

		CHECK(store_id_parse("AA:bb:cc:00:11:22", &id) && !(id & ID_IPFLAG));
		store_id_str(id, s, sizeof(s));
		CHECK(!strcmp(s, "aa:bb:cc:00:11:22"));
		CHECK(store_id_parse("10.1.2.3", &id) && (id & ID_IPFLAG));
		store_id_str(id, s, sizeof(s));
		CHECK(!strcmp(s, "10.1.2.3"));
		CHECK(!store_id_parse("nonsense", &id));
	}
}

static void test_history(const char *tmpdir)
{
	struct table a = { 0 }, b = { 0 }, today = { 0 }, merged = { 0 };
	struct device *d;
	struct dest *e;
	char hist[150], day1[9], day2[9], name[320];
	int k;

	cfg.max_devices = 16;
	cfg.max_dest = 64;
	cfg.history_days = 30;
	snprintf(hist, sizeof(hist), "%s/history", tmpdir);
	snprintf(cfg.history_dir, sizeof(cfg.history_dir), "%s", hist);

	/* day -2 and day -1: same device and destination, different times/IPs */
	d = store_get(&a, 0xaabbccddeeffULL, 0x0a000002, 100, NULL);
	store_account(d, "api.example", 6, 443, 0x01000001, 2, 100, 1000, 100);
	store_account(d, "api.example", 6, 443, 0x01000002, 1, 10, 10, 150);
	store_account(d, "only-a.example", 17, 53, 0x01000009, 1, 1, 1, 120);
	d->hostname[0] = 'a'; d->hostname[1] = 0;

	d = store_get(&b, 0xaabbccddeeffULL, 0x0a000002, 300, NULL);
	store_account(d, "api.example", 6, 443, 0x01000003, 5, 200, 2000, 300);
	store_account(d, "api.example", 6, 443, 0x01000004, 0, 1, 1, 350);
	store_account(d, "api.example", 6, 443, 0x01000005, 0, 1, 1, 360);

	d = store_get(&today, 0xaabbccddeeffULL, 0x0a000002, 500, NULL);
	store_account(d, "api.example", 6, 443, 0x01000001, 1, 7, 7, 500);

	history_day(2, day2);
	history_day(1, day1);
	CHECK(history_write(&a, day2) == 0);
	CHECK(history_write(&b, day1) == 0);

	/* days = 1: nothing merged; 2: yesterday; 3: both */
	CHECK(history_merge(&merged, 1) == 0);
	CHECK(history_merge(&merged, 3) == 2);
	store_merge_table(&merged, &today);

	d = store_find(&merged, 0xaabbccddeeffULL);
	CHECK(d != NULL);
	if (d) {
		e = find_dest(d, "api.example");
		CHECK(e && e->conns == 2 + 1 + 5 + 1);
		CHECK(e && e->bytes_out == 100 + 10 + 200 + 1 + 1 + 7);
		CHECK(e && e->first == 100 && e->last == 500);
		CHECK(e && e->nips == DEST_IPS);
		CHECK(find_dest(d, "only-a.example") != NULL);
		CHECK(d->conns == 2 + 1 + 1 + 5 + 1);
		CHECK(d->first == 100 && d->last == 500);
	}

	/* the merge honours the per-device caps */
	store_free(&merged);
	cfg.max_dest = 8;
	cfg.max_devices = 1;
	{
		int i;

		for (i = 0; i < 20; i++) {
			char l[32];

			snprintf(l, sizeof(l), "n%d.example", i);
			d = store_get(&a, 0xaabbccddeeffULL, 1, 100 + i, NULL);
			store_account(d, l, 6, 443, 1, 1, 1, 1, 100 + i);
		}
	}
	cfg.max_dest = 64;
	CHECK(history_write(&a, day2) == 0);
	cfg.max_dest = 8;
	history_merge(&merged, 3);
	d = store_find(&merged, 0xaabbccddeeffULL);
	CHECK(d && d->ndest <= 8);
	store_free(&merged);

	/* retention: files older than history_days - 1 days are deleted */
	cfg.max_dest = 64;
	for (k = 0; k < 40; k++) {
		char day[9];

		history_day(k, day);
		snprintf(name, sizeof(name), "%s/%s.db.gz", hist, day);
		CHECK(store_save_gz(&today, name, day) == 0);
	}
	snprintf(name, sizeof(name), "%s/notes.txt", hist);
	{
		FILE *f = fopen(name, "w");

		if (f)
			fclose(f);
	}
	history_prune();
	for (k = 0; k < 40; k++) {
		char day[9];

		history_day(k, day);
		snprintf(name, sizeof(name), "%s/%s.db.gz", hist, day);
		CHECK((access(name, F_OK) == 0) == (k < 30));
	}
	snprintf(name, sizeof(name), "%s/notes.txt", hist);
	CHECK(access(name, F_OK) == 0);

	store_free(&a);
	store_free(&b);
	store_free(&today);
}


#define RIP(a, b, c, d) (((uint32_t)(a) << 24) | ((b) << 16) | ((c) << 8) | (d))

static int count_label(struct device *d, const char *label)
{
	int i, n = 0;

	for (i = 0; i < d->ndest; i++)
		if (!strcmp(d->dest[i].label, label))
			n++;

	return n;
}

static struct dest *find_row(struct device *d, const char *label, uint8_t proto, uint16_t port)
{
	int i;

	for (i = 0; i < d->ndest; i++)
		if (!strcmp(d->dest[i].label, label) && d->dest[i].proto == proto &&
		    d->dest[i].port == port)
			return &d->dest[i];

	return NULL;
}

static const char *sweep_names(uint32_t client, uint32_t rip, void *ctx)
{
	(void)ctx;

	if (client == 0x0a000005 && rip == RIP(1, 2, 3, 4))
		return "four.example";
	if (rip == RIP(5, 6, 7, 8))
		return "eight.example";

	return NULL;
}

static void test_relabel(void)
{
	struct table *t = store_main(), other = { 0 };
	struct device *d, *d2;
	struct dest *e;
	int before;

	cfg.max_devices = 16;
	cfg.max_dest = 64;
	store_reset(t, true, 0);
	CHECK(store_bare_index_count() == 0);

	d = store_get(t, 0x020000000005ULL, 0x0a000005, 100, NULL);
	d2 = store_get(t, 0x020000000006ULL, 0x0a000006, 100, NULL);

	/* a table that is not today's one never touches the index */
	store_account(store_get(&other, 1, 1, 1, NULL), "9.9.9.9", 6, 443, RIP(9, 9, 9, 9), 1, 1, 1, 1);
	CHECK(store_bare_index_count() == 0);
	store_free(&other);

	/* bare rows: tcp/443 and udp/443 of 1.2.3.4, a named row, another IP */
	store_account(d, "1.2.3.4", 6, 443, RIP(1, 2, 3, 4), 2, 100, 1000, 100);
	store_account(d, "1.2.3.4", 17, 443, RIP(1, 2, 3, 4), 1, 10, 10, 120);
	store_account(d, "1.2.3.4", 6, 80, RIP(1, 2, 3, 4), 1, 1, 1, 130);
	store_account(d, "5.6.7.8", 6, 443, RIP(5, 6, 7, 8), 1, 5, 5, 140);
	store_account(d2, "1.2.3.4", 6, 443, RIP(1, 2, 3, 4), 1, 7, 7, 150);
	CHECK(d->ndest == 4 && count_label(d, "1.2.3.4") == 3);
	CHECK(store_bare_index_count() == 3);	/* (d,1.2.3.4) (d,5.6.7.8) (d2,1.2.3.4) */

	/* nothing indexed for this address: no change */
	CHECK(store_relabel_ip(0x0a000005, RIP(8, 8, 8, 8), "x.example") == 0);

	/* the answer is for another client than the row owner: no change */
	CHECK(store_relabel_ip(0x0a0000ff, RIP(1, 2, 3, 4), "x.example") == 0);
	CHECK(count_label(d, "1.2.3.4") == 3 && store_bare_index_count() == 3);

	/* rename without an existing named row */
	CHECK(store_relabel_ip(0x0a000005, RIP(1, 2, 3, 4), "four.example") == 3);
	CHECK(count_label(d, "1.2.3.4") == 0 && count_label(d, "four.example") == 3);
	CHECK(d->ndest == 4);
	CHECK(count_label(d2, "1.2.3.4") == 1);		/* the other client's row is untouched */
	CHECK(store_bare_index_count() == 2);

	/* the renamed row is found by later accounting under the new name */
	store_account(d, "four.example", 6, 443, RIP(1, 2, 3, 4), 1, 1, 1, 200);
	CHECK(d->ndest == 4);
	e = find_row(d, "four.example", 6, 443);
	CHECK(e && e->conns == 3 && e->bytes_out == 101 && e->bytes_in == 1001);

	/* a second repeat answer finds nothing more */
	CHECK(store_relabel_ip(0x0a000005, RIP(1, 2, 3, 4), "four.example") == 0);

	/* rename into an existing named row: merge */
	store_account(d, "5.6.7.8", 17, 53, RIP(5, 6, 7, 8), 1, 1, 1, 90);
	store_account(d, "eight.example", 6, 443, RIP(10, 0, 0, 1), 4, 400, 4000, 50);
	store_account(d, "eight.example", 6, 443, RIP(10, 0, 0, 2), 0, 1, 0, 300);
	store_account(d, "eight.example", 6, 443, RIP(10, 0, 0, 3), 0, 1, 0, 300);
	store_account(d, "eight.example", 6, 443, RIP(10, 0, 0, 4), 0, 1, 0, 300);
	before = d->ndest;
	CHECK(count_label(d, "5.6.7.8") == 2);
	CHECK(store_relabel_ip(0x0a000005, RIP(5, 6, 7, 8), "eight.example") == 2);
	CHECK(count_label(d, "5.6.7.8") == 0);
	CHECK(d->ndest == before - 1);			/* tcp/443 merged, udp/53 renamed */
	e = find_row(d, "eight.example", 6, 443);
	CHECK(e && e->conns == 1 + 4 && e->bytes_out == 5 + 400 + 3 && e->bytes_in == 5 + 4000);
	CHECK(e && e->first == 50 && e->last == 300);
	CHECK(e && e->nips == DEST_IPS);
	CHECK(find_row(d, "eight.example", 17, 53) != NULL);
	CHECK(count_label(d, "eight.example") == 2);
	CHECK(store_bare_index_count() == 1);
	/* totals are untouched by relabelling */
	CHECK(d->conns == 2 + 1 + 1 + 1 + 1 + 1 + 4 + 0 + 0 + 0 && d->bytes_out == 100 + 10 + 1 + 5 + 1 + 1 + 400 + 3);

	/* sweep: the bare row of d2 (1.2.3.4) is not named for its client
	 * (the lookup only knows client 10.0.0.5); a new flow of d to 1.2.3.4
	 * does not open a bare row at all, d already has four.example for it */
	store_account(d, "1.2.3.4", 6, 8080, RIP(1, 2, 3, 4), 1, 1, 1, 400);
	store_account(d, "7.7.7.7", 6, 443, RIP(7, 7, 7, 7), 1, 1, 1, 400);
	store_account(d2, "5.6.7.8", 6, 443, RIP(5, 6, 7, 8), 1, 1, 1, 400);
	store_account(d2, "eight.example", 6, 443, RIP(5, 6, 7, 8), 1, 2, 2, 500);
	CHECK(count_label(d, "1.2.3.4") == 0);
	CHECK(store_relabel_sweep(t, sweep_names, NULL) == 1);
	CHECK(count_label(d, "1.2.3.4") == 0 && find_row(d, "four.example", 6, 8080));
	CHECK(count_label(d, "7.7.7.7") == 1);
	CHECK(count_label(d2, "1.2.3.4") == 1);
	CHECK(count_label(d2, "5.6.7.8") == 0);
	e = find_row(d2, "eight.example", 6, 443);
	CHECK(e && e->conns == 2 && e->bytes_out == 3);	/* swept row merged into the named one */
	CHECK(d2->ndest == 2);

	/* a sweep that matches nothing changes nothing */
	CHECK(store_relabel_sweep(t, sweep_names, NULL) == 0);

	/* stale index entries (device gone) are dropped once they outnumber the
	 * live bare rows */
	{
		struct device *g = store_get(t, 0x020000000099ULL, 0x0a000099, 100, NULL);
		int i;

		cfg.max_dest = 256;
		for (i = 0; i < 100; i++)
			store_account(g, "x", 6, 443, 0, 0, 0, 0, 1);	/* named rows: no index */
		for (i = 0; i < 100; i++) {
			char l[20];

			snprintf(l, sizeof(l), "11.0.0.%d", i);
			store_account(g, l, 6, 443, RIP(11, 0, 0, i), 1, 1, 1, 1);
		}
		CHECK(store_bare_index_count() >= 100);
		store_reset(t, false, 0x020000000099ULL);
		CHECK(store_bare_index_count() >= 100);		/* stale, not yet noticed */
		CHECK(store_relabel_ip(0x0a000099, RIP(11, 0, 0, 3), "gone.example") == 0);
		store_relabel_sweep(t, sweep_names, NULL);
		CHECK(store_bare_index_count() < 10);
		cfg.max_dest = 64;
	}

	/* the index follows the table: a reset clears it */
	store_reset(t, true, 0);
	CHECK(store_bare_index_count() == 0);
}

/*
 * Regression: a client kept bare-IP rows with conns 0, 0 B, next to the
 * named rows that already held those addresses, first seen at a daemon
 * restart and last seen 120 s later (TCP TIME_WAIT).
 *
 * The DNS map lives in memory only; the rows are saved and loaded. After a
 * restart a flow that is still in conntrack is seen by the first dump (zero
 * delta: the old daemon's final dump zeroed it, and with saved state it is
 * not counted as a connection) and by its DESTROY (zero delta again), and
 * both looked up an empty map, so they were accounted under the bare address.
 * No DNS answer follows (the device has its address), so nothing renamed them.
 *
 * The daemon's side is modelled as on_flow() does it: the label is the DNS
 * map's name, else the bare address; a DNS answer updates the map and calls
 * store_relabel_ip(); the refresh timer runs the sweep with the same map.
 */
static struct { uint32_t client, rip; const char *name; } fake_map[8];
static int fake_n;

static const char *fake_lookup(uint32_t client, uint32_t rip, void *ctx)
{
	int i;

	(void)ctx;
	for (i = 0; i < fake_n; i++)
		if (fake_map[i].client == client && fake_map[i].rip == rip)
			return fake_map[i].name;

	return NULL;
}

/* nflog.c handle_dns(): map first, then rename rows opened before the answer */
static void fake_dns(uint32_t client, uint32_t rip, const char *name)
{
	fake_map[fake_n].client = client;
	fake_map[fake_n].rip = rip;
	fake_map[fake_n].name = name;
	fake_n++;
	store_relabel_ip(client, rip, name);
}

/* main.c on_flow() for a remote destination */
static void fake_flow(uint64_t id, uint32_t src, uint32_t dst, uint16_t port, bool is_new,
                      uint64_t out, uint64_t in, time_t now)
{
	struct device *d = store_get(store_main(), id, src, now, NULL);
	const char *label = fake_lookup(src, dst, NULL);
	char ipb[16];

	if (!label) {
		snprintf(ipb, sizeof(ipb), "%u.%u.%u.%u", dst >> 24, (dst >> 16) & 0xff,
		         (dst >> 8) & 0xff, dst & 0xff);
		label = ipb;
	}

	store_account(d, label, 6, port, dst, is_new ? 1 : 0, out, in, now);
}

static void test_restart_bare_rows(const char *tmpdir)
{
	const uint64_t dev = 0x020000000001ULL;
	const uint32_t cli = 0xc0a80114;			/* 192.168.1.20 */
	const uint32_t s3a = RIP(203, 0, 113, 10), s3b = RIP(203, 0, 113, 11);
	const char *s3 = "data.example.com";
	struct table *t = store_main();
	struct device *d;
	struct dest *e;
	char path[300], day[9];

	cfg.max_devices = 16;
	cfg.max_dest = 64;
	store_reset(t, true, 0);
	fake_n = 0;

	/* run 1: answer, NEW, bytes from a dump; the second address' NEW comes
	 * before its answer is read (NFLOG flushes every 200 ms), so its row is
	 * bare for a moment and is renamed into the named one by the answer */
	fake_dns(cli, s3a, s3);
	fake_flow(dev, cli, s3a, 443, true, 0, 0, 1000);
	fake_flow(dev, cli, s3b, 443, true, 0, 0, 1001);
	fake_dns(cli, s3b, s3);
	fake_flow(dev, cli, s3a, 443, false, 500000, 20000, 1005);
	fake_flow(dev, cli, s3b, 443, false, 300000, 9000, 1005);

	d = store_find(t, dev);
	CHECK(d && d->ndest == 1);
	e = d ? find_row(d, s3, 6, 443) : NULL;
	CHECK(e && e->conns == 2 && e->bytes_out == 800000 && e->nips == 2);
	CHECK(e && e->first == 1000 && e->last == 1005);
	CHECK(store_bare_index_count() == 0);

	/* both flows close; the stop-time dump finds them in TIME_WAIT with
	 * nothing new and zeroes them; state is saved */
	fake_flow(dev, cli, s3a, 443, false, 0, 0, 1008);
	fake_flow(dev, cli, s3b, 443, false, 0, 0, 1008);
	snprintf(path, sizeof(path), "%s/restart-state", tmpdir);
	CHECK(store_save(t, path, "20261217") == 0);

	/* run 2: empty table and DNS map, state loaded */
	store_reset(t, true, 0);
	fake_n = 0;
	CHECK(store_load(t, path, day) == 1);
	d = store_find(t, dev);
	CHECK(d && d->ndest == 1);

	/* first dump (saved state: not counted as connections, zero delta),
	 * the sweep, then the DESTROY events 120 s later, zero delta */
	fake_flow(dev, cli, s3a, 443, false, 0, 0, 1008);
	fake_flow(dev, cli, s3b, 443, false, 0, 0, 1008);
	store_relabel_sweep(t, fake_lookup, NULL);
	fake_flow(dev, cli, s3a, 443, false, 0, 0, 1128);
	fake_flow(dev, cli, s3b, 443, false, 0, 0, 1128);
	store_relabel_sweep(t, fake_lookup, NULL);

	d = store_find(t, dev);
	CHECK(d && count_label(d, "203.0.113.10") == 0);
	CHECK(d && count_label(d, "203.0.113.11") == 0);
	CHECK(d && d->ndest == 1);
	e = d ? find_row(d, s3, 6, 443) : NULL;
	CHECK(e && e->conns == 2 && e->bytes_out == 800000 && e->bytes_in == 29000);
	CHECK(e && e->last == 1005);		/* events that added nothing do not touch it */
	CHECK(d && d->nports == 1 && d->ports[0].conns == 2);

	/* a flow to a known address that is still busy after the restart: its
	 * bytes go to the named row, under the name, for any port */
	fake_flow(dev, cli, s3a, 443, false, 1000, 100, 1200);
	fake_flow(dev, cli, s3b, 443, true, 0, 0, 1210);
	fake_flow(dev, cli, s3b, 8443, true, 10, 10, 1220);
	d = store_find(t, dev);
	CHECK(d && count_label(d, "203.0.113.10") == 0 && count_label(d, "203.0.113.11") == 0);
	e = d ? find_row(d, s3, 6, 443) : NULL;
	CHECK(e && e->conns == 3 && e->bytes_out == 801000 && e->last == 1210);
	CHECK(d && find_row(d, s3, 6, 8443) != NULL);
	CHECK(store_bare_index_count() == 0);

	/* an address nobody named stays bare */
	fake_flow(dev, cli, RIP(198, 51, 100, 7), 8883, true, 0, 0, 1300);
	CHECK(d && count_label(d, "198.51.100.7") == 1);

	/* state written by 0.1.0-r4 already holds the leftover zero rows: the
	 * sweep folds them into the named row without moving its last_seen */
	{
		struct table old = { 0 };
		struct device *o = store_get(&old, dev, cli, 1400, NULL);

		store_account(o, "203.0.113.10", 6, 443, s3a, 1, 0, 0, 1400);
		o->dest[0].conns = 0;		/* as r4 left it: conns 0, 0 B */
		o->conns = 0;
		store_merge_table(t, &old);	/* the state file loader's path */
		store_free(&old);
	}
	CHECK(count_label(d, "203.0.113.10") == 1);
	store_relabel_sweep(t, fake_lookup, NULL);
	CHECK(count_label(d, "203.0.113.10") == 0);
	e = find_row(d, s3, 6, 443);
	CHECK(e && e->conns == 3 && e->last == 1210);
	CHECK(count_label(d, "198.51.100.7") == 1);

	unlink(path);
	store_reset(t, true, 0);
}

static uint32_t rnd_state = 12345;
static uint32_t rnd(void)
{
	rnd_state = rnd_state * 1664525u + 1013904223u;
	return rnd_state >> 8;
}

/* 20 devices x 300 destinations: file size and memory, for the report */
static void test_size(const char *tmpdir)
{
	static const char *tld[] = { "com", "net", "io", "jp", "org", "cloud" };
	static const char *sub[] = { "api", "cdn", "www", "edge", "static", "img", "auth", "telemetry" };
	struct table t = { 0 };
	char path[300];
	struct stat st;
	int i, j;

	cfg.max_devices = 256;
	cfg.max_dest = 512;

	for (i = 0; i < 20; i++) {
		struct device *d = store_get(&t, 0x020000000000ULL + i, 0x0a000100 + i, 1000, NULL);

		snprintf(d->hostname, sizeof(d->hostname), "device-%d", i);

		for (j = 0; j < 300; j++) {
			char l[64];

			snprintf(l, sizeof(l), "%s%u.%s%u.%s", sub[rnd() % 8], rnd() % 100,
			         "svc", rnd() % 3000, tld[rnd() % 6]);
			store_account(d, l, rnd() % 5 ? 6 : 17, rnd() % 4 ? 443 : 80 + rnd() % 2000,
			              0x0b000000 + (rnd() & 0xffffff), 1 + rnd() % 20,
			              rnd() % 200000, rnd() % 5000000, 1000 + rnd() % 80000);
		}
	}

	snprintf(path, sizeof(path), "%s/size.db.gz", tmpdir);
	CHECK(store_save_gz(&t, path, "20260101") == 0);
	stat(path, &st);
	printf("size: 20 devices x 300 destinations: %ld bytes gzip on disk, %zu bytes in memory (%d dests)\n",
	       (long)st.st_size, store_mem(&t), (int)store_ndest_total(&t));
	unlink(path);
	store_free(&t);
}

int main(void)
{
	const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
	char dir[300];

	snprintf(dir, sizeof(dir), "%s/connstats-test-%d", tmp, (int)getpid());
	mkdir(dir, 0755);

	test_bounds_and_roundtrip(dir);
	test_history(dir);
	test_relabel();
	test_restart_bare_rows(dir);
	test_size(dir);

	{
		char cmd[400];

		snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
		if (system(cmd))
			fprintf(stderr, "cleanup failed\n");
	}

	printf("store: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
