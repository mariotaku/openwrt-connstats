/* SPDX-License-Identifier: ISC */
/* Host test of the presence map: newer wins, the capacity and eviction, the
 * 30 day expiry, the router exclusion hook, and the state file round trip
 * (including loading a file that has no presence lines). */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

#include "connstats.h"
#include "store.h"
#include "seen.h"

struct cs_config cfg;
bool cs_selected(uint64_t id) { (void)id; return true; }
size_t dnsmap_mem(void) { return 0; }

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

#define MAC(n)	(0x020000000000ULL + (n))
#define IP(n)	(0x0a000000u + (n))		/* 10.0.0.n */
#define NOW	1800000000

static time_t last_of(uint64_t id)
{
	time_t t = 0;

	return seen_get(id, &t, NULL) ? t : -1;
}

static void test_newer_wins(void)
{
	time_t t;
	uint32_t ip;

	seen_clear();
	CHECK(seen_count() == 0 && seen_mem() == 0);

	seen_touch(MAC(1), IP(1), NOW - 100);
	CHECK(seen_count() == 1);
	CHECK(seen_mem() == SEEN_SLOTS * 16);

	/* newer: time and address follow */
	seen_touch(MAC(1), IP(2), NOW - 10);
	CHECK(seen_get(MAC(1), &t, &ip) && t == NOW - 10 && ip == IP(2));

	/* older: ignored, address kept */
	seen_touch(MAC(1), IP(3), NOW - 500);
	CHECK(seen_get(MAC(1), &t, &ip) && t == NOW - 10 && ip == IP(2));

	/* same time: the later call's address wins */
	seen_touch(MAC(1), IP(4), NOW - 10);
	CHECK(seen_get(MAC(1), &t, &ip) && t == NOW - 10 && ip == IP(4));
	CHECK(seen_count() == 1);

	/* nothing for an unknown device or an empty id */
	CHECK(!seen_get(MAC(9), NULL, NULL));
	seen_touch(0, IP(5), NOW);
	CHECK(seen_count() == 1);
}

static void test_ip_key_absorbed(void)
{
	seen_clear();

	/* a device first seen without a MAC, later with one */
	seen_touch(ID_IPFLAG | IP(7), IP(7), NOW - 50);
	seen_touch(MAC(7), IP(7), NOW - 200);
	CHECK(seen_count() == 1);
	CHECK(!seen_get(ID_IPFLAG | IP(7), NULL, NULL));
	CHECK(last_of(MAC(7)) == NOW - 50);

	/* another device on the same address does not lose its own entry */
	seen_touch(ID_IPFLAG | IP(8), IP(8), NOW - 5);
	CHECK(seen_count() == 2);
}

static void test_cap_and_eviction(void)
{
	int i;

	seen_clear();

	for (i = 0; i < SEEN_MAX + 200; i++)
		seen_touch(MAC(i + 1), IP(1) + i, NOW - 100000 + i);

	CHECK(seen_count() == SEEN_MAX);

	/* the oldest 200 were pushed out, the newest are all there */
	CHECK(last_of(MAC(1)) == -1);
	CHECK(last_of(MAC(200)) == -1);
	CHECK(last_of(MAC(201)) == NOW - 100000 + 200);
	CHECK(last_of(MAC(SEEN_MAX + 200)) == NOW - 100000 + SEEN_MAX + 199);

	/* a device older than everything held does not displace anyone */
	seen_touch(MAC(5000), IP(9), NOW - 200000);
	CHECK(last_of(MAC(5000)) == -1 && seen_count() == SEEN_MAX);

	/* an update of a known device does not evict */
	seen_touch(MAC(300), IP(9), NOW);
	CHECK(seen_count() == SEEN_MAX && last_of(MAC(300)) == NOW);

	/* a newer one does */
	seen_touch(MAC(5001), IP(9), NOW);
	CHECK(seen_count() == SEEN_MAX && last_of(MAC(5001)) == NOW);
	CHECK(last_of(MAC(201)) == -1);
}

static bool drop_router(uint32_t ip) { return ip == IP(1); }

static void test_expire_and_router(void)
{
	int i, n;

	seen_clear();

	seen_touch(MAC(1), IP(1), NOW - 10);			/* the router's address */
	seen_touch(MAC(2), IP(2), NOW - 10);
	seen_touch(MAC(3), IP(3), NOW - SEEN_TTL - 1);		/* too old */
	seen_touch(MAC(4), IP(4), NOW - SEEN_TTL + 60);		/* just inside */
	seen_touch(ID_IPFLAG | IP(1), IP(1), NOW);		/* address-keyed router row */

	n = seen_expire(NOW, drop_router);
	CHECK(n == 3);
	CHECK(seen_count() == 2);
	CHECK(last_of(MAC(2)) == NOW - 10 && last_of(MAC(4)) == NOW - SEEN_TTL + 60);
	CHECK(last_of(MAC(1)) == -1 && last_of(MAC(3)) == -1);
	CHECK(last_of(ID_IPFLAG | IP(1)) == -1);

	/* no hook: age only */
	CHECK(seen_expire(NOW, NULL) == 0);

	/* expiry in a crowded table keeps every survivor reachable (the
	 * backward shift must not strand an entry) */
	seen_clear();
	for (i = 0; i < SEEN_MAX; i++)
		seen_touch(MAC(i + 1), IP(1) + i + 1, (i % 3) ? NOW - i : NOW - SEEN_TTL - 1 - i);

	n = seen_expire(NOW, NULL);
	CHECK(n == (SEEN_MAX + 2) / 3);
	CHECK(seen_count() == SEEN_MAX - (size_t)n);

	for (i = 0; i < SEEN_MAX; i++) {
		if (i % 3)
			CHECK(last_of(MAC(i + 1)) == NOW - i);
		else
			CHECK(last_of(MAC(i + 1)) == -1);
	}

	/* everything gone: the table is released */
	n = (int)seen_count();
	CHECK(seen_expire(NOW + 2 * SEEN_TTL, NULL) == n);
	CHECK(seen_count() == 0 && seen_mem() == 0);
}

static void test_roundtrip(const char *dir)
{
	struct table *t = store_main();
	char path[300], day[9] = "";
	struct device *d;
	time_t last;
	uint32_t ip;
	FILE *f;
	int i;

	seen_clear();
	d = store_get(t, MAC(1), IP(1), NOW, NULL);
	store_account(d, "example.org", 6, 443, 0x5db8d822, 1, 10, 20, NOW);
	seen_touch(MAC(1), IP(1), NOW - 5);
	seen_touch(MAC(2), IP(2), NOW - 3600);
	seen_touch(ID_IPFLAG | IP(3), IP(3), NOW - 7200);

	snprintf(path, sizeof(path), "%s/state", dir);
	CHECK(store_save(t, path, "20260101") == 0);

	/* a fresh process: empty table, empty map */
	store_reset(t, true, 0);
	seen_clear();
	CHECK(store_load(t, path, day) == 1);
	CHECK(!strcmp(day, "20260101"));
	CHECK(t->ndev == 1);
	CHECK(seen_count() == 3);
	CHECK(seen_get(MAC(1), &last, &ip) && last == NOW - 5 && ip == IP(1));
	CHECK(seen_get(MAC(2), &last, &ip) && last == NOW - 3600 && ip == IP(2));
	CHECK(seen_get(ID_IPFLAG | IP(3), &last, &ip) && last == NOW - 7200 && ip == IP(3));

	/* loading again merges: newer wins, no duplicates */
	CHECK(store_load(t, path, NULL) == 1);
	CHECK(seen_count() == 3);

	/* a state file written before the presence map (no S lines) loads, with
	 * an empty map */
	f = fopen(path, "w");
	CHECK(f != NULL);
	fputs("connstats-state 1 20251231\n"
	      "D 02:00:00:00:00:09 167772169 old-host 1 10 20 100 200 0 - - - -\n"
	      "T example.net 6 443 1 10 20 100 200 1 192.0.2.7\n"
	      "P 6 443 1 10 20\n", f);
	fclose(f);

	store_reset(t, true, 0);
	seen_clear();
	CHECK(store_load(t, path, day) == 1);
	CHECK(!strcmp(day, "20251231") && t->ndev == 1);
	CHECK(seen_count() == 0);

	/* damaged presence lines are skipped, the rest still loads */
	f = fopen(path, "w");
	fputs("connstats-state 1 20251231\n"
	      "S not-a-mac 1 2\n"
	      "S 02:00:00:00:00:0a 167772170\n"
	      "S 02:00:00:00:00:0b 167772171 -5\n"
	      "S 02:00:00:00:00:0c 167772172 1799999000\n"
	      "D 02:00:00:00:00:09 167772169 old-host 1 10 20 100 200 0 - - - -\n", f);
	fclose(f);
	store_reset(t, true, 0);
	seen_clear();
	CHECK(store_load(t, path, day) == 1);
	CHECK(seen_count() == 1 && last_of(MAC(0xc)) == 1799999000);

	/* the daily history files do not carry the map */
	snprintf(path, sizeof(path), "%s/day.db.gz", dir);
	store_reset(t, true, 0);
	store_get(t, MAC(1), IP(1), NOW, NULL);
	seen_touch(MAC(0xd), IP(13), NOW);
	CHECK(store_save_gz(t, path, "20260102") == 0);
	seen_clear();
	store_reset(t, true, 0);
	CHECK(store_merge_gz(t, path) >= 0);
	CHECK(seen_count() == 0);

	/* the saved state of a full map reloads in full */
	seen_clear();
	for (i = 0; i < SEEN_MAX; i++)
		seen_touch(MAC(i + 1), IP(1) + i, NOW - i);
	snprintf(path, sizeof(path), "%s/full", dir);
	CHECK(store_save(t, path, "20260101") == 0);
	seen_clear();
	CHECK(store_load(t, path, NULL) >= 0);
	CHECK(seen_count() == SEEN_MAX && last_of(MAC(SEEN_MAX)) == NOW - (SEEN_MAX - 1));

	store_free(t);
	seen_clear();
}

int main(void)
{
	const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
	char dir[300], cmd[400];

	snprintf(dir, sizeof(dir), "%s/connstats-seen-XXXXXX", tmp);

	if (!mkdtemp(dir)) {
		perror("mkdtemp");
		return 1;
	}

	cfg.max_devices = 64;
	cfg.max_dest = 64;

	test_newer_wins();
	test_ip_key_absorbed();
	test_cap_and_eviction();
	test_expire_and_router();
	test_roundtrip(dir);

	snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
	if (system(cmd))
		perror("rm");

	printf("test_seen: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
