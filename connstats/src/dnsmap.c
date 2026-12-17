/* SPDX-License-Identifier: ISC */
/* Bounded, LRU, age-limited (addr -> queried name) maps. */

#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

#include <libubox/list.h>

#include "dnsmap.h"

#define NBUCKETS 1024

struct entry {
	struct entry *hnext;
	struct list_head lru;
	uint32_t client;
	uint8_t addr[16];
	time_t ts;
	char name[];
};

struct pool {
	struct entry *bucket[NBUCKETS];
	struct list_head lru;	/* head = most recent */
	size_t n;
	size_t mem;
};

static struct pool per_client, global;
static bool inited;


static void
init(void)
{
	if (inited)
		return;

	INIT_LIST_HEAD(&per_client.lru);
	INIT_LIST_HEAD(&global.lru);
	inited = true;
}

static uint32_t
hash(uint32_t client, const uint8_t *addr)
{
	uint32_t h = 2166136261u ^ client;
	int i;

	h *= 16777619u;
	for (i = 0; i < 16; i++) {
		h ^= addr[i];
		h *= 16777619u;
	}

	return h % NBUCKETS;
}

static void
drop(struct pool *p, struct entry *e)
{
	struct entry **pp = &p->bucket[hash(e->client, e->addr)];

	while (*pp && *pp != e)
		pp = &(*pp)->hnext;

	if (*pp)
		*pp = e->hnext;

	list_del(&e->lru);
	p->n--;
	p->mem -= sizeof(*e) + strlen(e->name) + 1;
	free(e);
}

static struct entry *
find(struct pool *p, uint32_t client, const uint8_t *addr)
{
	struct entry *e;

	for (e = p->bucket[hash(client, addr)]; e; e = e->hnext)
		if (e->client == client && !memcmp(e->addr, addr, 16))
			return e;

	return NULL;
}

static void
put(struct pool *p, uint32_t client, const uint8_t *addr, const char *name, time_t now)
{
	struct entry *e = find(p, client, addr);
	size_t nlen = strnlen(name, LABEL_MAX - 1);
	uint32_t h;

	if (e) {
		if (!strncmp(e->name, name, LABEL_MAX - 1) && strlen(e->name) == nlen) {
			e->ts = now;
			list_move(&e->lru, &p->lru);
			return;
		}

		drop(p, e);
	}

	while (p->n >= DNSMAP_MAX_ENTRIES && !list_empty(&p->lru))
		drop(p, list_last_entry(&p->lru, struct entry, lru));

	e = calloc(1, sizeof(*e) + nlen + 1);
	if (!e)
		return;

	e->client = client;
	memcpy(e->addr, addr, 16);
	memcpy(e->name, name, nlen);
	e->ts = now;

	h = hash(client, addr);
	e->hnext = p->bucket[h];
	p->bucket[h] = e;
	list_add(&e->lru, &p->lru);
	p->n++;
	p->mem += sizeof(*e) + nlen + 1;
}

static const char *
get(struct pool *p, uint32_t client, const uint8_t *addr, time_t now)
{
	struct entry *e = find(p, client, addr);

	if (!e)
		return NULL;

	if (now - e->ts > DNSMAP_MAX_AGE) {
		drop(p, e);
		return NULL;
	}

	return e->name;
}

static void
v4_to_16(uint32_t a, uint8_t *out)
{
	memset(out, 0, 10);
	out[10] = out[11] = 0xff;
	out[12] = a >> 24;
	out[13] = a >> 16;
	out[14] = a >> 8;
	out[15] = a;
}

void
dnsmap_add6(uint32_t client, const uint8_t addr[16], const char *name, time_t now)
{
	init();
	put(&per_client, client, addr, name, now);
	put(&global, 0, addr, name, now);
}

void
dnsmap_add4(uint32_t client, uint32_t addr, const char *name, time_t now)
{
	uint8_t a[16];

	v4_to_16(addr, a);
	dnsmap_add6(client, a, name, now);
}

const char *
dnsmap_lookup4(uint32_t client, uint32_t addr, time_t now)
{
	const char *n;
	uint8_t a[16];

	init();
	v4_to_16(addr, a);

	n = get(&per_client, client, a, now);
	if (!n)
		n = get(&global, 0, a, now);

	return n;
}

size_t dnsmap_count_client(void) { return per_client.n; }
size_t dnsmap_count_global(void) { return global.n; }
size_t dnsmap_mem(void) { return per_client.mem + global.mem + 2 * sizeof(struct pool); }

static void
clear_pool(struct pool *p)
{
	while (!list_empty(&p->lru))
		drop(p, list_first_entry(&p->lru, struct entry, lru));
}

void
dnsmap_clear(void)
{
	init();
	clear_pool(&per_client);
	clear_pool(&global);
}
