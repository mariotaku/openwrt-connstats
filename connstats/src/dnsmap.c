/* SPDX-License-Identifier: ISC */
/* Bounded, LRU, age-limited (addr -> queried name) maps. A name that is looked
 * up stays; a full per-client pool evicts from the client holding the most. */

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include <libubox/list.h>

#include "connstats.h"
#include "dnsmap.h"

#define NBUCKETS 1024

struct entry {
	struct entry *hnext;
	struct list_head lru;
	uint64_t client;
	uint8_t addr[16];
	time_t ts;
	char name[];
};

struct count {
	uint64_t client;
	uint32_t n;
};

struct pool {
	struct entry *bucket[NBUCKETS];
	struct list_head lru;	/* head = most recent */
	size_t n;
	size_t mem;
	/* per-client pools only: entries per client, for eviction */
	struct count *cnt;
	unsigned ncnt, cnt_cap;
	bool fair;
	bool stale;		/* cnt could not grow: rebuild before use */
};

/* kind 0: names from DNS answers; kind 1: TLS server names (SNI) */
#define NKINDS 2
static struct pool per_client_k[NKINDS], global_k[NKINDS];
#define per_client per_client_k[0]
#define global global_k[0]
static bool inited;


static void
init(void)
{
	if (inited)
		return;

	int k;

	for (k = 0; k < NKINDS; k++) {
		INIT_LIST_HEAD(&per_client_k[k].lru);
		INIT_LIST_HEAD(&global_k[k].lru);
		per_client_k[k].fair = true;
	}
	inited = true;
}

static uint32_t
hash(uint64_t client, const uint8_t *addr)
{
	uint32_t h = 2166136261u ^ (uint32_t)client;
	int i;

	h *= 16777619u;
	h ^= (uint32_t)(client >> 32);
	h *= 16777619u;
	for (i = 0; i < 16; i++) {
		h ^= addr[i];
		h *= 16777619u;
	}

	return h % NBUCKETS;
}

static struct count *
cnt_find(struct pool *p, uint64_t client)
{
	unsigned i;

	for (i = 0; i < p->ncnt; i++)
		if (p->cnt[i].client == client)
			return &p->cnt[i];

	return NULL;
}

static bool
cnt_inc(struct pool *p, uint64_t client)
{
	struct count *c = cnt_find(p, client);

	if (!c) {
		if (p->ncnt == p->cnt_cap) {
			c = realloc(p->cnt, (p->cnt_cap + 8) * sizeof(*c));
			if (!c)
				return false;

			p->cnt = c;
			p->cnt_cap += 8;
		}

		c = &p->cnt[p->ncnt++];
		c->client = client;
		c->n = 0;
	}

	c->n++;
	return true;
}

static void
cnt_dec(struct pool *p, uint64_t client)
{
	struct count *c = cnt_find(p, client);

	if (c && !--c->n)
		*c = p->cnt[--p->ncnt];
}

static void
cnt_rebuild(struct pool *p)
{
	struct list_head *l;

	p->ncnt = 0;
	p->stale = false;

	for (l = p->lru.next; l != &p->lru; l = l->next)
		if (!cnt_inc(p, list_entry(l, struct entry, lru)->client)) {
			p->stale = true;
			return;
		}
}

/* The entry a full pool gives up for one of `client`: the least recently used,
 * in a per-client pool that of the client holding the most (`client` itself on
 * a tie), so that a busy device cannot push out a quiet one. */
static struct entry *
victim(struct pool *p, uint64_t client)
{
	struct entry *tail = list_last_entry(&p->lru, struct entry, lru);
	struct count *most;
	struct list_head *l;
	unsigned i;

	if (!p->fair)
		return tail;

	if (p->stale)
		cnt_rebuild(p);

	if (p->stale || !p->ncnt)
		return tail;		/* no memory for the counts: plain LRU */

	most = cnt_find(p, client);
	if (!most)
		most = &p->cnt[0];

	for (i = 0; i < p->ncnt; i++)
		if (p->cnt[i].n > most->n)
			most = &p->cnt[i];

	for (l = p->lru.prev; l != &p->lru; l = l->prev) {
		struct entry *e = list_entry(l, struct entry, lru);

		if (e->client == most->client)
			return e;
	}

	return tail;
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
	if (p->fair && !p->stale)
		cnt_dec(p, e->client);
	p->n--;
	p->mem -= sizeof(*e) + strlen(e->name) + 1;
	free(e);
}

static struct entry *
find(struct pool *p, uint64_t client, const uint8_t *addr)
{
	struct entry *e;

	for (e = p->bucket[hash(client, addr)]; e; e = e->hnext)
		if (e->client == client && !memcmp(e->addr, addr, 16))
			return e;

	return NULL;
}

static void
put(struct pool *p, uint64_t client, const uint8_t *addr, const char *name, time_t now)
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
		drop(p, victim(p, client));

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
	if (p->fair && !p->stale && !cnt_inc(p, client))
		p->stale = true;
}

static const char *
get(struct pool *p, uint64_t client, const uint8_t *addr, time_t now)
{
	struct entry *e = find(p, client, addr);

	if (!e)
		return NULL;

	if (now - e->ts > DNSMAP_MAX_AGE) {
		drop(p, e);
		return NULL;
	}

	/* in use: it stays for another day. `now` may be older than the stamp */
	if (now > e->ts)
		e->ts = now;
	list_move(&e->lru, &p->lru);

	return e->name;
}

static void
add_kind(int k, uint64_t client, const struct cs_addr *addr, const char *name, time_t now)
{
	init();

	/* only the devices that get destination rows need their own names;
	 * the global pool still learns from everybody */
	if (client && cs_selected(client))
		put(&per_client_k[k], client, addr->b, name, now);

	put(&global_k[k], 0, addr->b, name, now);
}

static const char *
lookup_kind(int k, uint64_t client, const struct cs_addr *addr, time_t now)
{
	const char *n = NULL;

	init();

	if (client)
		n = get(&per_client_k[k], client, addr->b, now);

	if (!n)
		n = get(&global_k[k], 0, addr->b, now);

	return n;
}

void
dnsmap_add(uint64_t client, const struct cs_addr *addr, const char *name, time_t now)
{
	add_kind(0, client, addr, name, now);
}

void
dnsmap_add_sni(uint64_t client, const struct cs_addr *addr, const char *name, time_t now)
{
	add_kind(1, client, addr, name, now);
}

const char *
dnsmap_lookup_sni(uint64_t client, const struct cs_addr *addr, time_t now)
{
	return lookup_kind(1, client, addr, now);
}

const char *
dnsmap_lookup(uint64_t client, const struct cs_addr *addr, time_t now)
{
	return lookup_kind(0, client, addr, now);
}

size_t dnsmap_count_client(void) { return per_client.n; }
size_t dnsmap_count_global(void) { return global.n; }
size_t dnsmap_count_sni(void) { return per_client_k[1].n; }
size_t dnsmap_count_sni_global(void) { return global_k[1].n; }

size_t
dnsmap_mem(void)
{
	size_t m = 0;
	int k;

	for (k = 0; k < NKINDS; k++)
		m += per_client_k[k].mem + global_k[k].mem + 2 * sizeof(struct pool) +
		     per_client_k[k].cnt_cap * sizeof(struct count);

	return m;
}

static void
clear_pool(struct pool *p)
{
	while (!list_empty(&p->lru))
		drop(p, list_first_entry(&p->lru, struct entry, lru));

	free(p->cnt);
	p->cnt = NULL;
	p->ncnt = p->cnt_cap = 0;
	p->stale = false;
}

void
dnsmap_clear(void)
{
	int k;

	init();

	for (k = 0; k < NKINDS; k++) {
		clear_pool(&per_client_k[k]);
		clear_pool(&global_k[k]);
	}
}

/* ---- persistence ----------------------------------------------------- */

/* One line per entry, oldest first so that loading rebuilds the LRU order:
 *   <kind> <client> <addr, 32 hex digits> <absolute expiry, unix time> <name>
 * client: a device identity in decimal (see ident.h). kind: D per-client DNS, d global DNS, S per-client SNI, s global SNI (the
 * client of a global entry is 0). The expiry is wall clock because the
 * monotonic clock restarts with the system; it is the time the entry would
 * have aged out anyway. */
#define MAP_MAGIC "connstats-dnsmap 2"
#define MAP_MAGIC_V1 "connstats-dnsmap 1"	/* client is an IPv4 address */

uint64_t (*dnsmap_legacy_client)(uint32_t ip);

static const char kind_chr[NKINDS][2] = { { 'D', 'd' }, { 'S', 's' } };

static bool
name_ok(const char *n)
{
	size_t i;

	if (!n[0])
		return false;

	for (i = 0; n[i]; i++)
		if ((unsigned char)n[i] <= ' ' || n[i] == 0x7f)
			return false;

	return true;
}

static int
save_pool(FILE *f, const struct pool *p, char chr, size_t max, time_t mono, time_t wall)
{
	size_t skip = p->n > max ? p->n - max : 0;
	struct list_head *l;
	size_t i = 0;
	int n = 0, j;

	/* the head of the list is the most recent entry: walk it backwards */
	for (l = p->lru.prev; l != &p->lru; l = l->prev) {
		const struct entry *e = list_entry(l, struct entry, lru);
		time_t age = mono - e->ts, left = DNSMAP_MAX_AGE - age;

		if (i++ < skip || left <= 0 || !name_ok(e->name))
			continue;

		fprintf(f, "%c %llu ", chr, (unsigned long long)e->client);
		for (j = 0; j < 16; j++)
			fprintf(f, "%02x", e->addr[j]);
		fprintf(f, " %lld %s\n", (long long)(wall + left), e->name);
		n++;
	}

	return n;
}

int
dnsmap_save(const char *path, time_t mono, time_t wall)
{
	char tmp[256];
	FILE *f;
	int fd, k, n = 0;

	init();

	if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
		return -ENAMETOOLONG;

	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;

	f = fdopen(fd, "w");
	if (!f) {
		close(fd);
		return -errno;
	}

	fprintf(f, "%s\n", MAP_MAGIC);

	for (k = 0; k < NKINDS; k++) {
		/* the per-client pools in full: the oldest entries there are
		 * the quiet devices' */
		n += save_pool(f, &per_client_k[k], kind_chr[k][0], DNSMAP_MAX_ENTRIES,
		               mono, wall);
		n += save_pool(f, &global_k[k], kind_chr[k][1], DNSMAP_SAVE_MAX,
		               mono, wall);
	}

	if (fflush(f) || ferror(f) || fclose(f)) {
		unlink(tmp);
		return -EIO;
	}

	if (rename(tmp, path)) {
		int err = -errno;

		unlink(tmp);
		return err;
	}

	return n;
}

static int
unhex(const char *s, uint8_t *out)
{
	int i;

	for (i = 0; i < 32; i++) {
		char c = s[i];
		int v;

		if (c >= '0' && c <= '9')
			v = c - '0';
		else if (c >= 'a' && c <= 'f')
			v = c - 'a' + 10;
		else
			return -1;

		if (i & 1)
			out[i / 2] |= v;
		else
			out[i / 2] = v << 4;
	}

	return s[32] == ' ' ? 0 : -1;
}

int
dnsmap_load(const char *path, time_t mono, time_t wall)
{
	char line[LABEL_MAX + 128];
	FILE *f = fopen(path, "r");
	int n = 0, lines = 0;
	bool legacy = false;

	init();

	if (!f)
		return -errno;

	if (!fgets(line, sizeof(line), f)) {
		fclose(f);
		return -EINVAL;
	}

	if (!strcmp(line, MAP_MAGIC_V1 "\n")) {
		legacy = true;
	}
	else if (strcmp(line, MAP_MAGIC "\n")) {
		fclose(f);
		return -EINVAL;
	}

	while (fgets(line, sizeof(line), f) && lines++ < NKINDS * (DNSMAP_MAX_ENTRIES + DNSMAP_SAVE_MAX) + 16) {
		struct pool *p;
		uint8_t addr[16];
		uint64_t client;
		long long expiry;
		char *name, *end;
		size_t nl = strlen(line);
		int k, pos;
		bool global_pool;
		char kc = line[0];

		if (!nl || line[nl - 1] != '\n')
			continue;		/* cut off, or longer than any name */

		line[nl - 1] = 0;

		for (k = 0; k < NKINDS; k++)
			if (kc == kind_chr[k][0] || kc == kind_chr[k][1])
				break;

		if (k == NKINDS || line[1] != ' ')
			continue;

		global_pool = kc == kind_chr[k][1];
		client = strtoull(line + 2, &end, 10);
		if (end == line + 2 || *end != ' ' || (global_pool && client))
			continue;

		if (legacy && client) {
			if (client > 0xffffffffu || !dnsmap_legacy_client)
				continue;

			client = dnsmap_legacy_client((uint32_t)client);
			if (!client)
				continue;
		}

		pos = end + 1 - line;
		if (strlen(line + pos) < 34 || unhex(line + pos, addr))
			continue;

		pos += 33;
		expiry = strtoll(line + pos, &end, 10);
		if (end == line + pos || *end != ' ')
			continue;

		name = end + 1;
		if (!name_ok(name) || strlen(name) >= LABEL_MAX)
			continue;

		if (expiry <= wall)
			continue;

		/* a corrupt file must not make an entry outlive the maximum age */
		if (expiry - wall > DNSMAP_MAX_AGE)
			expiry = wall + DNSMAP_MAX_AGE;

		/* the selection is loaded before the map is restored */
		if (!global_pool && !cs_selected(client))
			continue;

		p = global_pool ? &global_k[k] : &per_client_k[k];
		put(p, client, addr, name, mono - (DNSMAP_MAX_AGE - (time_t)(expiry - wall)));
		n++;
	}

	fclose(f);
	return n;
}
