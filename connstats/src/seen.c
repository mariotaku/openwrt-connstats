/* SPDX-License-Identifier: ISC */
/* Presence map, see seen.h. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "seen.h"
#include "store.h"

struct slot {
	uint64_t id;		/* 0: empty (no device has the MAC 00:00:00:00:00:00) */
	uint32_t ip;
	uint32_t last;		/* unix time */
};

#define MASK (SEEN_SLOTS - 1)

static struct slot *tab;
static size_t n;

static size_t
home(uint64_t id)
{
	return (size_t)(((id * 0x9e3779b97f4a7c15ull) >> 40) & MASK);
}

static struct slot *
find(uint64_t id)
{
	size_t i;

	if (!tab || !id)
		return NULL;

	for (i = home(id); tab[i].id; i = (i + 1) & MASK)
		if (tab[i].id == id)
			return &tab[i];

	return NULL;
}

/* backward shift deletion of slot i */
static void
del(size_t i)
{
	size_t j = i;

	for (;;) {
		size_t k;

		j = (j + 1) & MASK;
		if (!tab[j].id)
			break;

		k = home(tab[j].id);

		/* tab[j] may move into the hole unless its home lies cyclically in (i, j] */
		if ((i <= j) ? (i < k && k <= j) : (i < k || k <= j))
			continue;

		tab[i] = tab[j];
		i = j;
	}

	memset(&tab[i], 0, sizeof(tab[i]));
	n--;
}

static void
put(uint64_t id, uint32_t ip, uint32_t last)
{
	size_t i = home(id);

	while (tab[i].id)
		i = (i + 1) & MASK;

	tab[i].id = id;
	tab[i].ip = ip;
	tab[i].last = last;
	n++;
}

/* slot of the entry seen longest ago, SEEN_SLOTS if there is none */
static size_t
oldest(void)
{
	size_t i, o = SEEN_SLOTS;

	for (i = 0; i < SEEN_SLOTS; i++)
		if (tab[i].id && (o == SEEN_SLOTS || tab[i].last < tab[o].last))
			o = i;

	return o;
}

void
seen_touch(uint64_t id, uint32_t ip, time_t when)
{
	struct slot *s;
	uint32_t w;

	if (!id || when <= 0)
		return;

	w = (uint32_t)when;

	if (!tab) {
		tab = calloc(SEEN_SLOTS, sizeof(*tab));
		if (!tab)
			return;
	}

	/* a MAC identity takes over the entry its address had while it had none */
	if (ip && !(id & ID_IPFLAG)) {
		s = find(ID_IPFLAG | ip);
		if (s) {
			if (s->last > w)
				w = s->last;
			del(s - tab);
		}
	}

	s = find(id);
	if (s) {
		if (w >= s->last) {
			s->last = w;
			if (ip)
				s->ip = ip;
		}
		return;
	}

	if (n >= SEEN_MAX) {
		size_t o = oldest();

		if (o == SEEN_SLOTS || tab[o].last > w)
			return;

		del(o);
	}

	put(id, ip, w);
}

bool
seen_get(uint64_t id, time_t *last, uint32_t *ip)
{
	struct slot *s = find(id);

	if (!s)
		return false;

	if (last)
		*last = s->last;
	if (ip)
		*ip = s->ip;

	return true;
}

size_t
seen_count(void)
{
	return n;
}

size_t
seen_mem(void)
{
	return tab ? SEEN_SLOTS * sizeof(*tab) : 0;
}

int
seen_expire(time_t now, bool (*drop)(uint32_t ip))
{
	size_t i = 0;
	int dropped = 0;

	if (!tab)
		return 0;

	while (i < SEEN_SLOTS) {
		struct slot *s = &tab[i];

		if (s->id && ((time_t)s->last < now - SEEN_TTL || (drop && s->ip && drop(s->ip)))) {
			del(i);	/* a later entry may have moved into slot i: look again */
			dropped++;
			continue;
		}

		i++;
	}

	/* nothing left: give the table back */
	if (!n) {
		free(tab);
		tab = NULL;
	}

	return dropped;
}

void
seen_clear(void)
{
	free(tab);
	tab = NULL;
	n = 0;
}

void
seen_foreach(void (*cb)(uint64_t id, uint32_t ip, time_t last, void *arg), void *arg)
{
	size_t i;

	for (i = 0; tab && i < SEEN_SLOTS; i++)
		if (tab[i].id)
			cb(tab[i].id, tab[i].ip, tab[i].last, arg);
}

void
seen_format(char *buf, size_t len, uint64_t id, uint32_t ip, time_t last)
{
	char s[32];

	store_id_str(id, s, sizeof(s));
	snprintf(buf, len, "S %s %u %lld\n", s, ip, (long long)last);
}

bool
seen_parse_line(const char *line)
{
	char a[40];
	unsigned int ip;
	long long last;
	uint64_t id;

	if (sscanf(line, "S %39s %u %lld", a, &ip, &last) != 3 ||
	    !store_id_parse(a, &id) || last <= 0 || last > 0xffffffffll)
		return false;

	seen_touch(id, ip, (time_t)last);
	return true;
}
