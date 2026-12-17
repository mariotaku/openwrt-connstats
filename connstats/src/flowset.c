/* SPDX-License-Identifier: ISC */
#include <stdlib.h>
#include <sys/types.h>
#include <string.h>

#include "flowset.h"

/* slot state: 0 empty, else the generation (1..255) of the last dump that
 * saw the entry, or of the latest NEW event */
static uint32_t *ids;
static uint8_t *mark;
static size_t cap, used;
static uint8_t gen = 1;
static bool adopting;

static size_t
slot_of(uint32_t id)
{
	return (id * 2654435761u) & (cap - 1);
}

static ssize_t
fs_find(uint32_t id)
{
	size_t i;

	if (!cap)
		return -1;

	for (i = slot_of(id); mark[i]; i = (i + 1) & (cap - 1))
		if (ids[i] == id)
			return i;

	return -1;
}

static void
raw_insert(uint32_t id, uint8_t m)
{
	size_t i = slot_of(id);

	while (mark[i])
		i = (i + 1) & (cap - 1);

	ids[i] = id;
	mark[i] = m;
}

static bool
fs_resize(size_t ncap)
{
	uint32_t *oi = ids;
	uint8_t *om = mark, *nm;
	uint32_t *ni;
	size_t i, ocap = cap;

	ni = malloc(ncap * sizeof(*ni));
	nm = calloc(ncap, 1);

	if (!ni || !nm) {
		free(ni);
		free(nm);
		return false;
	}

	ids = ni;
	mark = nm;
	cap = ncap;

	for (i = 0; i < ocap; i++)
		if (om[i])
			raw_insert(oi[i], om[i]);

	free(oi);
	free(om);
	return true;
}

/* delete slot i, shifting later members of its probe run back */
static void
fs_erase(size_t i)
{
	size_t j = i, k;

	for (;;) {
		mark[i] = 0;

		for (;;) {
			j = (j + 1) & (cap - 1);

			if (!mark[j]) {
				used--;
				return;
			}

			k = slot_of(ids[j]);

			/* the entry at j may move to i unless its home k lies
			 * cyclically in (i, j] */
			if (i <= j ? (i < k && k <= j) : (i < k || k <= j))
				continue;

			break;
		}

		ids[i] = ids[j];
		mark[i] = mark[j];
		i = j;
	}
}

static bool
fs_add(uint32_t id)
{
	if (used >= FLOWSET_MAX)
		return false;

	/* load factor at most 3/4 */
	if (!cap || (used + 1) * 4 > cap * 3) {
		if (!fs_resize(cap ? cap * 2 : 64))
			return false;
	}

	raw_insert(id, gen);
	used++;
	return true;
}

unsigned
flowset_event(enum flow_kind kind, uint32_t id, bool has_bytes)
{
	ssize_t i = fs_find(id);

	switch (kind) {
	case FLOW_NEW:
		/* its NEW is the count; an id still in the set is a stale one
		 * (reused after a lost DESTROY) */
		if (i >= 0)
			mark[i] = gen;
		else
			fs_add(id);
		return 1;

	case FLOW_DESTROY:
		if (i >= 0) {
			fs_erase(i);
			return 0;
		}

		/* never counted: it still carried bytes */
		return has_bytes ? 1 : 0;

	case FLOW_DUMP:
	default:
		if (i >= 0) {
			mark[i] = gen;
			return 0;
		}

		/* an idle unknown flow waits for its first bytes, unless the
		 * dump only registers what is there */
		if (!has_bytes && !adopting)
			return 0;

		/* no room to remember it: counting it again at every dump
		 * would be worse than not counting it */
		if (!fs_add(id))
			return 0;

		return adopting ? 0 : 1;
	}
}

void
flowset_dump_begin(void)
{
	if (++gen == 0)
		gen = 1;

}

void
flowset_dump_end(bool complete)
{
	size_t i;

	if (!complete)
		return;

	/* a dump lists every live entry and touched each one it listed, so what
	 * still carries an older generation is gone from conntrack (its DESTROY
	 * was lost). A flow created during the dump has its NEW queued behind
	 * the dump and is added after this returns. */
	for (i = 0; i < cap; ) {
		if (mark[i] && mark[i] != gen) {
			fs_erase(i);
			/* the slot may now hold a shifted entry: look again */
			continue;
		}

		i++;
	}
}

void
flowset_adopt(bool on)
{
	adopting = on;
}

void
flowset_clear(void)
{
	free(ids);
	free(mark);
	ids = NULL;
	mark = NULL;
	cap = used = 0;
}

size_t
flowset_count(void)
{
	return used;
}

size_t
flowset_mem(void)
{
	return cap * (sizeof(*ids) + 1);
}
