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

/* Last known names, parallel to tab (moved along with it), allocated when the
 * first name arrives; each name is its own small allocation. */
static char **names;
static size_t name_n, name_bytes;

/* Fold lookups (address -> MAC entry that last held it) are cached: an
 * address-keyed device touches the map on every flow event. An entry is valid
 * while `gen` is unchanged, and gen moves whenever an entry is added,
 * removed or gets another address. */
#define FCACHE	32
static struct { uint32_t ip, gen; uint64_t id; } fcache[FCACHE];
static uint32_t gen = 1;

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
name_set(size_t i, char *p)
{
	if (!names) {
		if (!p)
			return;

		names = calloc(SEEN_SLOTS, sizeof(*names));
		if (!names) {
			free(p);
			return;
		}
	}

	if (names[i]) {
		name_bytes -= strlen(names[i]) + 1;
		name_n--;
		free(names[i]);
	}

	names[i] = p;

	if (p) {
		name_bytes += strlen(p) + 1;
		name_n++;
	}
}

/* ownership moves to the caller */
static char *
name_take(size_t i)
{
	char *p = names ? names[i] : NULL;

	if (p) {
		names[i] = NULL;
		name_bytes -= strlen(p) + 1;
		name_n--;
	}

	return p;
}

static void
names_trim(void)
{
	if (names && !name_n) {
		free(names);
		names = NULL;
		name_bytes = 0;
	}
}

/* Keep printable text, UTF-8 included: control characters, DEL, quote and
 * backslash become '_', an invalid UTF-8 sequence is replaced byte by byte,
 * the result is cut at a character boundary to SEEN_NAME_MAX bytes and trimmed
 * of surrounding blanks. NULL if nothing is left. */
static char *
name_dup(const char *src)
{
	char buf[SEEN_NAME_MAX + 1];
	size_t o = 0, i = 0, k;
	unsigned char c;

	if (!src)
		return NULL;

	while (src[i] == ' ' || src[i] == '\t')
		i++;

	while ((c = src[i])) {
		k = 1;

		if (c < 0x20 || c == 0x7f || c == '"' || c == '\\') {
			c = '_';
		}
		else if (c >= 0x80) {
			unsigned char c1 = src[i + 1], c2 = c1 ? src[i + 2] : 0, c3 = c2 ? src[i + 3] : 0;

			if (c >= 0xc2 && c <= 0xdf && (c1 & 0xc0) == 0x80)
				k = 2;
			else if (c >= 0xe0 && c <= 0xef && (c1 & 0xc0) == 0x80 && (c2 & 0xc0) == 0x80 &&
			         !(c == 0xe0 && c1 < 0xa0) && !(c == 0xed && c1 >= 0xa0))
				k = 3;
			else if (c >= 0xf0 && c <= 0xf4 && (c1 & 0xc0) == 0x80 && (c2 & 0xc0) == 0x80 &&
			         (c3 & 0xc0) == 0x80 && !(c == 0xf0 && c1 < 0x90) && !(c == 0xf4 && c1 >= 0x90))
				k = 4;
			else
				c = '_';
		}

		if (o + k > SEEN_NAME_MAX)
			break;

		if (k == 1)
			buf[o++] = (char)c;
		else
			memcpy(buf + o, src + i, k), o += k;

		i += k;
	}

	while (o && buf[o - 1] == ' ')
		o--;

	buf[o] = 0;

	return o ? strdup(buf) : NULL;
}

static void
del(size_t i)
{
	size_t j = i;

	gen++;
	name_set(i, NULL);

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
		if (names)
			names[i] = names[j], names[j] = NULL;
		i = j;
	}

	memset(&tab[i], 0, sizeof(tab[i]));
	n--;
}

static size_t
put(uint64_t id, uint32_t ip, uint32_t last)
{
	size_t i = home(id);

	while (tab[i].id)
		i = (i + 1) & MASK;

	tab[i].id = id;
	tab[i].ip = ip;
	tab[i].last = last;
	n++;
	gen++;

	return i;
}

/* The MAC entry that last held address `ip` (the newest if several do), NULL
 * if none. */
static struct slot *
holder(uint32_t ip)
{
	size_t k = ((ip * 0x9e3779b1u) >> 8) % FCACHE, i;
	struct slot *best = NULL;

	if (fcache[k].gen == gen && fcache[k].ip == ip) {
		if (!fcache[k].id)
			return NULL;

		return find(fcache[k].id);
	}

	for (i = 0; i < SEEN_SLOTS; i++)
		if (tab[i].id && !(tab[i].id & ID_IPFLAG) && tab[i].ip == ip &&
		    (!best || tab[i].last > best->last))
			best = &tab[i];

	fcache[k].ip = ip;
	fcache[k].gen = gen;
	fcache[k].id = best ? best->id : 0;

	return best;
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

/* Merge what entry `from` holds into entry `to` (both live, different) and
 * delete `from`: the newer time and its address, the newer known name. Returns
 * the new slot index of `to`. */
static size_t
absorb(size_t to, size_t from)
{
	uint64_t id = tab[to].id;
	char *nm = name_take(from);

	if (tab[from].last > tab[to].last) {
		tab[to].last = tab[from].last;
		if (tab[from].ip)
			tab[to].ip = tab[from].ip;
		gen++;
		/* the newer side's name wins, the other one only fills a gap */
		if (nm) {
			name_set(to, nm);
			nm = NULL;
		}
	}
	else if (nm && !(names && names[to])) {
		name_set(to, nm);
		nm = NULL;
	}

	free(nm);
	del(from);

	return find(id) - tab;
}

/* `load`: the call comes from the state file, where a line may be older than
 * what the map already holds: then an existing name is not replaced. A live
 * touch always carries the device's current name. */
static void
touch(uint64_t id, uint32_t ip, time_t when, const char *name, bool load)
{
	struct slot *s;
	uint32_t w;
	size_t i;
	char *nm, *carry = NULL;
	uint32_t carry_t = 0;

	if (!id || when <= 0)
		return;

	w = (uint32_t)when;

	if (!tab) {
		tab = calloc(SEEN_SLOTS, sizeof(*tab));
		if (!tab)
			return;
	}

	/* an address without a MAC identity that a MAC device last held is that
	 * device (a new one would have got a lease and a MAC identity of its own) */
	if ((id & ID_IPFLAG) && ip) {
		s = holder(ip);
		if (s)
			id = s->id;
	}

	/* a MAC identity takes over the entry its address had while it had none */
	if (ip && !(id & ID_IPFLAG)) {
		s = find(ID_IPFLAG | ip);
		if (s) {
			size_t f = s - tab;

			s = find(id);
			if (s) {
				absorb(s - tab, f);
			}
			else {
				uint32_t t = tab[f].last;

				carry = name_take(f);
				carry_t = t;
				del(f);
				if (t > w)
					w = t;
			}
		}
	}

	s = find(id);

	/* the usual case, a name that is already there: no allocation */
	if (s && name && names && names[s - tab] && !strcmp(names[s - tab], name)) {
		nm = NULL;
		free(carry);
	}
	else if (load && ((s && names && names[s - tab] && (time_t)s->last > when) ||
	                  (!s && carry && carry_t > when))) {
		/* the name held is newer than this line */
		nm = s ? NULL : carry;
		if (s)
			free(carry);
	}
	else {
		nm = name_dup(name);
		if (nm)
			free(carry);
		else
			nm = carry;
	}

	if (s) {
		if (w >= s->last) {
			s->last = w;
			if (ip && s->ip != ip) {
				s->ip = ip;
				gen++;
			}
		}

		if (nm)
			name_set(s - tab, nm);

		names_trim();
		return;
	}

	if (n >= SEEN_MAX) {
		size_t o = oldest();

		if (o == SEEN_SLOTS || tab[o].last > w) {
			free(nm);
			names_trim();
			return;
		}

		del(o);
	}

	i = put(id, ip, w);
	if (nm)
		name_set(i, nm);

	names_trim();
}

void
seen_touch_name(uint64_t id, uint32_t ip, time_t when, const char *name)
{
	touch(id, ip, when, name, false);
}

void
seen_touch(uint64_t id, uint32_t ip, time_t when)
{
	touch(id, ip, when, NULL, false);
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

const char *
seen_name(uint64_t id)
{
	struct slot *s = find(id);

	return (s && names) ? names[s - tab] : NULL;
}

size_t
seen_names(void)
{
	return name_n;
}

size_t
seen_count(void)
{
	return n;
}

size_t
seen_mem(void)
{
	return (tab ? SEEN_SLOTS * sizeof(*tab) : 0) +
	       (names ? SEEN_SLOTS * sizeof(*names) : 0) + name_bytes;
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

	/* an address-keyed entry whose address a MAC device last held is that
	 * device (see seen_touch_name) */
	for (i = 0; i < SEEN_SLOTS; i++) {
		struct slot *h;

		if (!tab[i].id || !(tab[i].id & ID_IPFLAG) || !tab[i].ip)
			continue;

		h = holder(tab[i].ip);
		if (!h)
			continue;

		absorb(h - tab, i);
		dropped++;
		i = (size_t)-1;	/* entries moved: start over (rare) */
	}

	names_trim();

	/* nothing left: give the table back */
	if (!n) {
		free(tab);
		tab = NULL;
		gen++;
	}

	return dropped;
}

void
seen_clear(void)
{
	size_t i;

	for (i = 0; names && i < SEEN_SLOTS; i++)
		name_set(i, NULL);

	names_trim();
	free(tab);
	tab = NULL;
	n = 0;
	gen++;
}

void
seen_foreach(void (*cb)(uint64_t id, uint32_t ip, time_t last, const char *name, void *arg), void *arg)
{
	size_t i;

	for (i = 0; tab && i < SEEN_SLOTS; i++)
		if (tab[i].id)
			cb(tab[i].id, tab[i].ip, tab[i].last, names ? names[i] : NULL, arg);
}

void
seen_format(char *buf, size_t len, uint64_t id, uint32_t ip, time_t last, const char *name)
{
	char s[32];

	store_id_str(id, s, sizeof(s));

	if (name && name[0])
		snprintf(buf, len, "S %s %u %lld %s\n", s, ip, (long long)last, name);
	else
		snprintf(buf, len, "S %s %u %lld\n", s, ip, (long long)last);
}

bool
seen_parse_line(const char *line)
{
	char a[40], nm[SEEN_NAME_MAX * 2];
	unsigned int ip;
	long long last;
	uint64_t id;
	int pos = 0;
	size_t l;

	if (sscanf(line, "S %39s %u %lld%n", a, &ip, &last, &pos) < 3 ||
	    !store_id_parse(a, &id) || last <= 0 || last > 0xffffffffll)
		return false;

	/* the rest of the line, after one blank, is the name (optional) */
	nm[0] = 0;
	if (pos > 0 && line[pos] == ' ') {
		snprintf(nm, sizeof(nm), "%s", line + pos + 1);
		l = strlen(nm);
		while (l && (nm[l - 1] == '\n' || nm[l - 1] == '\r'))
			nm[--l] = 0;
	}

	touch(id, ip, (time_t)last, nm, true);
	return true;
}
