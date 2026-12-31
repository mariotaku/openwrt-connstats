/* SPDX-License-Identifier: ISC */
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "dnsparse.h"
#include "ptr.h"

enum { E_FREE, E_WANT, E_SENT, E_DONE };

struct ent {
	struct cs_addr ip;
	uint8_t state;
	time_t expires;		/* E_DONE: when the answer goes stale */
	char *name;		/* E_DONE with a name; else NULL */
};

struct inflight {
	bool used;
	uint16_t id;
	struct cs_addr ip;
	time_t sent;
};

static struct ent cache[PTR_CACHE_MAX];
static struct inflight infl[PTR_MAX_INFLIGHT];
static size_t mem, names, nwant;
static time_t last_sent = -1000, day_start;
static unsigned day_count;
static struct {
	uint64_t dev;
	unsigned n;
} shares[PTR_SHARE_SLOTS];	/* requests per device in this window */
static unsigned nshares, share_other, ndevices;
static uint32_t rng = 0x9e3779b9u;
static bool rng_seeded;

unsigned long ptr_stat_sent, ptr_stat_answers, ptr_stat_names, ptr_stat_negative,
              ptr_stat_timeouts, ptr_stat_budget_denied, ptr_stat_share_denied;

static void
day_roll(time_t now)
{
	if (now - day_start >= 86400) {
		day_start = now;
		day_count = 0;
		nshares = share_other = 0;
	}
}

static unsigned *
share_used(uint64_t dev)
{
	unsigned i;

	for (i = 0; i < nshares; i++)
		if (shares[i].dev == dev)
			return &shares[i].n;

	if (nshares == PTR_SHARE_SLOTS)
		return &share_other;

	shares[nshares].dev = dev;
	shares[nshares].n = 0;
	return &shares[nshares++].n;
}

static struct ent *
find(const struct cs_addr *ip)
{
	size_t i;

	for (i = 0; i < PTR_CACHE_MAX; i++)
		if (cache[i].state != E_FREE && addr_eq(&cache[i].ip, ip))
			return &cache[i];

	return NULL;
}

static void
ent_clear(struct ent *e)
{
	if (e->name) {
		mem -= strlen(e->name) + 1;
		names--;
		free(e->name);
	}

	if (e->state == E_WANT)
		nwant--;

	memset(e, 0, sizeof(*e));
}

/* a slot for a new request: a free one, else a stale answer, else the answer
 * that goes stale first; requests being worked on are never evicted */
static struct ent *
slot_for_new(time_t now)
{
	struct ent *best = NULL;
	size_t i;

	for (i = 0; i < PTR_CACHE_MAX; i++) {
		struct ent *e = &cache[i];

		if (e->state == E_FREE)
			return e;

		if (e->state != E_DONE)
			continue;

		if (e->expires <= now) {
			ent_clear(e);
			return e;
		}

		if (!best || e->expires < best->expires)
			best = e;
	}

	if (best)
		ent_clear(best);

	return best;
}

void
ptr_set_devices(unsigned n)
{
	ndevices = n;
}

void
ptr_want(const struct cs_addr *ip, uint64_t dev, time_t now)
{
	struct ent *e = find(ip);
	unsigned share = ndevices ? PTR_PER_DAY / ndevices : PTR_PER_DAY;
	unsigned *used;

	/* cached, or asked for already */
	if (e && (e->state != E_DONE || e->expires > now))
		return;

	if (share < PTR_SHARE_MIN)
		share = PTR_SHARE_MIN;

	/* before a slot is taken: requests are never evicted, so those of one
	 * device could crowd out everybody else's */
	day_roll(now);
	used = share_used(dev);
	if (*used >= share) {
		ptr_stat_share_denied++;
		return;
	}

	/* stale: ask again, keep the old name until there is a new one */
	if (!e) {
		e = slot_for_new(now);
		if (!e)
			return;

		e->ip = *ip;
	}

	e->state = E_WANT;
	nwant++;
	(*used)++;
}

const char *
ptr_lookup(const struct cs_addr *ip, time_t now)
{
	struct ent *e = find(ip);

	if (!e || !e->name)
		return NULL;

	/* an entry that is being refreshed keeps showing its old name */
	if (e->state == E_DONE && e->expires <= now)
		return NULL;

	return e->name;
}

static uint32_t
rnd(void)
{
	if (!rng_seeded) {
		rng ^= (uint32_t)time(NULL) * 2654435761u;
		rng_seeded = true;
	}

	rng ^= rng << 13;
	rng ^= rng >> 17;
	rng ^= rng << 5;
	return rng;
}

/* The reverse name of an address: "d.c.b.a.in-addr.arpa" for IPv4, the 32
 * nibbles least significant first and "ip6.arpa" for IPv6. The one place that
 * knows the forms. */
void
ptr_rev_name(const struct cs_addr *ip, char *name, size_t len)
{
	static const char hex[] = "0123456789abcdef";
	int i;

	if (addr_is4(ip)) {
		snprintf(name, len, "%u.%u.%u.%u.in-addr.arpa",
		         ip->b[15], ip->b[14], ip->b[13], ip->b[12]);
		return;
	}

	if (len < 73) {
		if (len)
			name[0] = 0;
		return;
	}

	for (i = 15; i >= 0; i--) {
		*name++ = hex[ip->b[i] & 0xf];
		*name++ = '.';
		*name++ = hex[ip->b[i] >> 4];
		*name++ = '.';
	}

	strcpy(name, "ip6.arpa");
}

size_t
ptr_build_query(const struct cs_addr *ip, uint16_t id, uint8_t *buf, size_t bufsz)
{
	char name[80];
	size_t pos = 12, i = 0;

	if (bufsz < PTR_QUERY_MAX)
		return 0;

	ptr_rev_name(ip, name, sizeof(name));

	memset(buf, 0, 12);
	buf[0] = id >> 8;
	buf[1] = id;
	buf[2] = 0x01;		/* RD */
	buf[5] = 1;		/* one question */

	while (name[i]) {
		size_t l = strcspn(name + i, ".");

		buf[pos++] = l;
		memcpy(buf + pos, name + i, l);
		pos += l;
		i += l;

		if (name[i] == '.')
			i++;
	}

	buf[pos++] = 0;
	buf[pos++] = 0;
	buf[pos++] = 12;	/* PTR */
	buf[pos++] = 0;
	buf[pos++] = 1;		/* IN */

	return pos;
}

unsigned
ptr_budget_left(time_t now)
{
	day_roll(now);
	return PTR_PER_DAY - day_count;
}

size_t
ptr_next_query(time_t now, uint8_t *buf, size_t bufsz)
{
	struct ent *pick = NULL;
	struct inflight *f = NULL;
	size_t i, n;

	if (!nwant || now - last_sent < PTR_MIN_GAP)
		return 0;

	for (i = 0; i < PTR_MAX_INFLIGHT; i++)
		if (!infl[i].used) {
			f = &infl[i];
			break;
		}

	if (!f)
		return 0;

	day_roll(now);

	if (day_count >= PTR_PER_DAY) {
		ptr_stat_budget_denied++;
		return 0;
	}

	for (i = 0; i < PTR_CACHE_MAX; i++)
		if (cache[i].state == E_WANT) {
			pick = &cache[i];
			break;
		}

	if (!pick)
		return 0;

	f->id = rnd() >> 8;
	n = ptr_build_query(&pick->ip, f->id, buf, bufsz);
	if (!n)
		return 0;

	f->used = true;
	f->ip = pick->ip;
	f->sent = now;
	pick->state = E_SENT;
	nwant--;
	last_sent = now;
	day_count++;
	ptr_stat_sent++;
	return n;
}

static void
finish(struct ent *e, const char *name, time_t ttl, time_t now)
{
	char *copy = NULL;

	if (e->name) {
		mem -= strlen(e->name) + 1;
		names--;
		free(e->name);
		e->name = NULL;
	}

	if (name) {
		copy = strdup(name);
		if (copy) {
			mem += strlen(copy) + 1;
			names++;
		}
	}

	e->name = copy;
	e->state = E_DONE;
	e->expires = now + ttl;
}

void
ptr_expire(time_t now)
{
	size_t i;

	for (i = 0; i < PTR_MAX_INFLIGHT; i++) {
		struct inflight *f = &infl[i];
		struct ent *e;

		if (!f->used || now - f->sent < PTR_TIMEOUT)
			continue;

		f->used = false;
		ptr_stat_timeouts++;
		e = find(&f->ip);

		if (e && e->state == E_SENT)
			finish(e, NULL, PTR_FAIL_TTL, now);
	}
}

/* "d.c.b.a.in-addr.arpa" or "<32 nibbles>.ip6.arpa" -> the address */
static bool
parse_rev(const char *q, struct cs_addr *ip)
{
	unsigned o[4];
	int i;
	const char *p = q;

	if (*p >= '0' && *p <= '9' && strlen(q) < 40) {
		for (i = 0; i < 4; i++) {
			char *end;
			unsigned long v;

			if (*p < '0' || *p > '9')
				return false;

			v = strtoul(p, &end, 10);
			if (end - p > 3 || v > 255 || *end != '.')
				return false;

			o[i] = v;
			p = end + 1;
		}

		if (strcmp(p, "in-addr.arpa"))
			return false;

		addr_from4(ip, (o[3] << 24) | (o[2] << 16) | (o[1] << 8) | o[0]);
		return true;
	}

	/* 32 "x." pairs, then ip6.arpa */
	if (strlen(q) != 72 || strcmp(q + 64, "ip6.arpa"))
		return false;

	for (i = 0; i < 32; i++) {
		char c = q[2 * i];
		int v;

		if (q[2 * i + 1] != '.')
			return false;

		if (c >= '0' && c <= '9')
			v = c - '0';
		else if (c >= 'a' && c <= 'f')
			v = c - 'a' + 10;
		else
			return false;

		/* the first nibble is the last of the address */
		if (i & 1)
			ip->b[15 - i / 2] |= v << 4;
		else
			ip->b[15 - i / 2] = v;
	}

	return true;
}

/* keep what is safe to print and to put in a JSON string: letters, digits,
 * '-', '_' and '.'; anything else makes the name unusable */
static bool
name_clean(char *s)
{
	size_t i;

	for (i = 0; s[i]; i++) {
		char c = s[i];

		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		      c == '-' || c == '_' || c == '.'))
			return false;
	}

	if (i > PTR_NAME_MAX)
		s[PTR_NAME_MAX] = 0;

	return s[0] != 0;
}

bool
ptr_handle_reply(const uint8_t *pkt, size_t len, time_t now)
{
	static struct dns_ptr_result res;
	struct inflight *f = NULL;
	struct ent *e;
	struct cs_addr ip;
	size_t i;
	int r;

	if (len < 2)
		return false;

	r = dns_parse_ptr(pkt, len, &res);
	if (r < 0 || !parse_rev(res.qname, &ip))
		return false;

	for (i = 0; i < PTR_MAX_INFLIGHT; i++)
		if (infl[i].used && addr_eq(&infl[i].ip, &ip) && infl[i].id == ((pkt[0] << 8) | pkt[1])) {
			f = &infl[i];
			break;
		}

	if (!f)
		return false;

	f->used = false;
	ptr_stat_answers++;

	e = find(&ip);
	if (!e || e->state != E_SENT)
		return true;

	if (r == 1 && res.rcode == 0 && name_clean(res.name)) {
		time_t ttl = res.ttl;

		if (ttl < PTR_TTL_MIN)
			ttl = PTR_TTL_MIN;
		if (ttl > PTR_TTL_MAX)
			ttl = PTR_TTL_MAX;

		finish(e, res.name, ttl, now);
		ptr_stat_names++;
	}
	else if (res.rcode == 0 || res.rcode == 3) {
		finish(e, NULL, PTR_NEG_TTL, now);
		ptr_stat_negative++;
	}
	else {
		finish(e, NULL, PTR_FAIL_TTL, now);	/* SERVFAIL, REFUSED, ... */
	}

	return true;
}

bool
ptr_busy(void)
{
	size_t i;

	if (nwant)
		return true;

	for (i = 0; i < PTR_MAX_INFLIGHT; i++)
		if (infl[i].used)
			return true;

	return false;
}

void
ptr_clear(void)
{
	size_t i;

	for (i = 0; i < PTR_CACHE_MAX; i++)
		ent_clear(&cache[i]);

	memset(infl, 0, sizeof(infl));
	nwant = 0;
	last_sent = -1000;
	day_start = 0;
	day_count = 0;
	nshares = share_other = 0;
}

size_t ptr_mem(void) { return sizeof(cache) + sizeof(shares) + mem; }
size_t ptr_count(void) { return names; }
