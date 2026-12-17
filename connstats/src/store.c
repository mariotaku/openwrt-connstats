/* SPDX-License-Identifier: ISC */
/* In-memory device / destination / port tables, eviction and persistence. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <zlib.h>

#include "connstats.h"
#include "store.h"
#include "seen.h"

struct table store_today;
unsigned long store_stat_relabelled, store_stat_merged, store_stat_folded;
void (*store_bare_hook)(uint32_t rip);

struct table *
store_main(void)
{
	return &store_today;
}

void
store_id_str(uint64_t id, char *buf, size_t len)
{
	if (id & ID_V6BUCKET) {
		snprintf(buf, len, "v6:%02x:%02x:%02x:%02x:%02x:%02x",
		         (unsigned)(id >> 40) & 0xff, (unsigned)(id >> 32) & 0xff,
		         (unsigned)(id >> 24) & 0xff, (unsigned)(id >> 16) & 0xff,
		         (unsigned)(id >> 8) & 0xff, (unsigned)id & 0xff);
	}
	else if (id & ID_IPFLAG) {
		struct in_addr a = { .s_addr = htonl((uint32_t)id) };

		inet_ntop(AF_INET, &a, buf, len);
	}
	else {
		snprintf(buf, len, "%02x:%02x:%02x:%02x:%02x:%02x",
		         (unsigned)(id >> 40) & 0xff, (unsigned)(id >> 32) & 0xff,
		         (unsigned)(id >> 24) & 0xff, (unsigned)(id >> 16) & 0xff,
		         (unsigned)(id >> 8) & 0xff, (unsigned)id & 0xff);
	}
}

bool
store_id_parse(const char *s, uint64_t *id)
{
	unsigned int m[6];
	struct in_addr a;
	uint64_t flag = 0;
	char c;
	int i;

	if (!strncmp(s, "v6:", 3)) {
		flag = ID_V6BUCKET;
		s += 3;
	}

	if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x%c", &m[0], &m[1], &m[2], &m[3],
	           &m[4], &m[5], &c) == 6) {
		*id = 0;
		for (i = 0; i < 6; i++)
			*id = (*id << 8) | (m[i] & 0xff);
		*id |= flag;
		return true;
	}

	if (flag)
		return false;

	if (inet_pton(AF_INET, s, &a) == 1) {
		*id = ID_IPFLAG | ntohl(a.s_addr);
		return true;
	}

	return false;
}

const char *
proto_name(uint8_t proto, char *buf, size_t len)
{
	switch (proto) {
	case 1:  return "icmp";
	case 58: return "icmpv6";
	case 6:  return "tcp";
	case 17: return "udp";
	case 47: return "gre";
	case 50: return "esp";
	case 136: return "udplite";
	}

	snprintf(buf, len, "%u", proto);
	return buf;
}

/* free what a row owns besides itself */
static void
dest_release(struct dest *e)
{
	if (e->wide) {
		free(e->wip);
		e->wip = NULL;
		e->wide = 0;
		e->nips = 0;
	}
}

void
dest_ip(const struct dest *e, int k, struct cs_addr *out)
{
	if (e->wide)
		*out = e->wip[k];
	else
		addr_from4(out, e->ips[k]);
}

static void
dev_free(struct device *d)
{
	int i;

	for (i = 0; i < d->ndest; i++)
		dest_release(&d->dest[i]);

	free(d->dest);
	free(d->ports);
	free(d);
}

struct device *
store_find(struct table *t, uint64_t id)
{
	int i;

	for (i = 0; i < t->ndev; i++)
		if (t->devs[i]->id == id)
			return t->devs[i];

	return NULL;
}

static uint64_t
dev_bytes(const struct device *d)
{
	return d->bytes_out + d->bytes_in;
}

struct cand {
	time_t last;
	uint64_t bytes;
	int idx;
};

static int
cand_cmp(const void *x, const void *y)
{
	const struct cand *a = x, *b = y;

	if (a->last != b->last)
		return a->last < b->last ? -1 : 1;

	return a->idx - b->idx;
}

/*
 * Victim selection for a full table: take the oldest quarter by last_seen
 * (at least two entries) and evict the one with the fewest bytes, so a new
 * entry never pushes out something busy or recent.
 */
static int
pick_victim(struct cand *c, int n)
{
	int k = n / 4, i, v = 0;

	if (k < 2)
		k = n < 2 ? n : 2;

	qsort(c, n, sizeof(*c), cand_cmp);

	for (i = 1; i < k; i++)
		if (c[i].bytes < c[v].bytes)
			v = i;

	return c[v].idx;
}

static int
pick_dev_victim(struct table *t)
{
	struct cand *c = calloc(t->ndev, sizeof(*c));
	int i, v = 0;

	if (!c)
		return 0;

	for (i = 0; i < t->ndev; i++) {
		c[i].last = t->devs[i]->last;
		c[i].bytes = dev_bytes(t->devs[i]);
		c[i].idx = i;
	}

	v = pick_victim(c, t->ndev);
	free(c);

	return v;
}

struct device *
store_get(struct table *t, uint64_t id, uint32_t ip, time_t now, bool *created)
{
	struct device *d = store_find(t, id);

	if (created)
		*created = false;

	if (d) {
		if (ip)
			d->ip = ip;
		if (now > d->last)
			d->last = now;
		return d;
	}

	if (t->ndev >= cfg.max_devices && t->ndev > 0) {
		int v = pick_dev_victim(t);

		dev_free(t->devs[v]);
		t->devs[v] = t->devs[--t->ndev];
	}

	if (t->ndev >= t->cap) {
		int cap = t->cap ? t->cap * 2 : 16;
		struct device **n = realloc(t->devs, cap * sizeof(*n));

		if (!n)
			return NULL;

		t->devs = n;
		t->cap = cap;
	}

	d = calloc(1, sizeof(*d));
	if (!d)
		return NULL;

	d->id = id;
	d->ip = ip;
	d->tracked = (t == &store_today);
	d->first = d->last = now;
	t->devs[t->ndev++] = d;

	if (created)
		*created = true;

	return d;
}

static uint32_t
label_hash(const char *s, uint8_t proto, uint16_t port)
{
	uint32_t h = 2166136261u ^ proto ^ ((uint32_t)port << 8);

	for (; *s; s++) {
		h ^= (unsigned char)*s;
		h *= 16777619u;
	}

	return h;
}

static uint32_t label_hash(const char *s, uint8_t proto, uint16_t port);
static void sanitize(char *dst, size_t len, const char *src);
static void add_ip(struct dest *e, const struct cs_addr *ip);
/* ---- bare-IP rows: index and relabelling ---------------------------- */

/* A hint set of (device id, remote IP) pairs for which the device has, or
 * had, a row labelled with the bare address. Keyed by the remote IP so that
 * a DNS answer finds the candidate devices in one hash probe. Entries are
 * removed when consumed; stale ones (row evicted, device gone) are harmless,
 * they only cost one failed row scan, and the sweep rebuilds the set when it
 * has grown well past the number of bare rows that really exist. */

#define BARE_BUCKETS	2048
#define BARE_MAX	65536

struct bare {
	struct bare *next;
	uint64_t devid;
	struct cs_addr rip;
};

static struct bare *bare_tab[BARE_BUCKETS];
static size_t bare_n;

static struct bare **
bare_bucket(const struct cs_addr *rip)
{
	return &bare_tab[addr_hash(rip) & (BARE_BUCKETS - 1)];
}

size_t
store_bare_index_count(void)
{
	return bare_n;
}

static void
bare_note(uint64_t devid, const struct cs_addr *rip)
{
	struct bare **head = bare_bucket(rip), *b;

	for (b = *head; b; b = b->next)
		if (addr_eq(&b->rip, rip) && b->devid == devid)
			return;

	if (bare_n >= BARE_MAX)
		return;

	b = malloc(sizeof(*b));
	if (!b)
		return;

	b->devid = devid;
	b->rip = *rip;
	b->next = *head;
	*head = b;
	bare_n++;
}

static void
bare_del(uint64_t devid, const struct cs_addr *rip)
{
	struct bare **pp = bare_bucket(rip), *b;

	for (; (b = *pp); pp = &b->next) {
		if (addr_eq(&b->rip, rip) && b->devid == devid) {
			*pp = b->next;
			free(b);
			bare_n--;
			return;
		}
	}
}

static void
bare_clear(void)
{
	size_t i;

	for (i = 0; i < BARE_BUCKETS; i++) {
		while (bare_tab[i]) {
			struct bare *b = bare_tab[i];

			bare_tab[i] = b->next;
			free(b);
		}
	}

	bare_n = 0;
}

/* a label that is an address, IPv4 dotted quad or IPv6 as inet_ntop prints
 * it: a destination that never got a name. (An IPv6 label must be in exactly
 * the form this program writes, so that the text of the address and of the
 * label compare equal.) */
static bool
label_addr(const char *l, struct cs_addr *a)
{
	struct in_addr v4;
	struct in6_addr v6;
	char back[INET6_ADDRSTRLEN];

	if (l[0] >= '0' && l[0] <= '9') {
		if (strlen(l) <= 15 && inet_pton(AF_INET, l, &v4) == 1) {
			addr_from4(a, ntohl(v4.s_addr));
			return true;
		}
	}

	/* the first group of an IPv6 address has at most four digits */
	if (l[0] && (l[1] == ':' || (l[1] && (l[2] == ':' || (l[2] && (l[3] == ':' ||
	    (l[3] && l[4] == ':')))))) && strlen(l) <= INET6_ADDRSTRLEN - 1 &&
	    inet_pton(AF_INET6, l, &v6) == 1 &&
	    inet_ntop(AF_INET6, &v6, back, sizeof(back)) && !strcmp(back, l)) {
		addr_from6(a, v6.s6_addr);
		return true;
	}

	return false;
}

/* A non-IP label under which this device already accounts `rip`: the most
 * recently seen row that has the address in its list. The DNS map is not
 * saved and its entries age out, while the rows are kept; without this a
 * flow that outlives its map entry (daemon restart, 24 h age, LRU) would be
 * accounted under the bare address next to its own named row. */
static const char *
dev_name_for_ip(const struct device *d, const struct cs_addr *rip)
{
	const struct dest *best = NULL;
	struct cs_addr x;
	int i, k;

	for (i = 0; i < d->ndest; i++) {
		const struct dest *e = &d->dest[i];

		for (k = 0; k < e->nips; k++) {
			dest_ip(e, k, &x);
			if (addr_eq(&x, rip))
				break;
		}

		if (k == e->nips || label_addr(e->label, &x))
			continue;

		if (!best || e->last > best->last)
			best = e;
	}

	return best ? best->label : NULL;
}

static void
dest_merge(struct dest *e, const struct dest *o)
{
	struct cs_addr a;
	int k;

	/* a row that holds nothing (left by 0.1.0-r4 and older, see
	 * store_account) only contributes its addresses */
	if (!o->conns && !o->bytes_out && !o->bytes_in) {
		for (k = 0; k < o->nips; k++) {
			dest_ip(o, k, &a);
			add_ip(e, &a);
		}
		return;
	}

	e->conns += o->conns;
	e->bytes_out += o->bytes_out;
	e->bytes_in += o->bytes_in;

	if (o->first < e->first)
		e->first = o->first;
	if (o->last > e->last)
		e->last = o->last;

	for (k = 0; k < o->nips; k++) {
		dest_ip(o, k, &a);
		add_ip(e, &a);
	}
}


/* rename every row of d labelled `from` to `to`; returns rows touched */
static int
relabel_dev(struct device *d, const char *from, const char *to)
{
	uint32_t h;
	int i, j, n = 0;

	if (!strcmp(from, to))
		return 0;

	for (i = 0; i < d->ndest; ) {
		struct dest *e = &d->dest[i];

		if (strcmp(e->label, from)) {
			i++;
			continue;
		}

		h = label_hash(to, e->proto, e->port);

		for (j = 0; j < d->ndest; j++) {
			struct dest *o = &d->dest[j];

			if (j != i && o->hash == h && o->proto == e->proto &&
			    o->port == e->port && !strcmp(o->label, to))
				break;
		}

		if (j < d->ndest) {
			dest_merge(&d->dest[j], e);
			dest_release(e);
			d->dest[i] = d->dest[--d->ndest];
			store_stat_merged++;
		}
		else {
			snprintf(e->label, sizeof(e->label), "%s", to);
			e->hash = h;
			i++;
		}

		n++;
	}

	store_stat_relabelled += n;
	return n;
}

int
store_relabel_ip(uint32_t client, uint32_t rip4, const char *name)
{
	struct cs_addr rip;
	struct bare **pp, *b;
	char from[INET6_ADDRSTRLEN], to[LABEL_MAX];
	int n = 0;

	addr_from4(&rip, rip4);
	pp = bare_bucket(&rip);

	/* nothing indexed for this address: the common case */
	for (b = *pp; b && !addr_eq(&b->rip, &rip); b = b->next)
		;

	if (!b)
		return 0;

	addr_str(&rip, from, sizeof(from));
	sanitize(to, sizeof(to), name);

	while ((b = *pp)) {
		struct device *d;

		if (!addr_eq(&b->rip, &rip)) {
			pp = &b->next;
			continue;
		}

		d = store_find(&store_today, b->devid);

		/* the same address looked up by another client: not this row */
		if (d && d->ip != client) {
			pp = &b->next;
			continue;
		}

		if (d)
			n += relabel_dev(d, from, to);

		*pp = b->next;
		free(b);
		bare_n--;
	}

	return n;
}

int
store_relabel_sweep(struct table *t, relabel_lookup_fn lookup, void *ctx)
{
	size_t bare = 0;
	int i, j, n = 0;

	for (i = 0; i < t->ndev; i++) {
		struct device *d = t->devs[i];

		for (j = 0; j < d->ndest; j++) {
			char from[LABEL_MAX];
			const char *name = NULL;
			struct cs_addr rip;

			if (!label_addr(d->dest[j].label, &rip))
				continue;

			/* the DNS and SNI maps know IPv4 addresses only */
			if (addr_is4(&rip))
				name = lookup(d->ip, addr_v4(&rip), ctx);
			if (!name)
				name = dev_name_for_ip(d, &rip);
			if (!name) {
				bare++;

				if (store_bare_hook && t == &store_today && addr_is4(&rip))
					store_bare_hook(addr_v4(&rip));

				continue;
			}

			/* relabel_dev may move rows: copy the label, rescan the device */
			snprintf(from, sizeof(from), "%s", d->dest[j].label);
			{
				char to[LABEL_MAX];
				int before = d->ndest;

				sanitize(to, sizeof(to), name);
				n += relabel_dev(d, from, to);

				if (d->ndest != before)
					j = -1;
			}

			if (d->tracked)
				bare_del(d->id, &rip);
		}
	}

	if (t == &store_today && bare_n > 2 * bare + 64) {
		bare_clear();

		for (i = 0; i < t->ndev; i++) {
			for (j = 0; j < t->devs[i]->ndest; j++) {
				struct cs_addr rip;

				if (label_addr(t->devs[i]->dest[j].label, &rip))
					bare_note(t->devs[i]->id, &rip);
			}
		}
	}

	return n;
}

static int
pick_dest_victim(struct device *d)
{
	struct cand *c = calloc(d->ndest, sizeof(*c));
	int i, v;

	if (!c)
		return 0;

	for (i = 0; i < d->ndest; i++) {
		c[i].last = d->dest[i].last;
		c[i].bytes = d->dest[i].bytes_out + d->dest[i].bytes_in;
		c[i].idx = i;
	}

	v = pick_victim(c, d->ndest);
	free(c);

	return v;
}

static struct dest *
dest_slot(struct device *d, const char *label, uint8_t proto, uint16_t port, time_t now)
{
	uint32_t h = label_hash(label, proto, port);
	struct dest *e;
	int i;

	for (i = 0; i < d->ndest; i++) {
		e = &d->dest[i];

		if (e->hash == h && e->proto == proto && e->port == port &&
		    !strcmp(e->label, label))
			return e;
	}

	if (d->ndest >= cfg.max_dest && d->ndest > 0) {
		e = &d->dest[pick_dest_victim(d)];
		dest_release(e);
	}
	else {
		if (d->ndest >= d->capdest) {
			int cap = d->capdest ? d->capdest * 2 : 8;
			struct dest *n;

			if (cap > cfg.max_dest)
				cap = cfg.max_dest;

			n = realloc(d->dest, cap * sizeof(*n));
			if (!n)
				return NULL;

			d->dest = n;
			d->capdest = cap;
		}

		e = &d->dest[d->ndest++];
	}

	memset(e, 0, sizeof(*e));
	e->hash = h;
	snprintf(e->label, sizeof(e->label), "%s", label);
	e->proto = proto;
	e->port = port;
	e->first = e->last = now;

	if (d->tracked) {
		struct cs_addr rip;

		if (label_addr(label, &rip))
			bare_note(d->id, &rip);
	}

	return e;
}

static struct portstat *
port_slot(struct device *d, uint8_t proto, uint16_t port)
{
	struct portstat *p;
	int i, v = 0;

	for (i = 0; i < d->nports; i++)
		if (d->ports[i].proto == proto && d->ports[i].port == port)
			return &d->ports[i];

	if (d->nports >= MAX_PORTS) {
		for (i = 1; i < d->nports; i++)
			if (d->ports[i].bytes_out + d->ports[i].bytes_in <
			    d->ports[v].bytes_out + d->ports[v].bytes_in)
				v = i;

		p = &d->ports[v];
	}
	else {
		if (d->nports >= d->capports) {
			int cap = d->capports ? d->capports * 2 : 8;
			struct portstat *n = realloc(d->ports, cap * sizeof(*n));

			if (!n)
				return NULL;

			d->ports = n;
			d->capports = cap;
		}

		p = &d->ports[d->nports++];
	}

	memset(p, 0, sizeof(*p));
	p->proto = proto;
	p->port = port;

	return p;
}

static void
sanitize(char *dst, size_t len, const char *src)
{
	size_t i;

	for (i = 0; src[i] && i < len - 1; i++) {
		unsigned char c = src[i];

		dst[i] = (c <= 0x20 || c >= 0x7f || c == '"' || c == '\\') ? '_' : c;
	}

	dst[i] = 0;
}

static void
add_ip(struct dest *e, const struct cs_addr *ip)
{
	struct cs_addr a;
	int i;

	for (i = 0; i < e->nips; i++) {
		dest_ip(e, i, &a);
		if (addr_eq(&a, ip))
			return;
	}

	/* the first IPv6 address: switch to the wide form */
	if (!e->wide && !addr_is4(ip)) {
		struct cs_addr *w = calloc(DEST_IPS, sizeof(*w));

		if (!w)
			return;

		for (i = 0; i < e->nips; i++)
			addr_from4(&w[i], e->ips[i]);

		e->wip = w;
		e->wide = 1;
	}

	if (!e->wide) {
		if (e->nips < DEST_IPS) {
			e->ips[e->nips++] = addr_v4(ip);
			return;
		}

		/* keep the most recent addresses */
		memmove(&e->ips[0], &e->ips[1], (DEST_IPS - 1) * sizeof(e->ips[0]));
		e->ips[DEST_IPS - 1] = addr_v4(ip);
		return;
	}

	if (e->nips < DEST_IPS) {
		e->wip[e->nips++] = *ip;
		return;
	}

	memmove(&e->wip[0], &e->wip[1], (DEST_IPS - 1) * sizeof(e->wip[0]));
	e->wip[DEST_IPS - 1] = *ip;
}

void
store_account(struct device *d, const char *label, uint8_t proto,
              uint16_t port, uint32_t rip, uint64_t conns,
              uint64_t out, uint64_t in, time_t now)
{
	struct cs_addr a;

	if (rip)
		addr_from4(&a, rip);

	store_account_addr(d, label, proto, port, rip ? &a : NULL, conns, out, in, now);
}

void
store_account_addr(struct device *d, const char *label, uint8_t proto,
                   uint16_t port, const struct cs_addr *rip, uint64_t conns,
                   uint64_t out, uint64_t in, time_t now)
{
	char clean[LABEL_MAX];
	struct dest *e;
	struct portstat *p;
	const char *name;
	struct cs_addr x;

	/* A counter dump of an idle flow, or the DESTROY of a flow whose bytes
	 * an earlier dump already took, adds nothing: it must not create a row
	 * or move last_seen. (The connection was counted by its NEW event.) */
	if (!conns && !out && !in)
		return;

	sanitize(clean, sizeof(clean), label);

	/* no name from DNS, but the device already has one for this address */
	if (rip && label_addr(clean, &x) && addr_eq(&x, rip) && (name = dev_name_for_ip(d, rip)))
		snprintf(clean, sizeof(clean), "%s", name);

	d->conns += conns;
	d->bytes_out += out;
	d->bytes_in += in;
	d->last = now;

	e = dest_slot(d, clean, proto, port, now);
	if (e) {
		e->conns += conns;
		e->bytes_out += out;
		e->bytes_in += in;
		e->last = now;
		if (rip)
			add_ip(e, rip);
	}

	p = port_slot(d, proto, port);
	if (p) {
		p->conns += conns;
		p->bytes_out += out;
		p->bytes_in += in;
	}
}

void
store_bypass(struct device *d, uint32_t flag, const char *reason)
{
	int idx = flag == BYP_DNS ? 0 : flag == BYP_DOT ? 1 : 2;

	if (d->bypass & flag)
		return;

	d->bypass |= flag;
	snprintf(d->reason[idx], sizeof(d->reason[idx]), "%s", reason);
}

void
store_reset(struct table *t, bool all, uint64_t id)
{
	int i;

	if (all && t == &store_today)
		bare_clear();

	for (i = 0; i < t->ndev; ) {
		if (all || t->devs[i]->id == id) {
			dev_free(t->devs[i]);
			t->devs[i] = t->devs[--t->ndev];
		}
		else {
			i++;
		}
	}
}

/* Move what a device holds into another one (the ghost row of an address
 * that resolved to a MAC identity only later). */
static void
dev_fold(struct device *to, const struct device *from)
{
	int i, k;

	to->conns += from->conns;
	to->bytes_out += from->bytes_out;
	to->bytes_in += from->bytes_in;

	if (from->first < to->first)
		to->first = from->first;
	if (from->last > to->last)
		to->last = from->last;

	for (k = 0; k < BYP_N; k++) {
		uint32_t flag = 1u << k;

		if ((from->bypass & flag) && !(to->bypass & flag))
			memcpy(to->reason[k], from->reason[k], sizeof(to->reason[k]));
	}
	to->bypass |= from->bypass;

	for (i = 0; i < from->ndest; i++) {
		const struct dest *o = &from->dest[i];
		struct dest *e;

		if (!o->conns && !o->bytes_out && !o->bytes_in)
			continue;

		e = dest_slot(to, o->label, o->proto, o->port, o->last);
		if (e)
			dest_merge(e, o);
	}

	for (i = 0; i < from->nports; i++) {
		const struct portstat *o = &from->ports[i];
		struct portstat *p = port_slot(to, o->proto, o->port);

		if (p) {
			p->conns += o->conns;
			p->bytes_out += o->bytes_out;
			p->bytes_in += o->bytes_in;
		}
	}
}

int
store_fold_ip_devices(struct table *t, fold_resolve_fn resolve,
                      bool (*keep)(uint64_t id), void *ctx)
{
	int i, n = 0;

	for (i = 0; i < t->ndev; ) {
		struct device *d = t->devs[i], *to = NULL;
		uint64_t nid, via = 0;
		bool empty, wanted;

		if (!(d->id & ID_IPFLAG)) {
			i++;
			continue;
		}

		nid = resolve((uint32_t)d->id, &via, ctx);

		/* not resolvable, the router itself, or still the address */
		if (!nid || (nid & ID_IPFLAG)) {
			i++;
			continue;
		}

		empty = !d->conns && !d->bytes_out && !d->bytes_in;
		wanted = !empty && keep(nid);

		if (wanted)
			to = store_find(t, nid);

		if (wanted && !to) {
			/* no row for the MAC yet: the ghost simply takes its key */
			d->id = nid;
			d->via = via;

			if (d->tracked) {
				struct cs_addr rip;
				int k;

				for (k = 0; k < d->ndest; k++)
					if (label_addr(d->dest[k].label, &rip))
						bare_note(d->id, &rip);
			}

			n++;
			i++;
			continue;
		}

		if (to)
			dev_fold(to, d);

		dev_free(d);
		t->devs[i] = t->devs[--t->ndev];
		n++;
	}

	store_stat_folded += n;
	return n;
}

void
store_purge(struct table *t, bool (*keep)(uint64_t id))
{
	int i;

	for (i = 0; i < t->ndev; ) {
		if (!keep(t->devs[i]->id)) {
			dev_free(t->devs[i]);
			t->devs[i] = t->devs[--t->ndev];
		}
		else {
			i++;
		}
	}
}

size_t
store_ndest_total(const struct table *t)
{
	size_t n = 0;
	int i;

	for (i = 0; i < t->ndev; i++)
		n += t->devs[i]->ndest;

	return n;
}

size_t
store_mem(const struct table *t)
{
	size_t m = t->cap * sizeof(void *);
	int i;

	for (i = 0; i < t->ndev; i++) {
		int j;

		m += sizeof(struct device) +
		     t->devs[i]->capdest * sizeof(struct dest) +
		     t->devs[i]->capports * sizeof(struct portstat);

		for (j = 0; j < t->devs[i]->ndest; j++)
			if (t->devs[i]->dest[j].wide)
				m += DEST_IPS * sizeof(struct cs_addr);
	}

	return m + dnsmap_mem();
}

void
store_free(struct table *t)
{
	store_reset(t, true, 0);
	free(t->devs);
	t->devs = NULL;
	t->cap = 0;
}

/* ---- serialisation: plain text lines, shared by state and history -- */

typedef int (*emit_fn)(void *ctx, const char *line);

static int
dump_table(const struct table *t, const char *day, emit_fn emit, void *ctx)
{
	char line[512], id[32], ipb[INET6_ADDRSTRLEN];
	int i, j, k, n, err;

	snprintf(line, sizeof(line), "connstats-state 1 %s\n", day);
	if ((err = emit(ctx, line)))
		return err;

	for (i = 0; i < t->ndev; i++) {
		const struct device *d = t->devs[i];

		store_id_str(d->id, id, sizeof(id));
		char via[32] = "-";

		if (d->via)
			store_id_str(d->via, via, sizeof(via));

		snprintf(line, sizeof(line), "D %s %u %s %llu %llu %llu %lld %lld %u %s %s %s %s\n",
		         id, d->ip, d->hostname[0] ? d->hostname : "-",
		         (unsigned long long)d->conns,
		         (unsigned long long)d->bytes_out,
		         (unsigned long long)d->bytes_in,
		         (long long)d->first, (long long)d->last, d->bypass,
		         d->reason[0][0] ? d->reason[0] : "-",
		         d->reason[1][0] ? d->reason[1] : "-",
		         d->reason[2][0] ? d->reason[2] : "-", via);
		if ((err = emit(ctx, line)))
			return err;

		for (j = 0; j < d->ndest; j++) {
			const struct dest *e = &d->dest[j];

			n = snprintf(line, sizeof(line), "T %s %u %u %llu %llu %llu %lld %lld %u",
			             e->label, e->proto, e->port,
			             (unsigned long long)e->conns,
			             (unsigned long long)e->bytes_out,
			             (unsigned long long)e->bytes_in,
			             (long long)e->first, (long long)e->last, e->nips);

			for (k = 0; k < e->nips; k++) {
				struct cs_addr a;

				dest_ip(e, k, &a);
				addr_str(&a, ipb, sizeof(ipb));
				n += snprintf(line + n, sizeof(line) - n, " %s", ipb);
			}

			snprintf(line + n, sizeof(line) - n, "\n");
			if ((err = emit(ctx, line)))
				return err;
		}

		for (j = 0; j < d->nports; j++) {
			snprintf(line, sizeof(line), "P %u %u %llu %llu %llu\n", d->ports[j].proto,
			         d->ports[j].port,
			         (unsigned long long)d->ports[j].conns,
			         (unsigned long long)d->ports[j].bytes_out,
			         (unsigned long long)d->ports[j].bytes_in);
			if ((err = emit(ctx, line)))
				return err;
		}
	}

	return 0;
}

/* The presence map rides along in the state file: one "S" line per entry
 * after the device lines. The header stays "connstats-state 1": readers that
 * do not know the S lines skip them, and a file without them loads with an
 * empty map. Day files do not carry it. */
struct seen_out {
	emit_fn emit;
	void *ctx;
	int err;
};

static void
seen_emit(uint64_t id, uint32_t ip, time_t last, const char *name, void *arg)
{
	struct seen_out *o = arg;
	char line[160];

	if (o->err)
		return;

	seen_format(line, sizeof(line), id, ip, last, name);
	o->err = o->emit(o->ctx, line);
}

static int
dump_seen(emit_fn emit, void *ctx)
{
	struct seen_out o = { emit, ctx, 0 };

	seen_foreach(seen_emit, &o);
	return o.err;
}

static const char *
dash(const char *s)
{
	return strcmp(s, "-") ? s : "";
}

struct pstate {
	struct device *d;
	int ndev;
};

/* Additive: counters are summed, first_seen min'ed, last_seen max'ed and the
 * IP lists united, so the same code loads a state file into an empty table
 * and merges any number of day files into one. */
static void
parse_line(struct table *t, struct pstate *ps, const char *line)
{
	char a[64], c[64], label[LABEL_MAX], ipb[3][40], host[64], viab[40] = "-";
	unsigned long long n1, n2, n3;
	long long t1, t2;
	unsigned int u1, u2, u3;

	if (line[0] == 'D') {
		uint64_t id;
		struct device *d;

		ps->d = NULL;

		uint64_t via = 0;

		if (sscanf(line, "D %31s %u %63s %llu %llu %llu %lld %lld %u %39s %39s %39s %39s",
		           a, &u1, host, &n1, &n2, &n3, &t1, &t2, &u2,
		           ipb[0], ipb[1], ipb[2], viab) < 12)
			return;

		if (!store_id_parse(a, &id) || !cs_selected(id))
			return;

		if (strcmp(viab, "-") && store_id_parse(viab, &via) && (via & ID_IPFLAG))
			via = 0;

		d = store_get(t, id, 0, (time_t)t2, NULL);
		if (!d)
			return;

		if (d->first > t1)
			d->first = t1;
		if (d->last < t2)
			d->last = t2;
		if (u1 && d->last <= t2)
			d->ip = u1;
		if (via && (!d->via || d->last <= t2))
			d->via = via;
		if (!d->hostname[0] || d->last <= t2)
			snprintf(d->hostname, sizeof(d->hostname), "%s", dash(host));
		d->conns += n1;
		d->bytes_out += n2;
		d->bytes_in += n3;
		d->bypass |= u2;
		for (u3 = 0; u3 < BYP_N; u3++)
			if (!d->reason[u3][0])
				snprintf(d->reason[u3], sizeof(d->reason[u3]), "%s", dash(ipb[u3]));

		ps->d = d;
		ps->ndev++;
	}
	else if (line[0] == 'T' && ps->d) {
		struct dest *e;
		int off, nips, i;
		const char *p;

		if (sscanf(line, "T %63s %u %u %llu %llu %llu %lld %lld %u%n",
		           label, &u1, &u2, &n1, &n2, &n3, &t1, &t2, &u3, &off) != 9)
			return;

		e = dest_slot(ps->d, label, u1, u2, (time_t)t1);
		if (!e)
			return;

		e->conns += n1;
		e->bytes_out += n2;
		e->bytes_in += n3;
		if (e->first > t1)
			e->first = t1;
		if (e->last < t2)
			e->last = t2;

		nips = u3 > DEST_IPS ? DEST_IPS : u3;
		p = line + off;

		for (i = 0; i < nips; i++) {
			struct cs_addr addr;
			const char *end;

			while (*p == ' ')
				p++;

			end = p;
			while (*end && *end != ' ' && *end != '\n')
				end++;

			if (end == p || (size_t)(end - p) >= sizeof(c))
				break;

			memcpy(c, p, end - p);
			c[end - p] = 0;
			p = end;

			if (addr_parse(c, &addr))
				add_ip(e, &addr);
		}
	}
	else if (line[0] == 'S') {
		/* presence map entry (state file only): not tied to a device row */
		seen_parse_line(line);
	}
	else if (line[0] == 'P' && ps->d) {
		struct portstat *p;

		if (sscanf(line, "P %u %u %llu %llu %llu", &u1, &u2, &n1, &n2, &n3) != 5)
			return;

		p = port_slot(ps->d, u1, u2);
		if (!p)
			return;

		p->conns += n1;
		p->bytes_out += n2;
		p->bytes_in += n3;
	}
}

static int
header_ok(const char *line, char *day)
{
	char d[16] = "";

	if (strncmp(line, "connstats-state 1", 17))
		return 0;

	if (day) {
		sscanf(line + 17, " %8s", d);
		memcpy(day, d, 9);
	}

	return 1;
}

/* a table that already holds copies of this data can be merged into another
 * one by dumping it through parse_line */
struct merge_ctx {
	struct table *dst;
	struct pstate ps;
};

static int
merge_emit(void *ctx, const char *line)
{
	struct merge_ctx *m = ctx;

	if (line[0] != 'c')
		parse_line(m->dst, &m->ps, line);

	return 0;
}

void
store_merge_table(struct table *dst, const struct table *src)
{
	struct merge_ctx m = { .dst = dst };

	dump_table(src, "", merge_emit, &m);
}

/* ---- files ---------------------------------------------------------- */

static int
emit_file(void *ctx, const char *line)
{
	return fputs(line, ctx) < 0 ? -EIO : 0;
}

static int
emit_gz(void *ctx, const char *line)
{
	size_t n = strlen(line);

	return gzwrite(ctx, line, n) == (int)n ? 0 : -EIO;
}

int
store_save(const struct table *t, const char *path, const char *day)
{
	char tmp[512];
	FILE *f;
	int err;

	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	f = fopen(tmp, "w");
	if (!f)
		return -errno;

	err = dump_table(t, day, emit_file, f);
	if (!err)
		err = dump_seen(emit_file, f);

	if (fflush(f) || ferror(f))
		err = -EIO;

	fclose(f);

	if (!err && rename(tmp, path))
		err = -errno;

	if (err)
		unlink(tmp);

	return err;
}

int
store_save_gz(const struct table *t, const char *path, const char *day)
{
	char tmp[512];
	gzFile gz;
	int err;

	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	gz = gzopen(tmp, "wb6");
	if (!gz)
		return -errno ? -errno : -ENOMEM;

	err = dump_table(t, day, emit_gz, gz);

	if (gzclose(gz) != Z_OK && !err)
		err = -EIO;

	if (!err && rename(tmp, path))
		err = -errno;

	if (err)
		unlink(tmp);

	return err;
}

int
store_load(struct table *t, const char *path, char *day)
{
	char line[512];
	struct pstate ps = { 0 };
	FILE *f = fopen(path, "r");

	if (!f)
		return -errno;

	if (!fgets(line, sizeof(line), f) || !header_ok(line, day)) {
		fclose(f);
		return -EINVAL;
	}

	while (fgets(line, sizeof(line), f))
		parse_line(t, &ps, line);

	fclose(f);
	return ps.ndev;
}

/* add one gzip day file into t */
int
store_merge_gz(struct table *t, const char *path)
{
	char line[512];
	struct pstate ps = { 0 };
	gzFile gz = gzopen(path, "rb");

	if (!gz)
		return -ENOENT;

	if (!gzgets(gz, line, sizeof(line)) || !header_ok(line, NULL)) {
		gzclose(gz);
		return -EINVAL;
	}

	while (gzgets(gz, line, sizeof(line)))
		parse_line(t, &ps, line);

	gzclose(gz);
	return ps.ndev;
}
