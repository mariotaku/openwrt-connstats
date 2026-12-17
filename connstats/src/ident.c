/* SPDX-License-Identifier: ISC */
/* Device identity resolution: DHCP lease MAC, else unique ARP MAC, else IP. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "connstats.h"
#include "neigh.h"
#include "store.h"
#include "ident.h"

struct ent {
	uint32_t ip;
	bool used;
	uint64_t arp;		/* MAC in the neighbour table, 0 if none */
	uint64_t lease;		/* MAC of the DHCP lease, 0 if none */
	uint64_t id, via;	/* resolved */
};

struct macent {
	uint64_t mac;		/* 0: free */
	unsigned int n;		/* LAN addresses on this MAC */
};

struct lease {
	uint64_t id;
	uint32_t ip;
	char host[64];
};

static struct ent *map;
static size_t map_cap;
static struct macent *macs;
static size_t macs_cap;
static struct lease *leases;
static size_t n_leases, cap_leases;

struct shost {
	char name[64];
	uint64_t mac[4];
	unsigned int nmac;
	uint32_t ip;		/* 0: none */
};

static struct shost *shosts;
static size_t n_shosts, cap_shosts;

struct alias {
	uint64_t mac;
	char name[64];
};

static struct alias *aliases;
static size_t n_aliases, cap_aliases;

static char lease_path[160] = CS_LEASE_FILE;
static bool lease_sig_valid;
static struct stat lease_sig;
static unsigned int seen_gen;
static bool built;
static time_t last_sync = -100;

static bool
abs_path(const char *p)
{
	return p && p[0] == '/' && strlen(p) < sizeof(lease_path);
}

const char *
ident_pick_lease_path(const char *opt, const char *dnsmasq)
{
	if (abs_path(opt))
		return opt;

	if (abs_path(dnsmasq))
		return dnsmasq;

	return CS_LEASE_FILE;
}

void
ident_set_lease_path(const char *path)
{
	/* an unchanged path keeps its mtime/size/inode signature */
	if (!strcmp(lease_path, path))
		return;

	snprintf(lease_path, sizeof(lease_path), "%s", path);
	lease_sig_valid = false;
	built = false;
	last_sync = -100;
}

static size_t
pow2(size_t n)
{
	size_t p = 16;

	while (p < n)
		p <<= 1;

	return p;
}

static uint32_t
hash64(uint64_t v)
{
	v *= 0x9e3779b97f4a7c15ULL;
	return (uint32_t)(v >> 32);
}

static struct ent *
map_find(uint32_t ip, bool insert)
{
	size_t i = hash64(ip) & (map_cap - 1), n;

	if (!map_cap)
		return NULL;

	for (n = 0; n < map_cap; n++, i = (i + 1) & (map_cap - 1)) {
		if (!map[i].used) {
			if (!insert)
				return NULL;

			map[i].used = true;
			map[i].ip = ip;
			return &map[i];
		}

		if (map[i].ip == ip)
			return &map[i];
	}

	return NULL;
}

static struct macent *
mac_find(uint64_t mac, bool insert)
{
	size_t i = hash64(mac) & (macs_cap - 1), n;

	if (!macs_cap)
		return NULL;

	for (n = 0; n < macs_cap; n++, i = (i + 1) & (macs_cap - 1)) {
		if (!macs[i].mac) {
			if (!insert)
				return NULL;

			macs[i].mac = mac;
			return &macs[i];
		}

		if (macs[i].mac == mac)
			return &macs[i];
	}

	return NULL;
}

static uint64_t
mac_id(const uint8_t *m)
{
	uint64_t id = 0;
	int i;

	for (i = 0; i < 6; i++)
		id = (id << 8) | m[i];

	return id;
}

static void
clean_name(char *host)
{
	unsigned int i;

	for (i = 0; host[i]; i++)
		if ((unsigned char)host[i] <= 0x20 || (unsigned char)host[i] >= 0x7f ||
		    host[i] == '"' || host[i] == '\\')
			host[i] = '_';
}

/* ---- static hosts (dhcp "host" sections) ---------------------------- */

void
ident_hosts_clear(void)
{
	n_shosts = 0;
}

void
ident_host_add(const char *name, const char *macs, const char *ip)
{
	struct shost *h;
	char buf[160], *tok, *save = NULL;
	uint64_t id;

	if (!name || !name[0])
		return;

	if (n_shosts >= cap_shosts) {
		size_t cap = cap_shosts ? cap_shosts * 2 : 16;
		struct shost *n = realloc(shosts, cap * sizeof(*n));

		if (!n)
			return;

		shosts = n;
		cap_shosts = cap;
	}

	h = &shosts[n_shosts];
	memset(h, 0, sizeof(*h));
	snprintf(h->name, sizeof(h->name), "%s", name);
	clean_name(h->name);

	if (macs) {
		snprintf(buf, sizeof(buf), "%s", macs);
		for (tok = strtok_r(buf, " \t,", &save); tok; tok = strtok_r(NULL, " \t,", &save)) {
			if (h->nmac < 4 && store_id_parse(tok, &id) && !(id & ID_IPFLAG))
				h->mac[h->nmac++] = id;
		}
	}

	if (ip && store_id_parse(ip, &id) && (id & ID_IPFLAG))
		h->ip = (uint32_t)id;

	/* nothing to match on */
	if (!h->nmac && !h->ip)
		return;

	n_shosts++;
}

/* ---- user aliases (connstats "alias" sections) ---------------------- */

void
ident_aliases_clear(void)
{
	n_aliases = 0;
}

/* Keep printable text, UTF-8 included: control characters, DEL, quote and
 * backslash become '_', an invalid UTF-8 sequence is replaced byte by byte,
 * the result is cut at a character boundary to fit `len` and trimmed of
 * surrounding blanks. */
static void
clean_alias(char *dst, size_t len, const char *src)
{
	size_t o = 0, i = 0, n;
	unsigned char c;

	while (src[i] == ' ' || src[i] == '\t')
		i++;

	while ((c = src[i])) {
		n = 1;

		if (c < 0x20 || c == 0x7f || c == '"' || c == '\\') {
			c = '_';
		}
		else if (c >= 0x80) {
			unsigned char c1 = src[i + 1], c2 = c1 ? src[i + 2] : 0, c3 = c2 ? src[i + 3] : 0;

			if (c >= 0xc2 && c <= 0xdf && (c1 & 0xc0) == 0x80)
				n = 2;
			else if (c >= 0xe0 && c <= 0xef && (c1 & 0xc0) == 0x80 && (c2 & 0xc0) == 0x80 &&
			         !(c == 0xe0 && c1 < 0xa0) && !(c == 0xed && c1 >= 0xa0))
				n = 3;
			else if (c >= 0xf0 && c <= 0xf4 && (c1 & 0xc0) == 0x80 && (c2 & 0xc0) == 0x80 &&
			         (c3 & 0xc0) == 0x80 && !(c == 0xf0 && c1 < 0x90) && !(c == 0xf4 && c1 >= 0x90))
				n = 4;
			else
				c = '_';
		}

		if (o + n > len - 1)
			break;

		if (n == 1)
			dst[o++] = c;
		else
			memcpy(dst + o, src + i, n), o += n;

		i += n;
	}

	while (o && dst[o - 1] == ' ')
		o--;

	dst[o] = 0;
}

void
ident_alias_add(const char *mac, const char *name)
{
	struct alias a;
	uint64_t id;
	size_t i;

	if (!mac || !name || !store_id_parse(mac, &id) || (id & ID_IPFLAG))
		return;

	a.mac = id;
	clean_alias(a.name, sizeof(a.name), name);
	if (!a.name[0])
		return;

	/* the last section for a MAC wins */
	for (i = 0; i < n_aliases; i++) {
		if (aliases[i].mac == id) {
			aliases[i] = a;
			return;
		}
	}

	if (n_aliases >= CS_MAX_ALIASES)
		return;

	if (n_aliases >= cap_aliases) {
		size_t cap = cap_aliases ? cap_aliases * 2 : 16;
		struct alias *n = realloc(aliases, cap * sizeof(*n));

		if (!n)
			return;

		aliases = n;
		cap_aliases = cap;
	}

	aliases[n_aliases++] = a;
}

const char *
ident_alias(uint64_t id)
{
	size_t i;

	if (!(id & ID_IPFLAG))
		for (i = 0; i < n_aliases; i++)
			if (aliases[i].mac == id)
				return aliases[i].name;

	return NULL;
}

/* name of the static host for this MAC, else for this address */
static const char *
shost_name(uint64_t id, uint32_t ip)
{
	size_t i;
	unsigned int j;

	if (!(id & ID_IPFLAG))
		for (i = 0; i < n_shosts; i++)
			for (j = 0; j < shosts[i].nmac; j++)
				if (shosts[i].mac[j] == id)
					return shosts[i].name;

	if (ip)
		for (i = 0; i < n_shosts; i++)
			if (shosts[i].ip == ip)
				return shosts[i].name;

	return NULL;
}

/* ---- leases --------------------------------------------------------- */

static void
leases_load(void)
{
	char line[256], mac[32], ip[32], host[64];
	unsigned long exp;
	FILE *f;

	n_leases = 0;

	f = fopen(lease_path, "r");
	if (!f)
		return;

	while (fgets(line, sizeof(line), f)) {
		struct lease *l;
		uint64_t id, a;

		if (sscanf(line, "%lu %31s %31s %63s", &exp, mac, ip, host) != 4)
			continue;

		if (!store_id_parse(mac, &id) || (id & ID_IPFLAG) ||
		    !store_id_parse(ip, &a) || !(a & ID_IPFLAG))
			continue;

		if (n_leases >= cap_leases) {
			size_t cap = cap_leases ? cap_leases * 2 : 64;
			struct lease *n = realloc(leases, cap * sizeof(*n));

			if (!n)
				break;

			leases = n;
			cap_leases = cap;
		}

		l = &leases[n_leases++];
		l->id = id;
		l->ip = (uint32_t)a;

		if (!strcmp(host, "*"))
			host[0] = 0;

		clean_name(host);
		snprintf(l->host, sizeof(l->host), "%s", host);
	}

	fclose(f);
}

/* true when the lease file was (re)read */
static bool
leases_check(void)
{
	struct stat st;
	bool ok = stat(lease_path, &st) == 0;

	if (lease_sig_valid && ok == (lease_sig.st_ino != 0) &&
	    (!ok || (st.st_mtim.tv_sec == lease_sig.st_mtim.tv_sec &&
	             st.st_mtim.tv_nsec == lease_sig.st_mtim.tv_nsec &&
	             st.st_size == lease_sig.st_size && st.st_ino == lease_sig.st_ino)))
		return false;

	if (ok)
		lease_sig = st;
	else
		memset(&lease_sig, 0, sizeof(lease_sig));

	lease_sig_valid = true;
	leases_load();
	return true;
}

/* ---- table ---------------------------------------------------------- */

static void
arp_add(uint32_t ip, const uint8_t mac[6], void *arg UNUSED)
{
	struct ent *e;
	struct macent *m;
	uint64_t id = mac_id(mac);

	if (!cs_is_lan(ip))
		return;

	e = map_find(ip, true);
	if (e)
		e->arp = id;

	m = mac_find(id, true);
	if (m)
		m->n++;
}

/* true when the entry that would name the via MAC (see ident_via_hostname)
 * is the device itself: a static host listing both MACs, the lease of the
 * identity MAC, or the only lease sharing the via MAC's first five bytes.
 * The via MAC is then the device's own radio and is not recorded. Scans the
 * leases, so it runs at rebuild time only. */
static bool
via_is_self(uint64_t id, uint64_t via)
{
	size_t i;
	unsigned int j;
	const char *near = NULL;
	bool self = false;
	int nnear = 0;

	if (id & ID_IPFLAG)
		return false;

	for (i = 0; i < n_shosts; i++) {
		bool hasvia = false, hasid = false;

		for (j = 0; j < shosts[i].nmac; j++) {
			hasvia |= shosts[i].mac[j] == via;
			hasid |= shosts[i].mac[j] == id;
		}

		if (hasvia)
			return hasid;
	}

	for (i = 0; i < n_leases; i++)
		if (leases[i].id == via && leases[i].host[0])
			return leases[i].id == id;

	for (i = 0; i < n_leases; i++) {
		if ((leases[i].id >> 8) != (via >> 8) || !leases[i].host[0])
			continue;

		if (!near || strcmp(near, leases[i].host)) {
			near = leases[i].host;
			nnear++;
		}
	}

	if (nnear != 1)
		return false;

	for (i = 0; i < n_leases; i++)
		if ((leases[i].id >> 8) == (via >> 8) && leases[i].id == id &&
		    leases[i].host[0] && !strcmp(leases[i].host, near))
			self = true;

	return self;
}

static void
rebuild(void)
{
	size_t i, n = neigh_count();
	struct ent *e;

	free(map);
	free(macs);
	map_cap = pow2(2 * (n + n_leases));
	macs_cap = pow2(2 * n);
	map = calloc(map_cap, sizeof(*map));
	macs = calloc(macs_cap, sizeof(*macs));

	if (!map || !macs) {
		free(map);
		free(macs);
		map = NULL;
		macs = NULL;
		map_cap = macs_cap = 0;
		return;
	}

	neigh_foreach(arp_add, NULL);

	for (i = 0; i < n_leases; i++) {
		if (!cs_is_lan(leases[i].ip))
			continue;

		e = map_find(leases[i].ip, true);
		if (e)
			e->lease = leases[i].id;
	}

	for (i = 0; i < map_cap; i++) {
		struct macent *m;

		e = &map[i];
		if (!e->used)
			continue;

		if (e->lease) {
			e->id = e->lease;
			e->via = e->arp != e->lease ? e->arp : 0;
			if (e->via && via_is_self(e->id, e->via))
				e->via = 0;
		}
		else if ((m = mac_find(e->arp, false)) && m->n == 1) {
			e->id = e->arp;
			e->via = 0;
		}
		else {
			e->id = ID_IPFLAG | e->ip;
			e->via = e->arp;
		}
	}

	built = true;
	seen_gen = neigh_generation();
}

static void
sync(bool miss)
{
	bool changed;

	last_sync = cs_mono();

	/* a lookup miss may mean a new neighbour: re-dump, at most once a second */
	if (miss)
		neigh_poll(1);

	changed = leases_check();

	if (changed || !built || neigh_generation() != seen_gen)
		rebuild();
}

void
ident_poll(void)
{
	last_sync = cs_mono();
	neigh_poll(0);
	sync(false);
}

uint64_t
ident_resolve(uint32_t ip, uint64_t *via)
{
	struct ent *e = map_find(ip, false);

	if (!e && (!built || cs_mono() - last_sync >= 1)) {
		sync(true);
		e = map_find(ip, false);
	}

	if (e) {
		*via = e->via;
		return e->id;
	}

	*via = 0;
	return ID_IPFLAG | ip;
}

const char *
ident_hostname(uint64_t id)
{
	size_t i;

	for (i = 0; i < n_leases; i++)
		if (leases[i].id == id && leases[i].host[0])
			return leases[i].host;

	return NULL;
}

const char *
ident_dhcp_name(uint64_t id, uint32_t ip)
{
	const char *h = shost_name(id, ip);

	return h ? h : ident_hostname(id);
}

const char *
ident_name_src(uint64_t id, uint32_t ip, const char **src)
{
	const char *h = ident_alias(id);

	if (h) {
		*src = "alias";
		return h;
	}

	h = shost_name(id, ip);
	if (h) {
		*src = "static";
		return h;
	}

	h = ident_hostname(id);
	*src = h ? "lease" : NULL;
	return h;
}

const char *
ident_name(uint64_t id, uint32_t ip)
{
	const char *src;

	return ident_name_src(id, ip, &src);
}

const char *
ident_via_hostname(uint64_t via)
{
	const char *near = shost_name(via, 0);
	size_t i;
	int nnear = 0;

	if (near)
		return near;

	for (i = 0; i < n_leases; i++)
		if (leases[i].id == via && leases[i].host[0])
			return leases[i].host;

	for (i = 0; i < n_leases; i++) {
		if ((leases[i].id >> 8) == (via >> 8) && leases[i].host[0] &&
		    (!near || strcmp(near, leases[i].host))) {
			near = leases[i].host;
			nnear++;
		}
	}

	return nnear == 1 ? near : NULL;
}
