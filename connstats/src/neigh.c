/*
  ISC License

  Copyright (c) 2016-2017, Jo-Philipp Wich <jo@mein.io>
  Copyright (c) 2026, connstats contributors

  Permission to use, copy, modify, and/or distribute this software for any
  purpose with or without fee is hereby granted, provided that the above
  copyright notice and this permission notice appear in all copies.

  THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
  REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
  AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
  INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
  LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE
  OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
  PERFORMANCE OF THIS SOFTWARE.
*/

/* Adapted from nlbwmon (https://github.com/jow-/nlbwmon), neigh.c:
 * the same libnl-tiny RTM_GETNEIGH dump, but the whole IPv4 and IPv6
 * neighbour tables are cached in one go (rate limited) instead of one dump
 * per address. The IPv6 cache holds only neighbours on a LAN interface. */

#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>

#include <netlink/msg.h>
#include <netlink/attr.h>
#include <netlink/netlink.h>
#include <netlink/genl/genl.h>
#include <linux/rtnetlink.h>

#include "connstats.h"
#include "neigh.h"

#define NEIGH_SLOTS	2048	/* open addressing, power of two */

struct slot {
	uint32_t ip;
	uint8_t mac[6];
	bool used;
	bool live;		/* REACHABLE, STALE, DELAY or PROBE, with cache info */
	uint32_t age;		/* clock ticks since the entry was last confirmed or updated */
};

static struct slot cache[NEIGH_SLOTS];
static size_t cache_n;

/* IPv6: dynamic, sized by the last dump, at most NEIGH6_MAX slots (128 KB).
 * An entry exists when ifindex != 0. */
#define NEIGH6_MIN	64
#define NEIGH6_MAX	4096

struct slot6 {
	uint8_t ip[16];
	uint8_t mac[6];
	bool live;
	uint32_t age;
	int ifindex;
};

static struct slot6 *cache6;
static size_t cap6, n6;
static time_t last_dump = -100;
static unsigned int generation;

static struct nl_sock *rt_sock;
static struct nl_cb *rt_cb;
static bool rt_done;

static int
cb_done(struct nl_msg *msg UNUSED, void *arg UNUSED)
{
	rt_done = true;
	return NL_STOP;
}

static int
cb_error(struct sockaddr_nl *nla UNUSED, struct nlmsgerr *err UNUSED, void *arg UNUSED)
{
	rt_done = true;
	return NL_STOP;
}

static int
rt_connect(void)
{
	int err = -ENOMEM;

	rt_sock = nl_socket_alloc();
	if (!rt_sock)
		goto out;

	rt_cb = nl_cb_alloc(NL_CB_DEFAULT);
	if (!rt_cb)
		goto out;

	err = nl_connect(rt_sock, NETLINK_ROUTE);
	if (err < 0)
		goto out;

	nl_cb_set(rt_cb, NL_CB_FINISH, NL_CB_CUSTOM, cb_done, NULL);
	nl_cb_err(rt_cb, NL_CB_CUSTOM, cb_error, NULL);

	return 0;

out:
	if (rt_cb)
		nl_cb_put(rt_cb);

	if (rt_sock)
		nl_socket_free(rt_sock);

	rt_cb = NULL;
	rt_sock = NULL;
	return err;
}

static void
cache_put(uint32_t ip, const uint8_t *mac, bool live, uint32_t age)
{
	uint32_t i = (ip * 2654435761u) & (NEIGH_SLOTS - 1);
	int probes;

	for (probes = 0; probes < NEIGH_SLOTS; probes++, i = (i + 1) & (NEIGH_SLOTS - 1)) {
		if (!cache[i].used) {
			cache[i].used = true;
			cache[i].ip = ip;
			cache_n++;
		}
		else if (cache[i].ip != ip) {
			continue;
		}

		memcpy(cache[i].mac, mac, 6);
		cache[i].live = live;
		cache[i].age = age;
		return;
	}
}

static uint32_t
hash6(const uint8_t *ip)
{
	uint32_t h = 2166136261u;
	int i;

	for (i = 0; i < 16; i++) {
		h ^= ip[i];
		h *= 16777619u;
	}

	return h ^ (h >> 15);
}

static bool
cache6_grow(size_t ncap)
{
	struct slot6 *n = calloc(ncap, sizeof(*n));
	size_t i;

	if (!n)
		return false;

	for (i = 0; i < cap6; i++) {
		size_t k;

		if (!cache6[i].ifindex)
			continue;

		k = hash6(cache6[i].ip) & (ncap - 1);
		while (n[k].ifindex)
			k = (k + 1) & (ncap - 1);

		n[k] = cache6[i];
	}

	free(cache6);
	cache6 = n;
	cap6 = ncap;
	return true;
}

static void
cache6_put(const uint8_t *ip, const uint8_t *mac, int ifindex, bool live, uint32_t age)
{
	size_t i;

	if (!cap6 || (n6 + 1) * 4 > cap6 * 3) {
		if (cap6 >= NEIGH6_MAX || !cache6_grow(cap6 ? cap6 * 2 : NEIGH6_MIN)) {
			if (!cap6 || (n6 + 1) * 4 > cap6 * 3)
				return;
		}
	}

	for (i = hash6(ip) & (cap6 - 1); cache6[i].ifindex; i = (i + 1) & (cap6 - 1)) {
		/* the same address on two interfaces: the first one stays */
		if (!memcmp(cache6[i].ip, ip, 16))
			return;
	}

	memcpy(cache6[i].ip, ip, 16);
	memcpy(cache6[i].mac, mac, 6);
	cache6[i].ifindex = ifindex;
	cache6[i].live = live;
	cache6[i].age = age;
	n6++;
}

/* link-local, multicast and unspecified addresses are not sources of
 * routed traffic and are not kept */
static bool
v6_kept(const uint8_t *ip)
{
	static const uint8_t zero[16];

	if (ip[0] == 0xff || (ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80))
		return false;

	return memcmp(ip, zero, 16) != 0;
}

static int
neigh_parse(struct nl_msg *msg, void *arg UNUSED)
{
	struct nlmsghdr *hdr = nlmsg_hdr(msg);
	struct ndmsg *nd = NLMSG_DATA(hdr);
	struct nlattr *tb[NDA_MAX+1];
	static const uint8_t empty[6];
	uint32_t ip, age = 0;
	bool live = false;
	bool v6 = nd->ndm_family == AF_INET6;

	if (hdr->nlmsg_type != RTM_NEWNEIGH || (nd->ndm_family != AF_INET && !v6))
		return NL_SKIP;

	if (nd->ndm_state & (NUD_NOARP | NUD_FAILED | NUD_INCOMPLETE))
		return NL_SKIP;

	if (!v6 && cache_n >= NEIGH_SLOTS * 3 / 4)
		return NL_SKIP;

	/* only neighbours on a LAN interface count as LAN devices */
	if (v6 && !cs_is_lan_if(nd->ndm_ifindex))
		return NL_SKIP;

	if (nlmsg_parse(hdr, sizeof(*nd), tb, NDA_MAX, NULL))
		return NL_SKIP;

	if (!tb[NDA_LLADDR] || !tb[NDA_DST])
		return NL_SKIP;

	if (nla_len(tb[NDA_LLADDR]) != 6 || nla_len(tb[NDA_DST]) != (v6 ? 16 : 4))
		return NL_SKIP;

	if (!memcmp(nla_data(tb[NDA_LLADDR]), empty, 6))
		return NL_SKIP;

	if (v6 && !v6_kept(nla_data(tb[NDA_DST])))
		return NL_SKIP;

	if (!v6)
		memcpy(&ip, nla_data(tb[NDA_DST]), 4);

	/* NDA_CACHEINFO holds ages (struct nda_cacheinfo, in USER_HZ ticks, the
	 * kernel subtracts the entry's jiffies from now): the device was heard
	 * from, or the entry was refreshed, that long ago. The more recent of
	 * confirmed and updated counts; an entry created by an incoming ARP
	 * request is STALE with only `updated` fresh. `used` is the router's
	 * own use of the entry and says nothing about the device. */
	if (tb[NDA_CACHEINFO] && nla_len(tb[NDA_CACHEINFO]) >= (int)sizeof(struct nda_cacheinfo) &&
	    (nd->ndm_state & (NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE))) {
		const struct nda_cacheinfo *ci = nla_data(tb[NDA_CACHEINFO]);

		live = true;
		age = ci->ndm_confirmed < ci->ndm_updated ? ci->ndm_confirmed : ci->ndm_updated;
	}

	if (v6)
		cache6_put(nla_data(tb[NDA_DST]), nla_data(tb[NDA_LLADDR]), nd->ndm_ifindex, live, age);
	else
		cache_put(ntohl(ip), nla_data(tb[NDA_LLADDR]), live, age);

	return NL_SKIP;
}

static void
neigh_refresh(time_t now)
{
	static const int families[2] = { AF_INET, AF_INET6 };
	size_t want;
	int f;

	last_dump = now;
	generation++;

	if (!rt_sock && rt_connect())
		return;

	memset(cache, 0, sizeof(cache));
	cache_n = 0;

	/* the IPv6 table starts at the size the last dump needed */
	want = NEIGH6_MIN;
	while (want < n6 * 2 && want < NEIGH6_MAX)
		want <<= 1;

	if (cap6 != want) {
		free(cache6);
		cache6 = NULL;
		cap6 = 0;

		if (want && (cache6 = calloc(want, sizeof(*cache6))))
			cap6 = want;
	}
	else {
		memset(cache6, 0, cap6 * sizeof(*cache6));
	}

	n6 = 0;

	for (f = 0; f < 2; f++) {
		struct ndmsg ndm = { .ndm_family = families[f] };
		struct nl_msg *msg = nlmsg_alloc_simple(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP);

		if (!msg)
			return;

		nlmsg_append(msg, &ndm, sizeof(ndm), 0);

		rt_done = false;
		nl_cb_set(rt_cb, NL_CB_VALID, NL_CB_CUSTOM, neigh_parse, NULL);
		nl_send_auto_complete(rt_sock, msg);
		nlmsg_free(msg);

		while (!rt_done)
			if (nl_recvmsgs(rt_sock, rt_cb) < 0)
				break;
	}
}

void
neigh_poll(int min_age)
{
	time_t now = cs_mono();

	if (now - last_dump >= min_age)
		neigh_refresh(now);
}

unsigned int
neigh_generation(void)
{
	return generation;
}

size_t
neigh_count(void)
{
	return cache_n;
}

void
neigh_foreach(void (*cb)(uint32_t ip, const uint8_t mac[6], void *arg), void *arg)
{
	size_t i;

	for (i = 0; i < NEIGH_SLOTS; i++)
		if (cache[i].used)
			cb(cache[i].ip, cache[i].mac, arg);
}

void
neigh_foreach_live(void (*cb)(uint32_t ip, const uint8_t mac[6], unsigned int age, void *arg), void *arg)
{
	static long hz;
	size_t i;

	if (!hz && (hz = sysconf(_SC_CLK_TCK)) <= 0)
		hz = 100;

	for (i = 0; i < NEIGH_SLOTS; i++)
		if (cache[i].used && cache[i].live)
			cb(cache[i].ip, cache[i].mac, cache[i].age / hz, arg);
}

bool
neigh6_find(const uint8_t ip[16], uint8_t mac[6])
{
	size_t i, n;

	if (!cap6)
		return false;

	for (i = hash6(ip) & (cap6 - 1), n = 0; cache6[i].ifindex && n < cap6;
	     i = (i + 1) & (cap6 - 1), n++) {
		if (!memcmp(cache6[i].ip, ip, 16)) {
			memcpy(mac, cache6[i].mac, 6);
			return true;
		}
	}

	return false;
}

size_t
neigh6_count(void)
{
	return n6;
}

size_t
neigh6_mem(void)
{
	return cap6 * sizeof(*cache6);
}

void
neigh6_foreach(void (*cb)(const uint8_t ip[16], const uint8_t mac[6], void *arg), void *arg)
{
	size_t i;

	for (i = 0; i < cap6; i++)
		if (cache6[i].ifindex)
			cb(cache6[i].ip, cache6[i].mac, arg);
}
