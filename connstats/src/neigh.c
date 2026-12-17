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
 * the same libnl-tiny RTM_GETNEIGH dump, but the whole IPv4 neighbour table
 * is cached in one go (rate limited) instead of one dump per address. */

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>

#include <netlink/msg.h>
#include <netlink/attr.h>
#include <netlink/netlink.h>
#include <netlink/genl/genl.h>
#include <linux/rtnetlink.h>

#include "connstats.h"
#include "neigh.h"

#define NEIGH_SLOTS	2048	/* open addressing, power of two */
#define NEIGH_MAXAGE	60	/* seconds before a cached entry is re-checked */

struct slot {
	uint32_t ip;
	uint8_t mac[6];
	bool used;
};

static struct slot cache[NEIGH_SLOTS];
static size_t cache_n;
static time_t last_dump = -100;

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
cache_put(uint32_t ip, const uint8_t *mac)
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
		return;
	}
}

static int
neigh_parse(struct nl_msg *msg, void *arg UNUSED)
{
	struct nlmsghdr *hdr = nlmsg_hdr(msg);
	struct ndmsg *nd = NLMSG_DATA(hdr);
	struct nlattr *tb[NDA_MAX+1];
	static const uint8_t empty[6];
	uint32_t ip;

	if (hdr->nlmsg_type != RTM_NEWNEIGH || nd->ndm_family != AF_INET)
		return NL_SKIP;

	if (nd->ndm_state & (NUD_NOARP | NUD_FAILED | NUD_INCOMPLETE))
		return NL_SKIP;

	if (cache_n >= NEIGH_SLOTS * 3 / 4)
		return NL_SKIP;

	if (nlmsg_parse(hdr, sizeof(*nd), tb, NDA_MAX, NULL))
		return NL_SKIP;

	if (!tb[NDA_LLADDR] || !tb[NDA_DST])
		return NL_SKIP;

	if (nla_len(tb[NDA_LLADDR]) != 6 || nla_len(tb[NDA_DST]) != 4)
		return NL_SKIP;

	if (!memcmp(nla_data(tb[NDA_LLADDR]), empty, 6))
		return NL_SKIP;

	memcpy(&ip, nla_data(tb[NDA_DST]), 4);
	cache_put(ntohl(ip), nla_data(tb[NDA_LLADDR]));

	return NL_SKIP;
}

static void
neigh_refresh(time_t now)
{
	struct ndmsg ndm = { .ndm_family = AF_INET };
	struct nl_msg *msg;

	last_dump = now;

	if (!rt_sock && rt_connect())
		return;

	msg = nlmsg_alloc_simple(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP);
	if (!msg)
		return;

	nlmsg_append(msg, &ndm, sizeof(ndm), 0);

	memset(cache, 0, sizeof(cache));
	cache_n = 0;
	rt_done = false;

	nl_cb_set(rt_cb, NL_CB_VALID, NL_CB_CUSTOM, neigh_parse, NULL);
	nl_send_auto_complete(rt_sock, msg);
	nlmsg_free(msg);

	while (!rt_done)
		if (nl_recvmsgs(rt_sock, rt_cb) < 0)
			break;
}

static struct slot *
cache_get(uint32_t ip)
{
	uint32_t i = (ip * 2654435761u) & (NEIGH_SLOTS - 1);
	int probes;

	for (probes = 0; probes < NEIGH_SLOTS && cache[i].used;
	     probes++, i = (i + 1) & (NEIGH_SLOTS - 1))
		if (cache[i].ip == ip)
			return &cache[i];

	return NULL;
}

int
neigh_lookup(uint32_t ip, uint8_t mac[6])
{
	time_t now = cs_mono();
	struct slot *s = cache_get(ip);

	/* a miss, or an old cache, triggers one table dump per second at most */
	if ((!s || now - last_dump > NEIGH_MAXAGE) && now - last_dump >= 1) {
		neigh_refresh(now);
		s = cache_get(ip);
	}

	if (!s)
		return -ENOENT;

	memcpy(mac, s->mac, 6);
	return 0;
}
