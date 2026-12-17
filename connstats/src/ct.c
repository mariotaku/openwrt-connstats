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

/* Adapted from nlbwmon (https://github.com/jow-/nlbwmon), nfnetlink.c:
 * NEW/DESTROY event subscription and the periodic CT_GET_CTRZERO dump,
 * both on libnl-tiny. Changes: IPv4 and IPv6, a dedicated socket for the dump,
 * results are handed to a callback instead of a database, big-endian values
 * are converted to host order here. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>
#include <endian.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include <netlink/netlink.h>
#include <netlink/genl/genl.h>
#include <linux/netfilter/nfnetlink_conntrack.h>

#include <libubox/uloop.h>

#include "connstats.h"
#include "ct.h"

static struct nl_sock *nl;		/* event socket */
static struct nl_sock *dump_nl;		/* request/response socket */
static struct uloop_fd ufd = { .fd = -1 };
static ct_flow_cb flow_cb;

static struct nla_policy ct_tuple_policy[CTA_TUPLE_MAX+1] = {
	[CTA_TUPLE_IP]          = { .type = NLA_NESTED },
	[CTA_TUPLE_PROTO]       = { .type = NLA_NESTED },
};

static struct nla_policy ct_ip_policy[CTA_IP_MAX+1] = {
	[CTA_IP_V4_SRC]         = { .type = NLA_U32 },
	[CTA_IP_V4_DST]         = { .type = NLA_U32 },
	[CTA_IP_V6_SRC]         = { .minlen = 16 },
	[CTA_IP_V6_DST]         = { .minlen = 16 },
};

static struct nla_policy ct_proto_policy[CTA_PROTO_MAX+1] = {
	[CTA_PROTO_NUM]         = { .type = NLA_U8 },
	[CTA_PROTO_SRC_PORT]    = { .type = NLA_U16 },
	[CTA_PROTO_DST_PORT]    = { .type = NLA_U16 },
	[CTA_PROTO_ICMP_ID]     = { .type = NLA_U16 },
	[CTA_PROTO_ICMP_TYPE]   = { .type = NLA_U8 },
	[CTA_PROTO_ICMP_CODE]   = { .type = NLA_U8 },
	[CTA_PROTO_ICMPV6_ID]   = { .type = NLA_U16 },
	[CTA_PROTO_ICMPV6_TYPE] = { .type = NLA_U8 },
	[CTA_PROTO_ICMPV6_CODE] = { .type = NLA_U8 },
};

static struct nla_policy ct_counters_policy[CTA_COUNTERS_MAX+1] = {
	[CTA_COUNTERS_PACKETS]  = { .type = NLA_U64 },
	[CTA_COUNTERS_BYTES]    = { .type = NLA_U64 },
	[CTA_COUNTERS32_PACKETS]= { .type = NLA_U32 },
	[CTA_COUNTERS32_BYTES]  = { .type = NLA_U32 },
};

static bool
parse_addrs(struct nlattr **tuple, struct cs_addr *saddr, struct cs_addr *daddr, bool *v6)
{
	struct nlattr *addrs[CTA_IP_MAX + 1];

	if (nla_parse_nested(addrs, CTA_IP_MAX, tuple[CTA_TUPLE_IP], ct_ip_policy))
		return false;

	if (addrs[CTA_IP_V4_SRC] && addrs[CTA_IP_V4_DST]) {
		addr_from4(saddr, ntohl(nla_get_u32(addrs[CTA_IP_V4_SRC])));
		addr_from4(daddr, ntohl(nla_get_u32(addrs[CTA_IP_V4_DST])));
		*v6 = false;
		return true;
	}

	if (addrs[CTA_IP_V6_SRC] && addrs[CTA_IP_V6_DST] &&
	    nla_len(addrs[CTA_IP_V6_SRC]) >= 16 && nla_len(addrs[CTA_IP_V6_DST]) >= 16) {
		addr_from6(saddr, nla_data(addrs[CTA_IP_V6_SRC]));
		addr_from6(daddr, nla_data(addrs[CTA_IP_V6_DST]));
		*v6 = true;
		return true;
	}

	return false;
}

static bool
parse_proto_port(struct nlattr **tuple, uint8_t *proto, uint16_t *port)
{
	struct nlattr *tb[CTA_PROTO_MAX + 1];

	*proto = 0;
	*port = 0;

	if (nla_parse_nested(tb, CTA_PROTO_MAX, tuple[CTA_TUPLE_PROTO], ct_proto_policy))
		return false;

	if (!tb[CTA_PROTO_NUM])
		return false;

	*proto = nla_get_u8(tb[CTA_PROTO_NUM]);

	if (tb[CTA_PROTO_DST_PORT])
		*port = ntohs(nla_get_u16(tb[CTA_PROTO_DST_PORT]));

	return true;
}

static uint64_t
parse_bytes(struct nlattr *attr)
{
	struct nlattr *counters[CTA_COUNTERS_MAX + 1];

	if (!attr || nla_parse_nested(counters, CTA_COUNTERS_MAX, attr, ct_counters_policy))
		return 0;

	if (counters[CTA_COUNTERS_BYTES])
		return be64toh(nla_get_u64(counters[CTA_COUNTERS_BYTES]));

	if (counters[CTA_COUNTERS32_BYTES])
		return ntohl(nla_get_u32(counters[CTA_COUNTERS32_BYTES]));

	return 0;
}

static void
parse_event(void *reply, int len, enum flow_kind kind)
{
	struct nlmsghdr *hdr;
	struct genlmsghdr *gnlh;
	static struct nlattr *attr[__CTA_MAX + 1];
	static struct nlattr *tuple[CTA_TUPLE_MAX + 1];
	struct ct_flow f;
	struct cs_addr saddr, daddr;
	uint16_t port;
	uint8_t proto;
	bool v6;

	for (hdr = reply; nlmsg_ok(hdr, len); hdr = nlmsg_next(hdr, &len)) {
		gnlh = nlmsg_data(hdr);

		if (nla_parse(attr, __CTA_MAX, genlmsg_attrdata(gnlh, 0),
		              genlmsg_attrlen(gnlh, 0), NULL))
			continue;

		if (!attr[CTA_TUPLE_ORIG] ||
		    nla_parse_nested(tuple, CTA_TUPLE_MAX, attr[CTA_TUPLE_ORIG], ct_tuple_policy))
			continue;

		if (!parse_addrs(tuple, &saddr, &daddr, &v6) ||
		    !parse_proto_port(tuple, &proto, &port))
			continue;

		memset(&f, 0, sizeof(f));
		f.src = saddr;
		f.dst = daddr;
		f.v6 = v6;
		f.proto = proto;
		f.dport = port;
		f.out_bytes = parse_bytes(attr[CTA_COUNTERS_ORIG]);
		f.in_bytes = parse_bytes(attr[CTA_COUNTERS_REPLY]);
		f.kind = kind;
		f.id = attr[CTA_ID] ? ntohl(nla_get_u32(attr[CTA_ID])) : 0;

		cs_stat_flows++;
		if (v6)
			cs_stat_flows6++;
		flow_cb(&f);
	}
}

static void
handle_event(struct uloop_fd *fd UNUSED, unsigned int ev UNUSED)
{
	struct sockaddr_nl peer;
	struct nlmsghdr *hdr;
	unsigned char *msg;
	enum flow_kind kind;
	int len;

	while (true) {
		len = nl_recv(nl, &peer, &msg, NULL);

		if (len <= 0)
			break;

		hdr = (struct nlmsghdr *)msg;
		kind = (NFNL_MSG_TYPE(hdr->nlmsg_type) == IPCTNL_MSG_CT_NEW) ? FLOW_NEW : FLOW_DESTROY;
		cs_stat_ct_events++;
		parse_event(msg, len, kind);
		free(msg);
	}
}

static int
handle_dump(struct nl_msg *msg, void *arg)
{
	struct nlmsghdr *hdr = nlmsg_hdr(msg);

	(void)arg;

	/* a dump only adds the bytes counted since the last zeroing; whether
	 * the flow was counted as a connection is flowset.c's business */
	parse_event(hdr, hdr->nlmsg_len, FLOW_DUMP);
	return NL_SKIP;
}

static int
handle_error(struct sockaddr_nl *nla UNUSED, struct nlmsgerr *err, void *arg)
{
	int *ret = arg;
	*ret = err->error;
	return NL_STOP;
}

static int
handle_finish(struct nl_msg *msg UNUSED, void *arg)
{
	int *ret = arg;
	*ret = 0;
	return NL_SKIP;
}

static int
handle_ack(struct nl_msg *msg UNUSED, void *arg)
{
	int *ret = arg;
	*ret = 0;
	return NL_STOP;
}

static int
handle_seq(struct nl_msg *msg UNUSED, void *arg UNUSED)
{
	return NL_OK;
}

static int
rmem_max(void)
{
	char buf[16];
	int max = 0;
	FILE *f = fopen("/proc/sys/net/core/rmem_max", "r");

	if (f) {
		if (fgets(buf, sizeof(buf), f))
			max = atoi(buf);

		fclose(f);
	}

	return max;
}

/* The unprivileged request is clamped to net.core.rmem_max up front (the
 * kernel would do that silently anyway); the daemon runs as root, so
 * SO_RCVBUFFORCE then raises it to what was asked for. */
static int
set_rcvbuf(struct nl_sock *sk, int bufsize)
{
	int max = rmem_max(), want = bufsize;

	if (max > 0 && want > max)
		want = max;

	if (nl_socket_set_buffer_size(sk, want, 0))
		return -errno;

	if (want < bufsize &&
	    setsockopt(nl_socket_get_fd(sk), SOL_SOCKET, SO_RCVBUFFORCE,
	               &bufsize, sizeof(bufsize)))
		cs_log_info("netlink receive buffer limited to %d bytes by net.core.rmem_max "
		            "(%d requested)", want, bufsize);

	return 0;
}

int
ct_connect(int bufsize, ct_flow_cb cb)
{
	flow_cb = cb;

	nl = nl_socket_alloc();

	if (!nl)
		return -ENOMEM;

	if (nl_connect(nl, NETLINK_NETFILTER))
		return -errno;

	if (nl_socket_add_memberships(nl, NFNLGRP_CONNTRACK_NEW,
	                                  NFNLGRP_CONNTRACK_DESTROY, 0))
		return -errno;

	if (set_rcvbuf(nl, bufsize))
		return -errno;

	ufd.cb = handle_event;
	ufd.fd = nl_socket_get_fd(nl);

	if (uloop_fd_add(&ufd, ULOOP_READ))
		return -errno;

	dump_nl = nl_socket_alloc();

	if (!dump_nl)
		return -ENOMEM;

	if (nl_connect(dump_nl, NETLINK_NETFILTER))
		return -errno;

	return 0;
}

void
ct_close(void)
{
	if (ufd.fd >= 0)
		uloop_fd_delete(&ufd);

	ufd.fd = -1;

	if (nl)
		nl_socket_free(nl);

	if (dump_nl)
		nl_socket_free(dump_nl);

	nl = dump_nl = NULL;
}

int
ct_dump(void)
{
	struct nl_msg *req = NULL;
	struct nl_cb *cb = NULL;
	struct nlattr *tuple, *ip, *proto;
	struct nfgenmsg hdr = {
		.nfgen_family = AF_UNSPEC,
		.version = NFNETLINK_V0,
		.res_id = 0,
	};

	int err, ret;

	errno = ENOMEM;

	req = nlmsg_alloc_simple(
		(NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET_CTRZERO,
		NLM_F_REQUEST | NLM_F_DUMP);

	if (!req)
		goto err;

	if (nlmsg_append(req, &hdr, sizeof(hdr), NLMSG_ALIGNTO) < 0)
		goto err;

	cb = nl_cb_alloc(NL_CB_DEFAULT);
	if (!cb)
		goto err;

	/* empty tuple filter, as nlbwmon sends it */
	tuple = nla_nest_start(req, CTA_TUPLE_ORIG);
	if (!tuple)
		goto err;

	ip = nla_nest_start(req, CTA_TUPLE_IP);
	if (!ip)
		goto err;

	nla_nest_end(req, ip);

	proto = nla_nest_start(req, CTA_TUPLE_PROTO);
	if (!proto)
		goto err;

	nla_nest_end(req, proto);
	nla_nest_end(req, tuple);

	nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, handle_dump, NULL);
	nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, handle_finish, &err);
	nl_cb_set(cb, NL_CB_ACK, NL_CB_CUSTOM, handle_ack, &err);
	nl_cb_set(cb, NL_CB_SEQ_CHECK, NL_CB_CUSTOM, handle_seq, NULL);
	nl_cb_err(cb, NL_CB_CUSTOM, handle_error, &err);

	flowset_dump_begin();

	if (nl_send_auto_complete(dump_nl, req) < 0) {
		flowset_dump_end(false);
		goto err;
	}

	for (err = 1; err > 0; ) {
		ret = nl_recvmsgs(dump_nl, cb);

		if (ret < 0) {
			fprintf(stderr, "Netlink receive failure: %s\n", nl_geterror(ret));
			err = (-ret == NLE_NOMEM) ? -ENOBUFS : -EIO;
			break;
		}
	}

	/* only a dump that ran to its end lists every live flow */
	flowset_dump_end(err == 0);
	errno = -err;

err:
	if (cb)
		nl_cb_put(cb);

	if (req)
		nlmsg_free(req);

	return -errno;
}
