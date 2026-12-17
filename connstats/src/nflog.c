/* SPDX-License-Identifier: ISC */
/*
 * NFLOG readers, one socket per group: the DNS group gets the replies (udp
 * sport 53), the SNI group the first packets of client TLS streams (tcp port
 * 443 and 8883), see the nft drop-ins written by the init script. We speak
 * raw nfnetlink instead of linking libnetfilter_log.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_log.h>

#include <libubox/uloop.h>

#include "connstats.h"
#include "dnsparse.h"
#include "dnsmap.h"
#include "label.h"
#include "sni.h"
#include "store.h"
#include "nflog.h"

struct nfl {
	struct uloop_fd ufd;
	void (*packet)(const uint8_t *ip, size_t len);
};

static void handle_packet(const uint8_t *ip, size_t len);
static void handle_sni_packet(const uint8_t *ip, size_t len);

static struct nfl dns_nfl = { .ufd = { .fd = -1 }, .packet = handle_packet };
static struct nfl sni_nfl = { .ufd = { .fd = -1 }, .packet = handle_sni_packet };
static uint8_t rxbuf[32768];

static void
handle_dns(uint32_t client, const uint8_t *dns, size_t len)
{
	static struct dns_result res;
	time_t now = cs_mono();
	int i;

	if (dns_parse_reply(dns, len, &res) <= 0)
		return;

	for (i = 0; i < res.n; i++) {
		const struct dns_addr *a = &res.a[i];

		if (a->family == 4) {
			uint32_t v;

			memcpy(&v, a->addr, 4);
			dnsmap_add4(client, ntohl(v), res.qname, now);

			/* rows opened before this answer was seen carry the bare address */
			store_relabel_ip(client, ntohl(v), res.qname);
		}
		else {
			dnsmap_add6(client, a->addr, res.qname, now);
		}
		cs_stat_dns_answers++;
	}
}

static void
handle_packet(const uint8_t *ip, size_t len)
{
	size_t ihl, ulen;
	uint32_t dst;

	/* IPv4 only: our clients reach the internet over IPv4 NAT */
	if (len < 20 || (ip[0] >> 4) != 4)
		return;

	ihl = (ip[0] & 0xf) * 4;
	if (ihl < 20 || len < ihl + 8 || ip[9] != 17)
		return;

	/* fragments other than the first carry no UDP header */
	if (((ip[6] & 0x1f) << 8 | ip[7]) != 0)
		return;

	if (((ip[ihl] << 8) | ip[ihl + 1]) != 53)
		return;

	memcpy(&dst, ip + 16, 4);
	dst = ntohl(dst);

	if (!cs_is_lan(dst))
		return;

	ulen = (ip[ihl + 4] << 8) | ip[ihl + 5];
	if (ulen < 8)
		return;

	ulen -= 8;
	if (ulen > len - ihl - 8)
		ulen = len - ihl - 8;	/* snaplen cut the packet */

	cs_stat_nflog_pkts++;
	handle_dns(dst, ip + ihl + 8, ulen);
}

/* A TLS ClientHello of a LAN client going out: its server name labels the
 * address for that client (and globally, as a weaker fallback). A row that
 * is still a bare address is renamed at once; the conntrack NEW event that
 * created it comes before the hello, so this is the usual case. */
static void
handle_sni_packet(const uint8_t *ip, size_t len)
{
	static struct sni_hit hit;
	time_t now = cs_mono();
	const char *name;
	uint32_t src, dst;

	if (len < 20)
		return;

	memcpy(&src, ip + 12, 4);
	memcpy(&dst, ip + 16, 4);
	src = ntohl(src);
	dst = ntohl(dst);

	/* the rule is for LAN to WAN; port forwards and the like are not ours */
	if (!cs_is_lan(src) || cs_is_lan(dst))
		return;

	cs_stat_sni_pkts++;

	if (!sni_packet(ip, len, now, &hit))
		return;

	dnsmap_add_sni4(hit.client, hit.server, hit.name, now);

	name = label_lookup(hit.client, hit.server, now);
	if (name)
		store_relabel_ip(hit.client, hit.server, name);
}

static void
handle_msgs(struct nfl *nf, uint8_t *buf, size_t len)
{
	struct nlmsghdr *h;

	for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)len); h = NLMSG_NEXT(h, len)) {
		struct nlattr {
			uint16_t len, type;
		} *a;
		size_t alen;
		uint8_t *p;

		if (h->nlmsg_type != ((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET))
			continue;

		if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nfgenmsg)))
			continue;

		p = (uint8_t *)NLMSG_DATA(h) + sizeof(struct nfgenmsg);
		alen = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct nfgenmsg));

		while (alen >= sizeof(*a)) {
			a = (struct nlattr *)p;

			if (a->len < sizeof(*a) || a->len > alen)
				break;

			if ((a->type & 0x7fff) == NFULA_PAYLOAD)
				nf->packet(p + sizeof(*a), a->len - sizeof(*a));

			alen -= (a->len + 3) & ~3u;
			p += (a->len + 3) & ~3u;

			if ((ssize_t)alen < 0)
				break;
		}
	}
}

static void
nflog_read(struct uloop_fd *fd, unsigned int events UNUSED)
{
	struct nfl *nf = container_of(fd, struct nfl, ufd);
	ssize_t n;

	for (;;) {
		n = recv(fd->fd, rxbuf, sizeof(rxbuf), MSG_DONTWAIT);

		if (n < 0) {
			if (errno == EINTR)
				continue;

			/* ENOBUFS: packets were dropped, nothing to repair */
			if (errno == ENOBUFS)
				continue;

			break;
		}

		handle_msgs(nf, rxbuf, n);
	}
}

static int
send_config(int fd, int group, uint16_t type, const void *attrs, size_t alen, uint16_t flags)
{
	struct {
		struct nlmsghdr nlh;
		struct nfgenmsg nfg;
		uint8_t attrs[64];
	} req;
	static unsigned int seq;

	memset(&req, 0, sizeof(req));
	req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(req.nfg)) + alen;
	req.nlh.nlmsg_type = (NFNL_SUBSYS_ULOG << 8) | type;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
	req.nlh.nlmsg_seq = ++seq;
	req.nfg.nfgen_family = AF_UNSPEC;
	req.nfg.version = NFNETLINK_V0;
	req.nfg.res_id = htons(group);
	memcpy(req.attrs, attrs, alen);

	if (send(fd, &req, req.nlh.nlmsg_len, 0) < 0)
		return -errno;

	/* wait for the ack */
	for (;;) {
		uint8_t buf[256];
		ssize_t n = recv(fd, buf, sizeof(buf), 0);
		struct nlmsghdr *h = (struct nlmsghdr *)buf;

		if (n < 0)
			return -errno;

		if ((size_t)n >= sizeof(*h) && h->nlmsg_type == NLMSG_ERROR)
			return ((struct nlmsgerr *)NLMSG_DATA(h))->error;
	}
}

static void
close_group(struct nfl *nf)
{
	if (nf->ufd.fd >= 0) {
		uloop_fd_delete(&nf->ufd);
		close(nf->ufd.fd);
		nf->ufd.fd = -1;
	}
}

static int
open_group(struct nfl *nf, int group, int snaplen)
{
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	struct {
		uint16_t len, type;
		union {
			struct nfulnl_msg_config_cmd cmd;
			struct nfulnl_msg_config_mode mode;
			uint32_t u32;
		} v;
		uint8_t pad[4];
	} __attribute__((packed)) a;
	int fd, err, rcv = 256 * 1024;

	close_group(nf);

	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
	if (fd < 0)
		return -errno;

	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));

	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa))) {
		err = -errno;
		goto fail;
	}

	memset(&a, 0, sizeof(a));
	a.len = 4 + sizeof(a.v.cmd);
	a.type = NFULA_CFG_CMD;
	a.v.cmd.command = NFULNL_CFG_CMD_BIND;
	err = send_config(fd, group, NFULNL_MSG_CONFIG, &a, (a.len + 3) & ~3u, 0);
	if (err)
		goto fail;

	memset(&a, 0, sizeof(a));
	a.len = 4 + sizeof(a.v.mode);
	a.type = NFULA_CFG_MODE;
	a.v.mode.copy_range = htonl(snaplen);
	a.v.mode.copy_mode = NFULNL_COPY_PACKET;
	err = send_config(fd, group, NFULNL_MSG_CONFIG, &a, (a.len + 3) & ~3u, 0);
	if (err)
		goto fail;

	/* flush after 200 ms at the latest (unit: 10 ms) */
	memset(&a, 0, sizeof(a));
	a.len = 4 + 4;
	a.type = NFULA_CFG_TIMEOUT;
	a.v.u32 = htonl(20);
	err = send_config(fd, group, NFULNL_MSG_CONFIG, &a, a.len, 0);
	if (err)
		goto fail;

	nf->ufd.cb = nflog_read;
	nf->ufd.fd = fd;
	if (uloop_fd_add(&nf->ufd, ULOOP_READ)) {
		err = -errno;
		goto fail;
	}

	return 0;

fail:
	close(fd);
	nf->ufd.fd = -1;
	return err;
}

int nflog_open(int group, int snaplen) { return open_group(&dns_nfl, group, snaplen); }
void nflog_close(void) { close_group(&dns_nfl); }
int nflog_sni_open(int group, int snaplen) { return open_group(&sni_nfl, group, snaplen); }
void nflog_sni_close(void) { close_group(&sni_nfl); sni_clear(); }
