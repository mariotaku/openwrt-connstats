/* SPDX-License-Identifier: ISC */
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include <libubox/uloop.h>

#include "connstats.h"
#include "ptr.h"
#include "ptr_io.h"

static struct uloop_fd ufd = { .fd = -1 };
static struct uloop_timeout tmr;

static void
tick(struct uloop_timeout *t)
{
	uint8_t q[PTR_QUERY_MAX];
	time_t now = cs_mono();
	size_t n;

	ptr_expire(now);

	if (ufd.fd >= 0 && ptr_budget_left(now) > 0 && (n = ptr_next_query(now, q, sizeof(q))))
		send(ufd.fd, q, n, MSG_DONTWAIT);	/* a lost query times out */

	if (ptr_busy())
		uloop_timeout_set(t, ptr_budget_left(now) ? 1000 : 60000);
}

static void
rx(struct uloop_fd *fd, unsigned int events UNUSED)
{
	uint8_t buf[512];
	ssize_t n;

	/* the resolver may be down: ECONNREFUSED comes back on the next call */
	while ((n = recv(fd->fd, buf, sizeof(buf), MSG_DONTWAIT)) >= 0)
		ptr_handle_reply(buf, n, cs_mono());
}

int
ptr_io_open(void)
{
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(53),
	                          .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	int fd;

	if (ufd.fd >= 0)
		return 0;

	fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa))) {
		int err = -errno;

		close(fd);
		return err;
	}

	ufd.fd = fd;
	ufd.cb = rx;
	tmr.cb = tick;

	if (uloop_fd_add(&ufd, ULOOP_READ)) {
		close(fd);
		ufd.fd = -1;
		return -EIO;
	}

	return 0;
}

void
ptr_io_close(void)
{
	uloop_timeout_cancel(&tmr);

	if (ufd.fd >= 0) {
		uloop_fd_delete(&ufd);
		close(ufd.fd);
		ufd.fd = -1;
	}

	ptr_clear();
}

void
ptr_io_want(const struct cs_addr *ip, uint64_t dev)
{
	if (ufd.fd < 0)
		return;

	ptr_want(ip, dev, cs_mono());

	if (!tmr.pending)
		uloop_timeout_set(&tmr, 1000);
}
