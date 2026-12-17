/* SPDX-License-Identifier: ISC */
/* DoH resolver addresses: built-in well-known list plus configured ones. */
#include <string.h>
#include <arpa/inet.h>

#include "connstats.h"
#include "dohlist.h"

#define IP4(a, b, c, d) (((uint32_t)(a) << 24) | ((b) << 16) | ((c) << 8) | (d))

static const uint32_t builtin_ips[] = {
	IP4(1, 1, 1, 1), IP4(1, 0, 0, 1), IP4(8, 8, 8, 8), IP4(8, 8, 4, 4),
	IP4(9, 9, 9, 9), IP4(149, 112, 112, 112), IP4(208, 67, 222, 222),
	IP4(208, 67, 220, 220), IP4(94, 140, 14, 14), IP4(94, 140, 15, 15),
};

static bool use_builtin = true;
static uint32_t extra[DOH_MAX_EXTRA];
static int n_extra;

void
doh_reset(bool builtin)
{
	use_builtin = builtin;
	n_extra = 0;
}

bool
doh_add(const char *text)
{
	struct in_addr a;
	uint32_t ip;
	int i;

	if (!text || inet_pton(AF_INET, text, &a) != 1 || !a.s_addr) {
		cs_log_info("doh_server: ignoring invalid address '%s'", text ? text : "");
		return false;
	}

	ip = ntohl(a.s_addr);

	for (i = 0; i < n_extra; i++)
		if (extra[i] == ip)
			return true;

	if (n_extra >= DOH_MAX_EXTRA) {
		cs_log_info("doh_server: list full (%d), ignoring '%s'", DOH_MAX_EXTRA, text);
		return false;
	}

	extra[n_extra++] = ip;
	return true;
}

bool
doh_match(uint32_t ip)
{
	size_t i;
	int j;

	if (use_builtin)
		for (i = 0; i < sizeof(builtin_ips) / sizeof(builtin_ips[0]); i++)
			if (builtin_ips[i] == ip)
				return true;

	for (j = 0; j < n_extra; j++)
		if (extra[j] == ip)
			return true;

	return false;
}

int
doh_extra_count(void)
{
	return n_extra;
}
