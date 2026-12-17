/* SPDX-License-Identifier: ISC */
/* Well-known public resolvers (built in) plus configured ones: whether an
 * address is a DoH resolver, and the name rows to it are labelled with. */
#include <string.h>
#include <arpa/inet.h>

#include "connstats.h"
#include "addr.h"
#include "dohlist.h"

/* Addresses are kept in 16 byte form (IPv4 v4-mapped): an entry is just a 16
 * byte key, IPv4 or IPv6. */
#define IP4(a, b, c, d) { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, (a), (b), (c), (d) }
#define IP6(a, b, c, d, e, f, g, h) \
	{ (a) >> 8, (a) & 0xff, (b) >> 8, (b) & 0xff, (c) >> 8, (c) & 0xff, (d) >> 8, (d) & 0xff, \
	  (e) >> 8, (e) & 0xff, (f) >> 8, (f) & 0xff, (g) >> 8, (g) & 0xff, (h) >> 8, (h) & 0xff }

static const struct {
	uint8_t ip[16];
	const char *name;
} builtin[] = {
	{ IP4(1, 1, 1, 1),         "one.one.one.one" },
	{ IP4(1, 0, 0, 1),         "one.one.one.one" },
	{ IP4(1, 1, 1, 2),         "security.cloudflare-dns.com" },
	{ IP4(1, 0, 0, 2),         "security.cloudflare-dns.com" },
	{ IP4(1, 1, 1, 3),         "family.cloudflare-dns.com" },
	{ IP4(1, 0, 0, 3),         "family.cloudflare-dns.com" },
	{ IP4(8, 8, 8, 8),         "dns.google" },
	{ IP4(8, 8, 4, 4),         "dns.google" },
	{ IP4(9, 9, 9, 9),         "dns.quad9.net" },
	{ IP4(149, 112, 112, 112), "dns.quad9.net" },
	{ IP4(9, 9, 9, 10),        "dns10.quad9.net" },
	{ IP4(149, 112, 112, 10),  "dns10.quad9.net" },
	{ IP4(9, 9, 9, 11),        "dns11.quad9.net" },
	{ IP4(149, 112, 112, 11),  "dns11.quad9.net" },
	{ IP4(208, 67, 222, 222),  "resolver1.opendns.com" },
	{ IP4(208, 67, 220, 220),  "resolver2.opendns.com" },
	{ IP4(94, 140, 14, 14),    "dns.adguard-dns.com" },
	{ IP4(94, 140, 15, 15),    "dns.adguard-dns.com" },
	{ IP4(223, 5, 5, 5),       "dns.alidns.com" },
	{ IP4(223, 6, 6, 6),       "dns.alidns.com" },

	{ IP6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), "one.one.one.one" },
	{ IP6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001), "one.one.one.one" },
	{ IP6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1112), "security.cloudflare-dns.com" },
	{ IP6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1002), "security.cloudflare-dns.com" },
	{ IP6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1113), "family.cloudflare-dns.com" },
	{ IP6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1003), "family.cloudflare-dns.com" },
	{ IP6(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888), "dns.google" },
	{ IP6(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844), "dns.google" },
	{ IP6(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe),      "dns.quad9.net" },
	{ IP6(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0009),      "dns.quad9.net" },
	{ IP6(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0010),      "dns10.quad9.net" },
	{ IP6(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0011),      "dns11.quad9.net" },
	{ IP6(0x2620, 0x0119, 0x0035, 0, 0, 0, 0, 0x0035), "resolver1.opendns.com" },
	{ IP6(0x2620, 0x0119, 0x0053, 0, 0, 0, 0, 0x0053), "resolver2.opendns.com" },
	{ IP6(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ad1, 0x00ff), "dns.adguard-dns.com" },
	{ IP6(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ad2, 0x00ff), "dns.adguard-dns.com" },
	{ IP6(0x2400, 0x3200, 0, 0, 0, 0, 0, 0x0001),      "dns.alidns.com" },
	{ IP6(0x2400, 0x3200, 0xbaba, 0, 0, 0, 0, 0x0001), "dns.alidns.com" },
};

struct extra {
	uint8_t ip[16];
	char name[DOH_NAME_MAX];	/* "" if none */
};

static bool use_builtin = true;
static struct extra extra[DOH_MAX_EXTRA];
static int n_extra;

static bool
addr_unspec6(const struct cs_addr *a)
{
	static const uint8_t zero[16];

	return !memcmp(a->b, zero, 16);
}

static void
map4(uint32_t ip, uint8_t out[16])
{
	memset(out, 0, 10);
	out[10] = out[11] = 0xff;
	out[12] = ip >> 24;
	out[13] = ip >> 16;
	out[14] = ip >> 8;
	out[15] = ip;
}

void
doh_reset(bool builtin_on)
{
	use_builtin = builtin_on;
	n_extra = 0;
}

/* a host name: letters, digits, '-', '_' and '.', lower cased; at most
 * DOH_NAME_MAX - 1 bytes, no leading dot */
static bool
name_norm(const char *in, size_t len, char *out)
{
	size_t i;

	if (!len || len >= DOH_NAME_MAX || in[0] == '.')
		return false;

	for (i = 0; i < len; i++) {
		char c = in[i];

		if (c >= 'A' && c <= 'Z')
			c += 'a' - 'A';

		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		      c == '-' || c == '_' || c == '.'))
			return false;

		out[i] = c;
	}

	out[len] = 0;
	return true;
}

bool
doh_add(const char *text)
{
	char ipbuf[INET6_ADDRSTRLEN + 1], name[DOH_NAME_MAX] = "";
	const char *p, *np;
	struct cs_addr a;
	size_t n;
	uint8_t ip[16];
	int i;

	if (!text) {
		cs_log_info("doh_server: ignoring invalid address ''");
		return false;
	}

	p = text + strspn(text, " \t");
	n = strcspn(p, " \t");

	if (n >= sizeof(ipbuf)) {
		cs_log_info("doh_server: ignoring invalid address '%s'", text);
		return false;
	}

	memcpy(ipbuf, p, n);
	ipbuf[n] = 0;

	/* an address of either family, but not "0.0.0.0" or "::" */
	if (!addr_parse(ipbuf, &a) || (addr_is4(&a) ? !addr_v4(&a) : addr_unspec6(&a))) {
		cs_log_info("doh_server: ignoring invalid address '%s'", text);
		return false;
	}

	memcpy(ip, a.b, 16);

	np = p + n;
	np += strspn(np, " \t");
	n = strcspn(np, " \t");

	if (n) {
		/* anything after the name is not understood */
		if (np[n + strspn(np + n, " \t")] || !name_norm(np, n, name)) {
			cs_log_info("doh_server: ignoring invalid name in '%s'", text);
			name[0] = 0;
		}
	}

	for (i = 0; i < n_extra; i++) {
		if (!memcmp(extra[i].ip, ip, 16)) {
			if (name[0])
				memcpy(extra[i].name, name, sizeof(name));
			return true;
		}
	}

	if (n_extra >= DOH_MAX_EXTRA) {
		cs_log_info("doh_server: list full (%d), ignoring '%s'", DOH_MAX_EXTRA, text);
		return false;
	}

	memcpy(extra[n_extra].ip, ip, 16);
	memcpy(extra[n_extra].name, name, sizeof(name));
	n_extra++;
	return true;
}

bool
doh_match_addr(const uint8_t ip[16])
{
	size_t i;
	int j;

	if (use_builtin)
		for (i = 0; i < sizeof(builtin) / sizeof(builtin[0]); i++)
			if (!memcmp(builtin[i].ip, ip, 16))
				return true;

	for (j = 0; j < n_extra; j++)
		if (!memcmp(extra[j].ip, ip, 16))
			return true;

	return false;
}

const char *
doh_label_addr(const uint8_t ip[16])
{
	size_t i;
	int j;

	/* a configured name wins over the built-in one for the same address */
	for (j = 0; j < n_extra; j++)
		if (!memcmp(extra[j].ip, ip, 16) && extra[j].name[0])
			return extra[j].name;

	if (use_builtin)
		for (i = 0; i < sizeof(builtin) / sizeof(builtin[0]); i++)
			if (!memcmp(builtin[i].ip, ip, 16))
				return builtin[i].name;

	return NULL;
}

bool
doh_match(uint32_t ip)
{
	uint8_t a[16];

	map4(ip, a);
	return doh_match_addr(a);
}

const char *
doh_label(uint32_t ip)
{
	uint8_t a[16];

	map4(ip, a);
	return doh_label_addr(a);
}

int
doh_extra_count(void)
{
	return n_extra;
}
