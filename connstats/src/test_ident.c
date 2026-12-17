/* SPDX-License-Identifier: ISC */
/* Host test of device identity resolution (lease MAC, unique ARP MAC, IP). */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <arpa/inet.h>

#include "connstats.h"
#include "neigh.h"
#include "store.h"
#include "ident.h"

struct cs_config cfg;
bool cs_selected(uint64_t id) { (void)id; return true; }
size_t dnsmap_mem(void) { return 0; }
bool cs_is_lan(uint32_t ip) { return (ip >> 24) == 10; }

static time_t now_mono = 1000;
time_t cs_mono(void) { return now_mono; }
void cs_log_info(const char *fmt, ...) { (void)fmt; }

/* fake neighbour table */
#define IP(d) (0x0a000000u | (d))
static struct { uint32_t ip; uint8_t mac[6]; } arp[16];
static int n_arp;
static unsigned int gen = 1;
static int polls;

static void arp_set(int ip_last, int mac_tail_hi, int mac_tail)
{
	int i;

	for (i = 0; i < n_arp; i++)
		if (arp[i].ip == IP(ip_last))
			break;

	if (i == n_arp)
		n_arp++;

	arp[i].ip = IP(ip_last);
	memcpy(arp[i].mac, (uint8_t[]){ 0x02, 0x00, 0x00, 0x00, mac_tail_hi, mac_tail }, 6);
}

void neigh_poll(int min_age) { (void)min_age; polls++; gen++; }
unsigned int neigh_generation(void) { return gen; }
size_t neigh_count(void) { return n_arp; }
void neigh_foreach(void (*cb)(uint32_t, const uint8_t[6], void *), void *a)
{
	int i;

	for (i = 0; i < n_arp; i++)
		cb(arp[i].ip, arp[i].mac, a);
}

/* fake IPv6 neighbour table */
static struct { uint8_t ip[16]; uint8_t mac[6]; } nd6[16];
static int n_nd6;

bool cs_is_lan_if(int ifindex) { return ifindex == 2; }

bool neigh6_find(const uint8_t ip[16], uint8_t mac[6])
{
	int i;

	for (i = 0; i < n_nd6; i++) {
		if (!memcmp(nd6[i].ip, ip, 16)) {
			memcpy(mac, nd6[i].mac, 6);
			return true;
		}
	}

	return false;
}

void neigh6_foreach(void (*cb)(const uint8_t[16], const uint8_t[6], void *), void *a)
{
	int i;

	for (i = 0; i < n_nd6; i++)
		cb(nd6[i].ip, nd6[i].mac, a);
}

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

#define MAC(a, b) (0x020000000000ULL | ((uint64_t)(a) << 8) | (b))

static char leasepath[400];

static void write_leases(const char *text, long sec)
{
	FILE *f = fopen(leasepath, "w");
	struct timespec ts[2] = { { sec, 0 }, { sec, 0 } };

	fputs(text, f);
	fclose(f);
	utimensat(AT_FDCWD, leasepath, ts, 0);
}

static void test_identity(void)
{
	uint64_t via, id;

	/* the extender case: eight addresses on one ARP MAC, three with leases */
	arp_set(3, 0xed, 0x48);
	arp_set(16, 0xed, 0x48);
	arp_set(108, 0xed, 0x48);
	arp_set(122, 0xed, 0x48);
	arp_set(7, 0xee, 0x01);		/* a normal device: its own MAC */

	write_leases("9999 02:00:00:00:ed:40 10.0.0.3 extender *\n"
	             "9999 02:00:00:00:aa:01 10.0.0.16 phone *\n"
	             "9999 02:00:00:00:aa:02 10.0.0.108 tv *\n", 1000);
	ident_set_lease_path(leasepath);

	/* 1. a lease wins over the ARP MAC; via is the ARP MAC */
	id = ident_resolve(IP(16), &via);
	CHECK(id == MAC(0xaa, 0x01) && via == MAC(0xed, 0x48));
	/* the extender's own traffic arrives from its radio: no via */
	id = ident_resolve(IP(3), &via);
	CHECK(id == MAC(0xed, 0x40) && via == 0);

	/* 3. no lease and the ARP MAC is shared: key by IP, via kept */
	id = ident_resolve(IP(122), &via);
	CHECK(id == (ID_IPFLAG | IP(122)) && via == MAC(0xed, 0x48));

	/* 2. no lease, unique ARP MAC: the ARP MAC, no via */
	id = ident_resolve(IP(7), &via);
	CHECK(id == MAC(0xee, 0x01) && via == 0);

	/* nothing known: the address */
	id = ident_resolve(IP(200), &via);
	CHECK(id == (ID_IPFLAG | IP(200)) && via == 0);

	/* a lease equal to the ARP MAC has no via */
	write_leases("9999 02:00:00:00:ee:01 10.0.0.7 plain *\n"
	             "9999 02:00:00:00:aa:01 10.0.0.16 phone *\n"
	             "9999 02:00:00:00:aa:02 10.0.0.108 tv *\n"
	             "9999 02:00:00:00:ed:40 10.0.0.3 extender *\n", 1001);
	now_mono += 40;
	ident_poll();
	id = ident_resolve(IP(7), &via);
	CHECK(id == MAC(0xee, 0x01) && via == 0);
	CHECK(ident_hostname(MAC(0xee, 0x01)) && !strcmp(ident_hostname(MAC(0xee, 0x01)), "plain"));
	CHECK(ident_hostname(MAC(0x12, 0x34)) == NULL);

	/* via hostname: exact lease, else the one lease with the same 5 bytes */
	CHECK(ident_via_hostname(MAC(0xed, 0x40)) && !strcmp(ident_via_hostname(MAC(0xed, 0x40)), "extender"));
	CHECK(ident_via_hostname(MAC(0xed, 0x48)) && !strcmp(ident_via_hostname(MAC(0xed, 0x48)), "extender"));
	CHECK(ident_via_hostname(MAC(0x77, 0x48)) == NULL);
}

static void test_via_self(void)
{
	uint64_t via, id;

	/* the extender (lease :40, radio :48) and a client behind it */
	arp_set(40, 0xb0, 0x48);
	arp_set(41, 0xb0, 0x48);
	write_leases("9999 02:00:00:00:b0:40 10.0.0.40 ext-example *\n"
	             "9999 02:00:00:00:c0:01 10.0.0.41 client-example *\n", 3000);
	now_mono += 40;
	ident_poll();
	id = ident_resolve(IP(40), &via);
	CHECK(id == MAC(0xb0, 0x40) && via == 0);
	id = ident_resolve(IP(41), &via);
	CHECK(id == MAC(0xc0, 0x01) && via == MAC(0xb0, 0x48));

	/* exact owner: a static host listing both MACs is the device itself */
	ident_hosts_clear();
	ident_host_add("ext-static", "02:00:00:00:b0:40 02:00:00:00:b0:48", NULL);
	write_leases("9999 02:00:00:00:b0:40 10.0.0.40 ext-example *\n"
	             "9999 02:00:00:00:c0:01 10.0.0.41 client-example *\n", 3001);
	now_mono += 40;
	ident_poll();
	id = ident_resolve(IP(40), &via);
	CHECK(id == MAC(0xb0, 0x40) && via == 0);
	id = ident_resolve(IP(41), &via);
	CHECK(via == MAC(0xb0, 0x48));

	/* a static host owning only the via MAC names another device: kept */
	ident_hosts_clear();
	ident_host_add("ext-radio", "02:00:00:00:b0:48", NULL);
	now_mono += 40;
	ident_poll();
	id = ident_resolve(IP(40), &via);
	CHECK(via == MAC(0xb0, 0x48));
	ident_hosts_clear();

	/* an exact lease on the via MAC for another device: kept */
	write_leases("9999 02:00:00:00:b0:40 10.0.0.40 ext-example *\n"
	             "9999 02:00:00:00:b0:48 10.0.0.42 radio-example *\n"
	             "9999 02:00:00:00:c0:01 10.0.0.41 client-example *\n", 3002);
	now_mono += 40;
	ident_poll();
	id = ident_resolve(IP(40), &via);
	CHECK(via == MAC(0xb0, 0x48));
	id = ident_resolve(IP(41), &via);
	CHECK(via == MAC(0xb0, 0x48));
	(void)id;
}

static void test_changes(void)
{
	uint64_t via, id;
	int p;

	/* a lease changed while the IP stays: picked up at the next poll */
	id = ident_resolve(IP(16), &via);
	CHECK(id == MAC(0xaa, 0x01));
	write_leases("9999 02:00:00:00:bb:99 10.0.0.16 phone2 *\n"
	             "9999 02:00:00:00:aa:02 10.0.0.108 tv *\n", 2000);
	now_mono += 30;
	ident_poll();
	id = ident_resolve(IP(16), &via);
	CHECK(id == MAC(0xbb, 0x99) && via == MAC(0xed, 0x48));

	/* an unchanged lease file and unchanged ARP table cause no re-read:
	 * resolving a known address does not poll the neighbour table */
	p = polls;
	ident_resolve(IP(16), &via);
	ident_resolve(IP(108), &via);
	CHECK(polls == p);

	/* a new lease for a new address: found through the lookup miss */
	write_leases("9999 02:00:00:00:bb:99 10.0.0.16 phone2 *\n"
	             "9999 02:00:00:00:cc:07 10.0.0.77 newdev *\n", 3001);
	now_mono += 2;
	id = ident_resolve(IP(77), &via);
	CHECK(id == MAC(0xcc, 0x07) && via == 0);
	CHECK(polls > p);

	/* but a repeated miss is rate limited to one sync per second */
	p = polls;
	ident_resolve(IP(201), &via);
	ident_resolve(IP(201), &via);
	ident_resolve(IP(202), &via);
	CHECK(polls - p <= 1);

	/* ARP change: a second address appears on a MAC that was unique, the
	 * first one falls back to its address */
	id = ident_resolve(IP(7), &via);
	CHECK(id == MAC(0xee, 0x01));
	arp_set(9, 0xee, 0x01);
	now_mono += 30;
	ident_poll();
	id = ident_resolve(IP(7), &via);
	CHECK(id == (ID_IPFLAG | IP(7)) && via == MAC(0xee, 0x01));
	id = ident_resolve(IP(9), &via);
	CHECK(id == (ID_IPFLAG | IP(9)) && via == MAC(0xee, 0x01));

	/* lease file removed: leases are gone */
	unlink(leasepath);
	now_mono += 30;
	ident_poll();
	id = ident_resolve(IP(16), &via);
	CHECK(id == (ID_IPFLAG | IP(16)));
}

static void test_lease_path(void)
{
	char other[400];
	uint64_t via, id;
	FILE *f;

	/* path precedence: connstats option, else dnsmasq leasefile, else default */
	CHECK(!strcmp(ident_pick_lease_path("/a/leases", "/b/leases"), "/a/leases"));
	CHECK(!strcmp(ident_pick_lease_path(NULL, "/b/leases"), "/b/leases"));
	CHECK(!strcmp(ident_pick_lease_path("", "/b/leases"), "/b/leases"));
	CHECK(!strcmp(ident_pick_lease_path(NULL, NULL), CS_LEASE_FILE));
	CHECK(!strcmp(ident_pick_lease_path("", ""), CS_LEASE_FILE));
	CHECK(!strcmp(ident_pick_lease_path("relative", "also/relative"), CS_LEASE_FILE));
	CHECK(!strcmp(ident_pick_lease_path("relative", "/b/leases"), "/b/leases"));

	/* changing the path re-reads from the new file at once */
	snprintf(other, sizeof(other), "%.380s.other", leasepath);
	f = fopen(other, "w");
	fputs("9999 02:00:00:00:dd:05 10.0.0.55 moved *\n", f);
	fclose(f);
	ident_set_lease_path(other);
	id = ident_resolve(IP(55), &via);
	CHECK(id == MAC(0xdd, 0x05));
	CHECK(ident_hostname(MAC(0xdd, 0x05)) != NULL);

	/* the same path again keeps the signature: no re-read */
	ident_set_lease_path(other);
	id = ident_resolve(IP(55), &via);
	CHECK(id == MAC(0xdd, 0x05));

	/* and back to the first (missing) file: leases are gone */
	ident_set_lease_path(leasepath);
	ident_poll();
	id = ident_resolve(IP(55), &via);
	CHECK(id == (ID_IPFLAG | IP(55)));
	unlink(other);
}

static void test_static_hosts(void)
{
	uint64_t id, via;

	write_leases("9999 02:00:00:00:f0:01 10.0.0.60 leasename *\n"
	             "9999 02:00:00:00:f0:02 10.0.0.61 * *\n"
	             "9999 02:00:00:00:f0:03 10.0.0.62 other *\n", 5000);
	ident_hosts_clear();

	/* single mac, upper case */
	ident_host_add("single", "02:00:00:00:F1:01", NULL);
	/* several macs in one string (space separated, as a UCI list is joined) */
	ident_host_add("multi", "02:00:00:00:f2:01 02:00:00:00:f2:02 ", "10.0.0.90");
	/* IP only */
	ident_host_add("iponly", NULL, "10.0.0.70");
	ident_host_add("iponly2", "", "10.0.0.71");
	/* no name, or nothing to match: skipped */
	ident_host_add(NULL, "02:00:00:00:f3:01", NULL);
	ident_host_add("", "02:00:00:00:f3:01", NULL);
	ident_host_add("nomatch", "not-a-mac", "bad-ip");
	/* beats the lease name, by MAC and by IP */
	ident_host_add("static-a", "02:00:00:00:f0:01", NULL);
	ident_host_add("static-b", NULL, "10.0.0.62");
	/* a lease hostname of * means none */
	ident_host_add("named-star", "02:00:00:00:f0:02", NULL);

	CHECK(!strcmp(ident_name(MAC(0xf1, 0x01), 0), "single"));
	CHECK(!strcmp(ident_name(MAC(0xf2, 0x01), 0), "multi"));
	CHECK(!strcmp(ident_name(MAC(0xf2, 0x02), 0), "multi"));
	CHECK(ident_name(MAC(0xf2, 0x03), 0) == NULL);
	CHECK(!strcmp(ident_name(MAC(0xf9, 0x09), IP(70)), "iponly"));
	CHECK(!strcmp(ident_name(MAC(0xf9, 0x09), IP(71)), "iponly2"));
	CHECK(!strcmp(ident_name(ID_IPFLAG | IP(70), IP(70)), "iponly"));
	CHECK(!strcmp(ident_name(MAC(0xf2, 0x03), IP(90)), "multi"));
	CHECK(ident_name(MAC(0xf3, 0x01), 0) == NULL);
	CHECK(ident_name(MAC(0xf9, 0x09), IP(72)) == NULL);
	CHECK(ident_name(MAC(0xf9, 0x09), 0) == NULL);

	/* priority over the lease name */
	ident_poll();
	id = ident_resolve(IP(60), &via);
	CHECK(id == MAC(0xf0, 0x01));
	CHECK(!strcmp(ident_hostname(id), "leasename"));
	CHECK(!strcmp(ident_name(id, IP(60)), "static-a"));
	id = ident_resolve(IP(62), &via);
	CHECK(!strcmp(ident_hostname(id), "other"));
	CHECK(!strcmp(ident_name(id, IP(62)), "static-b"));
	/* the lease name stands where no static host matches */
	ident_hosts_clear();
	CHECK(!strcmp(ident_name(MAC(0xf0, 0x01), IP(60)), "leasename"));
	CHECK(ident_name(MAC(0xf0, 0x02), IP(61)) == NULL);
	ident_host_add("named-star", "02:00:00:00:f0:02", NULL);
	CHECK(!strcmp(ident_name(MAC(0xf0, 0x02), IP(61)), "named-star"));
	ident_hosts_clear();
}

static void test_aliases(void)
{
	const char *src;
	char big[400], exp[64];
	uint64_t id;
	int i;

	write_leases("9999 02:00:00:00:a1:01 10.0.0.80 leasehost *\n"
	             "9999 02:00:00:00:a1:02 10.0.0.81 other *\n", 6000);
	ident_hosts_clear();
	ident_aliases_clear();
	ident_host_add("statichost", "02:00:00:00:a1:01", NULL);
	arp_set(80, 0xa1, 0x01);
	arp_set(81, 0xa1, 0x02);
	ident_poll();
	(void)ident_resolve(IP(80), &id);
	(void)ident_resolve(IP(81), &id);

	/* no alias: static beats lease; second device has the lease name */
	CHECK(!strcmp(ident_name_src(MAC(0xa1, 0x01), IP(80), &src), "statichost"));
	CHECK(!strcmp(src, "static"));
	CHECK(!strcmp(ident_name_src(MAC(0xa1, 0x02), IP(81), &src), "other"));
	CHECK(!strcmp(src, "lease"));
	CHECK(ident_name_src(MAC(0xa1, 0x09), 0, &src) == NULL && src == NULL);
	CHECK(ident_alias(MAC(0xa1, 0x01)) == NULL);

	/* alias beats static and lease; MAC match ignores case */
	ident_alias_add("02:00:00:00:A1:01", "Living room AC");
	ident_alias_add("02:00:00:00:a1:02", "Hall light");
	CHECK(!strcmp(ident_name_src(MAC(0xa1, 0x01), IP(80), &src), "Living room AC"));
	CHECK(!strcmp(src, "alias"));
	CHECK(!strcmp(ident_name(MAC(0xa1, 0x02), IP(81)), "Hall light"));
	CHECK(!strcmp(ident_alias(MAC(0xa1, 0x01)), "Living room AC"));
	/* the stored name never carries the alias */
	CHECK(!strcmp(ident_dhcp_name(MAC(0xa1, 0x01), IP(80)), "statichost"));
	CHECK(!strcmp(ident_dhcp_name(MAC(0xa1, 0x02), IP(81)), "other"));
	/* an alias also names a device nothing else knows */
	ident_alias_add("02:00:00:00:a1:09", "Unknown box");
	CHECK(!strcmp(ident_name(MAC(0xa1, 0x09), 0), "Unknown box"));
	/* an address-keyed device has no MAC to match */
	CHECK(ident_alias(ID_IPFLAG | IP(80)) == NULL);

	/* a later section for the same MAC replaces the earlier one */
	ident_alias_add("02:00:00:00:a1:09", "Renamed box");
	CHECK(!strcmp(ident_name(MAC(0xa1, 0x09), 0), "Renamed box"));

	/* reload without the aliases: fall back, nothing stale */
	ident_aliases_clear();
	CHECK(!strcmp(ident_name_src(MAC(0xa1, 0x01), IP(80), &src), "statichost"));
	CHECK(!strcmp(src, "static"));
	CHECK(!strcmp(ident_name_src(MAC(0xa1, 0x02), IP(81), &src), "other"));
	CHECK(!strcmp(src, "lease"));
	CHECK(ident_name_src(MAC(0xa1, 0x09), 0, &src) == NULL && src == NULL);

	/* bad input ignored */
	ident_alias_add("not-a-mac", "x");
	ident_alias_add("10.0.0.5", "x");
	ident_alias_add("02:00:00:00:a1:01", "");
	ident_alias_add("02:00:00:00:a1:01", "   ");
	ident_alias_add("02:00:00:00:a1:01", NULL);
	ident_alias_add(NULL, "x");
	CHECK(ident_alias(MAC(0xa1, 0x01)) == NULL);

	/* UTF-8 kept, blanks trimmed, control characters and quotes replaced */
	ident_alias_add("02:00:00:00:a1:01", "  \xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88 \xe9\x83\xa8\xe5\xb1\x8b  ");
	CHECK(!strcmp(ident_alias(MAC(0xa1, 0x01)), "\xe3\x83\x86\xe3\x82\xb9\xe3\x83\x88 \xe9\x83\xa8\xe5\xb1\x8b"));
	ident_alias_add("02:00:00:00:a1:01", "a\"b\\c\nd");
	CHECK(!strcmp(ident_alias(MAC(0xa1, 0x01)), "a_b_c_d"));
	/* invalid UTF-8 (stray continuation, truncated sequence) is replaced */
	ident_alias_add("02:00:00:00:a1:01", "x\x80y\xe3\x83");
	CHECK(!strcmp(ident_alias(MAC(0xa1, 0x01)), "x_y__"));

	/* overlong: ASCII cut at 63 bytes */
	memset(big, 'n', 300);
	big[300] = 0;
	ident_alias_add("02:00:00:00:a1:01", big);
	CHECK(strlen(ident_alias(MAC(0xa1, 0x01))) == 63);

	/* overlong UTF-8: cut on a character boundary, never inside one */
	big[0] = 0;
	for (i = 0; i < 40; i++)
		strcat(big, "\xe3\x81\x82");
	ident_alias_add("02:00:00:00:a1:01", big);
	memset(exp, 0, sizeof(exp));
	for (i = 0; i < 21; i++)
		strcat(exp, "\xe3\x81\x82");
	CHECK(!strcmp(ident_alias(MAC(0xa1, 0x01)), exp));
	/* 2 ASCII + 3-byte chars: 2 + 20*3 = 62, the 21st does not fit */
	big[0] = 0;
	strcat(big, "ab");
	for (i = 0; i < 40; i++)
		strcat(big, "\xe3\x81\x82");
	ident_alias_add("02:00:00:00:a1:01", big);
	CHECK(strlen(ident_alias(MAC(0xa1, 0x01))) == 62);

	/* cap: 256 distinct MACs kept, the 257th dropped, an update still works */
	ident_aliases_clear();
	for (i = 0; i < 300; i++) {
		char mac[32];

		snprintf(mac, sizeof(mac), "02:00:00:00:%02x:%02x", 0xb0 + i / 256, i % 256);
		ident_alias_add(mac, "n");
	}
	CHECK(ident_alias(MAC(0xb0, 0x00)) != NULL);
	CHECK(ident_alias(MAC(0xb0, 0xff)) != NULL);
	CHECK(ident_alias(MAC(0xb1, 0x00)) == NULL);
	ident_alias_add("02:00:00:00:b0:05", "updated");
	CHECK(!strcmp(ident_alias(MAC(0xb0, 0x05)), "updated"));
	ident_aliases_clear();
	CHECK(ident_alias(MAC(0xb0, 0x00)) == NULL);
}


static void nd6_set(const char *ip, int hi, int lo)
{
	inet_pton(AF_INET6, ip, nd6[n_nd6].ip);
	memcpy(nd6[n_nd6].mac, (uint8_t[]){ 0x02, 0x00, 0x00, 0x00, hi, lo }, 6);
	n_nd6++;
}

static void a6(uint8_t out[16], const char *t)
{
	inet_pton(AF_INET6, t, out);
}

/* IPv6 identity: neighbour MAC, extender MACs, EUI-64 of known MACs */
static void test_ipv6(void)
{
	uint64_t via, id, ext = MAC(0xed, 0x48);
	uint8_t a[16], out[4][16];

	n_arp = n_nd6 = 0;
	now_mono += 10;
	arp_set(3, 0xed, 0x40);
	arp_set(16, 0xed, 0x48);	/* a leased phone behind the extender */
	arp_set(7, 0xee, 0x01);		/* a normal device */
	write_leases("9999 02:00:00:00:ed:40 10.0.0.3 extender *\n"
	             "9999 02:00:00:00:aa:01 10.0.0.16 phone *\n"
	             "9999 02:00:00:00:ee:01 10.0.0.7 plain *\n", now_mono);
	ident_set_lease_path(leasepath);
	ident_poll();

	/* the EUI-64 helper: bit 1 of the first byte flipped back */
	a6(a, "2001:db8::0:ff:fe00:aa01");
	CHECK(ident_eui64_mac(a) == MAC(0xaa, 0x01));
	a6(a, "2001:db8::1");
	CHECK(ident_eui64_mac(a) == 0);

	/* (a) a device with its own MAC: that MAC, v6 and v4 on one identity */
	nd6_set("2001:db8:0:1::7", 0xee, 0x01);
	a6(a, "2001:db8:0:1::7");
	id = ident_resolve6(a, &via);
	CHECK(id == MAC(0xee, 0x01) && via == 0);
	CHECK(ident_resolve(IP(7), &via) == id);

	/* (c) a MAC only the neighbour table knows */
	nd6_set("2001:db8:0:1::9", 0x99, 0x09);
	a6(a, "2001:db8:0:1::9");
	CHECK(ident_resolve6(a, &via) == MAC(0x99, 0x09) && via == 0);

	/* not a neighbour: 0 */
	a6(a, "2001:db8:0:1::77");
	CHECK(ident_resolve6(a, &via) == 0);

	/* (b) behind the extender (the phone's v4 shows it as the via MAC) */
	CHECK(ident_resolve(IP(16), &via) == MAC(0xaa, 0x01) && via == ext);
	nd6_set("2001:db8:0:1:0:ff:fe00:aa01", 0xed, 0x48);	/* phone's EUI-64 */
	nd6_set("2001:db8:0:1:0:ff:fe00:dd05", 0xed, 0x48);	/* an unknown device's EUI-64 */
	nd6_set("2001:db8:0:1:5a1:7c3e:91d0:4b2a", 0xed, 0x48);	/* a privacy address */
	a6(a, "2001:db8:0:1:0:ff:fe00:aa01");
	id = ident_resolve6(a, &via);
	CHECK(id == MAC(0xaa, 0x01) && via == ext);
	a6(a, "2001:db8:0:1:0:ff:fe00:dd05");
	id = ident_resolve6(a, &via);
	CHECK(id == (ID_V6BUCKET | ext) && via == 0);
	a6(a, "2001:db8:0:1:5a1:7c3e:91d0:4b2a");
	CHECK(ident_resolve6(a, &via) == (ID_V6BUCKET | ext));

	/* a static host or an alias MAC counts as known, too */
	ident_host_add("tv", "02:00:00:00:dd:05", NULL);
	a6(a, "2001:db8:0:1:0:ff:fe00:dd05");
	CHECK(ident_resolve6(a, &via) == MAC(0xdd, 0x05) && via == ext);
	ident_hosts_clear();
	CHECK(ident_resolve6(a, &via) == (ID_V6BUCKET | ext));
	ident_alias_add("02:00:00:00:dd:05", "Speaker");
	CHECK(ident_resolve6(a, &via) == MAC(0xdd, 0x05) && via == ext);
	ident_aliases_clear();

	/* the extender's own EUI-64 address embeds its own (lease) MAC */
	nd6_set("2001:db8:0:1:0:ff:fe00:ed48", 0xed, 0x48);
	a6(a, "2001:db8:0:1:0:ff:fe00:ed48");
	CHECK(ident_resolve6(a, &via) == (ID_V6BUCKET | ext));
	ident_alias_add("02:00:00:00:ed:48", "Ext");
	CHECK(ident_resolve6(a, &via) == ext && via == 0);
	ident_aliases_clear();

	/* the extender stays one when its clients leave the lease file */
	write_leases("9999 02:00:00:00:ed:40 10.0.0.3 extender *\n", now_mono + 1);
	now_mono += 5;
	ident_poll();
	a6(a, "2001:db8:0:1:5a1:7c3e:91d0:4b2a");
	CHECK(ident_resolve6(a, &via) == (ID_V6BUCKET | ext));

	/* addresses per device (global ones only), through the same rules */
	CHECK(ident_ip6s(MAC(0xee, 0x01), out, 4) == 1);
	CHECK(ident_ip6s(ID_V6BUCKET | ext, out, 4) == 4);	/* phone included: its lease is gone */
	CHECK(ident_ip6s(ID_V6BUCKET | ext, out, 2) == 2);
	CHECK(ident_ip6s(ID_IPFLAG | IP(5), out, 4) == 0);

	/* ids that are not MACs cannot be named by aliases or static hosts */
	ident_alias_add("v6:02:00:00:00:ed:48", "x");
	CHECK(ident_alias(ID_V6BUCKET | ext) == NULL);
	ident_host_add("x", "v6:02:00:00:00:ed:48", NULL);
	CHECK(ident_dhcp_name(ID_V6BUCKET | ext, 0) == NULL);
	ident_aliases_clear();
	ident_hosts_clear();
}

int main(void)
{
	const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
	char dir[300], cmd[400];

	snprintf(dir, sizeof(dir), "%s/connstats-ident-%d", tmp, (int)getpid());
	mkdir(dir, 0755);
	snprintf(leasepath, sizeof(leasepath), "%s/dhcp.leases", dir);

	test_identity();
	test_changes();
	test_lease_path();
	test_static_hosts();
	test_via_self();
	test_aliases();
	test_ipv6();

	snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
	if (system(cmd))
		fprintf(stderr, "cleanup failed\n");

	printf("ident: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
