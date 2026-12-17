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
	id = ident_resolve(IP(3), &via);
	CHECK(id == MAC(0xed, 0x40) && via == MAC(0xed, 0x48));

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
	             "9999 02:00:00:00:cc:07 10.0.0.77 newdev *\n", 2001);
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

	snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
	if (system(cmd))
		fprintf(stderr, "cleanup failed\n");

	printf("ident: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
