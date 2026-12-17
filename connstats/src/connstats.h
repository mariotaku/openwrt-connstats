/* SPDX-License-Identifier: ISC */
#ifndef CONNSTATS_H
#define CONNSTATS_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>

#define CS_VERSION "0.1.0"
#define CS_MAX_SEL 256

#define UNUSED __attribute__((unused))

#define CS_STATE_DIR   "/tmp/connstats"
#define CS_STATE_FILE  "/tmp/connstats/state"
#define CS_DNSMAP_FILE "/tmp/connstats/dnsmap"
#define CS_LEASE_FILE  "/tmp/dhcp.leases"

struct cs_config {
	bool enabled;
	bool include_mode;		/* false: exclude mode */
	int n_sel;
	uint64_t sel[CS_MAX_SEL];	/* selected device ids (see store.h) */
	int n_lan;
	char lan[8][32];
	int refresh_interval;
	int nflog_group;
	bool sni;			/* capture TLS server names */
	int sni_group;
	bool ptr;			/* reverse DNS hints */
	int max_devices;
	int max_dest;
	int save_interval;
	char persist_path[160];
	int persist_interval;
	char history_dir[160];
	int history_days;
	char lease_file[160];		/* connstats lease_file option, "" if unset */
	char dnsmasq_lease[160];	/* leasefile of the first dnsmasq section */
};

extern struct cs_config cfg;

/* syslog at info level (printf style) */
void cs_log_info(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* monotonic seconds */
time_t cs_mono(void);

/* true if the IPv4 address (host order) is inside a LAN subnet */
bool cs_is_lan(uint32_t ip);

/* true if a device id passes the include/exclude selection */
bool cs_selected(uint64_t id);

/* provided by main.c, used by ubus.c */
int cs_n_subnets(void);
void cs_subnet_str(int i, char *buf, size_t len);
time_t cs_started(void);
extern unsigned long cs_stat_ct_events, cs_stat_ct_dumps, cs_stat_flows;
extern unsigned long cs_stat_nflog_pkts, cs_stat_dns_answers, cs_stat_sni_pkts;

#endif
