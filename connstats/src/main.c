/* SPDX-License-Identifier: ISC */
/*
 * connstats: per-device outbound connection statistics.
 *
 * Single threaded, uloop driven. Flows come from conntrack events plus a
 * periodic counter-zeroing dump (ct.c, derived from nlbwmon), destination
 * names from DNS replies copied by NFLOG (nflog.c).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <syslog.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/signalfd.h>
#include <arpa/inet.h>

#include <libubox/uloop.h>
#include <libubox/blobmsg.h>
#include <libubus.h>
#include <uci.h>

#include "connstats.h"
#include "ct.h"
#include "flowset.h"
#include "ident.h"
#include "dohlist.h"
#include "nflog.h"
#include "dnsmap.h"
#include "label.h"
#include "sni.h"
#include "ptr_io.h"
#include "store.h"
#include "seen.h"
#include "neigh.h"
#include "history.h"

struct cs_config cfg;
unsigned long cs_stat_ct_events, cs_stat_ct_dumps, cs_stat_flows;
unsigned long cs_stat_nflog_pkts, cs_stat_dns_answers, cs_stat_sni_pkts;

struct ubus_context *cs_ubus_ctx;
int cs_ubus_init(void);

#define MAX_SUBNETS 16

struct subnet {
	uint32_t net, mask, addr;
};

static struct subnet subnets[MAX_SUBNETS];
static int n_subnets;
static time_t started;
static int nflog_active_group = -1, sni_active_group = -1;
static bool ptr_active;

static struct uloop_timeout refresh_timer, save_timer, persist_timer;
static struct uloop_fd sig_fd;

#define IP4(a, b, c, d) (((uint32_t)(a) << 24) | ((b) << 16) | ((c) << 8) | (d))

void
cs_log_info(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsyslog(LOG_INFO, fmt, ap);
	va_end(ap);
}

time_t
cs_mono(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

time_t cs_started(void) { return started; }
int cs_n_subnets(void) { return n_subnets; }

void
cs_subnet_str(int i, char *buf, size_t len)
{
	struct in_addr a = { .s_addr = htonl(subnets[i].net) };
	char ip[INET_ADDRSTRLEN];

	inet_ntop(AF_INET, &a, ip, sizeof(ip));
	snprintf(buf, len, "%s/%d", ip, __builtin_popcount(subnets[i].mask));
}

bool
cs_is_lan(uint32_t ip)
{
	int i;

	for (i = 0; i < n_subnets; i++)
		if ((ip & subnets[i].mask) == subnets[i].net)
			return true;

	return false;
}

static bool
is_router(uint32_t ip)
{
	int i;

	for (i = 0; i < n_subnets; i++)
		if (subnets[i].addr == ip)
			return true;

	return false;
}

/* not LAN, private, loopback, link-local, multicast, broadcast/reserved */
static bool
is_remote(uint32_t ip)
{
	if ((ip >> 24) == 0 || (ip >> 24) == 10 || (ip >> 24) == 127)
		return false;

	if ((ip >> 16) == IP4(169, 254, 0, 0) >> 16 || (ip >> 20) == IP4(172, 16, 0, 0) >> 20 ||
	    (ip >> 16) == IP4(192, 168, 0, 0) >> 16)
		return false;

	if ((ip >> 28) >= 0xe)		/* 224/4 multicast, 240/4 reserved + broadcast */
		return false;

	return !cs_is_lan(ip);
}

bool
cs_selected(uint64_t id)
{
	int i;

	for (i = 0; i < cfg.n_sel; i++)
		if (cfg.sel[i] == id)
			return cfg.include_mode;

	return !cfg.include_mode;
}

/* ---- DHCP leases ---------------------------------------------------- */

/* Hostnames: a static host entry of /etc/config/dhcp, else the lease file;
 * both are held by ident.c. A user alias is not stored in the row: ubus looks
 * it up when it answers, so a changed or removed alias takes effect at once. */
static void
apply_hostname(struct device *d)
{
	const char *h = ident_dhcp_name(d->id, d->ip);

	if (h)
		snprintf(d->hostname, sizeof(d->hostname), "%s", h);
}

static void
leases_apply(void)
{
	struct table *t = store_main();
	int i;

	for (i = 0; i < t->ndev; i++)
		apply_hostname(t->devs[i]);
}

/* ---- flows ---------------------------------------------------------- */

static void
add_bypass(struct device *d, uint32_t flag, const char *kind, uint32_t ip)
{
	struct in_addr a = { .s_addr = htonl(ip) };
	char buf[64], ipb[INET_ADDRSTRLEN];

	if (d->bypass & flag)
		return;

	inet_ntop(AF_INET, &a, ipb, sizeof(ipb));
	snprintf(buf, sizeof(buf), "%s:%s", kind, ipb);
	store_bypass(d, flag, buf);
}

static void
on_flow(const struct ct_flow *f)
{
	bool tcpudp = (f->proto == 6 || f->proto == 17);
	bool dns = tcpudp && f->dport == 53;
	bool dot = f->proto == 6 && f->dport == 853;
	bool doh = tcpudp && f->dport == 443 && doh_match(f->dst);
	bool remote;
	unsigned conns;
	uint64_t id, via;
	struct device *d;
	bool created;
	time_t wall;

	/* cheapest checks first: local side must be LAN */
	if (!cs_is_lan(f->src))
		return;

	/* the router's own traffic is out of scope (what leaves from a LAN
	 * address of the router is mostly its own daemons' probes) */
	if (is_router(f->src))
		return;

	remote = is_remote(f->dst);

	if (!remote && !(dns && !is_router(f->dst)))
		return;

	/* 1 for a NEW event, or for a flow whose NEW was never seen (it predates
	 * the daemon, the table was reset since, or the event was lost) the
	 * first time bytes show up; else 0 */
	conns = f->id ? flowset_event(f->kind, f->id, f->out_bytes || f->in_bytes) :
	        f->kind == FLOW_NEW;

	/* a dump or DESTROY with no new bytes adds nothing (its NEW counted the
	 * connection, and flagged any bypass): no device, row or last_seen */
	if (!conns && !f->out_bytes && !f->in_bytes)
		return;

	/* lease MAC, else unique ARP MAC, else the address (hash lookup) */
	id = ident_resolve(f->src, &via);

	/* unselected devices are dropped here and never stored */
	/* presence of every LAN device, selected or not: a timestamp only */
	wall = time(NULL);
	seen_touch_name(id, f->src, wall, ident_name(id, f->src));

	if (!cs_selected(id))
		return;

	d = store_get(store_main(), id, f->src, wall, &created);
	if (!d)
		return;

	d->via = via;

	if (created)
		apply_hostname(d);

	if (dns && !is_router(f->dst))
		add_bypass(d, BYP_DNS, "dns", f->dst);

	if (dot)
		add_bypass(d, BYP_DOT, "dot", f->dst);

	if (doh)
		add_bypass(d, BYP_DOH, "doh", f->dst);

	if (remote) {
		const char *label = label_lookup(f->src, f->dst, cs_mono());
		char ipb[INET_ADDRSTRLEN];

		if (!label) {
			struct in_addr a = { .s_addr = htonl(f->dst) };

			inet_ntop(AF_INET, &a, ipb, sizeof(ipb));
			label = ipb;
		}

		store_account(d, label, f->proto, f->dport, f->dst,
		              conns, f->out_bytes, f->in_bytes, wall);
	}
}

/* ---- LAN subnets from netifd ---------------------------------------- */

struct subnet_acc {
	struct subnet s[MAX_SUBNETS];
	int n;
};

static void
status_cb(struct ubus_request *req, int type UNUSED, struct blob_attr *msg)
{
	static const struct blobmsg_policy p[] = {
		{ "ipv4-address", BLOBMSG_TYPE_ARRAY },
	};
	static const struct blobmsg_policy ap[] = {
		{ "address", BLOBMSG_TYPE_STRING },
		{ "mask", BLOBMSG_TYPE_INT32 },
	};
	struct subnet_acc *acc = req->priv;
	struct blob_attr *tb[1], *cur;
	size_t rem;

	blobmsg_parse(p, 1, tb, blob_data(msg), blob_len(msg));

	if (!tb[0])
		return;

	blobmsg_for_each_attr(cur, tb[0], rem) {
		struct blob_attr *t[2];
		struct in_addr a;
		uint32_t mask, addr;
		uint32_t bits;

		blobmsg_parse(ap, 2, t, blobmsg_data(cur), blobmsg_data_len(cur));

		if (!t[0] || !t[1] || acc->n >= MAX_SUBNETS)
			continue;

		if (inet_pton(AF_INET, blobmsg_get_string(t[0]), &a) != 1)
			continue;

		bits = blobmsg_get_u32(t[1]);
		if (bits > 32)
			continue;

		addr = ntohl(a.s_addr);
		mask = bits ? ~0u << (32 - bits) : 0;
		acc->s[acc->n].addr = addr;
		acc->s[acc->n].mask = mask;
		acc->s[acc->n].net = addr & mask;
		acc->n++;
	}
}

static void
subnets_refresh(void)
{
	struct subnet_acc acc = { .n = 0 };
	int i, ok = 0;
	char path[64];
	uint32_t id;

	for (i = 0; i < cfg.n_lan; i++) {
		snprintf(path, sizeof(path), "network.interface.%s", cfg.lan[i]);

		if (ubus_lookup_id(cs_ubus_ctx, path, &id))
			continue;

		if (!ubus_invoke(cs_ubus_ctx, id, "status", NULL, status_cb, &acc, 1000))
			ok++;
	}

	/* keep the previous set if netifd could not be asked */
	if (ok) {
		memcpy(subnets, acc.s, sizeof(subnets));
		n_subnets = acc.n;
	}
}

/* ---- config --------------------------------------------------------- */

static int
opt_int(struct uci_section *s, const char *name, int def, int min, int max)
{
	const char *v = uci_lookup_option_string(s->package->ctx, s, name);
	int n;

	if (!v)
		return def;

	n = atoi(v);
	if (n < min)
		n = min;
	if (n > max)
		n = max;

	return n;
}

static bool
opt_bool(struct uci_section *s, const char *name, bool def)
{
	const char *v = uci_lookup_option_string(s->package->ctx, s, name);

	if (!v)
		return def;

	return !(!strcmp(v, "0") || !strcmp(v, "no") || !strcmp(v, "off") ||
	         !strcmp(v, "false") || !strcmp(v, "disabled"));
}

static void
add_sel(const char *s)
{
	uint64_t id;

	if (cfg.n_sel < CS_MAX_SEL && store_id_parse(s, &id) && !(id & ID_IPFLAG))
		cfg.sel[cfg.n_sel++] = id;
}

#define DHCP_CONFIG "/etc/config/dhcp"

static struct stat hosts_sig;
static bool hosts_sig_valid;

static void
hosts_stat(void)
{
	hosts_sig_valid = stat(DHCP_CONFIG, &hosts_sig) == 0;
}

/* the "host" sections of an already loaded dhcp package */
static void
hosts_load(struct uci_context *u, struct uci_package *pkg)
{
	struct uci_element *e, *m;

	ident_hosts_clear();

	uci_foreach_element(&pkg->sections, e) {
		struct uci_section *c = uci_to_section(e);
		const char *name, *ip;
		struct uci_option *o;
		char macs[160] = "";

		if (strcmp(c->type, "host"))
			continue;

		name = uci_lookup_option_string(u, c, "name");
		ip = uci_lookup_option_string(u, c, "ip");
		o = uci_lookup_option(u, c, "mac");

		if (o && o->type == UCI_TYPE_LIST) {
			uci_foreach_element(&o->v.list, m) {
				size_t n = strlen(macs);

				snprintf(macs + n, sizeof(macs) - n, "%s ", m->name);
			}
		}
		else if (o && o->type == UCI_TYPE_STRING) {
			snprintf(macs, sizeof(macs), "%s", o->v.string);
		}

		ident_host_add(name, macs, ip);
	}
}

/* Re-read the static hosts when /etc/config/dhcp changed. True if it did. */
static bool
hosts_poll(void)
{
	struct stat st;
	struct uci_context *u;
	struct uci_package *pkg = NULL;
	bool ok = stat(DHCP_CONFIG, &st) == 0;

	if (ok == hosts_sig_valid && (!ok ||
	    (st.st_mtim.tv_sec == hosts_sig.st_mtim.tv_sec &&
	     st.st_mtim.tv_nsec == hosts_sig.st_mtim.tv_nsec &&
	     st.st_size == hosts_sig.st_size && st.st_ino == hosts_sig.st_ino)))
		return false;

	hosts_sig = st;
	hosts_sig_valid = ok;

	u = uci_alloc_context();
	if (!u)
		return false;

	ident_hosts_clear();
	if (!uci_load(u, "dhcp", &pkg))
		hosts_load(u, pkg);

	uci_free_context(u);
	return true;
}

static int
cfg_load(void)
{
	struct uci_context *u = uci_alloc_context();
	struct uci_package *pkg = NULL, *cpkg;
	struct uci_section *s = NULL;
	struct uci_element *e;
	struct uci_option *o;
	const char *v;

	memset(&cfg, 0, sizeof(cfg));
	doh_reset(true);
	ident_set_lease_path(CS_LEASE_FILE);
	cfg.refresh_interval = 30;
	cfg.nflog_group = 53;
	cfg.sni = true;
	cfg.sni_group = 54;
	cfg.ptr = true;
	cfg.max_devices = 256;
	cfg.max_dest = 512;
	cfg.save_interval = 300;
	cfg.persist_interval = 3600;
	cfg.n_lan = 1;
	snprintf(cfg.lan[0], sizeof(cfg.lan[0]), "lan");
	snprintf(cfg.history_dir, sizeof(cfg.history_dir), "%s", CS_STATE_DIR "/history");
	cfg.history_days = 30;

	if (!u)
		return -ENOMEM;

	if (uci_load(u, "connstats", &pkg)) {
		uci_free_context(u);
		return -ENOENT;
	}

	cpkg = pkg;
	s = uci_lookup_section(u, pkg, "main");

	if (!s) {
		uci_foreach_element(&pkg->sections, e) {
			struct uci_section *c = uci_to_section(e);

			if (!strcmp(c->type, "connstats")) {
				s = c;
				break;
			}
		}
	}

	if (!s) {
		uci_free_context(u);
		return -ENOENT;
	}

	v = uci_lookup_option_string(u, s, "enabled");
	cfg.enabled = v && (!strcmp(v, "1") || !strcmp(v, "yes") || !strcmp(v, "on") ||
	                    !strcmp(v, "true") || !strcmp(v, "enabled"));

	v = uci_lookup_option_string(u, s, "mode");
	cfg.include_mode = v && !strcmp(v, "include");

	o = uci_lookup_option(u, s, "mac");
	if (o && o->type == UCI_TYPE_LIST) {
		uci_foreach_element(&o->v.list, e)
			add_sel(e->name);
	}
	else if (o && o->type == UCI_TYPE_STRING) {
		add_sel(o->v.string);
	}

	o = uci_lookup_option(u, s, "lan_interface");
	if (o) {
		cfg.n_lan = 0;

		if (o->type == UCI_TYPE_LIST) {
			uci_foreach_element(&o->v.list, e) {
				if (cfg.n_lan < 8)
					snprintf(cfg.lan[cfg.n_lan++], sizeof(cfg.lan[0]), "%s", e->name);
			}
		}
		else {
			snprintf(cfg.lan[cfg.n_lan++], sizeof(cfg.lan[0]), "%s", o->v.string);
		}

		if (!cfg.n_lan) {
			cfg.n_lan = 1;
			snprintf(cfg.lan[0], sizeof(cfg.lan[0]), "lan");
		}
	}

	cfg.refresh_interval = opt_int(s, "refresh_interval", 30, 5, 3600);
	cfg.nflog_group = opt_int(s, "nflog_group", 53, 0, 65535);
	cfg.sni_group = opt_int(s, "sni_group", 54, 0, 65535);
	cfg.sni = opt_bool(s, "sni", true);
	cfg.ptr = opt_bool(s, "ptr", true);
	cfg.max_devices = opt_int(s, "max_devices", 256, 1, 4096);
	cfg.max_dest = opt_int(s, "max_dest_per_device", 512, 8, 8192);
	cfg.save_interval = opt_int(s, "save_interval", 300, 30, 86400);
	cfg.persist_interval = opt_int(s, "persist_interval", 3600, 3600, 7 * 86400);

	cfg.history_days = opt_int(s, "history_days", 30, 1, 366);

	v = uci_lookup_option_string(u, s, "history_dir");
	if (v && v[0] == '/')
		snprintf(cfg.history_dir, sizeof(cfg.history_dir), "%s", v);

	v = uci_lookup_option_string(u, s, "persist_path");
	if (v && v[0])
		snprintf(cfg.persist_path, sizeof(cfg.persist_path), "%s", v);

	v = uci_lookup_option_string(u, s, "lease_file");
	if (v && v[0])
		snprintf(cfg.lease_file, sizeof(cfg.lease_file), "%s", v);

	v = uci_lookup_option_string(u, s, "doh_builtin");
	doh_reset(!(v && (!strcmp(v, "0") || !strcmp(v, "no") || !strcmp(v, "off") ||
	                  !strcmp(v, "false") || !strcmp(v, "disabled"))));

	o = uci_lookup_option(u, s, "doh_server");
	if (o && o->type == UCI_TYPE_LIST) {
		uci_foreach_element(&o->v.list, e)
			doh_add(e->name);
	}
	else if (o && o->type == UCI_TYPE_STRING) {
		doh_add(o->v.string);
	}

	/* dnsmasq's lease file: leasefile of the first dnsmasq section; the
	 * static hosts come from the same package */
	hosts_stat();
	ident_hosts_clear();
	if (!uci_load(u, "dhcp", &pkg)) {
		hosts_load(u, pkg);

		uci_foreach_element(&pkg->sections, e) {
			struct uci_section *c = uci_to_section(e);

			if (strcmp(c->type, "dnsmasq"))
				continue;

			v = uci_lookup_option_string(u, c, "leasefile");
			if (v)
				snprintf(cfg.dnsmasq_lease, sizeof(cfg.dnsmasq_lease), "%s", v);
			break;
		}
	}

	ident_set_lease_path(ident_pick_lease_path(cfg.lease_file, cfg.dnsmasq_lease));

	ident_aliases_clear();
	uci_foreach_element(&cpkg->sections, e) {
		struct uci_section *c = uci_to_section(e);

		if (!strcmp(c->type, "alias"))
			ident_alias_add(uci_lookup_option_string(u, c, "mac"),
			                uci_lookup_option_string(u, c, "name"));
	}

	uci_free_context(u);
	return 0;
}

/* the name some client looked up for this address (that client's first) */
static const char *
sweep_lookup(uint32_t client, uint32_t rip, void *ctx UNUSED)
{
	return label_lookup(client, rip, cs_mono());
}

/* ---- timers --------------------------------------------------------- */

static char cur_day[9];
static struct uloop_timeout midnight_timer;

static void
do_save(void)
{
	int err = store_save(store_main(), CS_STATE_FILE, cur_day);

	if (err)
		fprintf(stderr, "connstats: cannot save %s: %s\n", CS_STATE_FILE, strerror(-err));

	err = dnsmap_save(CS_DNSMAP_FILE, cs_mono(), time(NULL));
	if (err < 0)
		fprintf(stderr, "connstats: cannot save %s: %s\n", CS_DNSMAP_FILE, strerror(-err));
}

/* Fold the IP-keyed rows whose address resolves to a MAC identity by now
 * (the lease or ARP entry was missing when the device was first seen). The
 * router's own address never resolves to a MAC and is left alone. */
static uint64_t
fold_resolve(uint32_t ip, uint64_t *via, void *ctx UNUSED)
{
	if (is_router(ip))
		return 0;

	return ident_resolve(ip, via);
}

/* an address-keyed row of the router itself (older versions counted them) */
static bool
keep_not_router(uint64_t id)
{
	return !((id & ID_IPFLAG) && is_router((uint32_t)id));
}

static void
fold_ghosts(void)
{
	store_purge(store_main(), keep_not_router);
	int n = store_fold_ip_devices(store_main(), fold_resolve, cs_selected, NULL);

	if (n)
		cs_log_info("folded %d address-keyed device row(s) into their MAC identity", n);
}

/* ---- presence (seen map) ------------------------------------------- */

struct nb {
	uint32_t ip;
	unsigned int age;
};

struct nb_list {
	struct nb *v;
	size_t n, cap;
};

static void
nb_add(uint32_t ip, const uint8_t mac[6] UNUSED, unsigned int age, void *arg)
{
	struct nb_list *l = arg;

	if (l->n < l->cap) {
		l->v[l->n].ip = ip;
		l->v[l->n].age = age;
		l->n++;
	}
}

static bool
drop_router(uint32_t ip)
{
	return is_router(ip);
}

/* Every neighbour that is there (not failed or incomplete) was last seen
 * `age` seconds ago, by the kernel's own account. The addresses are copied
 * out first: resolving one may re-dump the neighbour table. */
static void
seen_from_neigh(void)
{
	struct nb_list l = { .cap = neigh_count() };
	time_t wall = time(NULL);
	size_t i;

	if (!l.cap)
		return;

	l.v = calloc(l.cap, sizeof(*l.v));
	if (!l.v)
		return;

	neigh_foreach_live(nb_add, &l);

	for (i = 0; i < l.n; i++) {
		uint32_t ip = l.v[i].ip;
		uint64_t id, via;

		if (!cs_is_lan(ip) || is_router(ip))
			continue;

		id = ident_resolve(ip, &via);
		seen_touch_name(id, ip, wall - (time_t)l.v[i].age, ident_name(id, ip));
	}

	free(l.v);
}

static void
refresh_cb(struct uloop_timeout *t)
{
	int err;

	subnets_refresh();
	err = ct_dump();

	if (err)
		fprintf(stderr, "connstats: conntrack dump failed: %s\n", strerror(-err));
	else
		cs_stat_ct_dumps++;

	sni_gc(cs_mono());
	ident_poll();
	seen_from_neigh();
	seen_expire(time(NULL), drop_router);
	hosts_poll();
	fold_ghosts();
	leases_apply();
	store_relabel_sweep(store_main(), sweep_lookup, NULL);

	/* netifd may not have brought the LAN up yet: ask again soon */
	uloop_timeout_set(t, (n_subnets ? cfg.refresh_interval : 5) * 1000);
}

static void
save_cb(struct uloop_timeout *t)
{
	do_save();
	uloop_timeout_set(t, cfg.save_interval * 1000);
}

static void
persist_cb(struct uloop_timeout *t)
{
	int err;

	if (cfg.persist_path[0]) {
		err = store_save(store_main(), cfg.persist_path, cur_day);

		if (err)
			fprintf(stderr, "connstats: cannot save %s: %s\n",
			        cfg.persist_path, strerror(-err));
	}

	uloop_timeout_set(t, cfg.persist_interval * 1000);
}

static void
setup_nflog(void)
{
	int err;

	if (nflog_active_group == cfg.nflog_group)
		return;

	err = nflog_open(cfg.nflog_group, 512);

	if (err) {
		fprintf(stderr, "connstats: NFLOG group %d unavailable: %s "
		        "(destinations will be shown as IP addresses)\n",
		        cfg.nflog_group, strerror(-err));
		nflog_active_group = -1;
	}
	else {
		nflog_active_group = cfg.nflog_group;
	}
}

static void
setup_sni(void)
{
	int err;

	if (!cfg.sni || cfg.sni_group == cfg.nflog_group) {
		if (cfg.sni)
			fprintf(stderr, "connstats: sni_group must differ from nflog_group, "
			        "TLS server names are off\n");

		nflog_sni_close();
		sni_active_group = -1;
		return;
	}

	if (sni_active_group == cfg.sni_group)
		return;

	/* a full segment: a ClientHello with post-quantum key shares is 1.8 KB */
	err = nflog_sni_open(cfg.sni_group, 1600);

	if (err) {
		fprintf(stderr, "connstats: NFLOG group %d unavailable: %s "
		        "(TLS server names are not read)\n", cfg.sni_group, strerror(-err));
		sni_active_group = -1;
	}
	else {
		sni_active_group = cfg.sni_group;
	}
}

static void
setup_ptr(void)
{
	int err;

	if (!cfg.ptr) {
		ptr_io_close();
		store_bare_hook = NULL;
		ptr_active = false;
		return;
	}

	if (ptr_active)
		return;

	err = ptr_io_open();
	if (err) {
		fprintf(stderr, "connstats: reverse DNS socket: %s\n", strerror(-err));
		return;
	}

	store_bare_hook = ptr_io_want;
	ptr_active = true;
}

/* close the finished day: history file, then start an empty table */
static void
close_day(const char *day)
{
	int err;

	if (!store_main()->ndev)
		return;

	err = history_write(store_main(), day);
	if (err)
		fprintf(stderr, "connstats: cannot write history for %s: %s\n",
		        day, strerror(-err));

	store_reset(store_main(), true, 0);
	flowset_clear();		/* live flows count once in the new day */
}

static void
midnight_cb(struct uloop_timeout *t)
{
	ct_dump();
	ident_poll();
	hosts_poll();
	leases_apply();
	store_relabel_sweep(store_main(), sweep_lookup, NULL);
	close_day(cur_day);
	history_day(0, cur_day);
	do_save();
	uloop_timeout_set(t, history_ms_to_midnight());
}

static void
schedule_timers(void)
{
	uloop_timeout_set(&midnight_timer, history_ms_to_midnight());

	uloop_timeout_set(&refresh_timer, cfg.refresh_interval * 1000);
	uloop_timeout_set(&save_timer, cfg.save_interval * 1000);

	if (cfg.persist_path[0])
		uloop_timeout_set(&persist_timer, cfg.persist_interval * 1000);
	else
		uloop_timeout_cancel(&persist_timer);
}

static void
sighup_cb(struct uloop_fd *fd, unsigned int events UNUSED)
{
	struct signalfd_siginfo si;

	while (read(fd->fd, &si, sizeof(si)) == sizeof(si))
		;

	if (cfg_load()) {
		fprintf(stderr, "connstats: reload failed, keeping defaults\n");
		return;
	}

	if (!cfg.enabled) {
		uloop_end();
		return;
	}

	store_purge(store_main(), cs_selected);
	setup_nflog();
	setup_sni();
	setup_ptr();
	subnets_refresh();
	ident_poll();		/* a new lease file path or DoH list applies now */
	leases_apply();
	schedule_timers();
}

int
main(int argc, char **argv)
{
	sigset_t set;
	int err;
	bool loaded = false, have_state = false;

	(void)argc;
	(void)argv;

	err = cfg_load();

	if (err) {
		fprintf(stderr, "connstats: cannot read /etc/config/connstats\n");
		return 1;
	}

	if (!cfg.enabled)
		return 0;

	started = time(NULL);
	mkdir(CS_STATE_DIR, 0755);

	sigemptyset(&set);
	sigaddset(&set, SIGHUP);
	sigprocmask(SIG_BLOCK, &set, NULL);

	openlog("connstats", LOG_PID, LOG_DAEMON);
	uloop_init();

	cs_ubus_ctx = ubus_connect(NULL);
	if (!cs_ubus_ctx) {
		fprintf(stderr, "connstats: cannot connect to ubus\n");
		return 1;
	}

	ubus_add_uloop(cs_ubus_ctx);

	if (cs_ubus_init()) {
		fprintf(stderr, "connstats: cannot register ubus object\n");
		return 1;
	}

	sig_fd.fd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
	sig_fd.cb = sighup_cb;
	if (sig_fd.fd >= 0)
		uloop_fd_add(&sig_fd, ULOOP_READ);

	subnets_refresh();
	ident_poll();

	history_day(0, cur_day);

	{
		char saved[9] = "";

		loaded = store_load(store_main(), CS_STATE_FILE, saved) >= 0;
		if (!loaded && cfg.persist_path[0])
			loaded = store_load(store_main(), cfg.persist_path, saved) >= 0;

		/* a via saved by an earlier version may be the device's own
		 * radio: re-resolve it now, an idle device sees no flow event */
		if (loaded) {
			struct table *t = store_main();
			int i;

			for (i = 0; i < t->ndev; i++) {
				struct device *d = t->devs[i];
				uint64_t v;

				if (d->via && !(d->id & ID_IPFLAG) && d->ip &&
				    ident_resolve(d->ip, &v) == d->id)
					d->via = v;
			}
		}

		/* the data belongs to an earlier day: it becomes history */
		if (saved[0] && strcmp(saved, cur_day))
			close_day(saved);

		seen_expire(time(NULL), drop_router);

		/* a ghost row saved earlier may resolve by now */
		fold_ghosts();

		/* flows that live across the restart were counted before it
		 * when there is state to add to */
		have_state = loaded && store_main()->ndev;
	}

	history_prune();

	/* the names devices looked up before a restart: flows that were opened
	 * then are labelled from them instead of showing a bare address */
	{
		int n = dnsmap_load(CS_DNSMAP_FILE, cs_mono(), time(NULL));

		if (n >= 0)
			cs_log_info("restored %d name map entries", n);
	}

	err = ct_connect(1024 * 1024, on_flow);
	if (err) {
		fprintf(stderr, "connstats: conntrack netlink: %s\n", strerror(-err));
		return 1;
	}

	setup_nflog();
	setup_sni();
	setup_ptr();

	midnight_timer.cb = midnight_cb;
	refresh_timer.cb = refresh_cb;
	save_timer.cb = save_cb;
	persist_timer.cb = persist_cb;

	/* first dump: zero the counters and pick up flows that already exist.
	 * With saved state they were counted before the restart: they are only
	 * remembered and add bytes. Without it nobody has counted them (their
	 * NEW predates the daemon), so each counts as one connection. */
	flowset_adopt(have_state);
	ct_dump();
	flowset_adopt(false);
	leases_apply();
	schedule_timers();

	uloop_run();

	/* final dump so the last interval is not lost, then persist */
	ct_dump();
	do_save();

	if (cfg.persist_path[0])
		store_save(store_main(), cfg.persist_path, cur_day);

	nflog_close();
	nflog_sni_close();
	ptr_io_close();
	ct_close();
	ubus_free(cs_ubus_ctx);
	uloop_done();

	return 0;
}
