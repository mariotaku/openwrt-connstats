/* SPDX-License-Identifier: ISC */
/* ubus object "connstats": status, devices, top, ports, reset */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#include <libubox/blobmsg.h>
#include <libubus.h>

#include "connstats.h"
#include "dnsmap.h"
#include "ptr.h"
#include "sni.h"
#include "store.h"
#include "ident.h"
#include "history.h"
#include "flowset.h"
#include "seen.h"
#include "neigh.h"

extern struct ubus_context *cs_ubus_ctx;

static struct blob_buf b;

#define IP6_MAX 4		/* IPv6 addresses listed per device */

/* Today's table, or (days > 1) a temporary table with today and the last
 * days - 1 day files merged into it. Release with put_table(). */
static struct table *
get_table(struct table *tmp, struct blob_attr *days_attr)
{
	int days = days_attr ? (int)blobmsg_get_u32(days_attr) : 1;

	memset(tmp, 0, sizeof(*tmp));

	if (days <= 1)
		return store_main();

	if (days > cfg.history_days)
		days = cfg.history_days;

	store_merge_table(tmp, store_main());
	history_merge(tmp, days);

	return tmp;
}

static void
put_table(struct table *t, struct table *tmp)
{
	if (t == tmp)
		store_free(tmp);
}

static int
find_device(struct table *t, struct blob_attr *attr, struct device **out)
{
	uint64_t id;

	if (!attr || !store_id_parse(blobmsg_get_string(attr), &id))
		return UBUS_STATUS_INVALID_ARGUMENT;

	*out = store_find(t, id);
	return *out ? 0 : UBUS_STATUS_NOT_FOUND;
}

enum { DAYS_DAYS, __DAYS_MAX };

static const struct blobmsg_policy days_policy[__DAYS_MAX] = {
	[DAYS_DAYS] = { "days", BLOBMSG_TYPE_INT32 },
};

static void
add_ip(struct blob_buf *buf, const char *name, uint32_t ip)
{
	struct in_addr a = { .s_addr = htonl(ip) };
	char s[INET_ADDRSTRLEN];

	inet_ntop(AF_INET, &a, s, sizeof(s));
	blobmsg_add_string(buf, name, s);
}

static void
add_addr(struct blob_buf *buf, const char *name, const struct cs_addr *a)
{
	char s[INET6_ADDRSTRLEN];

	addr_str(a, s, sizeof(s));
	blobmsg_add_string(buf, name, s);
}

static int
cs_status(struct ubus_context *ctx, struct ubus_object *obj UNUSED,
          struct ubus_request_data *req, const char *method UNUSED,
          struct blob_attr *msg UNUSED)
{
	char s[64];
	void *a;
	int i;

	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "version", CS_VERSION);
	blobmsg_add_u64(&b, "uptime", time(NULL) - cs_started());
	blobmsg_add_string(&b, "mode", cfg.include_mode ? "include" : "exclude");
	blobmsg_add_u32(&b, "selected_macs", cfg.n_sel);
	blobmsg_add_u32(&b, "devices", store_main()->ndev);
	blobmsg_add_u32(&b, "destinations", store_ndest_total(store_main()));
	blobmsg_add_u32(&b, "dns_entries", dnsmap_count_client());
	blobmsg_add_u32(&b, "dns_global_entries", dnsmap_count_global());
	blobmsg_add_u64(&b, "memory_estimate", store_mem(store_main()) + flowset_mem() + seen_mem() +
	                dnsmap_mem() + sni_mem() + ptr_mem() + neigh6_mem());
	blobmsg_add_u32(&b, "neighbours6", neigh6_count());
	blobmsg_add_u64(&b, "name_map_memory", dnsmap_mem());
	blobmsg_add_u32(&b, "sni_entries", dnsmap_count_sni());
	blobmsg_add_u32(&b, "sni_global_entries", dnsmap_count_sni_global());
	blobmsg_add_u32(&b, "ptr_entries", ptr_count());
	blobmsg_add_u64(&b, "ptr_queries", ptr_stat_sent);
	blobmsg_add_u64(&b, "ptr_answers", ptr_stat_answers);
	blobmsg_add_u64(&b, "ptr_names", ptr_stat_names);
	blobmsg_add_u64(&b, "ptr_timeouts", ptr_stat_timeouts);
	blobmsg_add_u32(&b, "ptr_budget_left", ptr_budget_left(cs_mono()));
	blobmsg_add_u64(&b, "ptr_share_denied", ptr_stat_share_denied);
	blobmsg_add_u32(&b, "seen_devices", seen_count());
	blobmsg_add_u64(&b, "conntrack_events", cs_stat_ct_events);
	blobmsg_add_u64(&b, "conntrack_dumps", cs_stat_ct_dumps);
	blobmsg_add_u64(&b, "flows", cs_stat_flows);
	blobmsg_add_u64(&b, "flows6", cs_stat_flows6);
	blobmsg_add_u64(&b, "nflog_packets", cs_stat_nflog_pkts);
	blobmsg_add_u64(&b, "dns_answers", cs_stat_dns_answers);
	blobmsg_add_u64(&b, "sni_packets", cs_stat_sni_pkts);
	blobmsg_add_u64(&b, "sni_hellos", sni_stat_hellos);
	blobmsg_add_u64(&b, "sni_names", sni_stat_names);
	blobmsg_add_u64(&b, "sni_reassembled", sni_stat_reassembled);
	blobmsg_add_u64(&b, "sni_dropped", sni_stat_dropped);
	blobmsg_add_u64(&b, "relabelled_rows", store_stat_relabelled);
	blobmsg_add_u64(&b, "relabel_merged_rows", store_stat_merged);
	blobmsg_add_u64(&b, "folded_ghost_rows", store_stat_folded);
	blobmsg_add_u64(&b, "flows_remembered", flowset_count());
	blobmsg_add_u32(&b, "bare_ip_index", store_bare_index_count());
	blobmsg_add_u32(&b, "nflog_group", cfg.nflog_group);
	blobmsg_add_u32(&b, "sni_group", cfg.sni_group);
	blobmsg_add_u8(&b, "sni_enabled", cfg.sni);
	blobmsg_add_u8(&b, "ptr_enabled", cfg.ptr);
	blobmsg_add_u32(&b, "max_devices", cfg.max_devices);
	blobmsg_add_u32(&b, "max_dest_per_device", cfg.max_dest);
	blobmsg_add_u32(&b, "history_days", cfg.history_days);

	a = blobmsg_open_array(&b, "subnets");
	for (i = 0; i < cs_n_subnets(); i++) {
		cs_subnet_str(i, s, sizeof(s));
		blobmsg_add_string(&b, NULL, s);
	}
	blobmsg_close_array(&b, a);

	return ubus_send_reply(ctx, req, b.head);
}

static void
add_reasons(struct blob_buf *buf, const struct device *d)
{
	char r[128] = "";
	int i;

	for (i = 0; i < BYP_N; i++) {
		if (!d->reason[i][0])
			continue;

		if (r[0])
			strncat(r, ", ", sizeof(r) - strlen(r) - 1);

		strncat(r, d->reason[i], sizeof(r) - strlen(r) - 1);
	}

	blobmsg_add_u8(buf, "dns_bypass", d->bypass != 0);
	blobmsg_add_string(buf, "dns_bypass_reason", r);
}

static int
cs_devices(struct ubus_context *ctx, struct ubus_object *obj UNUSED,
           struct ubus_request_data *req, const char *method UNUSED,
           struct blob_attr *msg UNUSED)
{
	struct blob_attr *tb[__DAYS_MAX];
	struct table tmp, *tab;
	char s[32];
	void *a, *t;
	time_t present;
	int i;

	blobmsg_parse(days_policy, __DAYS_MAX, tb, blob_data(msg), blob_len(msg));
	tab = get_table(&tmp, tb[DAYS_DAYS]);

	blob_buf_init(&b, 0);
	a = blobmsg_open_array(&b, "devices");

	for (i = 0; i < tab->ndev; i++) {
		const struct device *d = tab->devs[i];

		t = blobmsg_open_table(&b, NULL);
		store_id_str(d->id, s, sizeof(s));
		blobmsg_add_string(&b, "mac", s);

		if (d->id & ID_IPFLAG)
			blobmsg_add_u8(&b, "no_mac", 1);

		if (d->id & ID_V6BUCKET)
			blobmsg_add_u8(&b, "v6_bucket", 1);

		if (d->ip)
			add_ip(&b, "ip", d->ip);

		/* current global IPv6 addresses of the device (neighbour table) */
		if (tab == store_main() && !(d->id & (ID_IPFLAG | ID_V6BUCKET))) {
			uint8_t v6[IP6_MAX][16];
			int n6 = ident_ip6s(d->id, v6, IP6_MAX), k;

			if (n6) {
				void *l = blobmsg_open_array(&b, "ip6");

				for (k = 0; k < n6; k++) {
					struct cs_addr x;

					addr_from6(&x, v6[k]);
					add_addr(&b, NULL, &x);
				}

				blobmsg_close_array(&b, l);
			}
		}

		if (d->via) {
			const char *vh = ident_via_hostname(d->via);
			char vs[32];

			store_id_str(d->via, vs, sizeof(vs));
			blobmsg_add_string(&b, "via_mac", vs);
			if (vh)
				blobmsg_add_string(&b, "via_hostname", vh);
		}

		if (d->id & ID_V6BUCKET) {
			/* the IPv6 traffic behind an extender that cannot be told apart */
			uint64_t ext = d->id & ~ID_V6BUCKET;
			const char *vh = ident_via_hostname(ext);
			char name[80], ms[32];

			store_id_str(ext, ms, sizeof(ms));
			snprintf(name, sizeof(name), "IPv6 behind %s", vh ? vh : ms);
			blobmsg_add_string(&b, "hostname", name);
			blobmsg_add_string(&b, "name_source", "bucket");
		}
		/* effective name, looked up now so an alias change shows at once */
		else {
			const char *src = NULL, *al = ident_alias(d->id);
			const char *nm = ident_name_src(d->id, d->ip, &src);

			if (!nm && d->hostname[0]) {
				nm = d->hostname;
				src = "lease";
			}

			blobmsg_add_string(&b, "hostname", nm ? nm : "");
			if (src)
				blobmsg_add_string(&b, "name_source", src);
			if (al)
				blobmsg_add_string(&b, "alias", al);
		}
		blobmsg_add_u64(&b, "conns", d->conns);
		blobmsg_add_u64(&b, "bytes_out", d->bytes_out);
		blobmsg_add_u64(&b, "bytes_in", d->bytes_in);
		blobmsg_add_u64(&b, "bytes", d->bytes_out + d->bytes_in);
		blobmsg_add_u32(&b, "destinations", d->ndest);
		blobmsg_add_u64(&b, "first_seen", d->first);
		blobmsg_add_u64(&b, "last_seen", d->last);
		/* last time the device was on the LAN (seen map), when known */
		if (seen_get(d->id, &present, NULL))
			blobmsg_add_u64(&b, "last_present", present);
		add_reasons(&b, d);
		blobmsg_close_table(&b, t);
	}

	blobmsg_close_array(&b, a);
	put_table(tab, &tmp);

	return ubus_send_reply(ctx, req, b.head);
}

static void
seen_row(uint64_t id, uint32_t ip, time_t last, const char *name, void *arg)
{
	time_t now = *(time_t *)arg;
	char s[32];
	void *t = blobmsg_open_table(&b, NULL);

	store_id_str(id, s, sizeof(s));
	blobmsg_add_string(&b, "mac", s);

	if (id & ID_IPFLAG)
		blobmsg_add_u8(&b, "no_mac", 1);

	if (ip)
		add_ip(&b, "ip", ip);

	blobmsg_add_u64(&b, "last_seen", last);
	blobmsg_add_u64(&b, "age", now > last ? now - last : 0);

	if (name)
		blobmsg_add_string(&b, "name", name);

	blobmsg_close_table(&b, t);
}

static int
cs_seen(struct ubus_context *ctx, struct ubus_object *obj UNUSED,
        struct ubus_request_data *req, const char *method UNUSED,
        struct blob_attr *msg UNUSED)
{
	time_t now = time(NULL);
	void *a;

	blob_buf_init(&b, 0);
	a = blobmsg_open_array(&b, "devices");
	seen_foreach(seen_row, &now);
	blobmsg_close_array(&b, a);

	return ubus_send_reply(ctx, req, b.head);
}

enum { TOP_MAC, TOP_BY, TOP_LIMIT, TOP_DAYS, __TOP_MAX };

static const struct blobmsg_policy top_policy[__TOP_MAX] = {
	[TOP_MAC] = { "mac", BLOBMSG_TYPE_STRING },
	[TOP_BY] = { "by", BLOBMSG_TYPE_STRING },
	[TOP_LIMIT] = { "limit", BLOBMSG_TYPE_INT32 },
	[TOP_DAYS] = { "days", BLOBMSG_TYPE_INT32 },
};

static bool sort_by_conns;

static int
dest_cmp(const void *x, const void *y)
{
	const struct dest *a = *(const struct dest **)x, *b = *(const struct dest **)y;
	uint64_t va, vb;

	if (sort_by_conns) {
		va = a->conns;
		vb = b->conns;
	}
	else {
		va = a->bytes_out + a->bytes_in;
		vb = b->bytes_out + b->bytes_in;
	}

	if (va != vb)
		return va < vb ? 1 : -1;

	return strcmp(a->label, b->label);
}

static void
add_dest(struct blob_buf *buf, const struct dest *e)
{
	char pn[16];
	void *t, *a;
	int i;

	t = blobmsg_open_table(buf, NULL);
	blobmsg_add_string(buf, "label", e->label);
	blobmsg_add_string(buf, "proto", proto_name(e->proto, pn, sizeof(pn)));
	blobmsg_add_u32(buf, "port", e->port);
	blobmsg_add_u64(buf, "conns", e->conns);
	blobmsg_add_u64(buf, "bytes_out", e->bytes_out);
	blobmsg_add_u64(buf, "bytes_in", e->bytes_in);
	blobmsg_add_u64(buf, "first_seen", e->first);
	blobmsg_add_u64(buf, "last_seen", e->last);

	/* a row that is still a bare address may have a reverse DNS name: a hint
	 * only, never the label */
	{
		struct cs_addr pa;

		if (addr_parse(e->label, &pa)) {
			const char *p = ptr_lookup(&pa, cs_mono());

			if (p)
				blobmsg_add_string(buf, "ptr", p);
		}
	}

	a = blobmsg_open_array(buf, "ips");
	for (i = 0; i < e->nips; i++) {
		struct cs_addr ad;

		dest_ip(e, i, &ad);
		add_addr(buf, NULL, &ad);
	}
	blobmsg_close_array(buf, a);
	blobmsg_close_table(buf, t);
}

static int
cs_top(struct ubus_context *ctx, struct ubus_object *obj UNUSED,
       struct ubus_request_data *req, const char *method UNUSED,
       struct blob_attr *msg)
{
	struct blob_attr *tb[__TOP_MAX];
	struct table tmp, *tab;
	struct device *d;
	const struct dest **list;
	int rc, limit = 20, i;
	char s[32];
	void *a;

	blobmsg_parse(top_policy, __TOP_MAX, tb, blob_data(msg), blob_len(msg));

	tab = get_table(&tmp, tb[TOP_DAYS]);
	rc = find_device(tab, tb[TOP_MAC], &d);
	if (rc) {
		put_table(tab, &tmp);
		return rc;
	}

	sort_by_conns = false;
	if (tb[TOP_BY]) {
		const char *by = blobmsg_get_string(tb[TOP_BY]);

		if (!strcmp(by, "conns"))
			sort_by_conns = true;
		else if (strcmp(by, "bytes")) {
			put_table(tab, &tmp);
			return UBUS_STATUS_INVALID_ARGUMENT;
		}
	}

	if (tb[TOP_LIMIT])
		limit = blobmsg_get_u32(tb[TOP_LIMIT]);

	if (limit < 1)
		limit = 1;
	if (limit > d->ndest)
		limit = d->ndest;

	list = calloc(d->ndest ? d->ndest : 1, sizeof(*list));
	if (!list) {
		put_table(tab, &tmp);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}

	for (i = 0; i < d->ndest; i++)
		list[i] = &d->dest[i];

	qsort(list, d->ndest, sizeof(*list), dest_cmp);

	blob_buf_init(&b, 0);
	store_id_str(d->id, s, sizeof(s));
	blobmsg_add_string(&b, "mac", s);
	blobmsg_add_string(&b, "by", sort_by_conns ? "conns" : "bytes");
	blobmsg_add_u32(&b, "total", d->ndest);

	a = blobmsg_open_array(&b, "destinations");
	for (i = 0; i < limit; i++)
		add_dest(&b, list[i]);
	blobmsg_close_array(&b, a);

	free(list);
	put_table(tab, &tmp);

	return ubus_send_reply(ctx, req, b.head);
}

static int
port_cmp(const void *x, const void *y)
{
	const struct portstat *a = x, *b = y;
	uint64_t va = a->bytes_out + a->bytes_in, vb = b->bytes_out + b->bytes_in;

	if (va != vb)
		return va < vb ? 1 : -1;

	return (int)a->port - (int)b->port;
}

enum { PORTS_MAC, PORTS_DAYS, __PORTS_MAX };

static const struct blobmsg_policy ports_policy[__PORTS_MAX] = {
	[PORTS_MAC] = { "mac", BLOBMSG_TYPE_STRING },
	[PORTS_DAYS] = { "days", BLOBMSG_TYPE_INT32 },
};

static const struct blobmsg_policy reset_policy[1] = {
	[0] = { "mac", BLOBMSG_TYPE_STRING },
};

static int
cs_ports(struct ubus_context *ctx, struct ubus_object *obj UNUSED,
         struct ubus_request_data *req, const char *method UNUSED,
         struct blob_attr *msg)
{
	struct blob_attr *tb[__PORTS_MAX];
	struct table tmp, *tab;
	struct device *d;
	struct portstat *copy;
	char s[32], pn[16];
	void *a, *t;
	int rc, i;

	blobmsg_parse(ports_policy, __PORTS_MAX, tb, blob_data(msg), blob_len(msg));

	tab = get_table(&tmp, tb[PORTS_DAYS]);
	rc = find_device(tab, tb[PORTS_MAC], &d);
	if (rc) {
		put_table(tab, &tmp);
		return rc;
	}

	copy = calloc(d->nports ? d->nports : 1, sizeof(*copy));
	if (!copy) {
		put_table(tab, &tmp);
		return UBUS_STATUS_UNKNOWN_ERROR;
	}

	memcpy(copy, d->ports, d->nports * sizeof(*copy));
	qsort(copy, d->nports, sizeof(*copy), port_cmp);

	blob_buf_init(&b, 0);
	store_id_str(d->id, s, sizeof(s));
	blobmsg_add_string(&b, "mac", s);

	a = blobmsg_open_array(&b, "ports");
	for (i = 0; i < d->nports; i++) {
		t = blobmsg_open_table(&b, NULL);
		blobmsg_add_string(&b, "proto", proto_name(copy[i].proto, pn, sizeof(pn)));
		blobmsg_add_u32(&b, "port", copy[i].port);
		blobmsg_add_u64(&b, "conns", copy[i].conns);
		blobmsg_add_u64(&b, "bytes_out", copy[i].bytes_out);
		blobmsg_add_u64(&b, "bytes_in", copy[i].bytes_in);
		blobmsg_close_table(&b, t);
	}
	blobmsg_close_array(&b, a);

	free(copy);
	put_table(tab, &tmp);

	return ubus_send_reply(ctx, req, b.head);
}

static int
cs_reset(struct ubus_context *ctx UNUSED, struct ubus_object *obj UNUSED,
         struct ubus_request_data *req UNUSED, const char *method UNUSED,
         struct blob_attr *msg)
{
	struct blob_attr *tb[1];
	uint64_t id;

	blobmsg_parse(reset_policy, 1, tb, blob_data(msg), blob_len(msg));

	if (tb[0]) {
		if (!store_id_parse(blobmsg_get_string(tb[0]), &id))
			return UBUS_STATUS_INVALID_ARGUMENT;

		store_reset(store_main(), false, id);
	}
	else {
		store_reset(store_main(), true, 0);
		flowset_clear();
	}

	return 0;
}

static const struct ubus_method cs_methods[] = {
	UBUS_METHOD_NOARG("status", cs_status),
	UBUS_METHOD_NOARG("seen", cs_seen),
	UBUS_METHOD("devices", cs_devices, days_policy),
	UBUS_METHOD("top", cs_top, top_policy),
	UBUS_METHOD("ports", cs_ports, ports_policy),
	UBUS_METHOD("reset", cs_reset, reset_policy),
};

static struct ubus_object_type cs_type =
	UBUS_OBJECT_TYPE("connstats", cs_methods);

static struct ubus_object cs_obj = {
	.name = "connstats",
	.type = &cs_type,
	.methods = cs_methods,
	.n_methods = ARRAY_SIZE(cs_methods),
};

int
cs_ubus_init(void)
{
	return ubus_add_object(cs_ubus_ctx, &cs_obj);
}
