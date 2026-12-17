'use strict';
'require baseclass';
'require rpc';

var callStatus = rpc.declare({ object: 'connstats', method: 'status', expect: { '': {} } });
var callDevices = rpc.declare({ object: 'connstats', method: 'devices', params: [ 'days' ], expect: { devices: [] } });
var callTop = rpc.declare({ object: 'connstats', method: 'top', params: [ 'mac', 'by', 'limit', 'days' ], expect: { '': {} } });
var callPorts = rpc.declare({ object: 'connstats', method: 'ports', params: [ 'mac', 'days' ], expect: { ports: [] } });
var callLeases = rpc.declare({ object: 'luci-rpc', method: 'getDHCPLeases', expect: { dhcp_leases: [] } });
var callReset = rpc.declare({ object: 'connstats', method: 'reset', params: [ 'mac' ] });

return baseclass.extend({
	status: function() { return callStatus(); },
	devices: function(days) { return callDevices(days || 1); },
	top: function(mac, by, limit, days) { return callTop(mac, by, limit, days || 1); },
	ports: function(mac, days) { return callPorts(mac, days || 1); },
	leases: function() { return callLeases().catch(function() { return []; }); },
	reset: function(mac) { return mac ? callReset(mac) : callReset(); },

	bytes: function(n) {
		return '%1024.2mB'.format(n || 0);
	},

	time: function(ts) {
		if (!ts)
			return '-';

		return new Date(ts * 1000).toLocaleString();
	},

	/* ctx = { routerIPs: { ip: true }, leases: [ DHCP lease ], hints: network host hints }.
	 * Index the DHCP leases by MAC and by IP address for identity() */
	context: function(leases, routerIPs, hints) {
		var ctx = { routers: {}, byMac: {}, byIp: {}, hints: hints || null };

		(routerIPs || []).forEach(function(ip) { ctx.routers[ip] = true; });

		(leases || []).forEach(function(l) {
			if (l.macaddr)
				ctx.byMac[String(l.macaddr).toLowerCase()] = l;
			if (l.ipaddr)
				ctx.byIp[l.ipaddr] = l;
		});

		return ctx;
	},

	/* "IP/prefix" strings of the router's interfaces -> plain addresses */
	addrsOf: function(cidrs) {
		return (cidrs || []).map(function(a) { return String(a).split('/')[0]; });
	},

	clean: function(v) {
		v = (v == null) ? '' : String(v);

		return (v == '?' || v == '-' || v == 'null' || v == 'undefined') ? '' : v;
	},

	/* What to show for a device: { title, ip, mac, noMac, router, name, via, viaTitle }.
	 * Hostname and IP fall back to the DHCP lease (by MAC, then by IP) and the
	 * LuCI host hints; none of the fields is ever "null" or "?" */
	identity: function(d, ctx) {
		var self = this, noMac = !!d.no_mac, id = self.clean(d.mac).toLowerCase(),
		    mac = noMac ? '' : id,
		    ip = self.clean(d.ip) || (noMac ? id : ''),
		    lease = (mac && ctx.byMac[mac]) || (ip && ctx.byIp[ip]) || null,
		    name = self.clean(d.hostname) || (lease ? self.clean(lease.hostname) : '') ||
		           ((mac && ctx.hints) ? self.clean(ctx.hints.getHostnameByMACAddr(mac)) : ''),
		    rv = { mac: mac, noMac: noMac || !mac, name: name };

		if (!ip && lease)
			ip = self.clean(lease.ipaddr);

		rv.ip = ip;
		rv.router = !!(ip && ctx.routers[ip]);
		rv.title = rv.router ? _('This router') : (name || ip || mac || _('Unknown device'));
		rv.titleIsIp = !rv.router && !name && !!ip;

		if (d.via_mac) {
			rv.via = self.clean(d.via_hostname) || d.via_mac;
			rv.viaTitle = d.via_mac + ' - ' + _('The neighbour table shows this MAC for the device; its own MAC comes from the DHCP lease');
		}

		return rv;
	},

	/* line 2: "IP · MAC · via name", leaving out what is missing or already the title */
	identityLine: function(id) {
		var parts = [];

		if (id.ip && !id.titleIsIp)
			parts.push(id.ip);

		if (id.mac)
			parts.push(E('span', { 'style': 'font-family:monospace' }, id.mac));
		else
			parts.push(_('no MAC address'));

		if (id.via)
			parts.push(E('span', { 'title': id.viaTitle }, _('via %s').format(id.via)));

		var out = [];

		parts.forEach(function(p, i) {
			if (i)
				out.push(' · ');
			out.push(p);
		});

		return E('small', { 'style': 'display:block;opacity:.7' }, out);
	},

	deviceURL: function(mac, days) {
		return L.url('admin/status/connstats/device') + '?mac=' + encodeURIComponent(mac) +
			(days > 1 ? '&days=' + days : '');
	},

	/* Today / 7 days / 30 days selector; onchange(days) */
	rangeSelect: function(days, onchange) {
		var sel = E('select', { 'class': 'cbi-input-select', 'style': 'width:auto' }, [
			E('option', { value: 1 }, _('Today')),
			E('option', { value: 7 }, _('7 days')),
			E('option', { value: 30 }, _('30 days'))
		]);

		sel.value = String(days);
		sel.addEventListener('change', function() { onchange(parseInt(sel.value, 10)); });

		return E('label', {}, [ _('Range') + ': ', sel ]);
	}
});
