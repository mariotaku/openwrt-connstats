/* SPDX-License-Identifier: ISC */
'use strict';
'require baseclass';
'require rpc';
'require uci';
'require ui';

var callStatus = rpc.declare({ object: 'connstats', method: 'status', expect: { '': {} } });
var callDevices = rpc.declare({ object: 'connstats', method: 'devices', params: [ 'days' ], expect: { devices: [] } });
var callTop = rpc.declare({ object: 'connstats', method: 'top', params: [ 'mac', 'by', 'limit', 'days' ], expect: { '': {} } });
var callPorts = rpc.declare({ object: 'connstats', method: 'ports', params: [ 'mac', 'days' ], expect: { ports: [] } });
var callSeen = rpc.declare({ object: 'connstats', method: 'seen', expect: { devices: [] } });
var callLeases = rpc.declare({ object: 'luci-rpc', method: 'getDHCPLeases', expect: { dhcp_leases: [] } });
var callReset = rpc.declare({ object: 'connstats', method: 'reset', params: [ 'mac' ] });

return baseclass.extend({
	status: function() { return callStatus(); },
	devices: function(days) { return callDevices(days || 1); },
	top: function(mac, by, limit, days) { return callTop(mac, by, limit, days || 1); },
	ports: function(mac, days) { return callPorts(mac, days || 1); },
	seen: function() { return callSeen(); },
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

	/* "Last seen" of a device: age is the seconds since it was last on the LAN
	 * (as the daemon computed it), ts its unix time. Returns [ sort key, node ];
	 * a device never seen sorts last. now / 5 min ago / 3 h ago / 2 days ago,
	 * then a date; the tooltip has the full date and time */
	lastSeen: function(ts, age) {
		var text, title = '';

		if (!ts) {
			return [ String(1e12), E('span', { 'style': 'opacity:.6' }, _('never')) ];
		}

		if (age < 60)
			text = _('now');
		else if (age < 3600)
			text = _('%d min ago').format(Math.floor(age / 60));
		else if (age < 86400)
			text = _('%d h ago').format(Math.floor(age / 3600));
		else if (age < 7 * 86400)
			text = (age < 2 * 86400) ? _('1 day ago') : _('%d days ago').format(Math.floor(age / 86400));
		else
			text = new Date(ts * 1000).toLocaleDateString();

		title = new Date(ts * 1000).toLocaleString();

		return [ String(age), E('span', { 'title': title }, text) ];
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

	/* What to show for a device: { title, ip, mac, noMac, bucket, bucketMac, router, name, remembered, via, viaTitle }.
	 * d.last_name is the name the daemon last saw the device with; it is only the title when
	 * no current name exists (remembered is then true).
	 * Hostname and IP fall back to the DHCP lease (by MAC; by IP only without a
	 * MAC, as an old address may be another device's by now) and the LuCI host
	 * hints; none of the fields is ever "null" or "?" */
	identity: function(d, ctx) {
		var self = this, noMac = !!d.no_mac, id = self.clean(d.mac).toLowerCase(),
		    mac = noMac ? '' : id,
		    ip = self.clean(d.ip) || (noMac ? id : ''),
		    lease = (mac ? ctx.byMac[mac] : ctx.byIp[ip]) || null,
		    name = self.clean(d.hostname) || (lease ? self.clean(lease.hostname) : '') ||
		           ((mac && ctx.hints) ? self.clean(ctx.hints.getHostnameByMACAddr(mac)) : ''),
		    rv = { mac: mac, noMac: noMac || !mac, name: name };

		if (!ip && lease)
			ip = self.clean(lease.ipaddr);

		/* the IPv6 bucket of an extender ("v6:<MAC>"): information only, it has no
		 * MAC of its own to rename or to select; it follows the extender's selection */
		rv.bucket = !!d.v6_bucket;
		rv.bucketMac = rv.bucket ? id.replace(/^v6:/, '') : '';

		rv.alias = self.clean(d.alias);
		rv.nameSource = self.clean(d.name_source);
		rv.ip = ip;
		rv.router = !!(ip && ctx.routers[ip]);
		/* order: alias, current lease / static host name (all in `name`), then the name the
		 * daemon remembers from when the device last had one (d.last_name) */
		rv.remembered = !rv.router && !name && !!self.clean(d.last_name);
		rv.title = rv.router ? _('This router') :
		           (name || (rv.remembered ? self.clean(d.last_name) : '') || ip || mac || _('Unknown device'));
		rv.titleIsIp = !rv.router && !name && !rv.remembered && !!ip;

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

	/* the "DNS bypass" badge, with the reason as its tooltip; '' when not flagged */
	dnsBadge: function(d) {
		if (!d.dns_bypass)
			return '';

		return E('span', {
			'style': 'background:#f0ad4e;color:#fff;padding:2px 6px;border-radius:3px;margin-left:.5em;font-size:90%;font-weight:normal',
			'title': d.dns_bypass_reason || _('DNS bypass')
		}, _('DNS bypass'));
	},

	/* the user's alias for a MAC, from the loaded connstats config ('' if none) */
	aliasOf: function(mac) {
		var rv = '';

		uci.sections('connstats', 'alias').forEach(function(s) {
			if (!rv && String(s.mac || '').toLowerCase() == mac && s.name)
				rv = String(s.name);
		});

		return rv;
	},

	/* Write (name non-empty) or delete (name empty) the alias section of a MAC,
	 * then save and apply the way the Tracked checkbox does */
	setAlias: function(mac, name) {
		var found = [];

		name = String(name || '').trim();

		uci.sections('connstats', 'alias').forEach(function(s) {
			if (String(s.mac || '').toLowerCase() == mac)
				found.push(s['.name']);
		});

		if (!name) {
			found.forEach(function(sid) { uci.remove('connstats', sid); });
		}
		else {
			var sid = found.shift() || uci.add('connstats', 'alias');

			uci.set('connstats', sid, 'mac', mac);
			uci.set('connstats', sid, 'name', name);
			found.forEach(function(x) { uci.remove('connstats', x); });
		}

		return uci.save().then(function() {
			return ui.changes.apply();
		}).then(function() {
			uci.unload('connstats');
			return uci.load('connstats');
		});
	},

	renameDialog: function(mac, title, done) {
		var self = this, current = self.aliasOf(mac),
		    input = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:100%',
			'maxlength': 63, 'value': current, 'placeholder': _('Device name')
		    }),
		    finish = function(name) {
			ui.hideModal();
			return self.setAlias(mac, name).then(done);
		    };

		input.addEventListener('keydown', function(ev) {
			if (ev.key == 'Enter') {
				ev.preventDefault();
				finish(input.value);
			}
		});

		ui.showModal(_('Rename device'), [
			E('p', {}, [ E('strong', {}, title), ' ', E('span', { 'style': 'font-family:monospace' }, mac) ]),
			E('p', {}, _('A name set here replaces the DHCP name. Leave it empty or use Remove to go back to the DHCP name.')),
			input,
			E('div', { 'class': 'right', 'style': 'margin-top:1em' }, [
				E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, _('Cancel')),
				' ',
				current ? E('button', {
					'class': 'cbi-button cbi-button-negative',
					'click': function() { finish(''); }
				}, _('Remove')) : '',
				current ? ' ' : '',
				E('button', {
					'class': 'cbi-button cbi-button-positive important',
					'click': function() { finish(input.value); }
				}, _('Save'))
			])
		]);

		input.focus();
		input.select();
	},

	/* small pencil button; nothing for a device without a MAC or an IPv6 bucket */
	renameButton: function(id, done) {
		var self = this;

		if (id.noMac || !id.mac || id.router || id.bucket)
			return '';

		return E('button', {
			'class': 'cbi-button cbi-button-neutral',
			'style': 'margin-left:.5em;padding:0 .4em;min-width:0;line-height:1.4',
			'title': _('Rename'),
			'aria-label': _('Rename'),
			'click': function(ev) {
				ev.preventDefault();
				self.renameDialog(id.mac, id.title, done);
			}
		}, '\u270E');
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
