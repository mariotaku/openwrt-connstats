/* SPDX-License-Identifier: ISC */
'use strict';
'require view';
'require poll';
'require uci';
'require ui';
'require dom';
'require network';
'require view.connstats.common as cs';

/* untracked devices not seen for longer than this are hidden until asked for */
var SEEN_WINDOW = 7 * 86400;

function listedMacs() {
	return L.toArray(uci.get('connstats', 'main', 'mac')).map(function(m) {
		return String(m).toLowerCase();
	});
}

/* static "config host" entries of /etc/config/dhcp: [ { mac, name, ip } ], one per MAC.
 * They are devices that set their own address and so never show up as a lease */
function staticHosts() {
	var rv = [];

	uci.sections('dhcp', 'host').forEach(function(s) {
		var name = cs.clean(s.name), ip = cs.clean(L.toArray(s.ip)[0]);

		if (!name)
			return;

		L.toArray(s.mac).join(' ').split(/[\s,]+/).forEach(function(m) {
			m = m.toLowerCase();

			if (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(m))
				rv.push({ mac: m, name: name, ip: ip });
		});
	});

	return rv;
}

function isTracked(mac) {
	var listed = listedMacs().indexOf(mac) >= 0;

	return (uci.get('connstats', 'main', 'mode') == 'include') ? listed : !listed;
}

return view.extend({
	days: 1,
	showAll: false,

	load: function() {
		return Promise.all([
			uci.load('connstats'),
			cs.devices(this.days).catch(function() { return null; }),
			cs.status().catch(function() { return null; }),
			network.getHostHints().catch(function() { return null; }),
			cs.leases(),
			this.routerIPs(),
			uci.load('dhcp').catch(function() { return null; }),
			cs.seen().catch(function() { return []; })
		]);
	},

	toggleTracked: function(mac, track) {
		var mode = uci.get('connstats', 'main', 'mode') || 'exclude',
		    list = listedMacs().filter(function(m) { return m != mac; });

		/* include mode lists the tracked devices, exclude mode the ignored ones */
		if ((mode == 'include') == track)
			list.push(mac);

		uci.set('connstats', 'main', 'mac', list.length ? list : null);

		return uci.save().then(function() {
			return ui.changes.apply();
		});
	},

	doReset: function() {
		if (!confirm(_('Delete all collected statistics?')))
			return;

		return cs.reset().then(L.bind(function() { return this.refresh(); }, this));
	},

	/* the addresses of the router itself, from the network state LuCI already loaded */
	routerIPs: function() {
		return network.getNetworks().then(function(nets) {
			var ips = [];

			nets.forEach(function(n) { ips = ips.concat(cs.addrsOf(n.getIPAddrs())); });

			return ips;
		}).catch(function() { return []; });
	},

	/* { tracked: [ items ], untracked: [ items ] }: the tracked ones most bytes
	 * first, the untracked ones most recently seen first. Each item has
	 * seen (unix time, 0 if never) and age (seconds) */
	buildItems: function(devices, ctx, seenList) {
		var seen = {}, presence = {};

		(seenList || []).forEach(function(e) { presence[String(e.mac).toLowerCase()] = e; });

		(devices || []).forEach(function(d) { seen[d.mac] = true; });

		/* devices selected in the config that have no data (yet) */
		var extra = listedMacs().filter(function(m) { return !seen[m]; }).map(function(m) {
			return {
				mac: m, ip: '', hostname: cs.aliasOf(m),
				conns: 0, bytes_out: 0, bytes_in: 0, bytes: 0, destinations: 0,
				dns_bypass: false, dns_bypass_reason: '', nodata: true
			};
		});

		/* devices LuCI knows from the DHCP leases that are not tracked and have no row */
		var known = {};

		(devices || []).forEach(function(d) { known[d.mac] = true; });
		extra.forEach(function(d) { known[d.mac] = true; });

		Object.keys(ctx.byMac).forEach(function(m) {
			var l = ctx.byMac[m];

			if (known[m] || isTracked(m) || (l.ipaddr && ctx.routers[l.ipaddr]))
				return;

			known[m] = true;
			extra.push({
				mac: m, ip: cs.clean(l.ipaddr), hostname: cs.aliasOf(m),
				conns: 0, bytes_out: 0, bytes_in: 0, bytes: 0, destinations: 0,
				dns_bypass: false, dns_bypass_reason: '', nodata: true, blank: true
			});
		});

		/* devices the daemon has seen on the LAN (any address-keyed ones too) that
		 * are not tracked and have no row; the router's own addresses never get here */
		var staticName = {};

		staticHosts().forEach(function(h) { staticName[h.mac] = h.name; });

		(seenList || []).forEach(function(e) {
			var m = String(e.mac).toLowerCase(), noMac = !!e.no_mac;

			if (known[m] || (!noMac && isTracked(m)) || (e.ip && ctx.routers[e.ip]))
				return;

			known[m] = true;
			extra.push({
				mac: m, ip: cs.clean(e.ip), hostname: noMac ? '' : (cs.aliasOf(m) || staticName[m] || ''),
				no_mac: noMac, last_name: e.name,
				conns: 0, bytes_out: 0, bytes_in: 0, bytes: 0, destinations: 0,
				dns_bypass: false, dns_bypass_reason: '', nodata: true, blank: true
			});
		});

		/* static DHCP hosts with no lease, no row and not tracked */
		staticHosts().forEach(function(h) {
			if (known[h.mac] || isTracked(h.mac) || (h.ip && ctx.routers[h.ip]))
				return;

			known[h.mac] = true;
			extra.push({
				mac: h.mac, ip: h.ip, hostname: cs.aliasOf(h.mac) || h.name,
				conns: 0, bytes_out: 0, bytes_in: 0, bytes: 0, destinations: 0,
				dns_bypass: false, dns_bypass_reason: '', nodata: true, blank: true
			});
		});

		var items = (devices || []).concat(extra).map(function(d) {
			var p = presence[String(d.mac).toLowerCase()];

			if (p && p.name && !d.last_name)
				d.last_name = p.name;

			/* a device listed in the config has no address of its own here:
			 * its lease has the current one, else show the last one seen */
			if (p && p.ip && !d.ip && !ctx.byMac[String(d.mac).toLowerCase()])
				d.ip = cs.clean(p.ip);

			var id = cs.identity(d, ctx),
			    ts = p ? p.last_seen : (d.last_present || 0),
			    age = p ? p.age : (ts ? Math.max(0, Math.floor(Date.now() / 1000) - ts) : 0);

			/* an IPv6 bucket is selected like its extender's MAC */
			return { d: d, id: id, tracked: id.bucket ? isTracked(id.bucketMac) : (!id.noMac && isTracked(d.mac)),
			         seen: ts, age: age };
		}), rv = { tracked: [], untracked: [] };

		items.sort(function(a, b) {
			return ((b.d.bytes || 0) - (a.d.bytes || 0)) ||
			       a.id.title.toLowerCase().localeCompare(b.id.title.toLowerCase()) ||
			       String(a.id.ip).localeCompare(String(b.id.ip), undefined, { numeric: true });
		});
		items.forEach(function(it) { (it.tracked ? rv.tracked : rv.untracked).push(it); });

		/* untracked: newest first, the never seen last (stable, so ties keep the order above) */
		rv.untracked.sort(function(a, b) {
			return (b.seen || 0) - (a.seen || 0);
		});

		return rv;
	},

	buildRows: function(items, untracked) {
		var self = this;

		return items.map(function(it) {
			var d = it.d, id = it.id,
			    cb = E('input', { type: 'checkbox', 'class': 'cbi-input-checkbox' }),
			    attrs = id.remembered ? { 'style': 'opacity:.7', 'title': _('Last known name') } : {},
			    title = d.nodata ? (id.remembered ? E('span', attrs, id.title) : id.title) :
			            E('a', Object.assign({ href: cs.deviceURL(d.mac, self.days) }, attrs), id.title);

			cb.checked = it.tracked;

			if (id.bucket) {
				/* information only: no checkbox, nothing to switch */
				cb = E('span', {
					'style': 'opacity:.7',
					'title': _('Selected together with the extender %s').format(id.bucketMac)
				}, it.tracked ? '\u2713' : '\u2014');
			}
			else if (id.noMac) {
				cb.disabled = true;
				cb.title = _('Selection works by MAC address; this device has none');
			}
			else {
				cb.addEventListener('change', function() {
					cb.disabled = true;
					self.toggleTracked(d.mac, cb.checked);
				});
			}

			var devCell = [ id.title.toLowerCase(), E('div', {}, [
				title,
				cs.renameButton(id, function() { return self.refresh(); }),
				cs.dnsBadge(d),
				cs.identityLine(id)
			]) ], seenCell = cs.lastSeen(it.seen, it.age),
			    trackCell = [ it.tracked ? '1' : '0', cb ];

			if (untracked)
				return [ devCell, seenCell, trackCell ];

			return [
				devCell,
				[ String(d.conns || 0), d.blank ? '\u2014' : '%d'.format(d.conns || 0) ],
				[ String(d.bytes || 0), d.blank ? '\u2014' : '%s / %s'.format(cs.bytes(d.bytes_out), cs.bytes(d.bytes_in)) ],
				[ String(d.destinations || 0), d.blank ? '\u2014' : '%d'.format(d.destinations || 0) ],
				seenCell,
				trackCell
			];
		});
	},

	renderTable: function(items, id, empty, untracked) {
		var heads = untracked ?
			[ _('Device'), _('Last seen'), _('Tracked') ] :
			[ _('Device'), _('Connections'), _('Bytes (out / in)'), _('Destinations'), _('Last seen'), _('Tracked') ];

		var table = E('table', { 'class': 'table', 'id': id }, [
			E('tr', { 'class': 'tr table-titles' }, heads.map(function(h) {
				return E('th', { 'class': 'th' }, h);
			}))
		]);

		cbi_update_table(table, this.buildRows(items, untracked), empty);

		return table;
	},

	fill: function(box, devices, status, seenList) {
		var head, self = this;

		this.last = [ devices, status, seenList ];

		if (!status) {
			dom.content(box, E('div', { 'class': 'alert-message warning' },
				_('The connstats service is not running or not reachable via ubus.')));
			return;
		}

		head = E('p', {}, _('Mode: %s. Tracking %d device(s), %d destination(s), about %s of memory.')
			.format(status.mode == 'include' ? _('include only listed devices') : _('exclude listed devices'),
			        status.devices, status.destinations, cs.bytes(status.memory_estimate)));

		var sets = this.buildItems(devices, cs.context(this.leases, this.routers, this.hints), seenList),
		    nodes = [ head, this.renderTable(sets.tracked, 'cs-devices', E('em', _('No data collected yet.'))) ];

		if (sets.untracked.length) {
			/* seen within the window; the rest only on request */
			var recent = sets.untracked.filter(function(it) { return it.seen && it.age <= SEEN_WINDOW; }),
			    hidden = sets.untracked.length - recent.length,
			    shown = self.showAll ? sets.untracked : recent;

			nodes.push(E('h3', _('Untracked devices')),
			           this.renderTable(shown, 'cs-untracked', E('em', _('No untracked device seen in the last 7 days.')), true));

			if (hidden > 0 || self.showAll) {
				nodes.push(E('p', {}, E('a', {
					'href': '#',
					'id': 'cs-showall',
					'click': function(ev) {
						ev.preventDefault();
						self.showAll = !self.showAll;
						self.fill(box, self.last[0], self.last[1], self.last[2]);
					}
				}, self.showAll ? _('Show only devices seen in the last 7 days') :
				                  _('Show all (%d hidden)').format(hidden))));
			}
		}

		dom.content(box, nodes);
	},

	refresh: function() {
		var self = this;

		return Promise.all([
			cs.devices(self.days).catch(function() { return null; }),
			cs.status().catch(function() { return null; }),
			cs.leases(),
			cs.seen().catch(function() { return []; })
		]).then(function(res) {
			var box = document.getElementById('cs-box');

			self.leases = res[2];

			if (box)
				self.fill(box, res[0], res[1], res[3]);
		});
	},

	render: function(data) {
		var box = E('div', { 'id': 'cs-box' }),
		    self = this;

		this.hints = data[3];
		this.leases = data[4];
		this.routers = data[5];
		this.fill(box, data[1], data[2], data[7]);

		poll.add(function() { return self.refresh(); }, 10);

		return E('div', {}, [
			E('h2', _('Connection Statistics')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Outbound connections of LAN devices: destination, port, number of connections and traffic. Changing the tracked state saves and applies the configuration.')),
			E('p', {}, cs.rangeSelect(this.days, function(days) {
				self.days = days;
				self.refresh();
			})),
			box,
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', { 'class': 'cbi-button cbi-button-negative', 'click': ui.createHandlerFn(this, 'doReset') },
					_('Reset all statistics'))
			])
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
