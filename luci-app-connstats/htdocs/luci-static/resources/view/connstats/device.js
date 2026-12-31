/* SPDX-License-Identifier: ISC */
'use strict';
'require view';
'require poll';
'require uci';
'require ui';
'require dom';
'require network';
'require view.connstats.common as cs';

/* An IPv6 address is a long unbreakable string: let it wrap anywhere, with the
 * full text as the tooltip */
function wrapText(text) {
	return E('span', { 'style': 'word-break:break-all', 'title': text }, text);
}

/* One table of all destinations, sorted by LuCI's own table sorting (click a
 * heading); every cell carries its raw value, and the first sort is by total
 * bytes, descending, the order the daemon already returns them in */
function destTable(rows, empty) {
	var table = E('table', { 'class': 'table', 'id': 'cs-dests' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('Destination')),
			E('th', { 'class': 'th' }, _('Proto/Port')),
			E('th', { 'class': 'th' }, _('Conns')),
			E('th', { 'class': 'th' }, _('Out')),
			E('th', { 'class': 'th' }, _('In')),
			E('th', { 'class': 'th' }, _('First seen')),
			E('th', { 'class': 'th' }, _('Last seen')),
			E('th', { 'class': 'th' }, _('Remote IPs'))
		])
	]);

	cbi_update_table(table, (rows || []).map(function(e) {
		return [
			[ String(e.label).toLowerCase(), e.ptr ? E('div', {}, [
				String(e.label).indexOf(':') >= 0 ? wrapText(e.label) : e.label,
				E('div', { 'style': 'opacity:.6;font-size:85%', 'title': _('reverse DNS (not verified)') }, e.ptr)
			]) : (String(e.label).indexOf(':') >= 0 ? wrapText(e.label) : e.label) ],
			[ '%s/%05d'.format(e.proto, e.port), '%s/%d'.format(e.proto, e.port) ],
			[ String(e.conns || 0), '%d'.format(e.conns || 0) ],
			[ String(e.bytes_out || 0), cs.bytes(e.bytes_out) ],
			[ String(e.bytes_in || 0), cs.bytes(e.bytes_in) ],
			[ String(e.first_seen || 0), cs.time(e.first_seen) ],
			[ String(e.last_seen || 0), cs.time(e.last_seen) ],
			wrapText((e.ips || []).join(', '))
		];
	}), E('em', empty));

	return table;
}

function portTable(rows) {
	var table = E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('Proto/Port')),
			E('th', { 'class': 'th' }, _('Conns')),
			E('th', { 'class': 'th' }, _('Out')),
			E('th', { 'class': 'th' }, _('In'))
		])
	]);

	cbi_update_table(table, (rows || []).map(function(p) {
		return [
			'%s/%d'.format(p.proto, p.port),
			'%d'.format(p.conns),
			cs.bytes(p.bytes_out),
			cs.bytes(p.bytes_in)
		];
	}), E('em', _('No data collected yet.')));

	return table;
}

return view.extend({
	mac: (new URLSearchParams(window.location.search)).get('mac'),
	days: parseInt((new URLSearchParams(window.location.search)).get('days'), 10) || 1,

	load: function() {
		return Promise.all([ uci.load('connstats'), this.fetch() ]).then(function(r) { return r[1]; });
	},

	fetch: function() {
		var ctxp = Promise.all([
			cs.leases(),
			network.getNetworks().then(function(nets) {
				var ips = [];

				nets.forEach(function(n) { ips = ips.concat(cs.addrsOf(n.getIPAddrs())); });

				return ips;
			}).catch(function() { return []; }),
			network.getHostHints().catch(function() { return null; })
		]).then(function(r) { return cs.context(r[0], r[1], r[2]); });

		if (!this.mac)
			return Promise.all([ cs.devices(this.days).catch(function() { return []; }) ]);

		var mac = this.mac, days = this.days;

		/* every destination of the device: the per-device cap is the most
		 * the daemon can hold, today or merged over several days */
		var topp = cs.status().catch(function() { return {}; }).then(function(st) {
			return cs.top(mac, 'bytes', st.max_dest_per_device || 512, days);
		}).catch(function() { return null; });

		return Promise.all([
			cs.devices(days).catch(function() { return []; }),
			topp,
			cs.ports(mac, days).catch(function() { return []; }),
			ctxp
		]);
	},

	body: function(data) {
		var mac = this.mac, dev, nodes = [], self = this;

		if (!mac) {
			return E('p', {}, [
				_('Select a device in the '),
				E('a', { href: L.url('admin/status/connstats/overview') }, _('device list')),
				'.'
			]);
		}

		dev = (data[0] || []).filter(function(d) { return d.mac == mac; })[0];

		if (!dev || !data[1]) {
			return E('div', { 'class': 'alert-message warning' },
				_('No statistics are stored for %s.').format(mac));
		}

		var id = cs.identity(dev, data[3]);

		/* title and identity line as in the device list: the line must not sit
		 * in a <p>, the theme dims "p small" on top of the line's own opacity */
		nodes.push(E('div', { 'style': 'margin-bottom:9px' }, [
			E('strong', {}, id.title),
			cs.renameButton(id, function() { return self.update(); }),
			cs.dnsBadge(dev),
			cs.identityLine(id)
		]));

		nodes.push(E('p', {}, [
			_('%d connections, %s out, %s in, %d destinations. First seen %s, last seen %s.')
				.format(dev.conns, cs.bytes(dev.bytes_out), cs.bytes(dev.bytes_in),
				        dev.destinations, cs.time(dev.first_seen), cs.time(dev.last_seen))
		]));

		if (dev.dns_bypass)
			nodes.push(E('div', { 'class': 'alert-message warning' },
				_('This device bypasses the router DNS: %s').format(dev.dns_bypass_reason || '-')));

		nodes.push(E('h3', _('Destinations')));
		nodes.push(destTable(data[1].destinations, _('No data collected yet.')));
		nodes.push(E('h3', _('Ports')));
		nodes.push(portTable(data[2]));

		return E('div', {}, nodes);
	},

	update: function() {
		var self = this;

		return self.fetch().then(function(d) {
			dom.content(self.box, self.body(d));
		});
	},

	render: function(data) {
		var box = E('div', { 'id': 'cs-detail' }, this.body(data)),
		    self = this;

		this.box = box;
		poll.add(function() { return self.update(); }, 10);

		return E('div', {}, [
			E('h2', _('Device Detail')),
			E('p', {}, E('a', { href: L.url('admin/status/connstats/overview') }, '« ' + _('Back to the device list'))),
			box
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
