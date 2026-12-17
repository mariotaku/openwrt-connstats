'use strict';
'require view';
'require poll';
'require ui';
'require dom';
'require network';
'require view.connstats.common as cs';

function destTable(rows, empty) {
	var table = E('table', { 'class': 'table' }, [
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
			e.label,
			'%s/%d'.format(e.proto, e.port),
			'%d'.format(e.conns),
			cs.bytes(e.bytes_out),
			cs.bytes(e.bytes_in),
			cs.time(e.first_seen),
			cs.time(e.last_seen),
			(e.ips || []).join(', ')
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
		return this.fetch();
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

		return Promise.all([
			cs.devices(this.days).catch(function() { return []; }),
			cs.top(this.mac, 'bytes', 25, this.days).catch(function() { return null; }),
			cs.top(this.mac, 'conns', 25, this.days).catch(function() { return null; }),
			cs.ports(this.mac, this.days).catch(function() { return []; }),
			ctxp
		]);
	},

	body: function(data) {
		var mac = this.mac, dev, nodes = [];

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

		var id = cs.identity(dev, data[4]);

		nodes.push(E('p', {}, [
			E('strong', {}, id.title), cs.identityLine(id),
			_('%d connections, %s out, %s in, %d destinations. First seen %s, last seen %s.')
				.format(dev.conns, cs.bytes(dev.bytes_out), cs.bytes(dev.bytes_in),
				        dev.destinations, cs.time(dev.first_seen), cs.time(dev.last_seen))
		]));

		if (dev.dns_bypass)
			nodes.push(E('div', { 'class': 'alert-message warning' },
				_('This device bypasses the router DNS: %s').format(dev.dns_bypass_reason || '-')));

		nodes.push(E('h3', _('Top destinations by traffic')));
		nodes.push(destTable(data[1].destinations, _('No data collected yet.')));
		nodes.push(E('h3', _('Top destinations by connections')));
		nodes.push(destTable(data[2] ? data[2].destinations : [], _('No data collected yet.')));
		nodes.push(E('h3', _('Ports')));
		nodes.push(portTable(data[3]));

		return E('div', {}, nodes);
	},

	render: function(data) {
		var box = E('div', { 'id': 'cs-detail' }, this.body(data)),
		    self = this;

		poll.add(function() {
			return self.fetch().then(function(d) {
				dom.content(box, self.body(d));
			});
		}, 10);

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
