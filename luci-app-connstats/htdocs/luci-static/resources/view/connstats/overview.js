'use strict';
'require view';
'require poll';
'require uci';
'require ui';
'require dom';
'require network';
'require view.connstats.common as cs';

function listedMacs() {
	return L.toArray(uci.get('connstats', 'main', 'mac')).map(function(m) {
		return String(m).toLowerCase();
	});
}

function isTracked(mac) {
	var listed = listedMacs().indexOf(mac) >= 0;

	return (uci.get('connstats', 'main', 'mode') == 'include') ? listed : !listed;
}

return view.extend({
	days: 1,

	load: function() {
		return Promise.all([
			uci.load('connstats'),
			cs.devices(this.days).catch(function() { return null; }),
			cs.status().catch(function() { return null; }),
			network.getHostHints().catch(function() { return null; }),
			cs.leases(),
			this.routerIPs()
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

	buildRows: function(devices, ctx) {
		var seen = {}, self = this;

		(devices || []).forEach(function(d) { seen[d.mac] = true; });

		/* devices selected in the config that have no data (yet) */
		var extra = listedMacs().filter(function(m) { return !seen[m]; }).map(function(m) {
			return {
				mac: m, ip: '', hostname: '',
				conns: 0, bytes_out: 0, bytes_in: 0, bytes: 0, destinations: 0,
				dns_bypass: false, dns_bypass_reason: '', nodata: true
			};
		});

		var items = (devices || []).concat(extra).map(function(d) {
			var id = cs.identity(d, ctx);

			return { d: d, id: id, tracked: !id.noMac && isTracked(d.mac) };
		});

		/* tracked devices first, then the untracked ones; most bytes first in each */
		items.sort(function(a, b) {
			if (a.tracked != b.tracked)
				return a.tracked ? -1 : 1;

			return (b.d.bytes || 0) - (a.d.bytes || 0);
		});

		return items.map(function(it) {
			var d = it.d, id = it.id,
			    mute = function(n) {
				return it.tracked ? n : E('span', { 'style': 'opacity:.55' }, n);
			    },
			    cb = E('input', { type: 'checkbox', 'class': 'cbi-input-checkbox' }),
			    title = d.nodata ? id.title : E('a', { href: cs.deviceURL(d.mac, self.days) }, id.title);

			cb.checked = it.tracked;

			if (id.noMac) {
				cb.disabled = true;
				cb.title = _('Selection works by MAC address; this device has none');
			}
			else {
				cb.addEventListener('change', function() {
					cb.disabled = true;
					self.toggleTracked(d.mac, cb.checked);
				});
			}

			return [
				[ id.title.toLowerCase(), mute(E('div', {}, [ title, cs.identityLine(id) ])) ],
				[ String(d.conns || 0), mute('%d'.format(d.conns || 0)) ],
				[ String(d.bytes || 0), mute('%s / %s'.format(cs.bytes(d.bytes_out), cs.bytes(d.bytes_in))) ],
				[ String(d.destinations || 0), mute('%d'.format(d.destinations || 0)) ],
				[ d.dns_bypass ? '1' : '0', d.dns_bypass
					? E('span', {
						'style': 'background:#f0ad4e;color:#fff;padding:2px 6px;border-radius:3px',
						'title': d.dns_bypass_reason || _('DNS bypass')
					}, _('DNS bypass'))
					: '' ],
				[ it.tracked ? '1' : '0', cb ]
			];
		});
	},

	renderTable: function(devices, ctx) {
		var table = E('table', { 'class': 'table', 'id': 'cs-devices' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Device')),
				E('th', { 'class': 'th' }, _('Connections')),
				E('th', { 'class': 'th' }, _('Bytes (out / in)')),
				E('th', { 'class': 'th' }, _('Destinations')),
				E('th', { 'class': 'th' }, _('DNS')),
				E('th', { 'class': 'th' }, _('Tracked'))
			])
		]);

		cbi_update_table(table, this.buildRows(devices, ctx), E('em', _('No data collected yet.')));

		return table;
	},

	fill: function(box, devices, status) {
		var head;

		if (!status) {
			dom.content(box, E('div', { 'class': 'alert-message warning' },
				_('The connstats service is not running or not reachable via ubus.')));
			return;
		}

		head = E('p', {}, _('Mode: %s. Tracking %d device(s), %d destination(s), about %s of memory.')
			.format(status.mode == 'include' ? _('include only listed devices') : _('exclude listed devices'),
			        status.devices, status.destinations, cs.bytes(status.memory_estimate)));

		dom.content(box, [ head, this.renderTable(devices, cs.context(this.leases, this.routers, this.hints)) ]);
	},

	refresh: function() {
		var self = this;

		return Promise.all([
			cs.devices(self.days).catch(function() { return null; }),
			cs.status().catch(function() { return null; }),
			cs.leases()
		]).then(function(res) {
			var box = document.getElementById('cs-box');

			self.leases = res[2];

			if (box)
				self.fill(box, res[0], res[1]);
		});
	},

	render: function(data) {
		var box = E('div', { 'id': 'cs-box' }),
		    self = this;

		this.hints = data[3];
		this.leases = data[4];
		this.routers = data[5];
		this.fill(box, data[1], data[2]);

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
