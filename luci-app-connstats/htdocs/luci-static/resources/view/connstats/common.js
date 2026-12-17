'use strict';
'require baseclass';
'require rpc';

var callStatus = rpc.declare({ object: 'connstats', method: 'status', expect: { '': {} } });
var callDevices = rpc.declare({ object: 'connstats', method: 'devices', params: [ 'days' ], expect: { devices: [] } });
var callTop = rpc.declare({ object: 'connstats', method: 'top', params: [ 'mac', 'by', 'limit', 'days' ], expect: { '': {} } });
var callPorts = rpc.declare({ object: 'connstats', method: 'ports', params: [ 'mac', 'days' ], expect: { ports: [] } });
var callReset = rpc.declare({ object: 'connstats', method: 'reset', params: [ 'mac' ] });

return baseclass.extend({
	status: function() { return callStatus(); },
	devices: function(days) { return callDevices(days || 1); },
	top: function(mac, by, limit, days) { return callTop(mac, by, limit, days || 1); },
	ports: function(mac, days) { return callPorts(mac, days || 1); },
	reset: function(mac) { return mac ? callReset(mac) : callReset(); },

	bytes: function(n) {
		return '%1024.2mB'.format(n || 0);
	},

	time: function(ts) {
		if (!ts)
			return '-';

		return new Date(ts * 1000).toLocaleString();
	},

	/* "via <mac> (<hostname of the lease owning it>)" for a device seen through
	 * a MAC-rewriting extender, as a small note; null when seen directly */
	viaNote: function(d) {
		if (!d.via_mac)
			return null;

		return E('small', { 'style': 'display:block;opacity:.7', 'title': _('The neighbour table shows this MAC for the device; its own MAC comes from the DHCP lease') },
			_('via %s').format(d.via_hostname || d.via_mac) + (d.via_hostname ? ' (' + d.via_mac + ')' : ''));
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
