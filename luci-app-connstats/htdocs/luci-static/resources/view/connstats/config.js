/* SPDX-License-Identifier: ISC */
'use strict';
'require view';
'require form';
'require uci';
'require network';
'require tools.widgets as widgets';

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('connstats'),
			network.getHostHints().catch(function() { return null; })
		]);
	},

	render: function(data) {
		var hints = data[1], m, s, o;

		m = new form.Map('connstats', _('Connection Statistics - Settings'),
			_('Per-device outbound connection statistics. connstats takes over the conntrack byte counters, so it cannot run together with nlbwmon. Bytes of flows handled by software or hardware flow offloading are not counted accurately.'));

		s = m.section(form.NamedSection, 'main', 'connstats');
		s.addremove = false;

		s.tab('general', _('General Settings'));
		s.tab('advanced', _('Advanced Settings'));

		o = s.taboption('general', form.Flag, 'enabled', _('Enable'));
		o.rmempty = false;

		o = s.taboption('general', form.ListValue, 'mode', _('Device selection'));
		o.value('exclude', _('Track all devices except the listed ones'));
		o.value('include', _('Track only the listed devices'));
		o.default = 'exclude';

		o = s.taboption('general', form.DynamicList, 'mac', _('Listed devices'),
			_('No traffic is recorded for devices that are not tracked, only when they were last seen, at which address and under which name.'));
		o.datatype = 'macaddr';
		o.rmempty = true;

		if (hints) {
			hints.getMACHints().forEach(function(h) {
				o.value(h[0], h[1] ? '%s (%s)'.format(h[0], h[1]) : h[0]);
			});
		}

		o = s.taboption('general', widgets.NetworkSelect, 'lan_interface', _('LAN interfaces'),
			_('Devices behind these interfaces are the local side of a connection.'));
		o.multiple = true;
		o.nocreate = true;
		o.novirtual = true;
		o.default = 'lan';

		o = s.taboption('advanced', form.Value, 'refresh_interval', _('Counter refresh interval'), _('Seconds between conntrack dumps.'));
		o.datatype = 'range(5,3600)';
		o.placeholder = '30';

		o = s.taboption('advanced', form.Value, 'nflog_group', _('NFLOG group'), _('Group that DNS replies are copied to.'));
		o.datatype = 'range(0,65535)';
		o.placeholder = '53';

		o = s.taboption('advanced', form.Value, 'max_devices', _('Maximum devices'));
		o.datatype = 'range(1,4096)';
		o.placeholder = '256';

		o = s.taboption('advanced', form.Value, 'max_dest_per_device', _('Maximum destinations per device'));
		o.datatype = 'range(8,8192)';
		o.placeholder = '512';

		o = s.taboption('advanced', form.Value, 'save_interval', _('Save interval'), _('Seconds between saves to /tmp/connstats/state.'));
		o.datatype = 'range(30,86400)';
		o.placeholder = '300';

		o = s.taboption('advanced', form.Value, 'persist_path', _('Persistent state file'),
			_('Optional file on flash to keep the statistics across reboots. Leave empty to keep them in RAM only.'));
		o.placeholder = '/etc/connstats.state';

		o = s.taboption('advanced', form.Value, 'persist_interval', _('Persistent save interval'),
			_('Seconds, at least 3600, to limit flash wear.'));
		o.datatype = 'range(3600,604800)';
		o.placeholder = '3600';
		o.depends({ persist_path: /./ });

		return m.render();
	}
});
