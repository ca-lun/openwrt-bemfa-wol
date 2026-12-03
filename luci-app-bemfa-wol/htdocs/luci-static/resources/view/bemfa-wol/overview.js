'use strict';
'require view';
'require uci';
'require ui';
'require rpc';
'require dom';
'require poll';
'require form';
'require tools.widgets as widgets';

const callStatus = rpc.declare({
	object: 'luci.bemfa-wol',
	method: 'status',
	expect: {}
});

const callWake = rpc.declare({
	object: 'luci.bemfa-wol',
	method: 'wake',
	params: ['section', 'mac', 'iface', 'broadcast', 'port', 'repeat', 'send_l2'],
	expect: {}
});

const callProbe = rpc.declare({
	object: 'luci.bemfa-wol',
	method: 'probe',
	params: ['section'],
	expect: {}
});

const callRestart = rpc.declare({
	object: 'luci.bemfa-wol',
	method: 'restart',
	expect: {}
});

const callHostHints = rpc.declare({
	object: 'luci-rpc',
	method: 'getHostHints',
	expect: { '': {} }
});

function formatTs(ts) {
	if (!ts || ts <= 0)
		return '-';
	const d = new Date(ts * 1000);
	return d.toLocaleString();
}

function makeBadge(text, bg, fg) {
	return E('span', {
		'style': 'display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;background:' + bg + ';color:' + fg + ';'
	}, text);
}

function renderDeviceBadge(dev) {
	if (!dev)
		return makeBadge(_('Unknown'), '#e5e7eb', '#374151');

	switch (dev.state) {
	case 'online':
		return makeBadge(_('Online'), '#dcfce7', '#166534');
	case 'waking': {
		const rem = dev.grace_remaining > 0 ? ' (' + dev.grace_remaining + 's)' : '';
		return makeBadge(_('Waking') + rem, '#fef3c7', '#92400e');
	}
	case 'offline':
		return makeBadge(_('Offline'), '#fee2e2', '#991b1b');
	default:
		return makeBadge(_('Unknown'), '#e5e7eb', '#374151');
	}
}

function renderCloudBadge(running, st) {
	if (!running)
		return makeBadge(_('Stopped'), '#fee2e2', '#991b1b');

	const cs = st ? st.cloud_state : 'disconnected';
	switch (cs) {
	case 'connected':
		return makeBadge(_('Connected'), '#dcfce7', '#166534');
	case 'connecting':
		return makeBadge(_('Connecting'), '#fef3c7', '#92400e');
	case 'disabled':
		return makeBadge(_('Local WOL Only'), '#dbeafe', '#1e40af');
	default:
		return makeBadge(_('Disconnected'), '#fee2e2', '#991b1b');
	}
}

function renderStatusBox(res) {
	const running = !!(res && res.running);
	const st = (res && res.status) ? res.status : null;

	const protoMap = {
		mqtt_tls: 'MQTT over TLS',
		mqtt: 'MQTT',
		tcp: 'Bemfa TCP'
	};

	const protoLabel = (st && protoMap[st.protocol]) ? protoMap[st.protocol] : '-';
	const serverLabel = (st && st.host) ? (st.host + ':' + (st.port || '')) : '-';

	const rows = [
		E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:16px;align-items:center;' }, [
			E('div', {}, [
				E('strong', {}, _('Service') + ': '),
				running ? makeBadge(_('Running'), '#dcfce7', '#166534')
				        : makeBadge(_('Stopped'), '#fee2e2', '#991b1b')
			]),
			E('div', {}, [
				E('strong', {}, _('Bemfa Cloud') + ': '),
				renderCloudBadge(running, st)
			]),
			E('div', {}, [
				E('strong', {}, _('Protocol') + ': '),
				E('span', {}, protoLabel)
			]),
			E('div', {}, [
				E('strong', {}, _('Server') + ': '),
				E('span', {}, serverLabel)
			]),
			E('div', {}, [
				E('strong', {}, _('Connected Since') + ': '),
				E('span', {}, st ? formatTs(st.connected_since) : '-')
			]),
			E('div', {}, [
				E('strong', {}, _('Last Message') + ': '),
				E('span', {}, st ? formatTs(st.last_msg_ts) : '-')
			])
		])
	];

	if (st && st.last_error && running && st.cloud_state !== 'connected' && st.cloud_state !== 'disabled') {
		rows.push(E('div', { 'style': 'margin-top:8px;color:#b91c1c;font-size:12px;' }, [
			E('strong', {}, _('Last Error') + ': '),
			E('span', {}, st.last_error)
		]));
	}

	return E('div', {}, rows);
}

return view.extend({
	deviceMap: {},

	load() {
		return Promise.all([
			L.resolveDefault(callStatus(), {}),
			L.resolveDefault(callHostHints(), {}),
			uci.load('bemfa-wol')
		]);
	},

	updateRuntime(res) {
		const map = {};
		if (res && res.status && Array.isArray(res.status.devices)) {
			res.status.devices.forEach(function(d) {
				if (d && d.id)
					map[d.id] = d;
			});
		}
		this.deviceMap = map;

		const statusEl = document.getElementById('bemfa-wol-status-box');
		if (statusEl)
			dom.content(statusEl, renderStatusBox(res));

		Object.keys(map).forEach(function(id) {
			const badgeEl = document.getElementById('bemfa-wol-dev-' + id);
			if (badgeEl)
				dom.content(badgeEl, renderDeviceBadge(map[id]));
		});
	},

	render([statusRes, hosts]) {
		const self = this;
		this.updateRuntime(statusRes);

		const m = new form.Map('bemfa-wol', _('Wake on LAN'),
			_('Lightweight Wake-on-LAN service with Bemfa Cloud (XiaoAi / Mi Home voice control), dual-mode Magic Packet sending, and automatic host presence sync.'));

		/* Live Status Section */
		let s = m.section(form.NamedSection, 'main', 'main', _('Runtime Status'));
		s.render = L.bind(function() {
			const box = E('div', { 'id': 'bemfa-wol-status-box', 'style': 'margin-bottom:10px;' },
				renderStatusBox(statusRes));

			const restartBtn = E('button', {
				'class': 'btn cbi-button cbi-button-action',
				'click': ui.createHandlerFn(self, function() {
					return callRestart().then(function(r) {
						ui.addNotification(null, E('p', {}, r && r.ok
							? _('Service restarted.')
							: _('Restart failed: %s').format((r && r.message) || 'unknown')));
						return callStatus().then(L.bind(self.updateRuntime, self));
					});
				})
			}, _('Restart Service'));

			return E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Runtime Status')),
				E('div', { 'class': 'cbi-section-node' }, [
					E('div', { 'style': 'padding:10px 14px;' }, [
						box,
						E('div', { 'style': 'margin-top:8px;' }, [restartBtn])
					])
				])
			]);
		}, this);

		/* Global Bemfa Cloud Settings */
		s = m.section(form.NamedSection, 'main', 'main', _('Bemfa Cloud Settings'),
			_('Configure Bemfa Cloud connection for XiaoAi / Mi Home voice wake-up. Leave Secret Key empty if you only need local manual Wake-on-LAN.'));

		let o = s.option(form.Flag, 'enabled', _('Enable Service'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.ListValue, 'protocol', _('Protocol'),
			_('MQTT over TLS (9503) is recommended for encrypted transport and full compatibility with Bemfa IoT / Mi Home.'));
		o.value('mqtt_tls', _('MQTT over TLS (9503, Recommended)'));
		o.value('mqtt', _('MQTT Plain (9501)'));
		o.value('tcp', _('Bemfa TCP (8344)'));
		o.default = 'mqtt_tls';

		o = s.option(form.Value, 'uid', _('Bemfa Secret Key (UID)'),
			_('Private key from bemfa.com console. Used as MQTT Client ID or TCP UID.'));
		o.password = true;
		o.placeholder = _('32-character Bemfa UID');

		o = s.option(form.Value, 'host', _('Server Host'));
		o.default = 'bemfa.com';
		o.placeholder = 'bemfa.com';
		o.datatype = 'host';

		o = s.option(form.Value, 'port', _('Server Port'),
			_('Leave empty to use protocol default (9503 / 9501 / 8344).'));
		o.placeholder = '9503';
		o.datatype = 'port';

		o = s.option(form.Value, 'heartbeat_interval', _('Heartbeat Interval (seconds)'));
		o.default = '45';
		o.placeholder = '45';
		o.datatype = 'range(15, 60)';

		o = s.option(form.Flag, 'tls_insecure', _('Skip TLS Certificate Verification'),
			_('Only enable if router clock or CA certificates cannot verify the server.'));
		o.default = '0';
		o.depends('protocol', 'mqtt_tls');

		/* Devices GridSection */
		s = m.section(form.GridSection, 'device', _('Target Devices'),
			_('Manage computers to wake via XiaoAi voice control or manual button. Leave Bemfa Topic empty for manual-only devices.'));
		s.addremove = true;
		s.anonymous = true;
		s.sortable = true;
		s.nodescriptions = true;

		s.tab('basic', _('Basic & WOL'));
		s.tab('bemfa', _('Bemfa & Commands'));
		s.tab('presence', _('Presence & Sync'));

		s.modaltitle = function(section_id) {
			const name = uci.get('bemfa-wol', section_id, 'name');
			return _('Edit Device') + (name ? ': ' + name : '');
		};

		/* Tab 1: Basic & WOL */
		o = s.taboption('basic', form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;

		o = s.taboption('basic', form.Value, 'name', _('Name'));
		o.rmempty = false;
		o.placeholder = _('My PC');

		o = s.taboption('basic', form.DummyValue, '_state', _('Status'));
		o.modalonly = false;
		o.textvalue = function(section_id) {
			const dev = self.deviceMap[section_id];
			return E('span', { 'id': 'bemfa-wol-dev-' + section_id }, renderDeviceBadge(dev));
		};

		o = s.taboption('basic', form.Value, 'mac', _('MAC Address'));
		o.rmempty = false;
		o.datatype = 'macaddr';
		L.sortedKeys(hosts).forEach(function(mac) {
			const h = hosts[mac] || {};
			const hint = h.name || L.toArray(h.ipaddrs || h.ipv4)[0] || '';
			o.value(mac, hint ? '%s (%s)'.format(mac, hint) : mac);
		});

		o = s.taboption('basic', widgets.DeviceSelect, 'iface', _('Interface'),
			_('LAN interface used to send Magic Packets and ARP probes (default: br-lan).'));
		o.default = 'br-lan';
		o.noaliases = true;
		o.noinactive = true;
		o.modalonly = true;

		o = s.taboption('basic', form.Value, 'broadcast', _('Broadcast Address'),
			_('Optional IPv4 broadcast address (e.g. 192.168.3.255). Leave empty to auto-detect from interface.'));
		o.datatype = 'ip4addr';
		o.placeholder = '192.168.3.255';
		o.modalonly = true;

		o = s.taboption('basic', form.Value, 'wol_port', _('WOL UDP Port'));
		o.default = '9';
		o.placeholder = '9';
		o.datatype = 'port';
		o.modalonly = true;

		o = s.taboption('basic', form.Value, 'repeat', _('Packet Repeat Count'));
		o.default = '3';
		o.placeholder = '3';
		o.datatype = 'range(1, 10)';
		o.modalonly = true;

		o = s.taboption('basic', form.Flag, 'send_l2', _('Also Send L2 Raw Ethernet WOL (0x0842)'),
			_('Improves motherboard/NIC compatibility alongside UDP broadcast.'));
		o.default = '1';
		o.modalonly = true;

		o = s.taboption('basic', form.Value, 'cooldown', _('Wake Cooldown (seconds)'),
			_('Ignore duplicate wake triggers within this window.'));
		o.default = '3';
		o.placeholder = '3';
		o.datatype = 'range(0, 60)';
		o.modalonly = true;

		/* Tab 2: Bemfa & Commands */
		o = s.taboption('bemfa', form.Value, 'topic', _('Bemfa Topic'),
			_('Topic name in Bemfa console. End with 006 (switch) or 001 (outlet) for XiaoAi / Mi Home sync. Leave empty for manual WOL only.'));
		o.placeholder = 'mypc006';

		o = s.taboption('bemfa', form.Value, 'wake_msg', _('Wake Message Keyword'));
		o.default = 'on';
		o.placeholder = 'on';
		o.modalonly = true;

		o = s.taboption('bemfa', form.Value, 'off_msg', _('Off Message Keyword'));
		o.default = 'off';
		o.placeholder = 'off';
		o.modalonly = true;

		o = s.taboption('bemfa', form.Value, 'off_cmd', _('Custom Off Command / Webhook'),
			_('Optional local command executed when receiving the Off keyword (e.g. curl webhook or SSH shutdown). Leave empty to ignore Off.'));
		o.placeholder = 'curl -fsS http://192.168.3.100:8080/shutdown';
		o.modalonly = true;

		/* Tab 3: Presence & Sync */
		o = s.taboption('presence', form.Flag, 'status_check', _('Enable Online Status Detection'));
		o.default = '1';
		o.modalonly = true;

		o = s.taboption('presence', form.Flag, 'sync_status', _('Sync State to Bemfa / Mi Home (/up)'),
			_('Publishes on/off to <topic>/up when host state changes so Mi Home reflects real PC power state without triggering wake loops.'));
		o.default = '1';
		o.depends('status_check', '1');
		o.modalonly = true;

		o = s.taboption('presence', form.Value, 'ip', _('Target IP Address'),
			_('Optional IPv4 address for online detection. Leave empty to auto-resolve from DHCP leases / ARP table by MAC.'));
		o.datatype = 'ip4addr';
		o.depends('status_check', '1');
		o.modalonly = true;
		L.sortedKeys(hosts).forEach(function(mac) {
			const h = hosts[mac] || {};
			const ip = L.toArray(h.ipaddrs || h.ipv4)[0];
			if (ip)
				o.value(ip, h.name ? '%s (%s)'.format(ip, h.name) : ip);
		});

		o = s.taboption('presence', form.ListValue, 'probe_mode', _('Probe Method'),
			_('Auto tries ICMP Ping first and falls back to active L2 ARP Request (works even when Windows Firewall blocks ping).'));
		o.value('auto', _('Auto (ICMP + Active ARP)'));
		o.value('icmp', _('ICMP Ping Only'));
		o.value('arp', _('Active ARP Only'));
		o.value('tcp', _('TCP Port Probe'));
		o.value('none', _('Disabled'));
		o.default = 'auto';
		o.depends('status_check', '1');
		o.modalonly = true;

		o = s.taboption('presence', form.Value, 'probe_port', _('TCP Probe Port'));
		o.default = '445';
		o.placeholder = '445';
		o.datatype = 'port';
		o.depends('probe_mode', 'tcp');
		o.modalonly = true;

		o = s.taboption('presence', form.Value, 'probe_interval', _('Probe Interval (seconds)'));
		o.default = '30';
		o.placeholder = '30';
		o.datatype = 'range(5, 3600)';
		o.depends('status_check', '1');
		o.modalonly = true;

		o = s.taboption('presence', form.Value, 'grace_period', _('Boot Grace Period (seconds)'),
			_('Wait window after sending WOL before reporting offline to Mi Home, preventing the switch from bouncing back while the PC boots.'));
		o.default = '180';
		o.placeholder = '180';
		o.datatype = 'range(0, 600)';
		o.depends('status_check', '1');
		o.modalonly = true;

		o = s.taboption('presence', form.Value, 'offline_threshold', _('Offline Failure Threshold'),
			_('Number of consecutive failed probes required before marking a device offline.'));
		o.default = '2';
		o.placeholder = '2';
		o.datatype = 'range(1, 10)';
		o.depends('status_check', '1');
		o.modalonly = true;

		/* Row action buttons: Wake + Probe + Edit + Delete */
		const gridSection = s;
		s.renderRowActions = function(section_id) {
			const defaultBtns = form.GridSection.prototype.renderRowActions.call(gridSection, section_id, _('Edit'));

			const wakeBtn = E('button', {
				'class': 'cbi-button cbi-button-action',
				'click': ui.createHandlerFn(self, function() {
					return self.handleWake(section_id);
				})
			}, _('Wake'));

			const probeBtn = E('button', {
				'class': 'cbi-button cbi-button-neutral',
				'click': ui.createHandlerFn(self, function() {
					return self.handleProbe(section_id);
				})
			}, _('Probe'));

			const container = defaultBtns.querySelector('div');
			if (container) {
				container.insertBefore(probeBtn, container.firstChild);
				container.insertBefore(wakeBtn, container.firstChild);
			}
			return defaultBtns;
		};

		poll.add(function() {
			return L.resolveDefault(callStatus(), {}).then(L.bind(self.updateRuntime, self));
		}, 5);

		return m.render();
	},

	handleWake(section_id) {
		const self = this;
		const name = uci.get('bemfa-wol', section_id, 'name') || section_id;
		const mac = uci.get('bemfa-wol', section_id, 'mac') || '';
		const iface = uci.get('bemfa-wol', section_id, 'iface') || 'br-lan';
		const broadcast = uci.get('bemfa-wol', section_id, 'broadcast') || '';
		const port = parseInt(uci.get('bemfa-wol', section_id, 'wol_port') || '9', 10);
		const repeat = parseInt(uci.get('bemfa-wol', section_id, 'repeat') || '3', 10);
		const send_l2 = (uci.get('bemfa-wol', section_id, 'send_l2') || '1') !== '0';

		return callWake(section_id, mac, iface, broadcast, port, repeat, send_l2).then(function(res) {
			if (res && res.ok) {
				ui.addNotification(null, E('p', {}, _('Sent Wake-on-LAN packet to %s (%s).').format(name, mac)));
			} else {
				ui.addNotification(null, E('p', {}, _('Wake failed for %s: %s').format(name, (res && res.message) || 'unknown')), 'error');
			}
			return L.resolveDefault(callStatus(), {}).then(L.bind(self.updateRuntime, self));
		});
	},

	handleProbe(section_id) {
		const self = this;
		const name = uci.get('bemfa-wol', section_id, 'name') || section_id;

		return callProbe(section_id).then(function(res) {
			if (res && res.ok) {
				ui.addNotification(null, E('p', {}, _('Probe result for %s: %s').format(name, res.message || 'OK')));
			} else {
				ui.addNotification(null, E('p', {}, _('Probe failed for %s: %s').format(name, (res && res.message) || 'unknown')), 'error');
			}
			return L.resolveDefault(callStatus(), {}).then(L.bind(self.updateRuntime, self));
		});
	}
});
