'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

const callLog = rpc.declare({
	object: 'luci.bemfa-wol',
	method: 'log',
	expect: { log: '' }
});

return view.extend({
	load() {
		return L.resolveDefault(callLog(), { log: '' });
	},

	updateLog(res) {
		const el = document.getElementById('bemfa-wol-log-view');
		if (!el)
			return;
		const text = (res && res.log) ? res.log : _('No log entries yet.');
		el.value = text;
		el.scrollTop = el.scrollHeight;
	},

	render(res) {
		const self = this;

		const textarea = E('textarea', {
			'id': 'bemfa-wol-log-view',
			'readonly': 'readonly',
			'rows': 24,
			'style': 'width:100%;font-family:monospace;font-size:12px;white-space:pre;overflow-x:auto;'
		}, (res && res.log) ? res.log : _('No log entries yet.'));

		const refreshBtn = E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'click': ui.createHandlerFn(this, function() {
				return L.resolveDefault(callLog(), { log: '' }).then(L.bind(self.updateLog, self));
			})
		}, _('Refresh'));

		poll.add(function() {
			return L.resolveDefault(callLog(), { log: '' }).then(L.bind(self.updateLog, self));
		}, 5);

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Wake on LAN - Log')),
			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'style': 'margin-bottom:8px;' }, [refreshBtn]),
				textarea
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
