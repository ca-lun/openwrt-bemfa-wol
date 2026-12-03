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

function normalizeLog(res) {
	if (typeof res === 'string')
		return res;
	if (res && typeof res.log === 'string')
		return res.log;
	return '';
}

return view.extend({
	load() {
		return L.resolveDefault(callLog(), '');
	},

	updateLog(res) {
		const el = document.getElementById('bemfa-wol-log-view');
		if (!el)
			return;
		const raw = normalizeLog(res);
		const text = raw ? raw : _('No log entries yet.');
		if (el.value !== text) {
			el.value = text;
			el.scrollTop = el.scrollHeight;
		}
	},

	render(res) {
		const self = this;
		const raw = normalizeLog(res);

		const textarea = E('textarea', {
			'id': 'bemfa-wol-log-view',
			'readonly': 'readonly',
			'rows': 24,
			'style': 'width:100%;font-family:monospace;font-size:12px;white-space:pre;overflow-x:auto;'
		}, raw ? raw : _('No log entries yet.'));

		const refreshBtn = E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'click': ui.createHandlerFn(this, function() {
				return L.resolveDefault(callLog(), '').then(L.bind(self.updateLog, self));
			})
		}, _('Refresh'));

		poll.add(function() {
			return L.resolveDefault(callLog(), '').then(L.bind(self.updateLog, self));
		}, 5);

		requestAnimationFrame(function() {
			textarea.scrollTop = textarea.scrollHeight;
		});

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
