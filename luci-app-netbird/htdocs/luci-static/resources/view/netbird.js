// SPDX-License-Identifier: Apache-2.0
'use strict';
'require view';
'require form';
'require dom';
'require ui';
'require rpc';
'require poll';

const callStatus = rpc.declare({ object: 'luci.netbird', method: 'status' });
const callSettings = rpc.declare({ object: 'luci.netbird', method: 'settings', params: [ 'account' ] });
const callDisconnect = rpc.declare({ object: 'luci.netbird', method: 'disconnect' });
const callServer = rpc.declare({ object: 'luci.netbird', method: 'server' });
const callOwnerPassword = rpc.declare({ object: 'luci.netbird', method: 'owner_password', nobatch: true });
const callCreateKey = rpc.declare({ object: 'luci.netbird', method: 'create_key', nobatch: true });
const callRemovePeer = rpc.declare({ object: 'luci.netbird', method: 'remove_peer', params: [ 'id' ] });
const callLoginStatus = rpc.declare({ object: 'luci.netbird', method: 'login_status', nobatch: true });
const callCancelLogin = rpc.declare({ object: 'luci.netbird', method: 'cancel_login' });
const callConnect = rpc.declare({
	object: 'luci.netbird', method: 'connect',
	params: [ 'key', 'url', 'hostname', 'port', 'dns', 'client_routes', 'server_routes', 'block_inbound', 'use_local', 'sso' ],
	nobatch: true
});

const states = {
	Stopped: _('Stopped'), Unavailable: _('Status unavailable'), Idle: _('Disconnected'),
	Connecting: _('Connecting…'), Connected: _('Connected'), Disconnected: _('Disconnected'),
	NeedsLogin: _('Login required'), LoginFailed: _('Login failed'), SessionExpired: _('Session expired')
};

const errors = {
	invalid: _('Check the management URL, hostname, port and setup key.'),
	key: _('Enter a setup key to register this device.'),
	stopped: _('Enable NetBird and apply the settings first.'),
	connected: _('Disconnect before changing the connection settings.'),
	timeout: _('Connection timed out. Check the management server address.'),
	server: _('Cannot reach the local server. Check its settings and system log.'),
	profile: _('Use the NetBird CLI to manage custom profiles.'),
	pending: _('An account login is already in progress.'),
	login: _('Login failed or expired. Check the server address and try again.'),
	failed: _('Connection failed. Check the setup key and the NetBird system log.')
};

function row(label, value) {
	return E('div', { 'style': 'display:grid;grid-template-columns:minmax(7.5em,22%) minmax(0,1fr);gap:.8em;padding:.45em .5em' }, [
		E('span', {}, [ label ]), E('span', { 'style': 'overflow-wrap:anywhere' }, [ value ])
	]);
}

function loginHelp() {
	const output = E('code', { 'style': 'user-select:all;overflow-wrap:anywhere;white-space:normal' });
	const help = E('details', { 'style': 'margin:.6em 0' }, [
		E('summary', { 'style': 'cursor:pointer' }, [ _('How do I sign in to this server?') ]),
		E('p', {}, [ _('The initial administrator is admin@netbird.local.') ]),
		E('p', {}, [ _('Initial password:'), ' ', output ]),
		E('p', {}, [ _('For other devices, generate a one-time setup key instead of sharing the administrator password.') ])
	]);
	help.addEventListener('toggle', async () => {
		output.textContent = '';
		if (!help.open)
			return;
		output.textContent = _('Collecting data…');
		const result = await L.resolveDefault(callOwnerPassword(), {});
		if (help.open && help.isConnected)
			output.textContent = result.password || _('Initial password unavailable.');
	});
	return help;
}

function managementURLs(server) {
	const nodes = [];
	const code = url => E('code', { 'style': 'user-select:all' }, [ url ]);
	const primary = server.url || (server.public && server.domain ? 'https://' + server.domain + ':' + server.port : '');
	if (primary)
		nodes.push(row(_('Management URL'), code(primary)));
	const others = (server.ddns || []).map(name => 'https://' + name + ':' + server.port).filter(url => url != primary);
	if (others.length) {
		nodes.push(row(_('Other DDNS addresses'), E('div', {}, others.map(url => E('div', {}, [ code(url) ])))));
		nodes.push(E('p', { 'class': 'cbi-section-descr' }, [
			_('To use a DDNS address, select its domain below and provide a matching certificate.')
		]));
	}
	return nodes;
}

function publicStatus(server) {
	const cert = {
		valid: _('Valid'),
		issuing: _('Requesting a certificate…'),
		renewing: _('Checking renewal…'),
		failed: _('Certificate request failed. Retrying in one hour.'),
		invalid: _('Missing or invalid certificate or private key.'),
		domain: _('Enter a valid public domain.'),
		ddns: _('No matching DNS API credentials. Check the DDNS service or install a certificate manually.')
	};
	const nodes = [ row(_('TLS certificate'), cert[server.cert] || _('Checking…')) ];
	if (server.auto_cert && server.providers?.[server.domain])
		nodes.push(row(_('DNS verification'), server.providers[server.domain]));
	if (server.expires)
		nodes.push(row(_('Certificate expires'), new Date(server.expires).toLocaleString()));
	if (server.auto_cert && server.renew_at)
		nodes.push(row(_('Scheduled renewal'), new Date(server.renew_at * 1000).toLocaleString()));
	if (server.firewall == 'ready' && server.running)
		nodes.push(row(_('WAN input'), 'TCP ' + server.port + ' / UDP ' + server.stun_port));
	else if (server.firewall == 'failed')
		nodes.push(row(_('WAN input'), _('Could not update the firewall. Check pending changes and the system log.')));
	return nodes;
}

function table(headings, rows) {
	return E('div', { 'style': 'overflow-x:auto' }, E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' }, headings.map(v => E('th', { 'class': 'th' }, [ v ]))),
		...rows.map(values => E('tr', { 'class': 'tr' }, values.map(v =>
			E('td', { 'class': 'td', 'style': 'overflow-wrap:anywhere' }, [ v ]))))
	]));
}

function button(label, handler, style) {
	return E('button', { 'class': 'btn ' + (style || ''), 'type': 'button', 'click': handler }, [ label ]);
}

function actions(buttons) {
	return E('div', { 'class': 'right', 'style': 'display:flex;gap:.6em;justify-content:flex-end;flex-wrap:wrap;margin-top:.75em' }, buttons);
}

function closeDialog() {
	ui.hideModal();
	// hideModal leaves its contents in the DOM, including credential fields.
	dom.content(document.querySelector('#modal_overlay .modal'), null);
}

function renderStatus(s) {
	const state = s.pending ? _('Waiting for authorization') : states[s.state] || states.Unavailable;
	const nodes = [ row(_('Status'), E('strong', {}, [ state ])) ];
	if (s.version)
		nodes.push(row(_('Version'), s.version));
	if (s.url)
		nodes.push(row(_('Management server'), s.url));
	if (s.ip) {
		nodes.push(row(_('Device name'), s.fqdn || '–'));
		nodes.push(row(_('NetBird address'), [ s.ip, s.ipv6 ].filter(Boolean).join(' / ')));
		nodes.push(row(_('WireGuard'), (s.kernel ? _('Kernel') : _('Userspace')) + ' · UDP ' + s.port));
		nodes.push(row(_('Management / Signal'), [ s.management, s.signal ].map(v => v ? _('Online') : _('Offline')).join(' / ')));
		nodes.push(row(_('Connected peers'), '%d / %d'.format(s.connected, s.total)));
	}
	if (s.state == 'Stopped')
		nodes.push(E('p', { 'class': 'cbi-section-descr' }, [ errors.stopped ]));
	if (s.lan_access)
		nodes.push(row(_('LAN access to NetBird'), s.lan_access == 'unsupported' ? _('Requires firewall4')
			: s.lan_access == 'failed' ? _('Could not update the firewall. Check pending changes and the system log.')
			: s.lan_access));
	if (s.peers && s.peers.length) {
		nodes.push(E('h3', {}, [ _('Peers') ]), table(
			[ _('Peer'), _('NetBird address'), _('Status'), _('Connection'), _('Received'), _('Sent') ],
			s.peers.map(p => [
				p.name || '–', [ p.ip, p.ipv6 ].filter(Boolean).join(' / '),
				states[p.state] || p.state, p.connection || '–',
				'%1024.2mB'.format(p.rx), '%1024.2mB'.format(p.tx)
			])
		));
	}
	return nodes;
}

return view.extend({
	clientActions(s, server) {
		if (!L.hasViewPermission())
			return '';
		const handler = (fn, ...args) => ui.createHandlerFn(this, fn, ...args);
		if (s.pending)
			return actions([ button(_('Continue login'), handler('showLogin'), 'cbi-button-positive') ]);

		const buttons = [];
		const canConnect = [ 'NeedsLogin', 'Idle', 'LoginFailed', 'SessionExpired' ].includes(s.state);
		if (canConnect || (s.state == 'Connected' && !s.account))
			buttons.push(button(_('Log in with a NetBird account'), handler('showConnect', 'account'), 'cbi-button-positive'));
		if (canConnect) {
			if (server.running)
				buttons.push(button(_('Join local network'), handler('showConnect', 'local')));
			buttons.push(button(_('Setup key / Reconnect'), handler('showConnect', 'key')));
		}
		if ([ 'Connected', 'Connecting' ].includes(s.state))
			buttons.push(button(_('Disconnect'), handler('disconnect'), 'cbi-button-negative'));
		return buttons.length ? actions(buttons) : '';
	},

	async showConnect(mode) {
		const local = mode == 'local', account = mode == 'account';
		const saved = await callSettings(account);
		if (saved.custom_profile || saved.error)
			return ui.addNotification(null, E('p', {}, [ errors.profile ]));

		const data = { url: local ? this.server.url : saved.url, port: String(saved.port || 51820) };
		const flags = {
			dns: _('Use NetBird DNS'),
			client_routes: _('Accept advertised routes'),
			server_routes: _('Allow this device to act as a routing peer'),
			block_inbound: _('Block incoming connections')
		};
		const fresh = this.status.state == 'NeedsLogin' || (account && !this.status.account);
		for (const k in flags)
			data[k] = saved[k] && (!fresh || k == 'block_inbound') ? '1' : '0';

		const m = new form.JSONMap({ peer: data });
		const s = m.section(form.NamedSection, 'peer', 'peer');
		let o = s.option(form.Value, 'url', _('Management server'), local
			? _('The local server will register this device automatically.')
			: _('Leave empty for NetBird Cloud or enter the URL of your own server.'));
		o.placeholder = 'https://api.netbird.io:443';
		o.readonly = local;
		o.validate = (section, v) => {
			if (!v)
				return true;
			const parts = v.match(/^https?:\/\/([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(:([1-9][0-9]{0,4}))?\/?$/);
			return (parts && v.length <= 300 && +(parts[3] || 1) <= 65535) || _('Enter an HTTP or HTTPS server URL without a path.');
		};
		if (mode == 'key') {
			o = s.option(form.Value, 'key', _('Setup key'),
				_('Only needed for registration. The key is not saved in UCI.'));
			o.password = true;
		}
		o = s.option(form.Value, 'hostname', _('Device name'));
		o.placeholder = _('Use system hostname');
		o.validate = (section, v) => !v || /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(v) || _('Enter a hostname without a domain suffix.');
		o = s.option(form.Value, 'port', _('WireGuard port'));
		o.datatype = 'port';
		o.rmempty = false;
		for (const k in flags) {
			o = s.option(form.Flag, k, flags[k]);
			o.rmempty = false;
		}

		const error = E('div');
		const close = () => { data.key = ''; closeDialog(); };
		const submit = async () => {
			try {
				await m.parse();
				const r = await callConnect(data.key || '', data.url || '', data.hostname || '', +data.port,
					data.dns == '1', data.client_routes == '1', data.server_routes == '1', data.block_inbound == '1', local, account);
				if (!r.success)
					throw new Error(errors[r.error] || errors.failed);
				close();
				if (r.pending)
					this.showLogin();
				await this.refresh();
			}
			catch (e) {
				dom.content(error, E('p', { 'class': 'alert-message error' }, [ e.message ]));
			}
		};

		ui.showModal(account ? _('Log in with a NetBird account') : local ? _('Join local network') : _('Connect to NetBird'), [
			account && this.status.state == 'Connected' ? E('p', { 'class': 'alert-message warning' }, [
				_('Continuing temporarily disconnects this client. Cancelling restores the previous connection. The local server keeps running.')
			]) : '',
			await m.render(), error,
			actions([
				button(_('Cancel'), close),
				button(account ? _('Start login') : _('Connect'), ui.createHandlerFn(this, submit), 'cbi-button-positive')
			])
		]);
	},

	showLogin() {
		const body = E('div', {}, [ E('p', { 'class': 'spinning' }, [ _('Requesting a login link…') ]) ]);
		const cancel = async () => {
			await callCancelLogin();
			dom.content(body, E('p', { 'class': 'spinning' }, [ _('Cancelling login…') ]));
		};
		ui.showModal(_('Log in with a NetBird account'), [
			body, actions([ button(_('Cancel login'), ui.createHandlerFn(this, cancel)) ])
		]);

		let displayed;
		const check = async () => {
			const r = await L.resolveDefault(callLoginStatus(), {});
			if (!body.isConnected)
				return;
			if ([ 'starting', 'waiting', 'cancelling' ].includes(r.state)) {
				if (r.state == 'waiting' && r.url && r.url != displayed) {
					const url = new URL(r.url);
					if (![ 'http:', 'https:' ].includes(url.protocol) || url.username || url.password)
						return cancel();
					displayed = r.url;
					const code = r.code || url.searchParams.get('user_code');
					dom.content(body, [
						E('p', {}, [ _('Open the sign-in page, verify the code if prompted and authorize this device. This window closes when connected.') ]),
						code ? row(_('Device code'), E('strong', {}, [ code ])) : '',
						E('p', {}, [ E('a', {
							'class': 'btn cbi-button-positive', 'href': url.href, 'target': '_blank', 'rel': 'noopener noreferrer'
						}, [ _('Open sign-in page') + ' · ' + url.host ]) ])
					]);
				}
				window.setTimeout(check, 1500);
				return;
			}
			closeDialog();
			if (r.state != 'connected' && r.state != 'cancelled')
				ui.addNotification(null, E('p', {}, [ r.state == 'restore_failed'
					? _('Unable to restore the previous connection. Please reconnect.') : errors.login ]));
			await this.refresh();
		};
		check();
	},

	async disconnect() {
		const r = await callDisconnect();
		if (!r.success)
			ui.addNotification(null, E('p', {}, [ _('Failed to disconnect from NetBird.') ]));
		await this.refresh();
	},

	async createKey() {
		const r = await callCreateKey();
		if (!r.key)
			return ui.addNotification(null, E('p', {}, [ errors.server ]));
		const input = E('input', {
			'type': 'text', 'readonly': true, 'autocomplete': 'off', 'style': 'width:100%;font-family:monospace',
			'click': ev => ev.target.select()
		});
		input.value = r.key;
		ui.showModal(_('One-time setup key'), [
			E('p', {}, [ _('Use this address and key on one new device within one hour. Copy the key before closing this window.') ]),
			row(_('Management server'), this.server.url), input,
			actions([ button(_('Close'), closeDialog) ])
		]);
		input.select();
	},

	removePeer(peer) {
		const remove = async () => {
			const r = await callRemovePeer(peer.id);
			closeDialog();
			if (!r.success)
				ui.addNotification(null, E('p', {}, [ errors.server ]));
			await this.refresh();
		};
		ui.showModal(_('Remove device'), [
			E('p', {}, [ _('Remove %s from this network? A new login or setup key will be required.').format(peer.name || peer.ip) ]),
			actions([
				button(_('Cancel'), closeDialog),
				button(_('Remove'), ui.createHandlerFn(this, remove), 'cbi-button-negative')
			])
		]);
	},

	renderServer(server, client) {
		if (!server.installed)
			return [ E('p', {}, [ _('Install netbird-server to host a network on this router.') ]) ];
		const nodes = [
			row(_('Status'), server.running ? _('Online') : _('Not running')),
			...managementURLs(server)
		];
		if (server.public && server.enabled)
			nodes.push(...publicStatus(server));
		if (!server.running) {
			if (!server.enabled || !server.public)
				nodes.push(E('p', {}, [ _('Enable the local server below and apply the settings. The first start may take a moment.') ]));
			return nodes;
		}
		nodes.push(E('p', { 'class': 'cbi-section-descr' }, [ server.public
			? _('Enter the management URL in the NetBird client. The server root has no web dashboard.')
			: _('Give this HTTP address only to devices on your trusted LAN. Manage registered devices below.') ]));
		if (client.url != server.url || client.state != 'Connected')
			nodes.push(E('p', { 'class': 'cbi-section-descr' }, [
				_('To reach these devices from the router, enable the client and choose Join local network.')
			]));
		const canWrite = L.hasViewPermission();
		if (canWrite)
			nodes.push(this.local.querySelector('details') || loginHelp());
		if (server.peers.length) {
			nodes.push(table([ _('Registered device'), _('NetBird address'), _('Status'), '' ], server.peers.map(peer => {
				const self = client.url == server.url && client.ip && client.ip.split('/')[0] == peer.ip;
				return [
					peer.name || '–', [ peer.ip, peer.ipv6 ].filter(Boolean).join(' / '),
					peer.online ? _('Online') : _('Offline'),
					self ? _('This router') : canWrite ? button(_('Remove'), ui.createHandlerFn(this, 'removePeer', peer), 'cbi-button-negative') : ''
				];
			})));
		}
		if (canWrite)
			nodes.push(actions([ button(_('Generate setup key'), ui.createHandlerFn(this, 'createKey'), 'cbi-button-positive') ]));
		return nodes;
	},

	async refresh() {
		const [ s, server ] = await Promise.all([ L.resolveDefault(callStatus(), {}), L.resolveDefault(callServer(), {}) ]);
		this.status = s;
		this.server = server;
		dom.content(this.info, [ ...renderStatus(s), this.clientActions(s, server) ]);
		dom.content(this.local, this.renderServer(server, s));
	},

	async render() {
		const m = new form.Map('netbird');
		const s = m.section(form.NamedSection, 'main', 'netbird', _('Client settings'));
		let o = s.option(form.Flag, 'enabled', _('Enable NetBird'));
		o.rmempty = false;
		o = s.option(form.Flag, 'lan_access', _('Allow LAN devices to reach NetBird peers'),
			_('Forward IPv4 traffic from the LAN to the connected NetBird subnet. Peers see the router’s NetBird address. This does not publish your LAN to other peers.'));
		o.depends('enabled', '1');
		o.retain = true;
		o.rmempty = false;
		o = s.option(form.Flag, 'nat_mapper', _('Automatic port mapping'),
			_('Request a UDP port mapping from the upstream router.'));
		o.rmempty = false;
		o = s.option(form.ListValue, 'log_level', _('Log level'));
		o.value('error', _('Error'));
		o.value('warn', _('Warning'));
		o.value('info', _('Info'));
		o.value('debug', _('Debug'));

		this.info = E('div');
		this.local = E('div');
		await this.refresh();
		const nodes = [
			E('h2', {}, [ _('NetBird') ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Connection status') ]), this.info ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ _('Local management server') ]), this.local ]),
			await m.render()
		];
		if (this.server.installed) {
			const sm = new form.Map('netbird_server');
			const ss = sm.section(form.NamedSection, 'main', 'server', _('Local server settings'));
			o = ss.option(form.Flag, 'enabled', _('Enable local management server'),
				_('The server runs independently of the client and listens on the LAN by default.'));
			o.rmempty = false;
			o = ss.option(form.Flag, 'public', _('Public HTTPS access'),
				_('Use HTTPS for all devices and automatically allow the management and STUN ports from the WAN. Disabling this option removes both rules.'));
			o.depends('enabled', '1');
			o.rmempty = false;
			o.retain = true;
			o = ss.option(form.Value, 'domain', _('Public domain'),
				_('Choose an enabled DDNS hostname or enter a domain without a scheme or port.'));
			const providers = this.server.providers || {};
			for (const host of this.server.ddns || [])
				o.value(host, host + ' · ' + (providers[host] || _('Manual certificate')));
			o.default = Object.keys(providers)[0] || this.server.ddns?.[0] || '';
			o.validate = (sid, v) => (v.length <= 240 && /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(v)) || _('Enter a valid public domain.');
			o.depends({ enabled: '1', public: '1' });
			o.rmempty = false;
			o.retain = true;
			o = ss.option(form.Flag, 'auto_cert', _('Automatically obtain and renew a certificate'),
				_('Uses the selected DDNS provider to update DNS TXT records for Let’s Encrypt. The credentials must allow changes to TXT records. For manual TLS, disable this option and place the full chain and private key in /etc/netbird-server/tls/DOMAIN.pem.'));
			o.default = o.enabled;
			o.depends({ enabled: '1', public: '1' });
			o.rmempty = false;
			o.retain = true;
			for (const [ key, label ] of [ [ 'port', _('Management port (TCP)') ], [ 'stun_port', _('STUN port (UDP)') ] ]) {
				o = ss.option(form.Value, key, label);
				o.datatype = 'port';
				o.rmempty = false;
				o.depends('enabled', '1');
				o.retain = true;
			}
			nodes.push(await sm.render());
		}
		poll.add(() => this.refresh(), 5);
		return E('div', {}, nodes);
	}
});
