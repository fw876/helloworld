#!/usr/bin/ucode
// SPDX-License-Identifier: GPL-2.0-only
'use strict';

import { cursor } from 'uci';

// ddns-scripts service, acme.sh provider, username and password variables.
// No provider, hook path or variable name comes from user input.
const drivers = {
	'aliyun.com':         [ 'dns_ali', 'Ali_Key', 'Ali_Secret' ],
	'cloudflare.com-v4':  [ 'dns_cf', 'CF_Email', 'CF_Key' ],
	'desec.io':           [ 'dns_desec', '-', 'DEDYN_TOKEN' ],
	'dnspod.cn':          [ 'dns_dp', 'DP_Id', 'DP_Key' ],
	'duckdns.org':        [ 'dns_duckdns', '-', 'DuckDNS_Token' ],
	'gandi.net':          [ 'dns_gandi_livedns', '-', 'GANDI_LIVEDNS_KEY' ],
	'godaddy.com-v1':     [ 'dns_gd', 'GD_Key', 'GD_Secret' ],
	'porkbun.com-v3':     [ 'dns_porkbun', 'PORKBUN_API_KEY', 'PORKBUN_SECRET_API_KEY' ],
	'route53-v1':         [ 'dns_aws', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY' ]
};

function hostname(name) {
	let host = replace(lc(trim(name || '')), /\.$/, '');
	return length(host) <= 240 && match(host, /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/) ? host : '';
}

let names = [], providers = {}, selected;
cursor().foreach('ddns', 'service', (s) => {
	if (s.enabled != '1')
		return;
	let target = hostname(replace(replace(s.domain || '', /^@\.?/, ''), '@', '.'));
	let host = hostname(s.lookup_host) || target;
	if (!host)
		return;
	if (index(names, host) < 0)
		push(names, host);

	let driver = drivers[s.service_name];
	if (!driver || !s.password || providers[host] || !match(s['.name'], /^[a-zA-Z0-9_]+$/))
		return;
	if (driver[0] == 'dns_duckdns' && (host != target || !match(host, /^[a-z0-9-]+\.duckdns\.org$/)))
		return;
	if (driver[0] == 'dns_cf' && s.username == 'Bearer')
		driver = [ 'dns_cf', '-', 'CF_Token' ];
	if (driver[1] != '-' && !s.username)
		return;
	providers[host] = s.service_name;
	if (host == ARGV[0])
		selected = join(' ', [ s['.name'], ...driver ]);
});

// LuCI gets names and capabilities only. The hook resolves the section again
// for each challenge, so rotating the DDNS token requires no service restart.
if (!length(ARGV))
	print(sprintf('%J', { names, providers }));
else if (selected)
	print(selected, '\n');
else
	exit(1);
