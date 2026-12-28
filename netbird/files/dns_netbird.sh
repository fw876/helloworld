#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# acme.sh DNS-01 adapter for enabled OpenWrt DDNS services.

_nb_dns() (
	local action="$1" record="$2" value="$3" host profile section driver secret reply
	host=${record#_acme-challenge.}
	[ "$record" = "_acme-challenge.$host" ] || return 1
	profile="$(/usr/libexec/netbird-acme/ddns "$host")" || return 1
	# The four words are a UCI section ID and three fixed registry fields.
	set -- $profile
	[ "$#" = 4 ] || return 1
	section=$1
	driver=$2
	secret="$(uci -q get "ddns.$section.password")" || return 1
	[ -n "$secret" ] || return 1
	if [ "$driver" = dns_duckdns ]; then
		# DuckDNS authenticates via a query parameter. Keep the token off argv.
		[ "$action" = add ] || value=''
		reply="$(printf %s "$secret" |
			curl -fsS --max-time 25 --retry 2 --noproxy '*' -G --data-urlencode token@- \
				--data-urlencode "domains=${host%.duckdns.org}" --data-urlencode "txt=$value" \
				--data-urlencode "clear=$([ "$action" = rm ] && echo true || echo false)" \
				https://www.duckdns.org/update)" || return 1
		[ "$reply" = OK ]
		return
	fi

	# Isolate provider globals, and keep UCI as the sole credential store.
	_readaccountconf_mutable() { :; }
	_saveaccountconf_mutable() { :; }
	_clearaccountconf_mutable() { :; }
	_clearaccountconf() { :; }
	unset CF_Token CF_Key CF_Email CF_Account_ID CF_Zone_ID GANDI_LIVEDNS_TOKEN
	if [ "$3" != - ]; then
		local "$3=$(uci -q get "ddns.$section.username")"
	fi
	local "$4=$secret"
	. "/usr/libexec/netbird-acme/dnsapi/$driver.sh"
	"${driver}_$action" "$record" "$value"
)

dns_netbird_add() {
	[ -n "$2" ] && _nb_dns add "$1" "$2"
}

dns_netbird_rm() {
	_nb_dns rm "$1" "$2"
}
