#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only

# Change only the NetBird sections, with a private UCI delta directory.
set -eu
umask 077

exec 8>/var/lock/netbird-firewall.lock
flock -w 10 8
tmp="$(mktemp -d /tmp/netbird-firewall.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT

cfg() {
	uci -q -t "$tmp" "$@"
}

# No options means remove. Keep identical rules in place across restarts.
section() {
	local key="firewall.$1" type="$2" name="$3" option changed=0
	shift 3
	if cfg get "$key" >/dev/null; then
		[ "$(cfg get "$key")" = "$type" ] && [ "$(cfg get "$key.name")" = "$name" ] || {
			echo "NetBird refuses to overwrite $key" >&2
			exit 1
		}
		if [ "$#" = 0 ]; then
			cfg delete "$key"
			return
		fi
		for option in "$@"; do
			[ "$(cfg get "$key.${option%%=*}")" = "${option#*=}" ] || changed=1
		done
		[ "$changed" = 0 ] && [ "$(cfg get "$key.enabled" || echo 1)" = 1 ] && return 0
		cfg delete "$key"
	fi
	[ "$#" != 0 ] || return 0
	cfg set "$key=$type"
	cfg set "$key.name=$name"
	for option in "$@"; do
		cfg set "$key.$option"
	done
}

[ -z "$(uci -q changes firewall)" ] || { echo 'Pending firewall changes' >&2; exit 1; }
cp -p /etc/config/firewall "$tmp/original"
case "${1:-}" in
	lan)
		if [ "$#" = 1 ]; then
			section netbird_lan rule NetBird-LAN
			section netbird_masq nat NetBird-Masquerade
		else
			printf '%s\n' "$2" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}/([1-9]|[12][0-9]|3[0-2])$' || exit 1
			# fw4 resolves src_ip=lan from netifd on every firewall reload.
			set -- family=ipv4 proto=all src_ip=lan "dest_ip=$2" device=wt0
			section netbird_lan rule NetBird-LAN src=lan 'dest=*' direction=out target=ACCEPT "$@"
			section netbird_masq nat NetBird-Masquerade 'src=*' target=MASQUERADE "$@"
		fi
		;;
	'')
		section netbird_management rule NetBird-Management
		section netbird_stun rule NetBird-STUN
		;;
	*)
		[ "$#" = 2 ] || exit 1
		for port in "$@"; do
			case "$port" in ''|*[!0-9]*) exit 1 ;; esac
			[ "$port" -gt 0 ] && [ "$port" -le 65535 ] || exit 1
		done
		section netbird_management rule NetBird-Management src=wan proto=tcp "dest_port=$1" target=ACCEPT
		section netbird_stun rule NetBird-STUN src=wan proto=udp "dest_port=$2" target=ACCEPT
		;;
esac
[ -n "$(cfg changes firewall)" ] || exit 0
cmp -s "$tmp/original" /etc/config/firewall && [ -z "$(uci -q changes firewall)" ] || exit 1
cfg commit firewall
cp -p /etc/config/firewall "$tmp/applied"
if { ! command -v fw4 >/dev/null || fw4 check; } && /etc/init.d/firewall reload; then
	exit 0
fi
# Revert our change only if nobody else has edited the file in the meantime.
if cmp -s "$tmp/applied" /etc/config/firewall; then
	cp -p "$tmp/original" /etc/config/firewall
	/etc/init.d/firewall reload
fi
exit 1
