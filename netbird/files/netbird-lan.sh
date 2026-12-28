#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only

# Follow the connected wt0 prefix, not the default route or routes advertised
# by other peers. An address change or profile switch can change this prefix.
set -eu
umask 077
state=/var/run/netbird-lan
fw=/usr/libexec/netbird-firewall

command -v fw4 >/dev/null || { echo unsupported > "$state"; exit 1; }

last=unknown
sync_lan() {
	local prefix
	prefix="$(ip -o -4 route show dev wt0 proto kernel scope link 2>/dev/null |
		awk '$1 ~ /^[0-9.]+\/[0-9]+$/ { print $1; exit }')"
	[ "$prefix" != "$last" ] || return 0
	if [ -n "$prefix" ]; then
		"$fw" lan "$prefix" || return 1
		echo "$prefix" > "$state"
	else
		"$fw" lan || return 1
		rm -f "$state"
	fi
	last=$prefix
}

# Subscribe before checking the current route so that a concurrent change
# cannot be missed. No periodic CLI polling while the client is idle.
pipe="$(mktemp -d /tmp/netbird-lan.XXXXXX)"
mkfifo "$pipe/events"
ip -o -4 monitor route > "$pipe/events" &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true; rm -rf "$pipe"' EXIT
trap 'exit 0' INT TERM
exec 7< "$pipe/events"
while :; do
	while ! sync_lan; do
		echo failed > "$state"
		sleep 15
	done
	while :; do
		read -r event <&7 || exit 1
		case " $event " in *" dev wt0 "*) break ;; esac
	done
done
