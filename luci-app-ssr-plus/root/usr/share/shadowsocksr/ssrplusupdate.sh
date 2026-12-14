#!/bin/sh
LOCK_FILE="/var/lock/ssrplusupdate.lock"
LOOP_STAMP="/var/run/ssrplusupdate.loop"
MODE="$(uci -q get shadowsocksr.@server_subscribe[0].config_auto_update_mode 2>/dev/null || echo 0)"

mkdir -p /var/lock
exec 9>"$LOCK_FILE"
flock -n 9 || exit 0

if [ "$1" = "loop" ]; then
	[ "$(uci -q get shadowsocksr.@server_subscribe[0].auto_update 2>/dev/null || echo 0)" = "1" ] || exit 0
	[ "$MODE" = "1" ] || exit 0

	INTERVAL="$(uci -q get shadowsocksr.@server_subscribe[0].config_update_interval 2>/dev/null || echo 60)"
	case "$INTERVAL" in
		''|*[!0-9]*)
			INTERVAL=60
		;;
	esac
	[ "$INTERVAL" -gt 0 ] 2>/dev/null || INTERVAL=60

	NOW="$(date +%s)"
	LAST_RUN=0
	[ -f "$LOOP_STAMP" ] && LAST_RUN="$(cat "$LOOP_STAMP" 2>/dev/null || echo 0)"
	case "$LAST_RUN" in
		''|*[!0-9]*)
			LAST_RUN=0
		;;
	esac

	if [ $((NOW - LAST_RUN)) -lt $((INTERVAL * 60)) ]; then
		exit 0
	fi
fi

/usr/bin/lua /usr/share/shadowsocksr/update.lua 9>&-
sleep 2s
CHINA_IP_FILE="/var/etc/ssrplus/china_ssr.txt"
[ -f "$CHINA_IP_FILE" ] || CHINA_IP_FILE="/etc/ssrplus/china_ssr.txt"
if [ -f "$CHINA_IP_FILE" ]; then
	if command -v fw4 >/dev/null 2>&1 && command -v nft >/dev/null 2>&1; then
		nft list table inet ss_spec >/dev/null 2>&1 && SKIP_INET=0 /usr/share/shadowsocksr/chinaipset.sh "$CHINA_IP_FILE" 9>&-
	elif command -v ipset >/dev/null 2>&1; then
		ipset list china >/dev/null 2>&1 && /usr/share/shadowsocksr/chinaipset.sh "$CHINA_IP_FILE" 9>&-
	fi
fi
sleep 2s
/usr/bin/lua /usr/share/shadowsocksr/subscribe.lua 9>&-

if [ "$1" = "loop" ]; then
	date +%s > "$LOOP_STAMP"
fi
