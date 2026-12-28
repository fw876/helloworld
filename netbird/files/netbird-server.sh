#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only

set -eu
umask 077

data=/etc/netbird-server
run=/var/run/netbird-server
server=/usr/bin/netbird-server

write_config() {
	cat > "$run/config.yaml.tmp" <<CONFIG
server:
  listenAddress: "$1:$port"
  exposedAddress: "$url"
  healthcheckAddress: "127.0.0.1:0"
  metricsPort: 0
  stunPorts: [$stun_port]
  authSecret: "$(cat "$data/relay-secret")"
  dataDir: "$data/"
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  reverseProxy:
    trustedPeers: ["127.0.0.1/32"]
  logLevel: "warn"
  logFile: "console"
  auth:
    issuer: "$url/oauth2"
    dashboardRedirectURIs: ["$url/nb-auth"]
    cliRedirectURIs: ["http://localhost:53000/"]
  store:
    engine: "sqlite"
    encryptionKey: "$(cat "$data/store-key")"
CONFIG
	if [ "$1" = 0.0.0.0 ]; then
		cat >> "$run/config.yaml.tmp" <<TLS
  tls:
    certFile: "$data/tls/$domain.pem"
    keyFile: "$data/tls/$domain.pem"
TLS
	fi
	mv "$run/config.yaml.tmp" "$run/config.yaml"
}

stop_setup() {
	kill "$setup_pid" 2>/dev/null || true
	wait "$setup_pid" || true
}

# Provision the owner before there is a listener reachable from the network.
setup() {
	local setup_pid token ready=0 i=0
	local api="http://127.0.0.1:$port/api"

	write_config 127.0.0.1
	NB_SETUP_PAT_ENABLED=true "$server" -c "$run/config.yaml" &
	setup_pid=$!
	trap 'stop_setup; exit 1' INT TERM
	while [ "$i" -lt 45 ] && kill -0 "$setup_pid" 2>/dev/null; do
		sleep 1
		if curl -fs --noproxy '*' -m 2 "$api/instance" | jsonfilter -e '@.setup_required' 2>/dev/null | grep -qx true; then
			ready=1
			break
		fi
		i=$((i + 1))
	done

	if [ "$ready" = 1 ]; then
		[ -s "$data/owner-password" ] || openssl rand -hex 32 > "$data/owner-password"
		token="$(printf '{"email":"admin@netbird.local","name":"NetBird","password":"%s","create_pat":true,"pat_expire_in":365}' \
			"$(cat "$data/owner-password")" | curl -fsS --noproxy '*' -m 20 \
			-H 'Content-Type: application/json' --data-binary @- "$api/setup" | jsonfilter -e '@.personal_access_token')" || token=
		if [ -n "$token" ]; then
			printf 'Authorization: Token %s\n' "$token" > "$data/authorization.tmp"
			mv "$data/authorization.tmp" "$data/authorization"
		fi
	fi
	stop_setup
	trap - INT TERM
	[ -s "$data/authorization" ] || { echo "NetBird owner initialization failed" >&2; exit 1; }
}

# Only open WAN after the combined server has bound both ports and served
# the initialized instance over verified HTTPS on loopback.
run_public() {
	local pid i=0
	"$server" -c "$run/config.yaml" &
	pid=$!
	trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true; exit 0' INT TERM
	while [ "$i" -lt 45 ] && kill -0 "$pid" 2>/dev/null; do
		sleep 1
		if curl -fs --noproxy '*' -m 2 --resolve "$domain:$port:127.0.0.1" "$url/api/instance" |
			jsonfilter -e '@.setup_required' 2>/dev/null | grep -qx false && kill -0 "$pid" 2>/dev/null; then
			if /usr/libexec/netbird-firewall "$port" "$stun_port"; then
				echo ready > "$run/firewall"
			else
				echo failed > "$run/firewall"
			fi
			printf '%s\n' "$url" > "$run/url"
			wait "$pid" || true
			break
		fi
		i=$((i + 1))
	done
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	rm -f "$run/url" "$run/firewall"
	/usr/libexec/netbird-firewall
	exit 1
}

case "$1" in
	ddns) exec /usr/libexec/netbird-acme/ddns ;;
	run)
		address=$2 port=$3 stun_port=$4 domain=${5:-}
		url="http://127.0.0.1:$port"
		mkdir -p "$data" "$run"
		chmod 0700 "$data" "$run"
		rm -f "$run/url" "$run/firewall"
		[ -s "$data/relay-secret" ] || openssl rand -hex 32 > "$data/relay-secret"
		[ -s "$data/store-key" ] || openssl rand -base64 32 > "$data/store-key"
		[ -s "$data/authorization" ] || setup
		if [ "$address" = 0.0.0.0 ]; then
			/usr/libexec/netbird-cert valid "$domain"
			url="https://$domain:$port"
			write_config "$address"
			run_public
		fi
		url="http://$address:$port"
		write_config "$address"
		printf '%s\n' "$url" > "$run/url"
		exec "$server" -c "$run/config.yaml"
		;;
	peers|key|remove)
		# A stale URL after a LAN address change must not receive our token.
		pidof netbird-server >/dev/null || exit 1
		url="$(cat "$run/url")"
		case "$url" in
			https://*)
				# Pin local API requests to loopback. Never send the PAT to a DDNS target.
				bind=--resolve
				address="${url#https://}:127.0.0.1"
				;;
			http://*)
				bind=--interface
				address="$(ubus call network.interface.lan status | jsonfilter -e '@["ipv4-address"][0].address')"
				[ "${url%:*}" = "http://$address" ] || exit 1
				;;
			*) exit 1 ;;
		esac
		api() {
			curl -fsS -m 4 "$bind" "$address" --noproxy '*' -H "@$data/authorization" \
				-H 'Content-Type: application/json' "$@"
		}
		case "$1" in
			peers) api "$url/api/peers" ;;
			key)
				api -d '{"name":"LuCI","type":"one-off","expires_in":3600,"usage_limit":1,"auto_groups":[]}' \
					"$url/api/setup-keys" | jsonfilter -e '@.key'
				;;
			remove)
				case "$2" in ''|*[!a-zA-Z0-9_-]*) exit 1 ;; esac
				api -X DELETE "$url/api/peers/$2"
				;;
		esac
		;;
	*) exit 1 ;;
esac
