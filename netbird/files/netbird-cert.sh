#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only

set -u
umask 077

data=/etc/netbird-server
run=/var/run/netbird-server
acme=/usr/libexec/netbird-acme
domain=$2
auto=${3:-1}
pem="$data/tls/$domain.pem"
home="$data/acme"
dir="$home/${domain}_ecc"

# The validated name is also used as a file name, curl host and YAML string.
case "$domain" in ''|*[!a-z0-9.-]*) exit 1 ;; esac
[ "${#domain}" -le 240 ] && printf '%s\n' "$domain" |
	grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' || exit 1

valid() {
	local pub
	[ -s "$1" ] && openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt \
		-untrusted "$1" -verify_hostname "$domain" -purpose sslserver "$1" >/dev/null 2>&1 || return 1
	pub="$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null)" || return 1
	[ -n "$pub" ] && [ "$pub" = "$(openssl pkey -in "$1" -passin pass: -pubout 2>/dev/null)" ]
}

state() {
	printf '%s\n' "$1" > "$run/cert-status"
}

# A single atomic rename publishes the matching key and full chain together.
# Go's tls.LoadX509KeyPair accepts a PEM bundle for both arguments.
install_cert() {
	local tmp="$run/tls.new"
	cat "$dir/fullchain.cer" "$dir/$domain.key" > "$tmp" && valid "$tmp" || {
		rm -f "$tmp"
		return 1
	}
	# Also recover a completed renewal interrupted before the last rename.
	if ! cmp -s "$tmp" "$pem"; then
		cp "$tmp" "$pem.new" && chmod 600 "$pem.new" && cmp -s "$tmp" "$pem.new" &&
			mv -f "$pem.new" "$pem" || { rm -f "$pem.new" "$tmp"; return 1; }
	fi
	rm -f "$tmp"
}

renew() {
	local rc=0
	"$acme/ddns" "$domain" >/dev/null || { state ddns; return 1; }
	if [ -s "$dir/$domain.conf" ] && [ -s "$dir/fullchain.cer" ]; then
		state renewing
		set -- --renew --ecc
	else
		state issuing
		set -- --issue --keylength ec-384 --dns dns_netbird --dnssleep 90
	fi

	# acme.sh returns 2 when the scheduled renewal is not due yet.
	timeout 900 sh "$acme/acme.sh" --home "$acme" --config-home "$home" \
		--server letsencrypt -d "$domain" "$@" >/dev/null 2>&1 || rc=$?
	{ [ "$rc" = 0 ] || [ "$rc" = 2 ]; } && install_cert || {
		state failed
		return 1
	}
}

check() {
	local ok=1
	if [ "$auto" = 1 ]; then
		renew || ok=0
		sed -n "s/^Le_NextRenewTime='\([0-9]*\)'$/\1/p" "$dir/$domain.conf" 2>/dev/null > "$run/renew-at"
	else
		rm -f "$run/renew-at"
	fi
	if valid "$pem"; then
		openssl x509 -in "$pem" -noout -enddate | cut -d= -f2- > "$run/expires"
		[ "$ok" = 0 ] || state valid
	else
		rm -f "$run/expires"
		[ "$ok" = 0 ] || state invalid
		return 1
	fi
	[ "$ok" = 1 ]
}

case "$1" in
	valid) valid "$pem"; exit $? ;;
	check|watch) ;;
	*) exit 1 ;;
esac

mkdir -p "$run" "$data/tls" "$home" || exit 1
chmod 0700 "$run" "$data" "$data/tls" "$home" || exit 1
exec 9>"$run/cert.lock"
flock -w 10 9 || exit 1
[ "$1" = watch ] || { check; exit $?; }

# procd reloads the server only when the validated PEM or its settings change.
sleeper=
trap '[ -z "$sleeper" ] || kill "$sleeper" 2>/dev/null; exit 0' INT TERM
while :; do
	delay=43200
	check || { delay=3600; logger -t netbird-server "TLS check failed for $domain ($(cat "$run/cert-status"))"; }
	/etc/init.d/netbird-server reload 9>&-
	sleep "$delay" 9>&- &
	sleeper=$!
	wait "$sleeper"
	sleeper=
done
