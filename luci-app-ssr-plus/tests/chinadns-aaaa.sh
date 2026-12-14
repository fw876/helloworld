#!/bin/sh
# Verify chinadns-ng only drops AAAA when the IPv6 proxy is off and filter_aaaa=1,
# and that the proxy-side instance honours chinadns_ng_proto (unset = TCP).
# Runs the real start_dns() / get_filter_aaaa() from init.d with stubbed helpers.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
init="$here/../root/etc/init.d/shadowsocksr"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

extract() { awk -v f="$1" '$0 ~ "^"f"\\(\\) \\{" {p=1} p {print} p && /^}/ {exit}' "$init"; }
{ for f in ipv6_enabled get_filter_aaaa chinadns_ng_no_ipv6_arg chinadns_ng_trust_args start_chinadns_ng_proxy start_dns; do extract $f; done; } > "$tmp/funcs.sh"

fail=0
check() { # name v6 filter run_mode tables expect_regex reject_regex
	out=$(PROTO=${PROTO:-} TF=${TF:-8.8.4.4:53} V6=$2 FILTER=$3 MODE=$4 TABLES=$5 TMPD=$tmp sh -c '
		NAME=shadowsocksr GLOBAL_SERVER=s dns_port=5335 tmp_dns_port=300 china_dns_port=5333
		USE_TABLES=$TABLES TMP_DNSMASQ_PATH=$TMPD TMP_PATH=$TMPD
		uci_get_by_type() {
			case "$2" in
			ipv6_support) echo "$V6" ;; pdnsd_enable) echo 6 ;; chinadns_forward) echo 223.5.5.5 ;;
			chinadns_ng_tunnel_forward) echo "$TF" ;; chinadns_ng_proto) echo "${PROTO:-${3:-}}" ;; apple_optimization) echo 0 ;; *) echo "${3:-}" ;;
			esac
		}
		uci() { [ "$*" = "get shadowsocksr.@global[0].filter_aaaa" ] && echo "$FILTER"; }
		uci_get_by_name() { echo v2ray; }; normalize_run_mode() { echo "$MODE"; }
		add_dns_into_ipset() { :; }; echolog() { :; }; is_finded() { return 0; }
		first_type() { echo "$1"; }; ifstatus() { :; }; jsonfilter() { :; }
		ln_start_bin() { shift; echo "$*"; }
		. "$TMPD/funcs.sh"; start_dns' | grep '^chinadns-ng')
	if ! printf '%s\n' "$out" | grep -Eq -- "$6" || printf '%s\n' "$out" | grep -Eq -- "$7"; then
		printf 'FAIL: %s\n%s\n' "$1" "$out"; fail=1
	else
		printf 'PASS: %s\n' "$1"
	fi
}

# IPv6 proxy on: no -N anywhere, even if filter_aaaa=1 is still stored.
check "v6 on, gfw" 1 1 gfw nftables ' -t tcp://8\.8\.4\.4#53 --filter-qtype' ' -N( |$)'
check "v6 on, router nft" 1 1 router nftables '-6 inet@ss_spec@china6' ' -N( |$)'
check "v6 on, router ipt" 1 1 router iptables '-4 china -6 china6' ' -N( |$)'
# IPv6 proxy off: honour filter_aaaa.
check "v6 off, filter 1, gfw" 0 1 gfw nftables 'tcp://8\.8\.4\.4#53 -N --filter-qtype' '^$'
check "v6 off, filter 1, router" 0 1 router nftables 'china -N -p 3' '-6 '
check "v6 off, filter 0, gfw" 0 0 gfw nftables ' -t tcp://8\.8\.4\.4#53 --filter-qtype' ' -N( |$)'
check "v6 off, filter 0, router" 0 0 router nftables '-6 inet@ss_spec@china6' ' -N( |$)'
# Multiple upstreams, spaces and a missing port all become TCP upstreams.
TF='8.8.4.4:53, 1.1.1.1' check "tcp multi upstream" 0 0 gfw nftables '-t tcp://8\.8\.4\.4#53 -t tcp://1\.1\.1\.1#53 --filter' '(-t [0-9])|udp://'
# Explicit protocol choices from the LuCI option.
PROTO=none check "proto none" 0 0 gfw nftables '-t 8\.8\.4\.4#53 --filter' '://'
PROTO=udp check "proto udp" 0 0 gfw nftables '-t udp://8\.8\.4\.4#53 --filter' 'tcp://'
PROTO=tls check "proto tls" 0 0 gfw nftables '-t tls://8\.8\.4\.4#853 --filter' '#53'
exit $fail
