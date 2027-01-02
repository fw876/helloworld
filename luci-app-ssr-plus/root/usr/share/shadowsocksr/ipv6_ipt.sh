#!/bin/sh
# IPv6 iptables rules, sourced by ssr-rules.
# DNS sets are shared by TCP and UDP.

IP6TABLES="${IP6TABLES:-ip6tables}"
IP6TABLES_SAVE="${IP6TABLES_SAVE:-${IP6TABLES}-save}"
IP6TABLES_RESTORE="${IP6TABLES_RESTORE:-${IP6TABLES}-restore}"
# ASCII code for SSRP.Use whatever,just not the same.
FWMARK="${FWMARK:-0x53535250}"

# Create or flush a custom chain.
ipv6_ipt_chain() {
	local table="$1" chain="$2"
	"$IP6TABLES" -w -t "$table" -N "$chain" 2>/dev/null ||
		"$IP6TABLES" -w -t "$table" -F "$chain"
}

# Add a rule only when it does not already exist.
ipv6_ipt_add() {
	local table="$1" chain="$2"
	shift 2
	"$IP6TABLES" -w -t "$table" -C "$chain" "$@" 2>/dev/null ||
		"$IP6TABLES" -w -t "$table" -A "$chain" "$@"
}

# Install the SSR-Plus jump at position 1 of a built-in chain.
# Remove stale copies first so an old appended hook cannot remain behind other rules.
ipv6_ipt_hook() {
	local table="$1" chain="$2" target="$3"

	while "$IP6TABLES" -w -t "$table" -C "$chain" \
		-m comment --comment "_SS_SPEC6_RULE_" -j "$target" 2>/dev/null; do
		"$IP6TABLES" -w -t "$table" -D "$chain" \
			-m comment --comment "_SS_SPEC6_RULE_" -j "$target" || return 1
	done

	"$IP6TABLES" -w -t "$table" -I "$chain" 1 \
		-m comment --comment "_SS_SPEC6_RULE_" -j "$target"
}

ipv6_policy_route() {
	ip -6 rule show 2>/dev/null | grep -q "999:.*fwmark ${FWMARK}.*lookup 999" ||
		ip -6 rule add fwmark "$FWMARK" table 999 priority 999 || return 1
	ip -6 route replace local ::/0 dev lo table 999 || return 1
	return 0
}

ipv6_policy_cleanup() {
	while ip -6 rule del fwmark "$FWMARK" table 999 priority 999 2>/dev/null; do :; done
	ip -6 route del local ::/0 dev lo table 999 2>/dev/null
	return 0
}

# Add IPv6 addresses to an ipset.
ipv6_set_elements() {
	local setname="$1" address
	shift

	for address in "$@"; do
		case "$address" in
		*:*)
			ipset add "$setname" "$address" -exist || return 1
			;;
		esac
	done
}

# Create IPv6 ipsets.
ipv6_sets_create() {
	local setname

	# nftables interval sets -> ipset hash:net.
	for setname in china6 whitelist6 blacklist6 fplan6 bplan6 gmlan6 lan_ac6 servers6 local6; do
		ipset create "$setname" hash:net family inet6 -exist || return 1
		ipset flush "$setname" || return 1
	done

	# nftables sets without interval flag -> hash:ip.
	for setname in gfwlist6 whitelist_domain6 blacklist_domain6; do
		ipset create "$setname" hash:ip family inet6 -exist || return 1
		ipset flush "$setname" || return 1
	done

	return 0
}

# Add the common IPv6 policy rules.
# Arguments: table chain target [runmode]
ipv6_policy_rules() {
	local table="$1" chain="$2" target="$3"
	local runmode="${4:-${RUNMODE:-router}}"

	# meta mark 255 return
	ipv6_ipt_add "$table" "$chain" -m mark --mark 255 -j RETURN || return 1
	# fib daddr type local return
	ipv6_ipt_add "$table" "$chain" -m addrtype --dst-type LOCAL -j RETURN || return 1
	# ip6 daddr @local6 return
	ipv6_ipt_add "$table" "$chain" -m set --match-set local6 dst -j RETURN || return 1
	# ip6 daddr @servers6 return
	ipv6_ipt_add "$table" "$chain" -m set --match-set servers6 dst -j RETURN || return 1
	# ip6 daddr @blacklist6 / @blacklist_domain6 goto target
	ipv6_ipt_add "$table" "$chain" -m set --match-set blacklist6 dst -g "$target" || return 1
	ipv6_ipt_add "$table" "$chain" -m set --match-set blacklist_domain6 dst -g "$target" || return 1
	# ip6 daddr @whitelist6 return
	ipv6_ipt_add "$table" "$chain" -m set --match-set whitelist6 dst -j RETURN || return 1
	# ip6 daddr @whitelist_domain6 return
	ipv6_ipt_add "$table" "$chain" -m set --match-set whitelist_domain6 dst -j RETURN || return 1
	# ip6 saddr @fplan6 goto target
	ipv6_ipt_add "$table" "$chain" -m set --match-set fplan6 src -g "$target" || return 1
	# ip6 saddr @bplan6 return
	ipv6_ipt_add "$table" "$chain" -m set --match-set bplan6 src -j RETURN || return 1

	case "$runmode" in
	gfw)
		ipv6_ipt_add "$table" "$chain" -m set --match-set china6 dst -j RETURN || return 1
		ipv6_ipt_add "$table" "$chain" -m set --match-set gfwlist6 dst -g "$target" || return 1
		ipv6_ipt_add "$table" "$chain" -m set --match-set gmlan6 src -g "$target" || return 1
		;;

	router)
		# Empty RUNMODE is treated as "router" so that a caller
		# that forgot to initialise the variable does not force a
		# rollback of otherwise valid rules.
		ipv6_ipt_add "$table" "$chain" -m set --match-set china6 dst -j RETURN || return 1
		ipv6_ipt_add "$table" "$chain" -m set --match-set gmlan6 src -m set ! --match-set china6 dst -g "$target" || return 1
		ipv6_ipt_add "$table" "$chain" -g "$target" || return 1
		;;

	all)
		ipv6_ipt_add "$table" "$chain" -g "$target" || return 1
		;;

	*)
		loger 3 "Unsupported IPv6 run mode: $runmode"
		return 1
		;;
	esac

	return 0
}

# Install the LAN interface hook.
ipv6_lan_hook() {
	local table="$1" chain="$2" proto="$3" target="$4"
	local match="" name ifname

	case "${LAN_AC_IP%%${LAN_AC_IP#?}}" in
	w|W) match="-m set --match-set lan_ac6 src" ;;
	b|B) match="-m set ! --match-set lan_ac6 src" ;;
	esac

	if [ -z "$Interface" ]; then
		ipv6_ipt_add "$table" "$chain" -p "$proto" $match -j "$target" || return 1
	else
		for name in $Interface; do
			ifname=""
			ifname=$(get_real_ifname "$name")
			[ -n "$ifname" ] || ifname=$(uci -P /var/state -q get "network.$name.ifname" 2>/dev/null)
			[ -n "$ifname" ] || ifname=$(uci -P /var/state -q get "network.$name.device" 2>/dev/null)
			[ -n "$ifname" ] || continue
			ipv6_ipt_add "$table" "$chain" ${ifname:+-i "$ifname"} -p "$proto" $match -j "$target" || return 1
		done
	fi

	return 0
}

# Generate and install IPv6 iptables rules.
ipv6_rules_generate() {
	local sid host address ports resolved

	ipv6_sets_create || {
		loger 3 "Failed to create IPv6 ipsets"
		return 1
	}

	# local6
	for address in ::/128 ::1/128 ::ffff:0:0/96 64:ff9b:1::/48 100::/64 2001:db8::/32 fc00::/7 fe80::/10 ff00::/8; do
		ipset add local6 "$address" -exist || return 1
	done

	# china6: batch load with `ipset restore`, avoid per-line forks.
	if [ -s /etc/ssrplus/china6_ssr.txt ]; then
		{
			awk '
				{
					sub(/#.*/, "")
					gsub(/[[:space:]]/, "")
					if (index($0, ":") > 0)
						printf "%s\n", "add china6 " $0
				}
			' /etc/ssrplus/china6_ssr.txt
		} | ipset restore -exist || return 1
	fi

	# User-defined IPv6 address sets.
	ipv6_set_elements whitelist6 $WAN_BP_IP || return 1
	ipv6_set_elements blacklist6 $WAN_FW_IP || return 1
	ipv6_set_elements fplan6 $LAN_FP_IP || return 1
	ipv6_set_elements bplan6 $LAN_BP_IP || return 1
	ipv6_set_elements gmlan6 $LAN_GM_IP || return 1
	ipv6_set_elements lan_ac6 ${LAN_AC_IP#?} || return 1

	# Proxy server IPv6 addresses.
	for sid in \
		"$(uci_get_by_type global global_server)" \
		"$(uci_get_by_type global udp_relay_server)"; do
		host=$(uci_get_by_name "$sid" server)
		host="${host#\[}"
		host="${host%\]}"

		[ -n "$host" ] || continue

		case "$host" in
		*:*)
			ipv6_set_elements servers6 "$host" || return 1
			;;
		*)
			resolved=$(resolveip -6 -t 3 "$host" 2>/dev/null) || resolved=""
			for address in $resolved; do
				ipv6_set_elements servers6 "$address" || return 1
			done
			;;
		esac
	done

	# Original PROXY_PORTS format:
	# -m multiport --dports 80,443,1000:2000
	ports=$(printf '%s' "$PROXY_PORTS" | sed 's/^[[:space:]]*-m multiport --dports[[:space:]]*//; s/^[[:space:]]*//; s/[[:space:]]*$//')

	# Create custom chains.
	ipv6_ipt_chain nat SS_SPEC6_PREROUTING || return 1
	ipv6_ipt_chain nat SS_SPEC6_TCP || return 1
	ipv6_ipt_chain nat SS_SPEC6_REDIRECT || return 1
	# SS_SPEC6_MANGLE is the PREROUTING dispatcher.
	# SS_SPEC6_UDP contains policy matching; SS_SPEC6_UDP_PROXY is the
	# original nft ss_spec6_udp_proxy action chain (MARK/TPROXY or DROP).
	ipv6_ipt_chain mangle SS_SPEC6_MANGLE || return 1
	ipv6_ipt_chain mangle SS_SPEC6_UDP || return 1
	ipv6_ipt_chain mangle SS_SPEC6_UDP_PROXY || return 1

	# Install PREROUTING hooks.
	ipv6_ipt_hook nat PREROUTING SS_SPEC6_PREROUTING || return 1
	ipv6_ipt_hook mangle PREROUTING SS_SPEC6_MANGLE || return 1

	# TCP REDIRECT.
	if [ -n "$ports" ]; then
		ipv6_ipt_add nat SS_SPEC6_REDIRECT -p tcp -m multiport ! --dports "$ports" -j RETURN || return 1
	fi

	ipv6_ipt_add nat SS_SPEC6_REDIRECT -p tcp -j REDIRECT --to-ports "$local_port" || return 1
	ipv6_policy_rules nat SS_SPEC6_TCP SS_SPEC6_REDIRECT || return 1
	ipv6_lan_hook nat SS_SPEC6_PREROUTING tcp SS_SPEC6_TCP || return 1

	# TCP OUTPUT.
	if [ "$OUTPUT" = "1" ] || [ "$OUTPUT" = "2" ]; then
		ipv6_ipt_chain nat SS_SPEC6_OUTPUT || return 1
		ipv6_ipt_hook nat OUTPUT SS_SPEC6_OUTPUT || return 1
		if [ "$OUTPUT" = "2" ]; then
			ipv6_ipt_add nat SS_SPEC6_OUTPUT -m mark --mark 255 -j RETURN || return 1
			ipv6_ipt_add nat SS_SPEC6_OUTPUT -m addrtype --dst-type LOCAL -j RETURN || return 1
			ipv6_ipt_add nat SS_SPEC6_OUTPUT -m set --match-set local6 dst -j RETURN || return 1
			ipv6_ipt_add nat SS_SPEC6_OUTPUT -m set --match-set servers6 dst -j RETURN || return 1
			ipv6_ipt_add nat SS_SPEC6_OUTPUT -p tcp -j SS_SPEC6_REDIRECT || return 1
		else
			ipv6_ipt_add nat SS_SPEC6_OUTPUT -p tcp -j SS_SPEC6_TCP || return 1
		fi
	fi

	# UDP rules can be disabled independently.
	[ "$DISABLE_UDP_RULES" = "1" ] && return 0

	# Match the nft PREROUTING order: DNS bypass must precede the
	# already-marked UDP dispatch and the LAN-interface policy hooks.
	ipv6_ipt_add mangle SS_SPEC6_MANGLE -p udp --dport 53 -j RETURN || return 1

	if [ -n "$TPROXY" ]; then
		# Exclude UDP ports outside PROXY_PORTS.
		if [ -n "$ports" ]; then
			ipv6_ipt_add mangle SS_SPEC6_UDP_PROXY -p udp -m multiport ! --dports "$ports" -j RETURN || return 1
		fi
		# Set packet mark and TPROXY.
		ipv6_ipt_add mangle SS_SPEC6_UDP_PROXY -p udp -j MARK --set-xmark "${FWMARK}" || return 1
		ipv6_ipt_add mangle SS_SPEC6_UDP_PROXY -p udp -j TPROXY --on-ip :: --on-port "$LOCAL_PORT" || return 1
		# Only packets with the proxy mark enter the UDP proxy chain.
		ipv6_ipt_add mangle SS_SPEC6_MANGLE -p udp -m mark --mark "${FWMARK}" -j SS_SPEC6_UDP_PROXY || return 1
	else
		# Without TPROXY, reject UDP QUIC.
		ipv6_ipt_add mangle SS_SPEC6_UDP_PROXY -p udp --dport 443 -j DROP || return 1
	fi

	ipv6_policy_rules mangle SS_SPEC6_UDP SS_SPEC6_UDP_PROXY || return 1
	ipv6_lan_hook mangle SS_SPEC6_MANGLE udp SS_SPEC6_UDP || return 1

	# UDP OUTPUT TPROXY.
	if [ -n "$TPROXY" ] && { [ "$OUTPUT" = "1" ] || [ "$OUTPUT" = "2" ]; }; then
		ipv6_ipt_chain mangle SS_SPEC6_UDP_OUTPUT || return 1
		ipv6_ipt_chain mangle SS_SPEC6_UDP_MARK || return 1
		ipv6_ipt_chain mangle SS_SPEC6_UDP_LOCAL || return 1
		ipv6_ipt_hook mangle OUTPUT SS_SPEC6_UDP_OUTPUT || return 1
		# DNS bypass.
		ipv6_ipt_add mangle SS_SPEC6_UDP_OUTPUT -p udp --dport 53 -j RETURN || return 1
		ipv6_ipt_add mangle SS_SPEC6_UDP_OUTPUT -p udp -j SS_SPEC6_UDP_LOCAL || return 1
		# Exclude UDP ports outside PROXY_PORTS.
		if [ -n "$ports" ]; then
			ipv6_ipt_add mangle SS_SPEC6_UDP_MARK -p udp -m multiport ! --dports "$ports" -j RETURN || return 1
		fi
		# Mark locally generated UDP packets.
		ipv6_ipt_add mangle SS_SPEC6_UDP_MARK -p udp -j MARK --set-xmark "${FWMARK}" || return 1
		ipv6_ipt_add mangle SS_SPEC6_UDP_MARK -p udp -j RETURN || return 1

		# OUTPUT=2 uses global proxy mode without changing caller scope.
		if [ "$OUTPUT" = "2" ]; then
			ipv6_policy_rules mangle SS_SPEC6_UDP_LOCAL SS_SPEC6_UDP_MARK all || return 1
		else
			ipv6_policy_rules mangle SS_SPEC6_UDP_LOCAL SS_SPEC6_UDP_MARK || return 1
		fi
	fi

	return 0
}

# Remove SSR-Plus IPv6 hooks from built-in chains and delete SS_SPEC6_* chains.
ipv6_rules_cleanup() {
	[ "${IPV6_IPTABLES:-0}" = "1" ] || return 0
	local rc=0 table rules chain chains hook hook_chain target setname

	for hook in \
		"nat:PREROUTING:SS_SPEC6_PREROUTING" \
		"nat:OUTPUT:SS_SPEC6_OUTPUT" \
		"mangle:PREROUTING:SS_SPEC6_MANGLE" \
		"mangle:OUTPUT:SS_SPEC6_UDP_OUTPUT"; do
		table=${hook%%:*}
		target=${hook##*:}
		hook_chain=${hook#*:}
		hook_chain=${hook_chain%:*}

		while "$IP6TABLES" -w -t "$table" -C "$hook_chain" -m comment --comment "_SS_SPEC6_RULE_" -j "$target" 2>/dev/null; do
			"$IP6TABLES" -w -t "$table" -D "$hook_chain" -m comment --comment "_SS_SPEC6_RULE_" -j "$target" 2>/dev/null || {
				loger 4 "Failed to remove $table/$hook_chain hook to $target"
				rc=1
				break
			}
		done
	done

	for table in nat mangle; do
		rules=$("$IP6TABLES_SAVE" -t "$table" 2>/dev/null) || {
			loger 4 "Failed to dump ip6tables $table rules"
			rc=1
			continue
		}

		chains=$(printf '%s\n' "$rules" | awk '/^:SS_SPEC6_/{print substr($1,2)}')

		for chain in $chains; do
			"$IP6TABLES" -w -t "$table" -F "$chain" 2>/dev/null || {
				loger 4 "Failed to flush ip6tables $table chain $chain"
				rc=1
			}
		done

		for chain in $chains; do
			"$IP6TABLES" -w -t "$table" -X "$chain" 2>/dev/null || {
				loger 4 "Failed to delete ip6tables $table chain $chain"
				rc=1
			}
		done
	done

	for setname in \
		china6 whitelist6 blacklist6 fplan6 bplan6 gmlan6 lan_ac6 servers6 local6 \
		gfwlist6 whitelist_domain6 blacklist_domain6; do
		if ipset list -name 2>/dev/null | grep -Fxq "$setname"; then
			ipset -F "$setname" 2>/dev/null || {
				loger 4 "Failed to flush IPv6 ipset $setname"
				rc=1
			}
			ipset -X "$setname" 2>/dev/null || {
				loger 4 "Failed to destroy IPv6 ipset $setname"
				rc=1
			}
		fi
	done

	return "$rc"
}

# Append ephemeral IPv6 SS_SPEC6_* restore rules to $FWI for firewall reload.
# Removed when SSR-Plus stops rather than persisted permanently.
ipv6_gen_include() {
	[ -n "$FWI" ] || return 0
	ipv6_enabled || return 0
	[ "${IPV6_IPTABLES:-0}" = "1" ] || return 0

	local nat_rules mangle_rules

	extract_rules() {
		local table="$1" rules_file rc
		rules_file=$(mktemp /tmp/ssr-ip6-save.XXXXXX) || return 1
		if ! "$IP6TABLES_SAVE" -t "$table" > "$rules_file"; then
			rm -f "$rules_file"
			return 1
		fi
		printf '*%s\n' "$table"
		awk '
			/SS_SPEC6_/ {
				if ($1 == "-A" && ($2 == "OUTPUT" || $2 == "PREROUTING")) {
					chain = $2
					position = ++count[chain]
					$1 = "-I"
					printf "%s %s %d", $1, chain, position
					for (i = 3; i <= NF; i++) printf " %s", $i
					printf "\n"
				} else {
					print
				}
			}
		' "$rules_file"
		rc=$?
		rm -f "$rules_file"
		[ "$rc" -eq 0 ] || return "$rc"
		printf 'COMMIT\n'
	}

	nat_rules=$(extract_rules nat) || return 1
	mangle_rules=$(extract_rules mangle) || return 1

	cat <<-EOF >>"$FWI"
		"$IP6TABLES_SAVE" -c | grep -v 'SS_SPEC6_' | "$IP6TABLES_RESTORE" -w -c
		"$IP6TABLES_RESTORE" -w -n <<'EOT'
		$nat_rules
		$mangle_rules
		EOT
	EOF
}

ipv6_rules_apply() {
	[ "$USE_NFT" = "1" ] && return 0
	ipv6_enabled || return 0

	if [ "${IPV6_IPTABLES:-0}" != "1" ]; then
		loger 3 "ip6tables not available, skip IPv6 rules"
		return 0
	fi

	if ! ipv6_rules_generate; then
		loger 3 "Failed to install IPv6 iptables rules, rolling back"
		ipv6_rules_cleanup
		ipv6_policy_cleanup
		return 1
	fi

	if [ -n "$TPROXY" ] && [ "$DISABLE_UDP_RULES" != "1" ]; then
		if ! ipv6_policy_route; then
			loger 3 "Failed to configure IPv6 policy routing, rolling back"
			ipv6_rules_cleanup
			ipv6_policy_cleanup
			return 1
		fi
	fi

	return 0
}
