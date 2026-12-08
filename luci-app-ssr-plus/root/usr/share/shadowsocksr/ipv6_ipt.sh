#!/bin/sh
# IPv6 iptables rules, sourced by ssr-rules.
# DNS sets are shared by TCP and UDP.

IP6TABLES="${IP6TABLES:-ip6tables}"
IP6TABLES_SAVE="${IP6TABLES_SAVE:-${IP6TABLES}-save}"
IP6TABLES_RESTORE="${IP6TABLES_RESTORE:-${IP6TABLES}-restore}"
# ASCII code for SSRP.Use whatever,just not the same.
FWMARK="${FWMARK:-0x53535250}"

# fake-ip6 地址池，必须与 clash_yaml.lua 的 dns.fake-ip-range6 一致。
# 不能使用 fc00::/7（ULA）范围内的地址，因为 local6 集合会 RETURN 掉 ULA 流量，
# 而 mihomo 默认的 fdfe:dcba:9876::/48 正好落在 ULA 内。
FAKE_IP6_RANGE="${FAKE_IP6_RANGE:-2001:2::/64}"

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

# Install a jump from a built-in chain to a custom chain.
ipv6_ipt_hook() {
	local table="$1" chain="$2" target="$3"
	ipv6_ipt_add "$table" "$chain" -m comment --comment "_SS_SPEC6_RULE_" -j "$target"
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
	for setname in gfwlist6 whitelist_domain6; do
		ipset create "$setname" hash:ip family inet6 -exist || return 1
		ipset flush "$setname" || return 1
	done

	return 0
}

# Add the common IPv6 policy rules.
# Arguments: table chain target [runmode]
ipv6_policy_rules() {
	local table="$1" chain="$2" target="$3"
	local runmode="${4:-$RUNMODE}"

	# meta mark 255 return
	ipv6_ipt_add "$table" "$chain" -m mark --mark 255 -j RETURN || return 1
	# fib daddr type local return
	ipv6_ipt_add "$table" "$chain" -m addrtype --dst-type LOCAL -j RETURN || return 1
	# ip6 daddr @local6 return
	ipv6_ipt_add "$table" "$chain" -m set --match-set local6 dst -j RETURN || return 1
	# ip6 daddr @servers6 return
	ipv6_ipt_add "$table" "$chain" -m set --match-set servers6 dst -j RETURN || return 1
	# ip6 daddr @blacklist6 goto target
	ipv6_ipt_add "$table" "$chain" -m set --match-set blacklist6 dst -g "$target" || return 1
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
			ifname=$(uci -P /var/state -q get "network.$name.ifname" 2>/dev/null)
			[ -n "$ifname" ] || ifname=$(uci -P /var/state -q get "network.$name.device" 2>/dev/null)
			[ -n "$ifname" ] || continue
			ipv6_ipt_add "$table" "$chain" ${ifname:+-i "$ifname"} -p "$proto" $match -j "$target" || return 1
		done
	fi

	return 0
}

# Install a fake-ip6 rule that must precede policy rules.
# Arguments: table chain proto [remaining rule args...]
ipv6_fake_ip6_rule() {
	local table="$1" chain="$2" proto="$3"
	shift 3
	local fake_match="" name ifname

	case "${LAN_AC_IP%%${LAN_AC_IP#?}}" in
	w|W) fake_match="-m set --match-set lan_ac6 src" ;;
	b|B) fake_match="-m set ! --match-set lan_ac6 src" ;;
	esac

	if [ -z "$Interface" ]; then
		ipv6_ipt_add "$table" "$chain" -p "$proto" $fake_match "$@" || return 1
	else
		for name in $Interface; do
			ifname=$(uci -P /var/state -q get "network.$name.ifname" 2>/dev/null)
			[ -n "$ifname" ] || ifname=$(uci -P /var/state -q get "network.$name.device" 2>/dev/null)
			[ -n "$ifname" ] || continue
			ipv6_ipt_add "$table" "$chain" -i "$ifname" -p "$proto" $fake_match "$@" || return 1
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
	ports=${PROXY_PORTS#-m multiport --dports }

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

	# Fake-IP6 TCP PREROUTING: 必须插在 lan_hook 之前，
	# 否则 gfw/router 模式下 policy 不匹配时会 RETURN，导致 fake-ip6 直连。
	# TCP 走 nat REDIRECT，OUTPUT 侧直接 REDIRECT 完成劫持，
	# 不依赖 loopback 重入，因此这里只处理 LAN 客户端流量。
	if [ "$ENABLE_FAKE_IP" = "1" ]; then
		ipv6_fake_ip6_rule nat SS_SPEC6_PREROUTING tcp \
			-d "$FAKE_IP6_RANGE" -j REDIRECT --to-ports "$local_port" || return 1
	fi

	ipv6_lan_hook nat SS_SPEC6_PREROUTING tcp SS_SPEC6_TCP || return 1

	# TCP OUTPUT.
	if [ "$OUTPUT" = "1" ] || [ "$OUTPUT" = "2" ]; then
		ipv6_ipt_chain nat SS_SPEC6_OUTPUT || return 1
		ipv6_ipt_hook nat OUTPUT SS_SPEC6_OUTPUT || return 1

		# mark 255 必须先于 fake-ip6，避免代理核心自身流量被 fake-ip6
		# 重定向形成 loop。OUTPUT=1 和 OUTPUT=2 都需要这条规则，
		# 与 IPv4 ac_rule_iptables 的 -I OUTPUT 1 -m mark 255 -j RETURN 对齐。
		ipv6_ipt_add nat SS_SPEC6_OUTPUT -m mark --mark 255 -j RETURN || return 1

		# Fake-IP6 TCP OUTPUT: 本机发出的 fake-ip6 流量先劫持，
		# 放在 mark 255 之后、addrtype/local6/servers6 判断之前。
		# nat REDIRECT 是 terminal，包被直接重定向到本地端口，
		# 不经过 loopback 重入 PREROUTING，因此无需额外 -i lo 规则。
		if [ "$ENABLE_FAKE_IP" = "1" ]; then
			ipv6_ipt_add nat SS_SPEC6_OUTPUT -p tcp \
				-d "$FAKE_IP6_RANGE" -j REDIRECT --to-ports "$local_port" || return 1
		fi

		if [ "$OUTPUT" = "2" ]; then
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
		# Fake-IP6 UDP PREROUTING
		if [ "$ENABLE_FAKE_IP" = "1" ]; then
			# 本机 OUTPUT 经策略路由重新进入 PREROUTING 的流量。
			# OUTPUT 侧 fake-ip6 打 mark 后 RETURN，包按 table 999 路由回 lo，
			# 重新进入 PREROUTING 时入口接口是 lo，而不是 LAN 接口。
			# 如果只依赖下面 ipv6_fake_ip6_rule 生成的规则：
			#   - Interface 非空时只匹配配置的 LAN 接口，无法匹配 lo 入口；
			#   - LAN_AC_IP 白名单模式下本机源地址不在 lan_ac6 中，也无法匹配。
			# 因此这里单独增加一条 -i lo 规则，不受 Interface 和 LAN_AC_IP 限制。
			ipv6_ipt_add mangle SS_SPEC6_MANGLE -i lo -p udp \
				-d "$FAKE_IP6_RANGE" -j TPROXY \
				--on-ip :: --on-port "$LOCAL_PORT" --tproxy-mark "${FWMARK}" || return 1

			# LAN 侧 Fake-IP6 流量，继续遵循 Interface 和 LAN_AC_IP 限制。
			ipv6_fake_ip6_rule mangle SS_SPEC6_MANGLE udp \
				-d "$FAKE_IP6_RANGE" -j TPROXY \
				--on-ip :: --on-port "$LOCAL_PORT" --tproxy-mark "${FWMARK}" || return 1
		fi

		# Exclude UDP ports outside PROXY_PORTS.（只作用于普通流，
		# fake-ip6 已在上方 TPROXY 中处理完毕，不再受此限制）
		if [ -n "$ports" ]; then
			ipv6_ipt_add mangle SS_SPEC6_UDP_PROXY -p udp -m multiport ! --dports "$ports" -j RETURN || return 1
		fi
		# Set packet mark and TPROXY.
		ipv6_ipt_add mangle SS_SPEC6_UDP_PROXY -p udp -j MARK --set-xmark "${FWMARK}" || return 1
		ipv6_ipt_add mangle SS_SPEC6_UDP_PROXY -p udp -j TPROXY --on-ip :: --on-port "$LOCAL_PORT" || return 1
		# Only packets with the proxy mark enter the UDP proxy chain.
		ipv6_ipt_add mangle SS_SPEC6_MANGLE -p udp -m mark --mark "${FWMARK}" -j SS_SPEC6_UDP_PROXY || return 1
	else
		# 无 TPROXY 时 fake-ip6 必须 REJECT，
		# 否则 policy 不匹配会直连 fake-ip6 地址，客户端超时。
		if [ "$ENABLE_FAKE_IP" = "1" ]; then
			ipv6_fake_ip6_rule mangle SS_SPEC6_MANGLE udp \
				-d "$FAKE_IP6_RANGE" -j REJECT --reject-with icmp6-port-unreachable || return 1

			# 本机（OUTPUT）产生的 fake-ip6 UDP 同样要 REJECT，
			# 与 IPv4 SS_SPEC_UDP_BLOCK 在 OUTPUT 上的处理对齐。
			# 无 TPROXY 时 SS_SPEC6_UDP_OUTPUT 尚未创建，这里自行建链并 hook。
			if [ "$OUTPUT" = "1" ] || [ "$OUTPUT" = "2" ]; then
				ipv6_ipt_chain mangle SS_SPEC6_UDP_OUTPUT || return 1
				ipv6_ipt_hook mangle OUTPUT SS_SPEC6_UDP_OUTPUT || return 1

				# mark 255 必须先于 fake-ip6，保护代理核心自身流量
				# 不被 REJECT，与 IPv4 SS_SPEC_UDP_BLOCK 首条 mark 255
				# RETURN 对齐。
				ipv6_ipt_add mangle SS_SPEC6_UDP_OUTPUT -m mark --mark 255 -j RETURN || return 1

				ipv6_ipt_add mangle SS_SPEC6_UDP_OUTPUT -p udp \
					-d "$FAKE_IP6_RANGE" -j REJECT --reject-with icmp6-port-unreachable || return 1
			fi
		fi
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

		# mark 255 必须先于 fake-ip6，避免代理核心自身 UDP 流量被
		# fake-ip6 的 MARK --set-xmark 覆盖后进 TPROXY 形成 loop。
		ipv6_ipt_add mangle SS_SPEC6_UDP_OUTPUT -m mark --mark 255 -j RETURN || return 1

		# Fake-IP6 UDP OUTPUT:
		# TPROXY target 只能在 mangle PREROUTING 使用，OUTPUT 链无法直接 TPROXY。
		# 这里打 mark 后立即 RETURN，跳过 policy 判断和 PROXY_PORTS 端口排除，
		# 让包出 OUTPUT 时按 mark 走 table 999 路由回 lo，
		# 再由 mangle PREROUTING 的 fake-ip6 TPROXY 规则完成劫持。
		# 注意：PREROUTING 侧的 fake-ip6 TPROXY 规则对 lo 入口使用单独的
		# "-i lo" 规则，不受 Interface / LAN_AC_IP 限制。
		if [ "$ENABLE_FAKE_IP" = "1" ]; then
			ipv6_ipt_add mangle SS_SPEC6_UDP_OUTPUT -p udp \
				-d "$FAKE_IP6_RANGE" -j MARK --set-xmark "${FWMARK}" || return 1
			ipv6_ipt_add mangle SS_SPEC6_UDP_OUTPUT -p udp \
				-d "$FAKE_IP6_RANGE" -j RETURN || return 1
		fi

		# 普通流：走 policy 判断。
		ipv6_ipt_add mangle SS_SPEC6_UDP_OUTPUT -p udp -j SS_SPEC6_UDP_LOCAL || return 1
		# Exclude UDP ports outside PROXY_PORTS.（只作用于普通流）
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
		gfwlist6 whitelist_domain6; do
		ipset -F "$setname" 2>/dev/null
		ipset -X "$setname" 2>/dev/null
	done

	return "$rc"
}

# Append ephemeral IPv6 SS_SPEC6_* restore rules to $FWI for firewall reload.
# Removed when SSR-Plus stops rather than persisted permanently.
ipv6_gen_include() {
	[ -n "$FWI" ] || return 0
	ipv6_enabled || return 0
	[ "${IPV6_IPTABLES:-0}" = "1" ] || return 0
	extract_rules() {
		printf '*%s\n' "$1"
		"$IP6TABLES_SAVE" -t "$1" |
			grep 'SS_SPEC6_' |
			sed -e 's/^-A \(OUTPUT\|PREROUTING\)/-I \1 1/'
		printf 'COMMIT\n'
	}

	cat <<-EOF >>"$FWI"
		"$IP6TABLES_SAVE" -c | grep -v 'SS_SPEC6_' | "$IP6TABLES_RESTORE" -c
		"$IP6TABLES_RESTORE" -w -n <<-EOT
		$(extract_rules nat)
		$(extract_rules mangle)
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
