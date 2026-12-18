#!/bin/sh

. $IPKG_INSTROOT/etc/init.d/shadowsocksr

check_run_environment

case "$USE_TABLES" in
	nftables)
		nft_support=1
		echolog "gfw2ipset: Using nftables"
		;;
	iptables)
		nft_support=0
		echolog "gfw2ipset: Using iptables"
		;;
	*)
		echolog "ERROR: No supported firewall backend detected"
		exit 1
		;;
esac

# ============================================================
# IDN（国际化域名）处理
# dnsmasq、nftset、ipset 只识别 punycode（xn-- 格式）。
# 中文域名必须转成 punycode 才能下发，否则 dnsmasq 的
# legal_hostname() 校验会失败并 ret_err("bad address")，
# 整个 dnsmasq 进程退出，导致所有 DNS 解析和代理规则失效。
#
# 若系统无 idn2，会跳过所有非 ASCII 域名（记 WARNING），
# 避免 dnsmasq fatal。
# ============================================================
if command -v idn2 >/dev/null 2>&1; then
	HAVE_IDN2=1
else
	HAVE_IDN2=0
	echolog "gfw2ipset: WARNING idn2 not found, non-ASCII domains in black.list/white.list/deny.list will be SKIPPED (dnsmasq cannot handle them). Install idn2 or use xn-- form."
fi

idn_line() {
	local result non_ascii

	# 有 idn2：转换，失败 fallback 原值
	if [ "$HAVE_IDN2" = "1" ]; then
		result=$(idn2 --quiet "$1" 2>/dev/null)
		if [ -n "$result" ]; then
			printf '%s\n' "$result"
			return
		fi
		printf '%s\n' "$1"
		return
	fi

	# 无 idn2：含非 ASCII 字节的域名必须跳过
	# 否则 dnsmasq 会在 legal_hostname() 校验时直接 exit
	non_ascii=$(printf '%s' "$1" | LC_ALL=C tr -d '\000-\177')
	if [ -n "$non_ascii" ]; then
		echolog "gfw2ipset: SKIP non-ASCII domain '$1' (idn2 not installed, would cause dnsmasq to fail)"
		return
	fi

	# 纯 ASCII 域名原样输出
	printf '%s\n' "$1"
}

# 处理 list 文件：
#   - 去 \r（CRLF）
#   - 去行内注释（domain.com # xxx → domain.com）
#   - trim 首尾空白
#   - 删空行
#   - IDN2 转换（中文域名 → xn--，无 idn2 时跳过非 ASCII）
#   - || [ -n "$line" ] 保证末行无换行符时也被处理
process_list_file() {
	local list_file="$1"
	local skip_file="$CLEAN_DIR/skip.$$"
	local skipped
	[ -s "$list_file" ] || return 0
	if [ "$HAVE_IDN2" = "1" ]; then
		sed -e 's/\r//g' \
		    -e 's/[[:space:]]*#.*$//' \
		    -e 's/^[[:space:]]*//' \
		    -e 's/[[:space:]]*$//' \
		    -e '/^$/d' "$list_file" |
		while IFS= read -r line || [ -n "$line" ]; do
			idn_line "$line"
		done
		return 0
	fi

	# Fast single-pass ASCII clean when idn2 is unavailable
	: > "$skip_file"
	LC_ALL=C awk -v skip_file="$skip_file" '
	{
		gsub(/\r/, "")
		sub(/[[:space:]]*#.*$/, "")
		gsub(/^[[:space:]]+|[[:space:]]+$/, "")
		if ($0 == "") next
		if ($0 ~ /[^ -~]/) {
			print $0 >> skip_file
			next
		}
		print
	}
	' "$list_file"
	if [ -s "$skip_file" ]; then
		while IFS= read -r skipped || [ -n "$skipped" ]; do
			echolog "gfw2ipset: SKIP non-ASCII domain '$skipped' (idn2 not installed, would cause dnsmasq to fail)"
		done < "$skip_file"
	fi
	rm -f "$skip_file"
}

[ -n "$TMP_DNSMASQ_PATH" ] || {
	echolog "gfw2ipset: ERROR TMP_DNSMASQ_PATH is empty"
	exit 1
}
mkdir -p "$TMP_DNSMASQ_PATH"
CLEAN_DIR="/tmp/ssrplus-gfw2ipset.$$"
mkdir -p "$CLEAN_DIR"
trap 'rm -rf "$CLEAN_DIR"' EXIT INT TERM

# ============================================================
# 预生成所有 list 的 punycode 版本（放在 /tmp，避开只读 fs）
# ============================================================
blacklist_clean="$CLEAN_DIR/black.list.clean"
whitelist_clean="$CLEAN_DIR/white.list.clean"
denylist_clean="$CLEAN_DIR/deny.list.clean"

process_list_file /etc/ssrplus/black.list > "$blacklist_clean"
process_list_file /etc/ssrplus/white.list > "$whitelist_clean"
process_list_file /etc/ssrplus/deny.list  > "$denylist_clean"

echolog "gfw2ipset: IDN2 clean done: black=$(wc -l < "$blacklist_clean"), white=$(wc -l < "$whitelist_clean"), deny=$(wc -l < "$denylist_clean")"

run_mode=$(normalize_run_mode)

# nftset 名称（nftables 后端使用）
gfw_set="4#inet#ss_spec#gfwlist"
if [ "$nft_support" = "1" ] && nft list set ip ss_spec_mangle gfwlist >/dev/null 2>&1; then
	gfw_set="$gfw_set,4#ip#ss_spec_mangle#gfwlist"
fi
if [ "$nft_support" = "1" ] && nft list set inet ss_spec blacklist_domain >/dev/null 2>&1; then
	black_set="4#inet#ss_spec#blacklist_domain"
else
	black_set="4#inet#ss_spec#blacklist"
fi
white_set="4#inet#ss_spec#whitelist_domain"

# ipset 名称（iptables 后端使用）
gfw_ipt_set="gfwlist"
if [ "$nft_support" = "0" ] && ipset list blacklist_domain >/dev/null 2>&1; then
	black_ipt_set="blacklist_domain"
else
	black_ipt_set="blacklist"
fi
if [ "$nft_support" = "0" ] && ipset list whitelist_domain >/dev/null 2>&1; then
	white_ipt_set="whitelist_domain"
else
	white_ipt_set="whitelist"
fi

# 仅在 IPv6 代理启用且对应集合实际存在时，才追加 IPv6 目标。
# 集合由 ssr-rules 在服务启动阶段创建；若 gfw2ipset.sh 被独立调用
# 而集合尚未创建，则不应让 dnsmasq 引用不存在的目标。
if ipv6_enabled; then
	if [ "$nft_support" = "1" ]; then
		nft list set inet ss_spec gfwlist6 >/dev/null 2>&1 && \
			gfw_set="$gfw_set,6#inet#ss_spec#gfwlist6"
		if nft list set inet ss_spec blacklist_domain6 >/dev/null 2>&1; then
			black_set="$black_set,6#inet#ss_spec#blacklist_domain6"
		elif nft list set inet ss_spec blacklist6 >/dev/null 2>&1; then
			black_set="$black_set,6#inet#ss_spec#blacklist6"
		fi
		nft list set inet ss_spec whitelist_domain6 >/dev/null 2>&1 && \
			white_set="$white_set,6#inet#ss_spec#whitelist_domain6"
	elif [ "$nft_support" = "0" ] && [ "$HAS_IPT6" = "1" ]; then
		ipset list gfwlist6 >/dev/null 2>&1 && \
			gfw_ipt_set="$gfw_ipt_set,gfwlist6"
		if ipset list blacklist_domain6 >/dev/null 2>&1; then
			black_ipt_set="$black_ipt_set,blacklist_domain6"
		elif ipset list blacklist6 >/dev/null 2>&1; then
			black_ipt_set="$black_ipt_set,blacklist6"
		fi
		if ipset list whitelist_domain6 >/dev/null 2>&1; then
			white_ipt_set="$white_ipt_set,whitelist_domain6"
		elif ipset list whitelist6 >/dev/null 2>&1; then
			white_ipt_set="$white_ipt_set,whitelist6"
		fi
	fi
fi

combined_filter="$CLEAN_DIR/combined_filter.list"
cat "$blacklist_clean" "$whitelist_clean" "$denylist_clean" 2>/dev/null > "$combined_filter"

# ============================================================
# 单次 awk 完成 gfw_list.conf / gfw_base.conf 的 nftset/ipset 转换与用户列表过滤
# ============================================================
for conf_file in gfw_base.conf gfw_list.conf; do
	src_conf="/etc/ssrplus/$conf_file"
	dst_conf="$TMP_DNSMASQ_PATH/$conf_file"
	[ -f "$src_conf" ] || continue
	awk -v list="$combined_filter" \
	    -v run_mode="$run_mode" \
	    -v nft_support="$nft_support" \
	    -v gfw_set="$gfw_set" \
	    -v gfw_ipt_set="$gfw_ipt_set" '
	BEGIN {
		if (list != "") {
			while ((getline line < list) > 0) {
				gsub(/\r/, "", line)
				if (line != "") {
					domain[line] = 1
					domain["*." line] = 1
				}
			}
			close(list)
		}
	}
	{
		if (run_mode == "gfw") {
			if (nft_support == "1") {
				if ($0 ~ /^ipset=\/[^\/]*\/gfwlist$/) {
					sub(/^ipset=\//, "nftset=/")
					sub(/\/gfwlist$/, "/" gfw_set)
				}
			} else if (nft_support == "0") {
				if ($0 ~ /^ipset=\/[^\/]*\/gfwlist$/) {
					sub(/\/gfwlist$/, "/" gfw_ipt_set)
				}
			}
		} else {
			if ($0 ~ /^[[:space:]]*(ipset=|nftset=)/) next
		}
		if ($0 ~ /^(server|ipset|nftset)=\//) {
			split($0, m, "/")
			if (m[2] in domain) next
		}
		print
	}
	' "$src_conf" > "$dst_conf"
done

# ============================================================
# 生成 blacklist_forward.conf / whitelist_forward.conf / denylist.conf
# 源文件是 .clean（已 IDN2 转换，纯 ASCII）
# ============================================================
if [ "$nft_support" = "1" ]; then
	sed -e "s/.*/server=\/&\/127.0.0.1#$dns_port\nnftset=\/&\/$black_set/" "$blacklist_clean" > "$TMP_DNSMASQ_PATH/blacklist_forward.conf"
	sed -e "s/.*/nftset=\/&\/$white_set/" "$whitelist_clean" > "$TMP_DNSMASQ_PATH/whitelist_forward.conf"
elif [ "$nft_support" = "0" ]; then
	sed -e "s/.*/server=\/&\/127.0.0.1#$dns_port\nipset=\/&\/$black_ipt_set/" "$blacklist_clean" > "$TMP_DNSMASQ_PATH/blacklist_forward.conf"
	sed -e "s/.*/ipset=\/&\/$white_ipt_set/" "$whitelist_clean" > "$TMP_DNSMASQ_PATH/whitelist_forward.conf"
fi

sed -e "s/.*/address=\/&\//" "$denylist_clean" > "$TMP_DNSMASQ_PATH/denylist.conf"

# ============================================================
# ad.conf 过滤
# ============================================================
if [ "$(uci_get_by_type global adblock 0)" = "1" ]; then
	if [ -f /etc/ssrplus/ad.conf ]; then
		if [ -s "$combined_filter" ]; then
			awk -v list="$combined_filter" '
			BEGIN {
				while ((getline line < list) > 0) {
					gsub(/\r/, "", line)
					if (line != "") {
						domain[line] = 1
						domain["*." line] = 1
					}
				}
				close(list)
			}
			{
				if ($0 ~ /^(server|ipset|nftset|address)=\//) {
					split($0, m, "/")
					if (m[2] in domain) next
				}
				print
			}
			' /etc/ssrplus/ad.conf > "$TMP_DNSMASQ_PATH/ad.conf"
		else
			cp -f /etc/ssrplus/ad.conf "$TMP_DNSMASQ_PATH/"
		fi
	fi
else
	rm -f "$TMP_DNSMASQ_PATH/ad.conf"
fi

# ============================================================
# 清理临时文件
# ============================================================
rm -rf "$CLEAN_DIR"
