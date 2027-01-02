#!/bin/sh

. "$IPKG_INSTROOT/etc/init.d/shadowsocksr"

check_run_environment

# 运行前提：
#   1. flock 必须可用（缺失时 ipset 更新直接失败，不冒险并发）。
#   2. china / china6 的生产集合必须与临时集合的类型及扩展参数兼容
#      （hash:net / family / timeout / counters / comment / skbinfo 等）。
#      参数不兼容时 swap 会失败，原集合保留，属于合理保护。
#
# 锁的覆盖范围：只保护 ipset 操作，锁文件 /var/lock/chinaipset.lock。
# IPv4 / IPv6 共用同一把锁，避免两个协议族的 ipset 更新同时操作。
# nftables 分支不经过此函数，由 nft -f - 的事务性保证原子性，不需要 flock。
# 其他脚本若直接操作 china / china6，必须遵循同一把锁，否则仍可能并发冲突。

clean_list() {
	sed -e 's/\r//g' \
	    -e 's/#.*//' \
	    -e 's/^[[:space:]]*//' \
	    -e 's/[[:space:]]*$//' \
	    -e '/^$/d' "$1"
}

# 原子更新 ipset 集合：临时集合 + swap / rename。
# 子 shell 函数 ()：函数返回时 fd 200 自动关闭，flock 锁自动释放。
#   $1 = 集合名（china / china6）
#   $2 = 列表文件
#   $3 = family（""=IPv4 用 hash:net；"inet6"=IPv6 用 hash:net family inet6）
update_ipset_atomic() (
	local setname="$1"
	local listfile="$2"
	local family="$3"
	local tmp_set=""
	local elements=""
	local lockfile="/var/lock/chinaipset.lock"

	# flock 是并发安全的前提，缺失时失败退出，
	# 避免在 $$ 不唯一（source / 子 shell）的场景下带风险继续。
	if ! command -v flock >/dev/null 2>&1; then
		echolog "chinaipset: 未找到 flock，无法保证并发安全，取消更新 $setname"
		return 1
	fi

	mkdir -p /var/lock 2>/dev/null || {
		echolog "chinaipset: 无法创建锁目录 /var/lock"
		return 1
	}
	exec 200>"$lockfile" 2>/dev/null || {
		echolog "chinaipset: 无法打开锁文件 $lockfile"
		return 1
	}
	if ! flock -xn 200; then
		echolog "chinaipset: 另一进程正在更新 $setname，跳过本次"
		return 1
	fi

	tmp_set="${setname}_ssr_tmp_$$"

	# 清理上次异常退出可能残留的临时集合（同锁保护下安全）。
	ipset destroy "$tmp_set" 2>/dev/null

	# 显式 if/else，避免依赖未引用变量的拆词行为。
	if [ -n "$family" ]; then
		if ! ipset create "$tmp_set" hash:net family "$family" 2>/dev/null; then
			echolog "chinaipset: 无法创建临时集合 $tmp_set (family $family)"
			return 1
		fi
	else
		if ! ipset create "$tmp_set" hash:net 2>/dev/null; then
			echolog "chinaipset: 无法创建临时集合 $tmp_set"
			return 1
		fi
	fi

	# 一次读取、一次缓存。地址族粗过滤，CIDR 合法性由 ipset 校验。
	if [ -n "$family" ]; then
		elements=$(clean_list "$listfile" | grep ':')
	else
		elements=$(clean_list "$listfile" | grep -v ':')
	fi

	# 空列表是正常跳过，不是失败——避免上层定时任务误判。
	if [ -z "$elements" ]; then
		ipset destroy "$tmp_set" 2>/dev/null
		if [ -n "$family" ]; then
			echolog "chinaipset: $listfile 无有效 IPv6 地址，跳过 $setname 更新"
		else
			echolog "chinaipset: $listfile 无有效 IPv4 地址，跳过 $setname 更新"
		fi
		return 0
	fi

	if ! printf '%s\n' "$elements" | sed "s/^/add $tmp_set /" | ipset restore -exist; then
		ipset destroy "$tmp_set" 2>/dev/null
		echolog "chinaipset: 填充 $tmp_set 失败，原 $setname 保持不变"
		return 1
	fi

	if ipset list "$setname" >/dev/null 2>&1; then
		if ! ipset swap "$tmp_set" "$setname" 2>/dev/null; then
			ipset destroy "$tmp_set" 2>/dev/null
			echolog "chinaipset: swap 到 $setname 失败（类型/参数不兼容？），原 $setname 保持不变"
			return 1
		fi
		ipset destroy "$tmp_set" 2>/dev/null
	else
		if ! ipset rename "$tmp_set" "$setname" 2>/dev/null; then
			ipset destroy "$tmp_set" 2>/dev/null
			echolog "chinaipset: rename 到 $setname 失败"
			return 1
		fi
	fi

	return 0
)

case "$2" in
	6)
		china_ipv6="${china_ipv6:-${1:-/etc/ssrplus/china6_ssr.txt}}"
		[ -f "$china_ipv6" ] || {
			echolog "chinaipset: IPv6 列表不存在: $china_ipv6"
			exit 1
		}

		case "$USE_TABLES" in
			nftables)
				nft list set inet ss_spec china6 >/dev/null 2>&1 || exit 0

				# 一次读取、一次缓存。检查与生成基于同一份数据，
				# 消除"检查非空 → 生成时文件变空 → 只 flush 不 add"的 TOCTOU。
				ipv6_elements=$(clean_list "$china_ipv6" | grep ':')
				if [ -z "$ipv6_elements" ]; then
					echolog "chinaipset: $china_ipv6 无有效 IPv6 地址，跳过 china6 更新"
					exit 0
				fi

				# nft -f 是事务性的：flush 和 add 在同一 batch，
				# add 失败时整个 batch 回滚，china6 保留原内容。
				{
					echo 'flush set inet ss_spec china6'
					echo 'add element inet ss_spec china6 {'
					printf '%s\n' "$ipv6_elements" | sed 's/$/,/'
					echo '}'
				} | nft -f -
				exit $?
				;;
			iptables)
				ipset list china6 >/dev/null 2>&1 || exit 0
				update_ipset_atomic "china6" "$china_ipv6" "inet6" || exit 1
				exit 0
				;;
			*)
				echolog "ERROR: No supported firewall backend detected"
				exit 1
				;;
		esac
		;;

	"")
		china_ip="${1:-${china_ip:-/etc/ssrplus/china_ssr.txt}}"
		[ -f "$china_ip" ] || {
			echolog "chinaipset: IPv4 列表不存在: $china_ip"
			exit 1
		}

		case "$USE_TABLES" in
			nftables)
				skip_inet="${SKIP_INET:-0}"

				# 一次读取、一次缓存，消除 IPv4 的 TOCTOU。
				ipv4_elements=$(clean_list "$china_ip" | grep -v ':')
				if [ -z "$ipv4_elements" ]; then
					echolog "chinaipset: $china_ip 无有效 IPv4 地址，跳过 china 更新"
					exit 0
				fi

				case "$skip_inet" in
					0)
						if nft list set inet ss_spec china >/dev/null 2>&1; then
							{
								echo "flush set inet ss_spec china"
								echo "add element inet ss_spec china {"
								printf '%s\n' "$ipv4_elements" | sed 's/^/  /;s/$/,/'
								echo "}"
							} | nft -f - || exit 1
						fi
						if nft list set ip ss_spec_mangle china >/dev/null 2>&1; then
							{
								echo "flush set ip ss_spec_mangle china"
								echo "add element ip ss_spec_mangle china {"
								printf '%s\n' "$ipv4_elements" | sed 's/^/  /;s/$/,/'
								echo "}"
							} | nft -f - || exit 1
						fi
						;;
					1)
						if nft list set inet ss_spec china >/dev/null 2>&1; then
							{
								echo "flush set inet ss_spec china"
								echo "add element inet ss_spec china {"
								printf '%s\n' "$ipv4_elements" | sed 's/^/  /;s/$/,/'
								echo "}"
							} | nft -f - || exit 1
						fi
						;;
					2)
						if nft list set ip ss_spec_mangle china >/dev/null 2>&1; then
							{
								echo "flush set ip ss_spec_mangle china"
								echo "add element ip ss_spec_mangle china {"
								printf '%s\n' "$ipv4_elements" | sed 's/^/  /;s/$/,/'
								echo "}"
							} | nft -f - || exit 1
						fi
						;;
					*)
						echolog "chinaipset: invalid SKIP_INET=$skip_inet"
						exit 1
						;;
				esac
				;;
			iptables)
				update_ipset_atomic "china" "$china_ip" "" || exit 1
				exit 0
				;;
			*)
				echolog "ERROR: No supported firewall backend detected"
				exit 1
				;;
		esac
		;;

	*)
		echolog "chinaipset: invalid address family: $2"
		exit 1
		;;
esac

exit 0
