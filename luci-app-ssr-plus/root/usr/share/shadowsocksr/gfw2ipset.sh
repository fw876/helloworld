#!/bin/sh

. "$IPKG_INSTROOT/etc/init.d/shadowsocksr"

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
# ============================================================

LC_ALL=C
export LC_ALL

HAVE_IDN2=0

if command -v idn2 >/dev/null 2>&1; then
	HAVE_IDN2=1
else
	echolog "gfw2ipset: WARNING idn2 not found"
	echolog "  non-ASCII domains in black.list/white.list/deny.list will be SKIPPED"
	echolog "  dnsmasq cannot handle non-ASCII domains"
	echolog "  install idn2 or use xn-- form"
fi

# ============================================================
# 临时目录
# ============================================================

[ -n "$TMP_DNSMASQ_PATH" ] || {
	echolog "gfw2ipset: ERROR TMP_DNSMASQ_PATH is empty"
	exit 1
}

mkdir -p "$TMP_DNSMASQ_PATH" || {
	echolog "gfw2ipset: ERROR cannot create $TMP_DNSMASQ_PATH"
	exit 1
}

CLEAN_DIR="/tmp/ssrplus-gfw2ipset.$$"

(
	umask 077
	mkdir "$CLEAN_DIR"
) || {
	echolog "gfw2ipset: ERROR cannot create temporary directory $CLEAN_DIR"
	exit 1
}

cleanup() {
	rm -rf "$CLEAN_DIR"
}

trap 'cleanup' 0
trap 'exit 1' HUP INT TERM

# ============================================================
# 公共 AWK 函数
#
# valid_ascii_domain:
#   ASCII 域名基本语法校验
#
# normalize_domain:
#   域名统一归一化
#
# extract_domain:
#   提取 dnsmasq 规则中的域名
# ============================================================

AWK_COMMON="$CLEAN_DIR/domain_common.awk"

if ! cat > "$AWK_COMMON" <<'EOF'
# ============================================================
# ASCII 域名基本语法校验
#
# 允许：
#   - 字母、数字
#   - 下划线
#   - 连字符
#   - 句点
#
# 允许末尾存在一个 DNS 根域句点。
# IDNA 语义验证仍由 idn2 负责。
# ============================================================

function valid_ascii_domain(s, labels, count, i, label) {
	if (s == "" || length(s) > 254)
		return 0

	if (s !~ /^[A-Za-z0-9_.-]+$/)
		return 0

	if (substr(s, length(s), 1) == ".")
		s = substr(s, 1, length(s) - 1)

	if (s == "" || length(s) > 253)
		return 0

	count = split(s, labels, /\./)

	for (i = 1; i <= count; i++) {
		label = labels[i]

		if (label == "" || length(label) > 63)
			return 0

		if (label ~ /^-/ || label ~ /-$/)
			return 0
	}

	return 1
}

# ============================================================
# 删除域名末尾连续标点
#
# 支持：
#   .
#   ..
#   。
#   ．．
#   .。
#   。.
#   。。..
#
# 循环逐个删除，避免 LC_ALL=C 下多字节字符类
# 对 UTF-8 字节的解释产生歧义。
# ============================================================

function strip_trailing_dots(s) {
	while (sub(/\.$/, "", s) || sub(/(。|．)$/, "", s))
		;

	return s
}

# ============================================================
# 域名统一归一化
#
# 1. 转换为小写
# 2. 删除 *. 前缀
# 3. 删除 . 前缀
# 4. 删除末尾连续 ASCII 句点、中文句号和全角句点
#
# 注意：
# 此函数用于列表过滤比较，不用于最终规则去重。
# ============================================================

function normalize_domain(s) {
	s = tolower(s)

	# 统一移除通配符和前导点号，仅用于过滤比较。
	sub(/^\*\./, "", s)
	sub(/^\*/, "", s)
	sub(/^\./, "", s)

	s = strip_trailing_dots(s)

	return s
}

# ============================================================
# 提取 dnsmasq 规则中的域名
#
# 提取 =/ 和下一个 / 之间的内容。
# ============================================================

function extract_domain(s, value, pos) {
	pos = index(s, "=/")

	if (!pos)
		return ""

	value = substr(s, pos + 2)
	pos = index(value, "/")

	if (!pos)
		return ""

	return substr(value, 1, pos - 1)
}
EOF
then
	echolog "gfw2ipset: ERROR failed to create common awk functions"
	exit 1
fi

[ -s "$AWK_COMMON" ] || {
	echolog "gfw2ipset: ERROR common awk functions file is empty"
	exit 1
}

# ============================================================
# 校验 IDN2 转换结果
#
# Shell 包装公共 AWK 校验函数。
# 明确拒绝多行输出。
# ============================================================

idn_valid_domain() {
	local value="$1"

	[ -n "$value" ] || return 1

	case "$value" in
		*"
"*)
			return 1
			;;
	esac

	LC_ALL=C awk \
		-v value="$value" \
		-f "$AWK_COMMON" \
		-f - <<'EOF'
	BEGIN {
		exit !valid_ascii_domain(value)
	}
EOF
}

# ============================================================
# 校验批量转换结果并生成映射文件
#
# 输入：
#   raw_uniq  原始非 ASCII 域名列表
#   batch_out idn2 转换结果
#   batch_map 临时映射文件
#
# 只有输入输出行数一致、每行转换结果均合法时才成功。
# ============================================================

idn_validate_batch() {
	local raw_uniq="$1"
	local batch_out="$2"
	local batch_map="$3"

	LC_ALL=C awk \
		-v in_file="$raw_uniq" \
		-v out_file="$batch_out" \
		-v map_file="$batch_map" \
		-f "$AWK_COMMON" \
		-f - <<'EOF'
	BEGIN {
		failed = 0
		n = 0
		m = 0

		# 读取输入文件。
		while ((rc = (getline k < in_file)) > 0)
			keys[++n] = k

		if (rc < 0)
			failed = 1

		if (close(in_file) != 0)
			failed = 1

		# 读取转换结果。
		while ((rc = (getline v < out_file)) > 0)
			vals[++m] = v

		if (rc < 0)
			failed = 1

		if (close(out_file) != 0)
			failed = 1

		# 输入输出必须一一对应。
		if (n == 0 || n != m)
			failed = 1

		# 检查每一行转换结果。
		if (!failed) {
			for (i = 1; i <= n; i++) {
				if (!valid_ascii_domain(vals[i])) {
					failed = 1
					break
				}
			}
		}

		# 全部校验通过后才生成映射文件。
		if (!failed) {
			for (i = 1; i <= n; i++)
				print keys[i] "\t" vals[i] > map_file

			if (close(map_file) != 0)
				failed = 1
		}

		if (failed)
			exit 1
	}
EOF
}

# ============================================================
# 为去重后的非 ASCII 域名主体生成 domain -> punycode 映射
#
# 映射文件格式：
#   原始域名<TAB>转换结果
#
# 转换失败时：
#   原始域名<TAB>
#
# 优先批量转换，失败时逐条回退。
# ============================================================

idn_build_map() {
	local raw_uniq="$1"
	local map_file="$2"
	local domain converted
	local batch_out="$CLEAN_DIR/idn2.batch.$$"
	local batch_map="$CLEAN_DIR/idn2.map.$$"

	: > "$map_file" || return 1

	[ -s "$raw_uniq" ] || return 0

	# --------------------------------------------------------
	# 优先使用当前环境 locale 批量转换。
	# --------------------------------------------------------

	: > "$batch_out" || return 1
	rm -f "$batch_map"

	if LC_ALL= idn2 --quiet < "$raw_uniq" > "$batch_out" 2>/dev/null &&
		idn_validate_batch "$raw_uniq" "$batch_out" "$batch_map"; then

		if mv -f "$batch_map" "$map_file"; then
			rm -f "$batch_out"
			return 0
		fi
	fi

	# --------------------------------------------------------
	# 当前 locale 批量转换失败，尝试 C.UTF-8。
	# --------------------------------------------------------

	: > "$batch_out" || return 1
	rm -f "$batch_map"

	if LC_ALL=C.UTF-8 idn2 --quiet < "$raw_uniq" > "$batch_out" 2>/dev/null &&
		idn_validate_batch "$raw_uniq" "$batch_out" "$batch_map"; then

		if mv -f "$batch_map" "$map_file"; then
			rm -f "$batch_out"
			return 0
		fi
	fi

	# 批量转换或校验失败，清理临时文件。
	rm -f "$batch_out" "$batch_map"

	# --------------------------------------------------------
	# 逐条转换兜底
	#
	# 1. 先使用当前环境 locale。
	# 2. 转换失败或结果无效，再尝试 C.UTF-8。
	# 3. 两次均失败，记录空映射。
	#
	# 单条转换失败不影响其他域名。
	# --------------------------------------------------------

	: > "$map_file" || return 1

	while IFS= read -r domain || [ -n "$domain" ]; do
		[ -n "$domain" ] || continue

		if converted=$(LC_ALL= idn2 --quiet -- "$domain" 2>/dev/null) &&
			idn_valid_domain "$converted"; then

			printf '%s\t%s\n' "$domain" "$converted" >> "$map_file" ||
				return 1

			continue
		fi

		if converted=$(LC_ALL=C.UTF-8 idn2 --quiet -- "$domain" 2>/dev/null) &&
			idn_valid_domain "$converted"; then

			printf '%s\t%s\n' "$domain" "$converted" >> "$map_file" ||
				return 1

			continue
		fi

		printf '%s\t\n' "$domain" >> "$map_file" || return 1
	done < "$raw_uniq"

	return 0
}

# ============================================================
# 处理 list 文件
#
#   - 去除 UTF-8 BOM
#   - 去除 CRLF 中的 CR
#   - 跳过行首注释
#   - 去除行内注释
#   - 去除首尾 ASCII 空格和 TAB
#   - 去除末尾连续 ASCII 句点、中文句号和全角句点
#   - 删除空行
#   - 检查 ASCII 域名基本格式
#   - IDN 转换
#   - 无条件移除 *、*. 和 . 前缀
#   - 保证末行没有换行符时也能处理
#   - 检查 awk 处理失败
#
# 注意：
#   清洗阶段不对最终记录去重。
#   IDN 转换输入可以去重，但回填时保留每条记录。
# ============================================================

process_list_file() {
	local list_file="$1"
	local entries_file="$CLEAN_DIR/entries.$$"
	local empty_skip="$CLEAN_DIR/empty_skip.$$"
	local invalid_skip="$CLEAN_DIR/invalid_skip.$$"
	local uniq_raw="$CLEAN_DIR/idn_raw.$$"
	local idn_map="$CLEAN_DIR/idn_map.$$"
	local skip_file="$CLEAN_DIR/skip.$$"
	local item skipped

	[ -s "$list_file" ] || return 0

	: > "$entries_file" || return 1
	: > "$empty_skip" || return 1
	: > "$invalid_skip" || return 1
	: > "$skip_file" || return 1

	# --------------------------------------------------------
	# 1. 单次 AWK 清洗输入。
	# --------------------------------------------------------

	if ! LC_ALL=C awk \
		-v entries_file="$entries_file" \
		-v empty_skip="$empty_skip" \
		-v invalid_skip="$invalid_skip" \
		-f "$AWK_COMMON" \
		-f - "$list_file" <<'EOF'
	{
		# 去除首行 UTF-8 BOM。
		if (NR == 1)
			sub(/^\357\273\277/, "")

		# 去除 CRLF 中的 CR。
		gsub(/\r/, "")

		# 去除行首 ASCII 空格和 TAB。
		sub(/^[ \t]+/, "")

		# 跳过空行和整行注释。
		if ($0 == "" || $0 ~ /^#/)
			next

		# 删除第一个 # 及其后面的注释内容。
		sub(/#.*/, "")

		# 去除行尾 ASCII 空格和 TAB。
		sub(/[ \t]+$/, "")

		# 保留清洗后的原始内容，用于错误日志。
		raw = $0

		# 域名内部不允许存在空格、TAB 等空白字符。
		if (raw ~ /[[:space:]]/) {
			print raw >> invalid_skip
			next
		}

		prefix = ""
		domain = raw

		# 先识别通配符和前导点号。
		# 不对前缀进行尾部标点清理。
		if (substr(domain, 1, 2) == "*.") {
			prefix = "*."
			domain = substr(domain, 3)
		} else if (substr(domain, 1, 1) == "*") {
			prefix = "*"
			domain = substr(domain, 2)
		} else if (substr(domain, 1, 1) == ".") {
			prefix = "."
			domain = substr(domain, 2)
		}

		# 统一按 dnsmasq 2.86 以下的格式处理：移除所有前缀。
		# *google.com、*.google.com、.google.com 均转换为 google.com。
		prefix = ""

		# 前缀后为空，属于无效域名。
		if (domain == "") {
			print raw >> empty_skip
			next
		}

		# 删除末尾连续的各种句点。
		#
		# 支持任意混合排列：
		#   google.com..
		#   google.com。。
		#   google.com．．
		#   google.com.。．..
		#
		# 不删除域名内部的句点。
		domain = strip_trailing_dots(domain)

		if (domain == "") {
			print raw >> empty_skip
			next
		}

		# ASCII 域名直接使用，但必须检查基本格式。
		if (domain ~ /^[\001-\177]+$/) {
			if (!valid_ascii_domain(domain)) {
				print raw >> invalid_skip
				next
			}

			print "A\t" raw "\t" prefix "\t" domain >> entries_file
		} else {
			# 非 ASCII 域名交给 idn2 做 IDNA 校验和转换。
			print "I\t" raw "\t" prefix "\t" domain >> entries_file
		}
	}
EOF
	then
		rm -f \
			"$entries_file" \
			"$empty_skip" \
			"$invalid_skip" \
			"$skip_file"
		return 1
	fi

	# --------------------------------------------------------
	# 记录前缀后为空的无效域名。
	# --------------------------------------------------------

	if [ -s "$empty_skip" ]; then
		while IFS= read -r item || [ -n "$item" ]; do
			echolog "gfw2ipset: SKIP invalid empty domain '$item'"
		done < "$empty_skip"
	fi

	# --------------------------------------------------------
	# 记录格式错误或包含内部空白字符的域名。
	# --------------------------------------------------------

	if [ -s "$invalid_skip" ]; then
		while IFS= read -r item || [ -n "$item" ]; do
			echolog "gfw2ipset: SKIP invalid domain '$item'"
		done < "$invalid_skip"
	fi

	if [ "$HAVE_IDN2" = "1" ]; then
		# ----------------------------------------------------
		# 2. 提取去重后的非 ASCII 域名主体。
		#
		# 同一个域名即使带有不同前缀，也只转换一次。
		# 这里只对转换输入去重，不删除原始记录。
		# ----------------------------------------------------

		LC_ALL=C awk -F '\t' '
			$1 == "I" && !seen[$4]++ {
				print $4
			}
		' "$entries_file" > "$uniq_raw" || {
			rm -f \
				"$entries_file" \
				"$empty_skip" \
				"$invalid_skip" \
				"$skip_file" \
				"$uniq_raw"
			return 1
		}

		# ----------------------------------------------------
		# 3. 批量生成 IDN 映射，失败时自动逐条回退。
		# ----------------------------------------------------

		idn_build_map "$uniq_raw" "$idn_map" || {
			rm -f \
				"$entries_file" \
				"$empty_skip" \
				"$invalid_skip" \
				"$skip_file" \
				"$uniq_raw" \
				"$idn_map"
			return 1
		}

		# ----------------------------------------------------
		# 4. 回填转换结果，并收集转换失败的域名。
		# ----------------------------------------------------

		LC_ALL=C awk \
			-F '\t' \
			-v map_file="$idn_map" \
			-v skip_file="$skip_file" '
			BEGIN {
				while ((getline line < map_file) > 0) {
					tab = index(line, "\t")

					if (tab > 0) {
						key = substr(line, 1, tab - 1)
						value = substr(line, tab + 1)
						map[key] = value
					}
				}

				if (close(map_file) != 0)
					exit 1
			}

			{
				if ($1 == "A") {
					print $3 $4
				} else {
					mapped = map[$4]

					if (mapped != "")
						print $3 mapped
					else
						print $2 >> skip_file
				}
			}
		' "$entries_file" || {
			rm -f \
				"$entries_file" \
				"$empty_skip" \
				"$invalid_skip" \
				"$skip_file" \
				"$uniq_raw" \
				"$idn_map"
			return 1
		}

		# ----------------------------------------------------
		# 记录 IDN 转换失败的域名。
		# ----------------------------------------------------

		if [ -s "$skip_file" ]; then
			while IFS= read -r skipped || [ -n "$skipped" ]; do
				echolog "gfw2ipset: SKIP invalid IDN domain '$skipped'"
			done < "$skip_file"
		fi
	else
		# ----------------------------------------------------
		# 未安装 idn2 时，只保留 ASCII 域名。
		# ----------------------------------------------------

		LC_ALL=C awk \
			-F '\t' \
			-v skip_file="$skip_file" '
			{
				if ($1 == "A")
					print $3 $4
				else
					print $2 >> skip_file
			}
		' "$entries_file" || {
			rm -f \
				"$entries_file" \
				"$empty_skip" \
				"$invalid_skip" \
				"$skip_file"
			return 1
		}

		# 记录无法转换的非 ASCII 域名。
		if [ -s "$skip_file" ]; then
			while IFS= read -r skipped || [ -n "$skipped" ]; do
				echolog "gfw2ipset: SKIP non-ASCII domain '$skipped' (idn2 not installed)"
			done < "$skip_file"
		fi
	fi

	# --------------------------------------------------------
	# 5. 清理临时文件。
	# --------------------------------------------------------

	rm -f \
		"$entries_file" \
		"$empty_skip" \
		"$invalid_skip" \
		"$skip_file" \
		"$uniq_raw" \
		"$idn_map"

	return 0
}

# ============================================================
# 预生成所有 list 的 punycode 版本
# ============================================================

blacklist_clean="$CLEAN_DIR/black.list.clean"
whitelist_clean="$CLEAN_DIR/white.list.clean"
denylist_clean="$CLEAN_DIR/deny.list.clean"

process_list_file /etc/ssrplus/black.list > "$blacklist_clean" || {
	rm -f "$blacklist_clean"
	echolog "gfw2ipset: ERROR failed to process black.list"
	exit 1
}

process_list_file /etc/ssrplus/white.list > "$whitelist_clean" || {
	rm -f "$whitelist_clean"
	echolog "gfw2ipset: ERROR failed to process white.list"
	exit 1
}

process_list_file /etc/ssrplus/deny.list > "$denylist_clean" || {
	rm -f "$denylist_clean"
	echolog "gfw2ipset: ERROR failed to process deny.list"
	exit 1
}

black_count=$(wc -l < "$blacklist_clean") || {
	echolog "gfw2ipset: ERROR failed to count black.list lines"
	exit 1
}

white_count=$(wc -l < "$whitelist_clean") || {
	echolog "gfw2ipset: ERROR failed to count white.list lines"
	exit 1
}

deny_count=$(wc -l < "$denylist_clean") || {
	echolog "gfw2ipset: ERROR failed to count deny.list lines"
	exit 1
}

echolog "gfw2ipset: IDN2 clean done: black=$black_count, white=$white_count, deny=$deny_count"

# ============================================================
# dns_port 校验
#
# 仅当黑名单非空时需要检查，因为只有黑名单会生成
# server=...#dns_port 转发规则。
# ============================================================

if [ -s "$blacklist_clean" ]; then
	if ! printf '%s\n' "$dns_port" |
		awk '!/^[0-9]+$/ {exit 1} {if ($0+0 < 1 || $0+0 > 65535) exit 1}'; then

		echolog "gfw2ipset: ERROR invalid dns_port '$dns_port'"
		exit 1
	fi
fi

run_mode=$(normalize_run_mode)

# ============================================================
# nftset 名称（nftables 后端）
# ============================================================

gfw_set=""
black_set="4#inet#ss_spec#blacklist_domain"
white_set="4#inet#ss_spec#whitelist_domain"

if [ "$nft_support" = "1" ] && [ "$run_mode" = "gfw" ]; then
	gfw_set="4#inet#ss_spec#gfwlist"

	if nft list set ip ss_spec_mangle gfwlist >/dev/null 2>&1; then
		gfw_set="$gfw_set,4#ip#ss_spec_mangle#gfwlist"
	fi
fi

# ============================================================
# ipset 名称（iptables 后端）
# ============================================================

gfw_ipt_set=""
black_ipt_set="blacklist_domain"
white_ipt_set="whitelist_domain"

if [ "$nft_support" = "0" ] && [ "$run_mode" = "gfw" ]; then
	gfw_ipt_set="gfwlist"
fi

# ============================================================
# IPv6 集合
#
# 仅在 IPv6 代理启用且对应集合实际存在时追加目标。
# ============================================================

if ipv6_enabled; then
	if [ "$nft_support" = "1" ]; then
		if [ "$run_mode" = "gfw" ] &&
			nft list set inet ss_spec gfwlist6 >/dev/null 2>&1; then
			gfw_set="$gfw_set,6#inet#ss_spec#gfwlist6"
		fi

		# IPv6 黑名单只使用专用动态域名集合。
		if nft list set inet ss_spec blacklist_domain6 >/dev/null 2>&1; then
			black_set="$black_set,6#inet#ss_spec#blacklist_domain6"
		fi

		# IPv6 白名单只使用专用动态域名集合。
		if nft list set inet ss_spec whitelist_domain6 >/dev/null 2>&1; then
			white_set="$white_set,6#inet#ss_spec#whitelist_domain6"
		fi

	elif [ "$nft_support" = "0" ] && [ "$HAS_IPT6" = "1" ]; then
		if [ "$run_mode" = "gfw" ] &&
			ipset list gfwlist6 >/dev/null 2>&1; then
			gfw_ipt_set="$gfw_ipt_set,gfwlist6"
		fi

		# IPv6 黑名单只使用专用动态域名集合。
		if ipset list blacklist_domain6 >/dev/null 2>&1; then
			black_ipt_set="$black_ipt_set,blacklist_domain6"
		fi

		# IPv6 白名单只使用专用动态域名集合，不回退到 whitelist6。
		if ipset list whitelist_domain6 >/dev/null 2>&1; then
			white_ipt_set="$white_ipt_set,whitelist_domain6"
		fi
	fi
fi

# ============================================================
# 合并用户列表，供 GFW 和 ad.conf 过滤使用
# ============================================================

combined_filter="$CLEAN_DIR/combined_filter.list"

cat "$blacklist_clean" "$whitelist_clean" "$denylist_clean" \
	> "$combined_filter" || {
	echolog "gfw2ipset: ERROR failed to create combined filter list"
	exit 1
}

# ============================================================
# 单次 AWK 完成 gfw_list.conf / gfw_base.conf 转换与过滤
# ============================================================

for conf_file in gfw_base.conf gfw_list.conf; do
	src_conf="/etc/ssrplus/$conf_file"
	dst_conf="$TMP_DNSMASQ_PATH/$conf_file"

	if [ ! -f "$src_conf" ]; then
		rm -f "$dst_conf"
		continue
	fi

	if ! awk \
		-v list="$combined_filter" \
		-v run_mode="$run_mode" \
		-v nft_support="$nft_support" \
		-v gfw_set="$gfw_set" \
		-v gfw_ipt_set="$gfw_ipt_set" \
		-f "$AWK_COMMON" \
		-f - "$src_conf" > "$dst_conf" <<'EOF'
	BEGIN {
		if (list != "") {
			while ((getline line < list) > 0) {
				gsub(/\r/, "", line)

				if (line != "")
					domain[normalize_domain(line)] = 1
			}

			if (close(list) != 0)
				exit 1
		}
	}

	{
		# 统一去除 CRLF 行尾的 CR。
		sub(/\r$/, "")

		# 非 GFW 模式：移除所有分流引用。
		if (run_mode != "gfw") {
			if ($0 ~ /^[[:space:]]*(ipset=|nftset=)/)
				next
		} else {
			# GFW + nftables：ipset 转换为 nftset。
			if (nft_support == "1") {
				if ($0 ~ /^[[:space:]]*ipset=\/[^\/]*\/gfwlist$/) {
					sub(/ipset=\//, "nftset=/")
					sub(/\/gfwlist$/, "/" gfw_set)
				}
			}

			# GFW + iptables：更新 IPv4/IPv6 ipset 名称。
			else if (nft_support == "0") {
				if ($0 ~ /^[[:space:]]*ipset=\/[^\/]*\/gfwlist$/) {
					sub(/\/gfwlist$/, "/" gfw_ipt_set)
				}
			}
		}

		# 过滤用户黑名单、白名单和拒绝列表中的域名。
		if ($0 ~ /^[[:space:]]*(server|ipset|nftset)=\//) {
			key = normalize_domain(extract_domain($0))

			if (key in domain)
				next
		}

		print
	}
EOF
	then
		rm -f "$dst_conf"
		echolog "gfw2ipset: ERROR failed to process $conf_file"
		exit 1
	fi
done

# ============================================================
# 统一生成域名规则
#
# 参数：
#   $1 输入列表文件
#   $2 规则类型：blacklist / whitelist / deny
#
# 注意：
#   只在最终规则生成阶段去重。
#   清洗列表和 IDN 转换结果不去重。
#
#   去重键使用完整域名（仅忽略大小写）。
#   输入清洗阶段已统一移除 *、*. 和 . 前缀。
# ============================================================

write_domain_rules() {
	local input_file="$1"
	local rule_type="$2"

	case "$rule_type" in
		blacklist|whitelist|deny)
			;;
		*)
			return 1
			;;
	esac

	LC_ALL=C awk \
		-v rule_type="$rule_type" \
		-v dns_port="$dns_port" \
		-v nft_support="$nft_support" \
		-v black_set="$black_set" \
		-v white_set="$white_set" \
		-v black_ipt_set="$black_ipt_set" \
		-v white_ipt_set="$white_ipt_set" \
		-f - "$input_file" <<'EOF'
	{
		domain = $0

		# 忽略空行。
		if (domain == "")
			next

		# DNS 域名不区分大小写。
		# 保留首次出现时的原始大小写和前缀。
		key = tolower(domain)

		# 同一个完整域名只生成一组规则。
		if (seen[key]++)
			next

		if (rule_type == "blacklist") {
			print "server=/" domain "/127.0.0.1#" dns_port

			if (nft_support == "1")
				print "nftset=/" domain "/" black_set
			else
				print "ipset=/" domain "/" black_ipt_set
		}
		else if (rule_type == "whitelist") {
			if (nft_support == "1")
				print "nftset=/" domain "/" white_set
			else
				print "ipset=/" domain "/" white_ipt_set
		}
		else if (rule_type == "deny") {
			print "address=/" domain "/"
		}
	}
EOF
}

# ============================================================
# 生成 blacklist_forward.conf
# ============================================================

blacklist_forward="$TMP_DNSMASQ_PATH/blacklist_forward.conf"

write_domain_rules "$blacklist_clean" blacklist > "$blacklist_forward" || {
	rm -f "$blacklist_forward"
	echolog "gfw2ipset: ERROR failed to write blacklist_forward.conf"
	exit 1
}

# ============================================================
# 生成 whitelist_forward.conf
# ============================================================

whitelist_forward="$TMP_DNSMASQ_PATH/whitelist_forward.conf"

write_domain_rules "$whitelist_clean" whitelist > "$whitelist_forward" || {
	rm -f "$whitelist_forward"
	echolog "gfw2ipset: ERROR failed to write whitelist_forward.conf"
	exit 1
}

# ============================================================
# 生成 denylist.conf
# ============================================================

denylist_conf="$TMP_DNSMASQ_PATH/denylist.conf"

write_domain_rules "$denylist_clean" deny > "$denylist_conf" || {
	rm -f "$denylist_conf"
	echolog "gfw2ipset: ERROR failed to write denylist.conf"
	exit 1
}

# ============================================================
# ad.conf 过滤
# ============================================================

adblock_enabled="$(uci_get_by_type global adblock 0)"

if [ "$adblock_enabled" = "1" ]; then
	if [ -f /etc/ssrplus/ad.conf ]; then
		if [ -s "$combined_filter" ]; then
			ad_conf="$TMP_DNSMASQ_PATH/ad.conf"

			if ! awk \
				-v list="$combined_filter" \
				-f "$AWK_COMMON" \
				-f - /etc/ssrplus/ad.conf > "$ad_conf" <<'EOF'
			BEGIN {
				while ((getline line < list) > 0) {
					gsub(/\r/, "", line)

					if (line != "")
						domain[normalize_domain(line)] = 1
				}

				if (close(list) != 0)
					exit 1
			}

			{
				# 统一去除 CRLF 行尾的 CR。
				sub(/\r$/, "")

				if ($0 ~ /^[[:space:]]*(server|ipset|nftset|address)=\//) {
					key = normalize_domain(extract_domain($0))

					if (key in domain)
						next
				}

				print
			}
EOF
			then
				rm -f "$ad_conf"
				echolog "gfw2ipset: ERROR failed to process ad.conf"
				exit 1
			fi
		else
			cp -f /etc/ssrplus/ad.conf "$TMP_DNSMASQ_PATH/ad.conf" || {
				rm -f "$TMP_DNSMASQ_PATH/ad.conf"
				echolog "gfw2ipset: ERROR failed to copy ad.conf"
				exit 1
			}
		fi
	else
		rm -f "$TMP_DNSMASQ_PATH/ad.conf"
	fi
else
	rm -f "$TMP_DNSMASQ_PATH/ad.conf"
fi

# ============================================================
# 临时文件由 EXIT trap 统一清理
# ============================================================

exit 0