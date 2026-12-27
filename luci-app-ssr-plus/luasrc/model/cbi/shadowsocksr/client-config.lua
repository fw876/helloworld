-- Copyright (C) 2017 yushi studio <ywb94@qq.com> github.com/ywb94
-- Licensed to the public under the GNU General Public License v3.

require "nixio.fs"
require "luci.sys"
require "luci.http"
require "luci.jsonc"
local nixio = require "nixio"
require "luci.model.uci"
local uci = require "luci.model.uci".cursor()

local m, s, o

local sid = arg[1]
local uuid = (luci.sys.exec("cat /proc/sys/kernel/random/uuid") or ""):gsub("%s+", "")
local b64decode = nixio.bin.b64decode
local b64encode = nixio.bin.b64encode
local xray_version = nil
local xray_version_val = 0

-- 确保正确判断程序是否存在
local function is_finded(e)
	return nixio.fs.access("/usr/bin/" .. e, "x")
		or nixio.fs.access("/usr/sbin/" .. e, "x")
		or nixio.fs.access("/bin/" .. e, "x")
		or nixio.fs.access("/sbin/" .. e, "x")
		or nixio.fs.access("/usr/libexec/" .. e, "x")
end

local function is_js_luci()
	return nixio.fs.access("/www/luci-static/resources/uci.js")
end

-- trim
local function trim(text)
	if not text or text == "" then
		return ""
	end
	return (text:gsub("^%s*(.-)%s*$", "%1"))
end

-- base64 解码
local function base64Decode(text)
	local raw = text
	if not text or text == "" then
		return ''
	end
	text = text:gsub("%z", "")
	text = text:gsub("%c", "")
	text = text:gsub("%s", "")
	text = text:gsub("_", "/")
	text = text:gsub("-", "+")
	text = text:gsub("=", "")
	local mod4 = #text % 4
	text = text .. string.sub('====', mod4 + 1)
	local result = b64decode(text)
	if result then
		return result:gsub("%z", "")
	else
		return raw
	end
end

-- base64 编码
local function base64Encode(text)
	if not text or text == "" then
		return ''
	end
	local result = b64encode(text)
	if result then
		result = result:gsub("%z", "")
		return result
	else
		return text
	end
end

local function parse_realm_uri(uri)
	uri = trim(uri)
	if uri == "" then return nil end
	-- realm[+http]://token@server/realm_id?query
	local scheme = (uri:match("^realm%+http://") and "realm+http") or (uri:match("^realm://") and "realm")
	if not scheme then return nil end
	uri = uri:gsub("^realm%+http://", ""):gsub("^realm://", "")
	local token, server_url, realm_id, query = uri:match("^([^@]+)@([^/]+)/([^?]*)%??(.*)$")
	if not token or not server_url or not realm_id then return nil end
	realm_id = realm_id:gsub("/+$", "")
	local address, port = server_url:match("^%[([^%]]+)%]:(%d+)$") --ipv6:port
	if not address then
		address, port = server_url:match("^([^:]+):(%d+)$") --ipv4[domain]:port
	end
	address = address or server_url:match("^%[([^%]]+)%]$") or server_url
	port = tonumber(port) or (scheme == "realm+http" and 80 or 443)
	local realm = {
		scheme = scheme,
		token = token,
		server_url = server_url,
		address = address,
		port = port,
		realm_id = realm_id
	}
	-- 解析 query 中的 stun=
	local stun_servers
	for v in (query or ""):gmatch("[Ss][Tt][Uu][Nn]=([^&]+)") do
		stun_servers = stun_servers or {}
		stun_servers[#stun_servers + 1] = v
	end
	realm.stun_servers = stun_servers
	return realm
end

-- 获取 Xray 版本号
if is_finded("xray") then
	local version = luci.sys.exec("xray version 2>&1")
	if version and version ~= "" then
		xray_version = version:match("Xray%s+([%d%.]+)")
		-- xray_version = version:match("([0-9]+%.[0-9]+%.[0-9]+)")
	end
end

-- 将 Xray 版本号转换为数字
if xray_version and xray_version ~= "" then
	local major, minor, patch =
		xray_version:match("(%d+)%.?(%d*)%.?(%d*)")

	major = tonumber(major) or 0
	minor = tonumber(minor) or 0
	patch = tonumber(patch) or 0

	xray_version_val = major * 10000 + minor * 100 + patch
end

local function url(...)
	local url = string.format("admin/services/%s", "shadowsocksr")
	local args = { ... }
	for i, v in ipairs(args) do
		if v and v ~= "" then
			url = url .. "/" .. v
		end
	end
	return require "luci.dispatcher".build_url(url)
end

-- 默认的保存并应用行为
local function apply_redirect(m)
	local tmp_uci_file = "/tmp/shadowsocksr_redirect"
	if m.redirect and m.redirect ~= "" then
		-- 如果存在临时文件，读取 URL 并通过 luci.http.redirect 跳转
		if nixio.fs.access(tmp_uci_file) then
			local content = nixio.fs.readfile(tmp_uci_file) or ""
			local redirect_url = content:match("option%s+url%s+['\"]([^'\"]+)['\"]")
			if redirect_url and redirect_url ~= "" then
				-- 使用 nixio 安全删除文件，替代外部 Shell 命令
				nixio.fs.remove(tmp_uci_file)
				-- JS 版 LuCI 依赖 luci.http.redirect 向前端重定向
				luci.http.redirect(redirect_url)
				return
			end
		end
		-- 挂载保存回调
		local old_on_after_save = m.on_after_save
		m.on_after_save = function(self)
			if old_on_after_save then old_on_after_save(self) end
			local target = self.redirect
			if target and target ~= "" then
				-- 使用标准的 nixio.fs 写入文件，保持格式一致
				local content = string.format("config redirect\n\toption url '%s'\n", target)
				nixio.fs.writefile(tmp_uci_file, content)
			end
		end
	else
		-- 不满足重定向条件时清理文件
		if nixio.fs.access(tmp_uci_file) then
			nixio.fs.remove(tmp_uci_file)
		end
	end
end

local function set_apply_on_parse(m, cb)
	if not m then return end
	if is_js_luci and is_js_luci() then
		apply_redirect(m)
		local old_on_after_save = m.on_after_save
		m.on_after_save = function(self)
			if old_on_after_save then old_on_after_save(self) end
			if type(cb) == "function" then cb(self) end
		end
	elseif type(cb) == "function" then
		local old_on_after_save = m.on_after_save
		m.on_after_save = function(self)
			if old_on_after_save then old_on_after_save(self) end
			cb(self)
		end
	end
end

local has_ss_rust = is_finded("sslocal") or is_finded("ssserver")
local has_mihomo = is_finded("mihomo")
local has_xray = is_finded("xray")

local server_table = {}
local encrypt_methods = {
	-- ssr
	"none",
	"table",
	"rc4",
	"rc4-md5-6",
	"rc4-md5",
	"aes-128-cfb",
	"aes-192-cfb",
	"aes-256-cfb",
	"aes-128-ctr",
	"aes-192-ctr",
	"aes-256-ctr",
	"bf-cfb",
	"camellia-128-cfb",
	"camellia-192-cfb",
	"camellia-256-cfb",
	"cast5-cfb",
	"des-cfb",
	"idea-cfb",
	"rc2-cfb",
	"seed-cfb",
	"salsa20",
	"chacha20",
	"chacha20-ietf"
}

local encrypt_methods_ss = {
	-- plain
	"none",
	"plain",
	-- aead
	"aes-128-gcm",
	"aes-192-gcm",
	"aes-256-gcm",
	"chacha20-ietf-poly1305",
	"xchacha20-ietf-poly1305",
	-- aead 2022
	"2022-blake3-aes-128-gcm",
	"2022-blake3-aes-256-gcm",
	"2022-blake3-chacha20-poly1305"
	--[[ stream
	"none",
	"plain",
	"table",
	"rc4",
	"rc4-md5",
	"aes-128-cfb",
	"aes-192-cfb",
	"aes-256-cfb",
	"aes-128-ctr",
	"aes-192-ctr",
	"aes-256-ctr",
	"bf-cfb",
	"camellia-128-cfb",
	"camellia-192-cfb",
	"camellia-256-cfb",
	"salsa20",
	"chacha20",
	"chacha20-ietf" ]]--
}

local protocol = {
	-- ssr
	"origin",
	"verify_deflate",
	"auth_sha1_v4",
	"auth_aes128_sha1",
	"auth_aes128_md5",
	"auth_chain_a",
	"auth_chain_b",
	"auth_chain_c",
	"auth_chain_d",
	"auth_chain_e",
	"auth_chain_f"
}

local obfs = {
	-- ssr
	"plain",
	"http_simple",
	"http_post",
	"random_head",
	"tls1.2_ticket_auth"
}

local securitys = {
	-- vmess
	"auto",
	"none",
	"zero",
	"aes-128-gcm",
	"chacha20-poly1305"
}

local tls_flows = {
	-- tls
	"xtls-rprx-vision",
	"xtls-rprx-vision-udp443",
	"none"
}

local function migrate_xray_protocol_nodes()
	local batch_cmds = {}

	uci:foreach("shadowsocksr", "servers", function(section)
		local sid = section[".name"]
		local stype = section.type
		local proto = section.v2ray_protocol
		if type(sid) ~= "string" or not sid:match("^[A-Za-z0-9_]+$") then
			return
		end

		if stype == "ss" or stype == "ss-libev" then
			if has_mihomo then
				if stype ~= "ss" then
					batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.type='ss'", sid)
				end
			elseif has_ss_rust then
				batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.type='ss-rust'", sid)
			elseif has_xray then
				batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.type='v2ray'", sid)
				batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.v2ray_protocol='shadowsocks'", sid)
			end
		elseif stype == "v2ray" and proto == "shadowsocks" and has_mihomo then
			batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.type='ss'", sid)
			batch_cmds[#batch_cmds + 1] = string.format("delete shadowsocksr.%s.v2ray_protocol", sid)
		elseif stype == "anytls" then
			batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.type='v2ray'", sid)
			batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.v2ray_protocol='anytls'", sid)
			if not section.tls then
				batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.tls='1'", sid)
			end
		elseif stype == "hysteria2" then
			batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.type='v2ray'", sid)
			batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.v2ray_protocol='hysteria2'", sid)
		elseif stype == "trojan" then
			batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.type='v2ray'", sid)
			batch_cmds[#batch_cmds + 1] = string.format("set shadowsocksr.%s.v2ray_protocol='trojan'", sid)
		end
	end)

	local subscribe_sid = uci:get_first("shadowsocksr", "server_subscribe")
	if type(subscribe_sid) == "string" and subscribe_sid:match("^[A-Za-z0-9_]+$") then
		local old_options = {"xray_hy2_type", "xray_tj_type", "ss_type"}
		for _, opt in ipairs(old_options) do
			if uci:get("shadowsocksr", subscribe_sid, opt) then
				batch_cmds[#batch_cmds + 1] = string.format("delete shadowsocksr.%s.%s", subscribe_sid, opt)
			end
		end
	end

	if #batch_cmds > 0 then
		batch_cmds[#batch_cmds + 1] = "commit shadowsocksr"
		local tmp_path = luci.sys.exec("mktemp /tmp/ssrplus_uci_batch.XXXXXX 2>/dev/null")
		tmp_path = tmp_path and tmp_path:match("^%s*(.-)%s*$")
		if tmp_path and tmp_path ~= "" then
			local f = io.open(tmp_path, "w")
			if f then
				local write_ok = f:write(table.concat(batch_cmds, "\n"), "\n")
				local close_ok = f:close()
				if write_ok and close_ok then
					local cmd = "uci -q batch < " .. luci.util.shellquote(tmp_path) .. " >/dev/null 2>&1"
					if luci.sys.call(cmd) ~= 0 then
						luci.sys.call("logger -t shadowsocksr 'Xray protocol migration: UCI batch failed'")
					end
				else
					luci.sys.call("logger -t shadowsocksr 'Xray protocol migration: write UCI batch failed'")
				end
				os.remove(tmp_path)
			else
				os.remove(tmp_path)
				luci.sys.call("logger -t shadowsocksr 'Xray protocol migration: cannot open temp batch file'")
			end
		else
			luci.sys.call("logger -t shadowsocksr 'Xray protocol migration: cannot create temp batch file'")
		end
	end
end

migrate_xray_protocol_nodes()

m = Map("shadowsocksr", translate("Edit ShadowSocksR Server"))
m.redirect = url("servers")
if not sid or m.uci:get("shadowsocksr", sid) ~= "servers" then
	luci.http.redirect(m.redirect)
	return
end
-- 保存&应用成功后跳转到节点列表
set_apply_on_parse(m, function(self)
	local node_type = self.uci:get("shadowsocksr", sid, "type")
	if node_type == "clash" then
		luci.sys.call(string.format("/etc/init.d/shadowsocksr clash_cache %s >/dev/null 2>&1 &", luci.util.shellquote(sid)))
	end
end)

local server_header = Template("/shadowsocksr/server_header")
server_header.section = sid
m:append(server_header)

-- [[ Servers Setting ]]--
s = m:section(NamedSection, sid, "servers")
s.anonymous = true
s.addremove = false

o = s:option(DummyValue, "ssr_url", "SS/SSR/V2RAY/TROJAN/TUIC/HYSTERIA2 URL")
o.rawhtml = true
o.template = "shadowsocksr/ssrurl"
o.value = sid

-- 新增一个选择框，用于选择 Xray 或 Trojan 核心
o = s:option(ListValue, "type", translate("Server Node Type"))
if is_finded("xray") then
	o:value("v2ray", translate("V2Ray/XRay"))
end
if is_finded("ssr-redir") then
	o:value("ssr", translate("ShadowsocksR"))
end
if has_mihomo then
	o:value("ss", translate("ShadowSocks"))
end
if has_ss_rust then
	o:value("ss-rust", translate("ShadowSocks-Rust"))
end
if is_finded("naive") then
	o:value("naiveproxy", translate("NaiveProxy"))
end
if is_finded("mihomo") then
	o:value("clash", translate("Clash/Mihomo"))
end
if is_finded("mihomo") then
	o:value("tuic", translate("TUIC"))
end
if is_finded("shadow-tls") and is_finded("sslocal") then
	o:value("shadowtls", translate("Shadow-TLS"))
end
if is_finded("ipt2socks") then
	o:value("socks5", translate("Socks5"))
end
local old_cfgvalue = o.cfgvalue
o.cfgvalue = function(self, section)
	local val = self.map.uci:get("shadowsocksr", section, "type")
	if old_cfgvalue then
		return old_cfgvalue(self, section)
	end
	return val
end
o.description = translate("Using incorrect encryption mothod may causes service fail to start")

o = s:option(Value, "alias", translate("Alias(optional)"))

local function clash_source_formvalue(map, section, option)
	local value = map:formvalue("cbid." .. map.config .. "." .. section .. "." .. option)
	if value == nil then
		value = map.uci:get(map.config, section, option)
	end
	return trim(value or "")
end

local function validate_clash_source(self, value, section)
	local clash_url = clash_source_formvalue(self.map, section, "clash_url")
	local clash_path = clash_source_formvalue(self.map, section, "clash_path")
	if clash_url == "" and clash_path == "" then
		return nil, translate("Please specify either a Clash subscription URL or a local YAML path.")
	end
	return value
end

o = s:option(Value, "clash_url", translate("Clash Subscription URL"))
o.placeholder = "https://example.com/config.yaml"
o.rmempty = true
o:depends("type", "clash")
o.validate = validate_clash_source

o = s:option(Value, "clash_path", translate("Clash YAML Path"))
o.placeholder = "/etc/ssrplus/clash/custom.yaml"
o.rmempty = true
o:depends("type", "clash")
o.validate = validate_clash_source

o = s:option(Value, "clash_user_agent", translate("Clash User-Agent"))
o.default = "clash"
o.rmempty = false
o:depends("type", "clash")

o = s:option(ListValue, "v2ray_protocol", translate("V2Ray/XRay protocol"))
o:value("vless", translate("VLESS"))
o:value("vmess", translate("VMess"))
o:value("trojan", translate("Trojan"))
if is_finded("xray") or is_finded("mihomo") then
	o:value("anytls", "AnyTLS")
end
o:value("shadowsocks", translate("ShadowSocks"))
if is_finded("xray") then
	o:value("wireguard", translate("WireGuard"))
	o:value("naive", "NaiveProxy (Xray / Cronet)")
	o:value("shadowsocksr", "ShadowsocksR (Xray)")
	o:value("tuic", "TUIC (Xray)")
end
if is_finded("xray") then
	o:value("hysteria2", translate("Hysteria2"))
end
if is_finded("xray") then
	o:value("masque", translate("MASQUE"))
end
if is_finded("xray") or is_finded("mihomo") then
	o:value("snell", translate("Snell"))
end
o:value("socks", translate("Socks"))
o:value("http", translate("HTTP"))
o:depends("type", "v2ray")

o = s:option(Value, "server", translate("Server Address"))
o.datatype = "or(host,ip6addr)"
o.rmempty = false
o:depends("type", "ssr")
o:depends("type", "ss")
o:depends("type", "ss-rust")
o:depends("type", "trojan")
o:depends("type", "naiveproxy")
o:depends("type", "hysteria2")
o:depends("type", "masque")
o:depends("type", "tuic")
o:depends("type", "shadowtls")
o:depends("type", "socks5")
local protocols = s.fields["v2ray_protocol"].keylist
if protocols and type(protocols) == "table" and #protocols > 0 then
	for _, proto in ipairs(protocols) do
		if not proto:find("^_") then
			if proto == "hysteria2" then
				o:depends({type = "v2ray", v2ray_protocol = "hysteria2", hysteria2_realms = false})
			else
				o:depends({type = "v2ray", v2ray_protocol = proto})
			end
		end
	end
end

o = s:option(Value, "server_port", translate("Server Port"))
o.datatype = "port"
o.rmempty = true
o:depends("type", "ssr")
o:depends("type", "ss")
o:depends("type", "ss-rust")
o:depends("type", "trojan")
o:depends("type", "naiveproxy")
o:depends("type", "hysteria2")
o:depends("type", "masque")
o:depends("type", "tuic")
o:depends("type", "shadowtls")
o:depends("type", "socks5")
local protocols = s.fields["v2ray_protocol"].keylist
if protocols and type(protocols) == "table" and #protocols > 0 then
	for _, proto in ipairs(protocols) do
		if not proto:find("^_") then
			if proto == "hysteria2" then
				o:depends({type = "v2ray", v2ray_protocol = "hysteria2", hysteria2_realms = false})
			else
				o:depends({type = "v2ray", v2ray_protocol = proto})
			end
		end
	end
end

o = s:option(Flag, "auth_enable", translate("Enable Authentication"))
o.rmempty = false
o.default = "0"
o:depends("type", "socks5")
o:depends({type = "v2ray", v2ray_protocol = "http"})
o:depends({type = "v2ray", v2ray_protocol = "socks"})
o:depends({type = "v2ray", v2ray_protocol = "masque"})

o = s:option(Value, "username", translate("Username"))
o.rmempty = true
o:depends("type", "naiveproxy")
o:depends({type = "v2ray", v2ray_protocol = "naive"})
o:depends({type = "socks5", auth_enable = true})
o:depends({type = "v2ray", v2ray_protocol = "http", auth_enable = true})
o:depends({type = "v2ray", v2ray_protocol = "socks", auth_enable = true})
o:depends({type = "v2ray", v2ray_protocol = "masque", auth_enable = true})

o = s:option(Value, "password", translate("Password"))
o.password = true
o.rmempty = true
o:depends("type", "ssr")
o:depends("type", "ss")
o:depends("type", "ss-rust")
o:depends("type", "trojan")
o:depends("type", "naiveproxy")
o:depends("type", "shadowtls")
o:depends({type = "socks5", auth_enable = true})
o:depends({type = "v2ray", v2ray_protocol = "http", auth_enable = true})
o:depends({type = "v2ray", v2ray_protocol = "socks", socks_ver = "5", auth_enable = true})
o:depends({type = "v2ray", v2ray_protocol = "masque", auth_enable = true})
o:depends({type = "v2ray", v2ray_protocol = "shadowsocks"})
o:depends({type = "v2ray", v2ray_protocol = "trojan"})
o:depends({type = "v2ray", v2ray_protocol = "anytls"})
o:depends({type = "v2ray", v2ray_protocol = "naive"})
o:depends({type = "v2ray", v2ray_protocol = "shadowsocksr"})

for _, field in ipairs({
	{"anytls_idle_session_check_interval", "Idle session check interval (seconds)", "30"},
	{"anytls_idle_session_timeout", "Idle session timeout (seconds)", "30"},
	{"anytls_min_idle_session", "Minimum idle sessions", "0"}
}) do
	o = s:option(Value, field[1], translate(field[2]))
	o.placeholder = field[3]
	o.datatype = "uinteger"
	o.rmempty = true
	o:depends({type = "v2ray", v2ray_protocol = "anytls"})
end

-- [[ MASQUE ]] --
o = s:option(Flag, "masque_warp", "WARP")
o.default = "0"
o:depends({type = "v2ray", v2ray_protocol = "masque"})

for _, field in ipairs({
	{ "masque_warp_private_key", translate("WARP Device Private Key") },
	{ "masque_warp_public_key", translate("WARP Endpoint Public Key") }
}) do
	o = s:option(TextValue, field[1], field[2])
	o.rows = 3
	o.wrap = "off"
	o:depends({type = "v2ray", v2ray_protocol = "masque", masque_warp = "1"})
	o.cfgvalue = function(self, section)
		return (m:get(section, self.option) or ""):gsub("\\n", "\n")
	end
	o.validate = function(self, value)
		return trim(value):gsub("\r\n?", "\n"):gsub("\n", "\\n")
	end
end

o = s:option(DynamicList, "masque_warp_address", "WARP " .. translate("Local Address"))
o:depends({type = "v2ray", v2ray_protocol = "masque", masque_warp = "1"})

o = s:option(Value, "masque_path", translate("MASQUE Path"))
o:depends({type = "v2ray", v2ray_protocol = "masque"})

o = s:option(TextValue, "masque_headers", translate("Custom HTTP Headers"))
o.rows = 5
o.wrap = "off"
o:depends({type = "v2ray", v2ray_protocol = "masque"})
o.cfgvalue = function(self, section)
	return (m:get(section, "masque_headers") or ""):gsub("\\n", "\n")
end
o.validate = function(self, value)
	value = trim(value):gsub("\r\n", "\n"):gsub("\r", "\n")
	local headers = {}
	for line in value:gmatch("[^\n]+") do
		if trim(line) ~= "" then
			local key = line:match("^%s*([^:]+):")
			key = key and trim(key):lower()
			if not key or not key:match("^[!#$%%&'*+%.%^_`|~%w%-]+$") or headers[key] or key == "host" or key == "capsule-protocol" then
				return nil, translate("Not true format, please re-enter!") .. " (" .. line .. ")"
			end
			headers[key] = true
		end
	end
	return value:gsub("\n", "\\n")
end

o = s:option(Value, "snell_psk", translate("Snell PSK"))
o.password = true
o.rmempty = true
o:depends({type = "v2ray", v2ray_protocol = "snell"})

o = s:option(ListValue, "encrypt_method", translate("Encrypt Method"))
for _, v in ipairs(encrypt_methods) do
	o:value(v)
end
o.rmempty = true
o:depends("type", "ssr")

o = s:option(ListValue, "encrypt_method_ss", translate("Encrypt Method"))
for _, v in ipairs(encrypt_methods_ss) do
	if v == "none" then
	   o.default = "none"
	   o:value("none", translate("none"))
	else
	    o:value(v, translate(v))
	end
end
o.rmempty = true
o:depends("type", "ss-rust")
o:depends("type", "ss")
o:depends({type = "v2ray", v2ray_protocol = "shadowsocks"})

o = s:option(Flag, "uot", translate("UDP over TCP"))
o.description = translate("Enable the SUoT protocol, requires server support.")
o.rmempty = true
o:depends({type = "v2ray", v2ray_protocol = "shadowsocks"})
o.default = "0"

o = s:option(Flag, "ivCheck", translate("Bloom Filter"))
o.rmempty = true
o:depends({type = "v2ray", v2ray_protocol = "shadowsocks"})
o.default = "1"

-- [[ Enable Shadowsocks Plugin ]]--
o = s:option(Flag, "enable_plugin", translate("Enable Plugin"))
o.rmempty = true
o:depends("type", "ss")
o:depends("type", "ss-rust")
o.default = "0"

-- Shadowsocks Plugin
o = s:option(ListValue, "plugin", translate("Obfs"))
o:value("none", translate("None"))
if has_mihomo or is_finded("obfs-local") then
	o:value("obfs-local", translate("obfs-local"))
end
if has_mihomo or is_finded("v2ray-plugin") then
	o:value("v2ray-plugin", translate("v2ray-plugin"))
end
if has_mihomo then
	o:value("gost-plugin", translate("gost-plugin"))
end
if is_finded("xray-plugin") then
	o:value("xray-plugin", translate("xray-plugin"))
end
if has_mihomo or is_finded("shadow-tls") then
	o:value("shadow-tls", translate("Shadow-TLS"))
end
if has_mihomo then
	o:value("restls", translate("restls"))
	o:value("kcptun", translate("kcptun"))
end
o:value("custom", translate("Custom"))
o.rmempty = true
o:depends({enable_plugin = true})

o = s:option(Value, "custom_plugin", translate("Custom Plugin Path"))
o.placeholder = "/path/to/custom-plugin"
o:depends({plugin = "custom"})

o = s:option(Value, "plugin_opts", translate("Plugin Opts"))
o.rmempty = true
o:depends({enable_plugin = true})

o = s:option(ListValue, "protocol", translate("Protocol"))
for _, v in ipairs(protocol) do
	o:value(v)
end
o.rmempty = true
o:depends("type", "ssr")

o = s:option(Value, "protocol_param", translate("Protocol param (optional)"))
o:depends("type", "ssr")
o:depends({type = "v2ray", v2ray_protocol = "shadowsocksr"})

o = s:option(ListValue, "obfs", translate("Obfs"))
for _, v in ipairs(obfs) do
	o:value(v)
end
o.rmempty = true
o:depends("type", "ssr")

o = s:option(Value, "obfs_param", translate("Obfs param (optional)"))
o:depends("type", "ssr")
o:depends({type = "v2ray", v2ray_protocol = "shadowsocksr"})

-- Xray uses Mihomo's SSR registry, which differs from legacy libev.
for _, field in ipairs({
	{"ssr_method", "Encrypt Method", {"aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "rc4-md5", "chacha20", "chacha20-ietf", "xchacha20", "none"}},
	{"ssr_protocol", "Protocol", {"origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"}},
	{"ssr_obfs", "Obfs", {"plain", "http_simple", "http_post", "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth"}}
}) do
	o = s:option(ListValue, field[1], translate(field[2]))
	for _, value in ipairs(field[3]) do o:value(value) end
	o.default = field[3][1]
	o.rmempty = false
	o:depends({type = "v2ray", v2ray_protocol = "shadowsocksr"})
end

-- [[ Hysteria2 ]]--
o = s:option(Flag, "hysteria2_realms", translate("Hysteria2 Realms"))
o.default = "0"
if xray_version_val > 260509 then
	o:depends({type = "v2ray", v2ray_protocol = "hysteria2"})
else
	o:depends({type = "v2ray", v2ray_protocol = "__hide"})
end

o = s:option(Value, "hysteria2_realm_url", translate("Realm URL"), translate("Example:") .. "realm://public@realm.hy2.io/your-realm-name")
o:depends("hysteria2_realms", true)
o.validate = function(self, value)
	value = trim(value)
	local realm = parse_realm_uri(value)
	if realm then return value end
	return nil, translate("Invalid Realm URL.")
end

o = s:option(DynamicList, "hysteria2_realm_stun", translate("Realm STUN"))
o.default = { "stun.sip.us:3478", "stun.nextcloud.com:3478", "global.stun.twilio.com:3478" }
o:depends("hysteria2_realms", true)

o = s:option(Flag, "hysteria2_realm_upnp", translate("Enable UPnP/NAT-PMP"), translate("Enable UPnP/NAT-PMP port mapping on your gateway to improve hole punching success."))
o.default = "0"
o:depends("hysteria2_realms", true)

o = s:option(Value, "hy2_auth", translate("Users Authentication"))
o:depends("type", "hysteria2")
o:depends({type = "v2ray", v2ray_protocol = "hysteria2"})
o.password = true
o.rmempty = false

o = s:option(Flag, "flag_port_hopping", translate("Enable Port Hopping"))
o:depends("type", "hysteria2")
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", hysteria2_realms = false})
o.rmempty = true
o.default = "0"

o = s:option(Value, "port_range", translate("Port hopping range"))
o.description = translate("Format as 10000:20000 or 10000-20000 Multiple groups are separated by commas (,).")
o:depends({type = "hysteria2", flag_port_hopping = true})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_port_hopping = true})
o.datatype = "or(uinteger,portrange)"
o.rmempty = true

o = s:option(Flag, "flag_transport", translate("Enable Transport Protocol Settings"))
o:depends("type", "hysteria2")
o.rmempty = true
o.default = "0"

o = s:option(ListValue, "transport_protocol", translate("Transport Protocol"))
o:depends({type = "hysteria2", flag_transport = true})
o:value("udp", translate("UDP"))
o.default = "udp"
o.rmempty = true

o = s:option(Value, "hopinterval", translate("Port Hopping Interval(Unit:Second)"))
o.description = translate("Supports a fixed value or a random range (e.g., 30, 5-30), minimum 5.")
o:depends({type = "hysteria2", flag_transport = true, flag_port_hopping = true})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_port_hopping = true})
o.datatype = "or(uinteger,portrange)"
o.rmempty = true
o.default = "30"

o = s:option(Flag, "flag_obfs", translate("Enable Obfuscation"))
o:depends("type", "hysteria2")
o:depends({type = "v2ray", v2ray_protocol = "hysteria2"})
o.rmempty = true
o.default = "0"

o = s:option(Flag, "lazy_mode", translate("Enable Lazy Mode"))
o:depends("type", "hysteria2")
o.rmempty = true
o.default = "0"

o = s:option(ListValue, "obfs_type", translate("Obfuscation Type"))
o:value("", translate("Disable"))
o:value("salamander")
o:value("gecko")
o.rmempty = true
o:depends({type = "hysteria2", flag_obfs = true})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_obfs = true})

o = s:option(Value, "obfs_MinPacketSize", translate("Gecko Packet Size (min)"))
o.datatype = "uinteger"
o.placeholder = "512"
o.default = "512"
o:depends({type = "hysteria2", flag_obfs = true, obfs_type = "gecko"})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_obfs = true, obfs_type = "gecko"})

o = s:option(Value, "obfs_MaxPacketSize", translate("Gecko Packet Size (max)"))
o.datatype = "uinteger"
o.placeholder = "1200"
o.default = "1200"
o:depends({type = "hysteria2", flag_obfs = true, obfs_type = "gecko"})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_obfs = true, obfs_type = "gecko"})

o = s:option(Value, "salamander", translate("Obfuscation Password"))
o.password = true
o.rmempty = true
o:depends({type = "hysteria2", flag_obfs = true})
local obfs = s.fields["obfs_type"].keylist
if obfs and type(obfs) == "table" and #obfs > 0 then
	for _, v in ipairs(obfs) do
		if v and v ~= "" then
			o:depends({
				type = "v2ray", 
				v2ray_protocol = "hysteria2", 
				obfs_type = v, 
				flag_obfs = true
			})
		end
	end
end

o = s:option(Flag, "flag_quicparam", translate("Hysterir QUIC parameters"))
o:depends("type", "hysteria2")
o:depends({type = "v2ray", v2ray_protocol = "hysteria2"})
o.rmempty = true
o.default = "0"

o = s:option(Flag, "disablepathmtudiscovery", translate("Disable QUIC path MTU discovery"))
o:depends({type = "hysteria2",flag_quicparam = true})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_quicparam = true})
o.rmempty = true
o.default = false

--[[Hysteria2 QUIC parameters setting]]
o = s:option(Value, "initstreamreceivewindow", translate("QUIC initStreamReceiveWindow"))
o:depends({type = "hysteria2", flag_quicparam = true})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_quicparam = true})
o.datatype = "uinteger"
o.rmempty = true
o.default = "8388608"

o = s:option(Value, "maxstreamreceivewindow", translate("QUIC maxStreamReceiveWindow"))
o:depends({type = "hysteria2", flag_quicparam = true})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_quicparam = true})
o.datatype = "uinteger"
o.rmempty = true
o.default = "8388608"

o = s:option(Value, "initconnreceivewindow", translate("QUIC initConnReceiveWindow"))
o:depends({type = "hysteria2", flag_quicparam = true})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_quicparam = true})
o.datatype = "uinteger"
o.rmempty = true
o.default = "20971520"

o = s:option(Value, "maxconnreceivewindow", translate("QUIC maxConnReceiveWindow"))
o:depends({type = "hysteria2", flag_quicparam = true})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_quicparam = true})
o.datatype = "uinteger"
o.rmempty = true
o.default = "20971520"

o = s:option(Value, "maxidletimeout", translate("QUIC maxIdleTimeout(Unit:second)"))
o:depends({type = "hysteria2", flag_quicparam = true})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_quicparam = true})
o.rmempty = true
o.datatype = "uinteger"
o.default = "30"

o = s:option(Value, "keepaliveperiod", translate("The keep-alive period.(Unit:second)"))
o.description = translate("Default value 0 indicatesno heartbeat.")
o:depends({type = "hysteria2", flag_quicparam = true})
o:depends({type = "v2ray", v2ray_protocol = "wireguard"})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", flag_quicparam = true})
o.rmempty = true
o.datatype = "uinteger"
o.default = "10"


--[[ Shadow-TLS Options ]]
o = s:option(ListValue, "shadowtls_protocol", translate("shadowTLS protocol Version"))
o:depends("type", "shadowtls")
o:value("v3", translate("Enable V3 protocol."))
o:value("v2", translate("Enable V2 protocol."))
o.default = "v3"
o.rmempty = true

o = s:option(Flag, "strict", translate("TLS 1.3 Strict mode"))
o:depends("type", "shadowtls")
o.default = "1"
o.rmempty = false

o = s:option(Flag, "fastopen", translate("TCP Fast Open"), translate("Enabling TCP Fast Open Requires Server Support."))
o:depends("type", "shadowtls")
o.default = "0"
o.rmempty = false

o = s:option(Flag, "disable_nodelay", translate("Disable TCP No_delay"))
o:depends("type", "shadowtls")
o.default = "0"
o.rmempty = true

o = s:option(Value, "shadowtls_sni", translate("shadow-TLS SNI"))
o:depends("type", "shadowtls")
o.datatype = "host"
o.rmempty = true
o.default = ""

--[[ add a ListValue for Choose chain type,sslocal or vmess ]]
o = s:option(ListValue, "chain_type", translate("Shadow-TLS ChainPoxy type"))
o:depends("type", "shadowtls")
if is_finded("sslocal") then
	o:value("sslocal", translate("ShadowSocks-rust Version"))
end
if is_finded("xray") then
	o:value("vmess", translate("Vmess Protocol"))
end
o.default = "sslocal"
o.rmempty = false

o = s:option(Value, "sslocal_password",translate("Shadowsocks Password"))
o:depends({type = "shadowtls", chain_type = "sslocal"})
o.rmempty = true

o = s:option(ListValue, "sslocal_method", translate("Encrypt Method"))
o:depends({type = "shadowtls", chain_type = "sslocal"})
for _, v in ipairs(encrypt_methods_ss) do
	o:value(v)
end

o = s:option(Value, "vmess_uuid", translate("Vmess UUID"))
o:depends({type = "shadowtls", chain_type = "vmess"})
o.rmempty = false
o.default = uuid

o = s:option(ListValue, "vmess_method", translate("Encrypt Method"))
o:depends({type = "shadowtls", chain_type = "vmess"})
for _, v in ipairs(securitys) do
	o:value(v, v:lower())
end
o.rmempty = true
o.default="auto"

o = s:option(ListValue, "xray_tuic_version", "TUIC Version")
o:value("5", "v5 (UUID / Password)")
o:value("4", "v4 (Token)")
o.default = "5"
o:depends({type = "v2ray", v2ray_protocol = "tuic"})

o = s:option(Value, "xray_tuic_token", "TUIC Token")
o.password = true
o:depends({type = "v2ray", v2ray_protocol = "tuic", xray_tuic_version = "4"})

o = s:option(Value, "xray_tuic_ca", translate("Certificate File Path"))
o:depends({type = "v2ray", v2ray_protocol = "tuic"})

-- [[ TUIC ]]
-- TuicNameId
o = s:option(Value, "tuic_uuid", translate("TUIC User UUID"))
o.password = true
o.rmempty = true
o.default = uuid
o:depends("type", "tuic")
o:depends({type = "v2ray", v2ray_protocol = "tuic", xray_tuic_version = "5"})

--Tuic IP
o = s:option(Value, "tuic_ip", translate("TUIC Server IP Address"))
o.rmempty = true
o.datatype = "ipaddr"
o.default = ""
o:depends("type", "tuic")

-- Tuic Password
o = s:option(Value, "tuic_passwd", translate("TUIC User Password"))
o.password = true
o.rmempty = true
o.default = ""
o:depends("type", "tuic")
o:depends({type = "v2ray", v2ray_protocol = "tuic", xray_tuic_version = "5"})

o = s:option(ListValue, "udp_relay_mode", translate("UDP relay mode"))
o:depends("type", "tuic")
o:depends({type = "v2ray", v2ray_protocol = "tuic"})
o:value("native", translate("native UDP characteristics"))
o:value("quic", translate("lossless UDP relay using QUIC streams"))
o.default = "native"
o.rmempty = true

o = s:option(ListValue, "congestion_control", translate("Congestion control algorithm"))
o:depends("type", "tuic")
o:depends({type = "v2ray", v2ray_protocol = "tuic"})
o:value("bbr", translate("BBR"))
o:value("cubic", translate("CUBIC"))
o:value("new_reno", translate("New Reno"))
o.default = "cubic"
o.rmempty = true

o = s:option(Value, "heartbeat", translate("Heartbeat interval(second)"))
o:depends("type", "tuic")
o:depends({type = "v2ray", v2ray_protocol = "tuic"})
o.datatype = "uinteger"
o.default = "3"
o.rmempty = true

o = s:option(Value, "timeout", translate("Timeout for establishing a connection to server(second)"))
o:depends("type", "tuic")
o:depends({type = "v2ray", v2ray_protocol = "tuic"})
o.datatype = "uinteger"
o.default = "8"
o.rmempty = true

o = s:option(Value, "gc_interval", translate("Garbage collection interval(second)"))
o:depends("type", "tuic")
o.datatype = "uinteger"
o.default = "3"
o.rmempty = true

o = s:option(Value, "gc_lifetime", translate("Garbage collection lifetime(second)"))
o:depends("type", "tuic")
o.datatype = "uinteger"
o.default = "15"
o.rmempty = true

o = s:option(Value, "send_window", translate("TUIC send window"))
o:depends("type", "tuic")
o.datatype = "uinteger"
o.default = 20971520
o.rmempty = true

o = s:option(Value, "receive_window", translate("TUIC receive window"))
o:depends("type", "tuic")
o.datatype = "uinteger"
o.default = 10485760
o.rmempty = true

o = s:option(Flag, "disable_sni", translate("Disable SNI"))
o:depends("type", "tuic")
o.default = "0"
o.rmempty = true

o = s:option(Flag, "zero_rtt_handshake", translate("Enable 0-RTT QUIC handshake"))
o:depends("type", "tuic")
o:depends({type = "v2ray", v2ray_protocol = "tuic"})
o.default = "0"
o.rmempty = true

-- Tuic settings for the local inbound socks5 server
o = s:option(Flag, "tuic_dual_stack", translate("Dual-stack Listening Socket"))
o.description = translate("If this option is not set, the socket behavior is platform dependent.")
o:depends("type", "tuic")
o.default = "0"
o.rmempty = true

o = s:option(Value, "tuic_max_package_size", translate("Maximum packet size the socks5 server can receive from external"))
o:depends("type", "tuic")
o.datatype = "uinteger"
o.default = 1500
o.rmempty = true

-- AlterId
o = s:option(Value, "alter_id", translate("AlterId"))
o.datatype = "port"
o.default = 0
o.rmempty = true
o:depends({type = "v2ray", v2ray_protocol = "vmess"})

-- VmessId
o = s:option(Value, "vmess_id", translate("Vmess/VLESS ID (UUID)"))
o.password = true
o.rmempty = true
o.default = uuid
o:depends({type = "v2ray", v2ray_protocol = "vmess"})
o:depends({type = "v2ray", v2ray_protocol = "vless"})

-- VLESS Encryption
o = s:option(Value, "vless_encryption", translate("VLESS Encryption"))
o.rmempty = true
o.default = "none"
o.placeholder = "none"
o:depends({type = "v2ray", v2ray_protocol = "vless"})
o.validate = function(self, value)
	value = value and value:match("^%s*(.-)%s*$") or value
	return value ~= "" and value or "none"
end

-- 加密方式
o = s:option(ListValue, "security", translate("Encrypt Method"))
for _, v in ipairs(securitys) do
	o:value(v, v:upper())
end
o.rmempty = true
o:depends({type = "v2ray", v2ray_protocol = "vmess"})

-- SOCKS Version
o = s:option(ListValue, "socks_ver", translate("Socks Version"))
o:value("4", "Socks4")
o:value("4a", "Socks4A")
o:value("5", "Socks5")
o.rmempty = true
o.default = "5"
o:depends({type = "v2ray", v2ray_protocol = "socks"})

o = s:option(ListValue, "snell_version", translate("Snell Version"))
o:value("1", "v1")
o:value("2", "v2")
o:value("3", "v3")
o:value("4", "v4")
o:value("5", "v5")
o.default = "4"
o.rmempty = true
o:depends({type = "v2ray", v2ray_protocol = "snell"})

o = s:option(ListValue, "snell_obfs", translate("Snell Obfs"))
o:value("", translate("Disable"))
o:value("http", "HTTP")
o:value("tls", "TLS")
o.default = ""
o.rmempty = true
o:depends({type = "v2ray", v2ray_protocol = "snell"})

o = s:option(Value, "snell_obfs_host", translate("Snell Obfs Host"))
o.rmempty = true
o:depends({type = "v2ray", v2ray_protocol = "snell"})

o = s:option(Flag, "snell_reuse", translate("Connection reuse"))
o.default = "0"
for _, version in ipairs({"4", "5"}) do
	o:depends({type = "v2ray", v2ray_protocol = "snell", snell_version = version})
end

-- 传输协议
o = s:option(ListValue, "transport", translate("Transport"))
o:value("raw", "RAW (TCP)")
o:value("kcp", "mKCP")
o:value("kcptun", "Kcptun (Xray)")
o:value("ws", "WebSocket")
o:value("httpupgrade", "HTTPUpgrade")
o:value("xhttp", "XHTTP (SplitHTTP)")
o:value("h2", "HTTP/2")
o:value("quic", "QUIC")
o:value("grpc", "gRPC")
o.rmempty = true
o:depends({type = "v2ray", v2ray_protocol = "vless"})
o:depends({type = "v2ray", v2ray_protocol = "vmess"})
o:depends({type = "v2ray", v2ray_protocol = "trojan"})
o:depends({type = "v2ray", v2ray_protocol = "shadowsocks"})
o:depends({type = "v2ray", v2ray_protocol = "socks"})
o:depends({type = "v2ray", v2ray_protocol = "http"})

-- Native Kcptun transport (separate from mKCP and the external Kcptun client).
o = s:option(Value, "xray_kcptun_key", "Kcptun Key")
o:depends("transport", "kcptun")
o.password = true
o.rmempty = false

o = s:option(ListValue, "xray_kcptun_crypt", "Kcptun Encryption")
o:depends("transport", "kcptun")
for _, crypt in ipairs({"aes", "aes-128", "aes-192", "aes-128-gcm", "salsa20", "tea", "xor", "none", "null", "blowfish", "twofish", "cast5", "3des", "xtea"}) do o:value(crypt, crypt) end
o.default = "aes"

o = s:option(ListValue, "xray_kcptun_mode", "Kcptun Mode")
o:depends("transport", "kcptun")
for _, mode in ipairs({"normal", "fast", "fast2", "fast3", "manual"}) do o:value(mode, mode) end
o.default = "fast"

o = s:option(ListValue, "xray_kcptun_smuxver", "Kcptun smux Version")
o:depends("transport", "kcptun")
o:value("1", "v1")
o:value("2", "v2")
o.default = "1"

o = s:option(Flag, "xray_kcptun_nocomp", translate("Disable Compression"))
o:depends("transport", "kcptun")
o.default = "0"

o = s:option(Value, "xray_kcptun_conn", translate("Connections"))
o:depends("transport", "kcptun")
o.datatype = "range(1,256)"
o.default = "1"

o = s:option(TextValue, "xray_kcptun_options", "Kcptun Advanced Options (JSON)")
o:depends("transport", "kcptun")
o.rows = 4
o.rmempty = true
o.description = translate("Optional MTU, FEC, windows and expiry settings. Encryption, key, compression and smux version must match the server. This transports streams over UDP; native proxy UDP is separate.")
function o.validate(self, value, section)
    if not value or value:match("^%s*$") then return "" end
    local ok, parsed = pcall(luci.jsonc.parse, value)
    if ok and type(parsed) == "table" and value:match("^%s*{") then return value end
    return nil, translate("Must be a JSON object")
end

-- [[ RAW部分 ]]--
-- TCP伪装
o = s:option(ListValue, "tcp_guise", translate("Camouflage Type"))
o:depends("transport", "raw")
o:value("none", translate("None"))
o:value("http", translate("HTTP"))
o.rmempty = true

-- HTTP域名
o = s:option(Value, "http_host", translate("HTTP Host"))
o:depends("tcp_guise", "http")
o.rmempty = true

-- HTTP路径
o = s:option(Value, "http_path", translate("HTTP Path"))
o:depends("tcp_guise", "http")
o.rmempty = true

-- [[ WS部分 ]]--
-- WS域名
o = s:option(Value, "ws_host", translate("WebSocket Host"))
o:depends({transport = "ws", tls = false})
o.datatype = "hostname"
o.rmempty = true

-- WS路径
o = s:option(Value, "ws_path", translate("WebSocket Path"))
o:depends("transport", "ws")
o.rmempty = true

-- WS间隔
o = s:option(Value, "ws_heartbeatPeriod", translate("HeartbeatPeriod(second)"))
o.datatype = "integer"
o:depends("transport", "ws")

if is_finded("xray") then
	-- WS前置数据
	o = s:option(Value, "ws_ed", translate("Max Early Data"))
	o:depends("ws_ed_enable", true)
	o.datatype = "uinteger"
	o:value("2048")
	o.rmempty = true

	-- WS前置数据标头
	o = s:option(Value, "ws_ed_header", translate("Early Data Header Name"))
	o:depends("ws_ed_enable", true)
	o:value("Sec-WebSocket-Protocol")
	o.rmempty = true
end

-- [[ httpupgrade部分 ]]--

-- httpupgrade域名
o = s:option(Value, "httpupgrade_host", translate("Httpupgrade Host"))
o:depends({transport = "httpupgrade", tls = false})
o.rmempty = true

-- httpupgrade路径
o = s:option(Value, "httpupgrade_path", translate("Httpupgrade Path"))
o:depends("transport", "httpupgrade")
o.rmempty = true

-- [[ XHTTP部分 ]]--

-- XHTTP 模式
o = s:option(ListValue, "xhttp_mode", translate("XHTTP Mode"))
o:depends("transport", "xhttp")
o.default = "auto"
o:value("auto")
o:value("packet-up")
o:value("stream-up")
o:value("stream-one")

-- XHTTP 主机
o = s:option(Value, "xhttp_host", translate("XHTTP Host"))
o.datatype = "hostname"
o:depends("transport", "xhttp")
o.rmempty = true

-- XHTTP 路径
o = s:option(Value, "xhttp_path", translate("XHTTP Path"))
o.placeholder = "/"
o:depends("transport", "xhttp")
o.rmempty = true

-- XHTTP 附加项
o = s:option(Flag, "enable_xhttp_extra", translate("XHTTP Extra"))
o.description = translate("Enable this option to configure XHTTP Extra (JSON format).")
o.rmempty = true
o.default = "0"
o:depends("transport", "xhttp")

o = s:option(TextValue, "xhttp_extra", " ")
o.description = translate(
		"<font><b>" .. translate("Configure XHTTP Extra Settings (JSON format), see:") .. "</b></font>" ..
		" <a href='https://xtls.github.io/config/transports/splithttp.html#extra' target='_blank'>" ..
		"<font style='color:green'><b>" .. translate("Click to the page") .. "</b></font></a>")
o:depends("enable_xhttp_extra", true)
--o.rmempty = true
o.rows = 10
o.wrap = "off"
o.cfgvalue = function(self, section, value)
	local raw = m:get(section, "xhttp_extra")
	if raw then
		return base64Decode(raw)
	end
end
o.write = function(self, section, value)
	m:set(section, "xhttp_extra", base64Encode(value) or "")
	local success, data = pcall(luci.jsonc.parse, value)
	if success and data then
		local address = (data.extra and data.extra.downloadSettings and data.extra.downloadSettings.address)
					or (data.downloadSettings and data.downloadSettings.address)
		if address and address ~= "" then
			address = address:gsub("^%[", ""):gsub("%]$", "")
			m:set(section, "download_address", address)
		else
			m:del(section, "download_address")
		end
	else
        m:del(section, "download_address")
	end
end
o.validate = function(self, value)
	value = trim(value):gsub("\r\n", "\n"):gsub("^[ \t]*\n", ""):gsub("\n[ \t]*$", ""):gsub("\n[ \t]*\n", "\n")
	local ok, data = pcall(luci.jsonc.parse, value)
	if ok and data then
		return value
	else
		return nil, "XHTTP Extra " .. translate("Must be JSON text!")
	end
end
o.remove = function(self, section, value)
	m:del(section, "xhttp_extra")
	m:del(section, "download_address")
end

-- [[ H2部分 ]]--

-- H2域名
o = s:option(Value, "h2_host", translate("HTTP/2 Host"))
o:depends("transport", "h2")
o.rmempty = true

-- H2路径
o = s:option(Value, "h2_path", translate("HTTP/2 Path"))
o:depends("transport", "h2")
o.rmempty = true

-- gRPC
o = s:option(Value, "serviceName", translate("gRPC Service Name"))
o:depends("transport", "grpc")
o.rmempty = true

if is_finded("xray") then
	-- gPRC模式
	o = s:option(ListValue, "grpc_mode", translate("gRPC Mode"))
	o:depends("transport", "grpc")
	o:value("gun", translate("Gun"))
	o:value("multi", translate("Multi"))
	o.rmempty = true
end

if is_finded("xray") then
	-- gRPC初始窗口
	o = s:option(Value, "initial_windows_size", translate("Initial Windows Size"))
	o.datatype = "uinteger"
	o:depends("transport", "grpc")
	o.default = 0
	o.rmempty = true

	-- H2/gRPC健康检查
	o = s:option(Flag, "health_check", translate("H2/gRPC Health Check"))
	o:depends("transport", "h2")
	o:depends("transport", "grpc")
	o.rmempty = true

	o = s:option(Value, "read_idle_timeout", translate("H2 Read Idle Timeout"))
	o.datatype = "uinteger"
	o:depends({health_check = true, transport = "h2"})
	o.default = 60
	o.rmempty = true

	o = s:option(Value, "idle_timeout", translate("gRPC Idle Timeout"))
	o.datatype = "uinteger"
	o:depends({health_check = true, transport = "grpc"})
	o.default = 60
	o.rmempty = true

	o = s:option(Value, "health_check_timeout", translate("Health Check Timeout"))
	o.datatype = "uinteger"
	o:depends("health_check", 1)
	o.default = 20
	o.rmempty = true

	o = s:option(Flag, "permit_without_stream", translate("Permit Without Stream"))
	o:depends({health_check = true, transport = "grpc"})
	o.rmempty = true
end

-- [[ QUIC部分 ]]--
o = s:option(ListValue, "quic_security", translate("QUIC Security"))
o:depends("transport", "quic")
o:value("none", translate("None"))
o:value("aes-128-gcm", translate("aes-128-gcm"))
o:value("chacha20-poly1305", translate("chacha20-poly1305"))
o.rmempty = true

o = s:option(Value, "quic_key", translate("QUIC Key"))
o:depends("transport", "quic")
o.rmempty = true

o = s:option(ListValue, "quic_guise", translate("Header"))
o:depends("transport", "quic")
o.rmempty = true
o:value("none", translate("None"))
o:value("srtp", translate("VideoCall (SRTP)"))
o:value("utp", translate("BitTorrent (uTP)"))
o:value("wechat-video", translate("WechatVideo"))
o:value("dtls", translate("DTLS 1.2"))
o:value("wireguard", translate("WireGuard"))

-- [[ mKCP部分 ]]--
o = s:option(ListValue, "kcp_guise", translate("Camouflage Type"))
o:depends("transport", "kcp")
o:value("none", translate("None"))
o:value("srtp", translate("VideoCall (SRTP)"))
o:value("utp", translate("BitTorrent (uTP)"))
o:value("wechat-video", translate("WechatVideo"))
o:value("dtls", translate("DTLS 1.2"))
o:value("wireguard", translate("WireGuard"))
o:value("dns", translate("DNS"))
o.rmempty = true

o = s:option(Value, "kcp_domain", translate("Camouflage Domain"))
o.description = translate("Use it together with the DNS disguised type. You can fill in any domain.")
o:depends("kcp_guise", "dns")

o = s:option(Value, "mtu", translate("MTU"))
o.datatype = "uinteger"
o:depends("transport", "kcp")
o:depends({type = "v2ray", v2ray_protocol = "wireguard"})
o.default = 1350
o.rmempty = true

o = s:option(Value, "uplink_capacity", translate("Uplink Capacity(Default:Mbps)"))
o.datatype = "uinteger"
o:depends("type", "hysteria2")
o:depends({type = "v2ray", v2ray_protocol = "hysteria2"})
o.placeholder = 5
o.rmempty = true

o = s:option(Value, "downlink_capacity", translate("Downlink Capacity(Default:Mbps)"))
o.datatype = "uinteger"
o:depends("type", "hysteria2")
o:depends({type = "v2ray", v2ray_protocol = "hysteria2"})
o.placeholder = 20
o.rmempty = true

o = s:option(Value, "seed", translate("Obfuscate password (optional)"))
o:depends("transport", "kcp")
o.rmempty = true

-- [[ WireGuard 部分 ]]--
o = s:option(Flag, "kernelmode", translate("Enabled Kernel virtual NIC TUN(optional)"))
o.description = translate(
		"<ul>" ..
		"<li>" .. translate("Linux kernel TUN virtual NIC requires system support and root privileges.") .. "</li>" ..
		"<li>" .. translate("When enabled, it occupies IPv6 routing table 1023.") .. "</li>" ..
		"</ul>"
)
o:depends({type = "v2ray", v2ray_protocol = "wireguard"})
o.default = "0"
o.rmempty = true

o = s:option(DynamicList, "local_addresses", translate("Local addresses"))
--o.datatype = "cidr"
o:depends({type = "v2ray", v2ray_protocol = "wireguard"})
o.rmempty = true

o = s:option(DynamicList, "reserved", translate("Reserved bytes(optional)"))
o.description = translate("Supports decimal numbers separated by \",\" or Base64-encoded strings, with a maximum length of 3 bytes.")
o:depends({type = "v2ray", v2ray_protocol = "wireguard"})
o.rmempty = true

o = s:option(Value, "private_key", translate("Private key"))
o:depends({type = "v2ray", v2ray_protocol = "wireguard"})
o.password = true
o.rmempty = true

o = s:option(Value, "peer_pubkey", translate("Peer public key"))
o:depends({type = "v2ray", v2ray_protocol = "wireguard"})
o.rmempty = true

o = s:option(Value, "preshared_key", translate("Pre-shared key"))
o:depends({type = "v2ray", v2ray_protocol = "wireguard"})
o.password = true
o.rmempty = true

o = s:option(DynamicList, "allowedips", translate("allowedIPs(optional)"))
o.description = translate("Wireguard allows only traffic from specific source IP.")
o.datatype = "cidr"
o:depends({type = "v2ray", v2ray_protocol = "wireguard"})
o.default = "0.0.0.0/0"
o.rmempty = true

-- [[ User-Agent部分 ]]--
o = s:option(Value, "user_agent", translate("User-Agent"))
o.default = ""
o:value("", translate("Default"))
o:value("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.131 Safari/537.36", translate("chrome"))
o:value("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:90.0) Gecko/20100101 Firefox/90.0", translate("firefox"))
o:value("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.1 Safari/605.1.15", translate("safari"))
o:value("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36 Edg/91.0.864.70", translate("edge"))
o:value("Go-http-client/1.1", translate("golang"))
o:value("curl/7.68.0", translate("curl"))
o:depends("tcp_guise", "http")
o:depends("transport", "ws")
o:depends("transport", "httpupgrade")
o:depends("transport", "xhttp")
o:depends("transport", "grpc")
o:depends("v2ray_protocol", "masque")

--[[ FinalMask部分 ]]--
o = s:option(Flag, "enable_finalmask", translate("FinalMask"))
o.rmempty = true
o.default = "0"
local protocols = s.fields["v2ray_protocol"].keylist
if protocols and type(protocols) == "table" and #protocols > 0 then
	for _, proto in ipairs(protocols) do
		if not proto:find("^_") then
			if proto == "hysteria2" then
				o:depends({type = "v2ray", v2ray_protocol = "hysteria2", hysteria2_realms = false})
			elseif proto ~= "socks" and proto ~= "http" and proto ~= "shadowsocksr" and proto ~= "tuic" and proto ~= "snell" then
				o:depends({type = "v2ray", v2ray_protocol = proto})
			end
		end
	end
end

o = s:option(TextValue, "finalmask", " ")
o.description = translate("An FinalMaskObject in JSON format, used for sharing.") .. "<br>" ..
		translate("Custom finalmask overrides mkcp, hysteria2, fragment, noise, and related settings.")
o:depends("enable_finalmask", true)
o.rows = 10
o.wrap = "off"
o.cfgvalue = function(self, section, value)
	local raw = m:get(section, "finalmask")
	if raw then
		return base64Decode(raw)
	end
end
o.write = function(self, section, value)
	m:set(section, "finalmask", base64Encode(value) or "")
end
o.validate = function(self, value)
	value = trim(value):gsub("\r\n", "\n"):gsub("^[ \t]*\n", ""):gsub("\n[ \t]*$", ""):gsub("\n[ \t]*\n", "\n")
	if luci.jsonc.parse(value) then
		return value
	else
		return nil, "FinalMask " .. translate("Must be JSON text!")
	end
end

-- ShadowTLS wraps the existing TCP proxy protocol in Xray.
o = s:option(Flag, "xray_shadowtls", "ShadowTLS (Xray)")
o.default = "0"
for _, proto in ipairs({"vmess", "vless", "trojan", "shadowsocks"}) do
    o:depends({type = "v2ray", v2ray_protocol = proto, transport = "raw", tls = false, reality = false})
end
o.description = translate("ShadowTLS protects TCP connections. The inner proxy protocol must provide encryption.")

o = s:option(ListValue, "xray_shadowtls_version", "ShadowTLS Version")
o:depends("xray_shadowtls", "1")
o:value("3", "v3")
o:value("2", "v2")
o:value("1", "v1")
o.default = "3"

o = s:option(Value, "xray_shadowtls_password", "ShadowTLS Password")
o:depends({xray_shadowtls = "1", xray_shadowtls_version = "2"})
o:depends({xray_shadowtls = "1", xray_shadowtls_version = "3"})
o.password = true
o.rmempty = false

o = s:option(Value, "xray_shadowtls_sni", "ShadowTLS SNI")
o:depends("xray_shadowtls", "1")
o.datatype = "hostname"
o.rmempty = false

o = s:option(ListValue, "xray_shadowtls_fingerprint", translate("TLS Client Fingerprint"))
o:depends("xray_shadowtls", "1")
for _, fp in ipairs({"chrome", "firefox", "safari", "ios", "android", "edge", "none"}) do o:value(fp, fp) end
o.default = "chrome"

o = s:option(Flag, "xray_shadowtls_strict", translate("TLS 1.3 Strict mode"))
o:depends({xray_shadowtls = "1", xray_shadowtls_version = "3"})
o.default = "1"

o = s:option(Flag, "xray_shadowtls_insecure", translate("Allow Insecure"))
o:depends("xray_shadowtls", "1")
o.default = "0"

-- [[ TLS ]]--
o = s:option(Flag, "tls", translate("TLS"))
o.rmempty = true
o.default = "0"
o:depends({type = "v2ray", v2ray_protocol = "vless", reality = false})
o:depends({type = "v2ray", v2ray_protocol = "vmess", reality = false})
o:depends({type = "v2ray", v2ray_protocol = "trojan", reality = false})
o:depends({type = "v2ray", v2ray_protocol = "shadowsocks", reality = false})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2", reality = false})
o:depends({type = "v2ray", v2ray_protocol = "masque", reality = false})
o:depends({type = "v2ray", v2ray_protocol = "anytls", reality = false})
o:depends({type = "v2ray", v2ray_protocol = "socks", socks_ver = "5", reality = false})
o:depends({type = "v2ray", v2ray_protocol = "http", reality = false})
o:depends("type", "trojan")
o:depends("type", "hysteria2")

-- [[ TLS部分 ]] --
o = s:option(Flag, "tls_sessionTicket", translate("Session Ticket"))
o:depends({type = "trojan", tls = true})
o.default = "0"

if is_finded("xray") then
	-- [[ REALITY ]]
	o = s:option(Flag, "reality", translate("REALITY"))
	o.rmempty = true
	o.default = "0"
	o:depends({type = "v2ray", v2ray_protocol = "vless", tls = false})

	o = s:option(Value, "reality_publickey", translate("Public key"))
	o.rmempty = true
	o:depends({type = "v2ray", v2ray_protocol = "vless", reality = true})

	o = s:option(Value, "reality_shortid", translate("Short ID"))
	o.rmempty = true
	o:depends({type = "v2ray", v2ray_protocol = "vless", reality = true})

	o = s:option(Value, "reality_spiderx", translate("spiderX"))
	o.rmempty = true
	o:depends({type = "v2ray", v2ray_protocol = "vless", reality = true})

	-- [[ XTLS ]]--
	o = s:option(ListValue, "tls_flow", translate("Flow"))
	for _, v in ipairs(tls_flows) do
		if v == "none" then
		   o.default = "none"
		   o:value("none", translate("none"))
		else
		    o:value(v, translate(v))
		end
	end
	o.rmempty = true
	o:depends({type = "v2ray", v2ray_protocol = "vless"})

	-- [[ uTLS ]]--
	o = s:option(ListValue, "fingerprint", translate("Finger Print"))
	o.default = ""
	o:value("chrome", translate("chrome"))
	o:value("firefox", translate("firefox"))
	o:value("safari", translate("safari"))
	o:value("ios", translate("ios"))
	o:value("android", translate("android"))
	o:value("edge", translate("edge"))
	o:value("360", translate("360"))
	o:value("qq", translate("qq"))
	o:value("random", translate("random"))
	o:value("randomized", translate("randomized"))
	o:value("unsafe", translate("unsafe"))
	o:value("", translate("disable"))
	local protocols = s.fields["v2ray_protocol"].keylist
	if protocols and type(protocols) == "table" and #protocols > 0 then
		for _, proto in ipairs(protocols) do
			if not proto:find("^_") then
				if proto ~= "masque" then
					o:depends({type = "v2ray", v2ray_protocol = proto, tls = true})
					o:depends({type = "v2ray", v2ray_protocol = proto, reality = true})
				end
			end
		end
	end

	o = s:option(Flag, "enable_ech", translate("Enable ECH(optional)"))
	o.rmempty = true
	o.default = "0"
	local protocols = s.fields["v2ray_protocol"].keylist
	if protocols and type(protocols) == "table" and #protocols > 0 then
		for _, proto in ipairs(protocols) do
			if not proto:find("^_") then
				if proto == "hysteria2" then
					o:depends({type = "v2ray", v2ray_protocol = "hysteria2", tls = true, hysteria2_realms = false})
				else
					o:depends({type = "v2ray", v2ray_protocol = proto, tls = true})
				end
			end
		end
	end

	o = s:option(TextValue, "ech_config", translate("ECH Config"))
	o.description = translate(
    	"<font><b>" .. translate("If it is not empty, it indicates that the Client has enabled Encrypted Client, see:") .. "</b></font>" ..
    	" <a href='https://xtls.github.io/config/transport.html#tlsobject' target='_blank'>" ..
    	"<font style='color:green'><b>" .. translate("Click to the page") .. "</b></font></a>")
	o:depends("enable_ech", true)
	o.default = ""
	o.rows = 5
	o.wrap = "soft"
	o.validate = function(self, value)
    	-- 清理空行和多余换行
    	return (value:gsub("[\r\n]", "")):gsub("^%s*(.-)%s*$", "%1")
	end

	o = s:option(ListValue, "ech_ForceQuery", translate("ECH Query Policy"))
	o.description = translate("Controls the policy used when performing DNS queries for ECH configuration.")
	o.default = "full"
	o:value("none")
	o:value("half")
	o:value("full")
	o:depends("enable_ech", true)

	o = s:option(Flag, "enable_mldsa65verify", translate("Enable ML-DSA-65(optional)"))
	o.rmempty = true
	o.default = "0"
	o:depends({type = "v2ray", reality = true})

	o = s:option(TextValue, "reality_mldsa65verify", translate("ML-DSA-65 Public key"))
	o.description = translate(
    	"<font><b>" .. translate("The client has not configured mldsa65Verify, but it will not perform the \"additional verification\" step and can still connect normally, see:") .. "</b></font>" ..
    	" <a href='https://github.com/XTLS/Xray-core/pull/4915' target='_blank'>" ..
    	"<font style='color:green'><b>" .. translate("Click to the page") .. "</b></font></a>")
	o:depends("enable_mldsa65verify", true)
	o.default = ""
	o.rows = 5
	o.wrap = "soft"
	o.validate = function(self, value)
    	-- 清理空行和多余换行
    	return (value:gsub("[\r\n]", "")):gsub("^%s*(.-)%s*$", "%1")
	end
end

o = s:option(Value, "tls_host", translate("TLS Host"))
o.datatype = "hostname"
o:depends("tls", true)
o:depends("xtls", true)
o:depends("reality", true)
o.rmempty = true
o:depends({type = "v2ray", v2ray_protocol = "tuic"})
o:depends({type = "v2ray", v2ray_protocol = "naive"})

-- TLS ALPN

o = s:option(ListValue, "tls_alpn", translate("TLS ALPN"))
o.default = ""
o:value("", translate("Default"))
o:value("h3")
o:value("h2")
o:value("h3,h2")
o:value("http/1.1")
o:value("h2,http/1.1")
o:value("h3,h2,http/1.1")
o:depends("type", "trojan")
o:depends("type", "hysteria2")
o:depends("tls", true)

-- TUIC ALPN
o = s:option(ListValue, "tuic_alpn", translate("TUIC ALPN"))
o.default = ""
o:value("", translate("Default"))
o:value("h3")
o:value("h2")
o:value("h3,h2")
o:value("http/1.1")
o:value("h2,http/1.1")
o:value("h3,h2,http/1.1")
o:value("spdy/3.1")
o:value("h3,spdy/3.1")
o:depends("type", "tuic")
o:depends({type = "v2ray", v2ray_protocol = "tuic"})

-- IP STACK PREFERENCE
o = s:option(ListValue, "ipstack_prefer", translate("IP Stack Preference"))
o.default = ""
o:value("", translate("Default"))
o:value("v4first")
o:value("v6first")
o:depends("tuic_dual_stack", true)

-- [[ allowInsecure ]]--
o = s:option(Flag, "insecure", translate("allowInsecure"))
o.rmempty = false
o:depends("type", "hysteria2")
o:depends("type", "trojan")
o:depends("type", "tuic")
o.description = translate("If true, allowss insecure connection at TLS client, e.g., TLS server uses unverifiable certificates.")
o:depends("tls", true)
o:depends({type = "v2ray", v2ray_protocol = "tuic"})

if xray_version_val >= 260131 then
	-- Xray 版本大于等于 26.1.31
	-- [[ Xray TLS pinSHA256 ]] --
	o = s:option(Value, "tls_CertSha", translate("TLS Chain Fingerprint (SHA256)"))
	o.rmempty = true
	o:depends({type = "v2ray", tls = true})
	o.description = translate("Once set, connects only when the server’s chain fingerprint matches.") ..
			string.format("<a href='javascript:void(0)' onclick='javascript:fetchCertSha256(this)'>%s</a>", "→ " .. translate("Fetch Manually"))

	-- [[ Xray TLS verify leaf certificate name ]] --
	o = s:option(Value, "tls_CertByName", translate("TLS Certificate Name (CertName)"))
	o.rmempty = true
	o:depends({type = "v2ray", tls = true})
	o.description = translate("TLS is used to verify the leaf certificate name.") ..
			string.format("<a href='javascript:void(0)' onclick='javascript:fetchCertByName(this)'>%s</a>", "→ " .. translate("Fetch Manually"))
end

o = s:option(Flag, "masque_certificate", translate("TLS Certificate (PEM)"))
o.default = "0"
o:depends({type = "v2ray", v2ray_protocol = "masque", tls = true})

o = s:option(TextValue, "masque_certificate_pem", " ", translate("Full certificate (chain), PEM format."))
o.default = ""
o.rows = 5
o.wrap = "off"
o:depends("masque_certificate", 1)
o.cfgvalue = function(self, section)
	return (m:get(section, "masque_certificate_pem") or ""):gsub("\\n", "\n")
end
o.validate = function(self, value)
	value = trim(value):gsub("\r\n", "\n"):gsub("\r", "\n"):gsub("[ \t]*\n[ \t]*", "\n"):gsub("\n+", "\n")
	return value:gsub("\n", "\\n")
end

-- [[ Hysteria2 TLS pinSHA256 ]] --
o = s:option(Value, "pinsha256", translate("Certificate fingerprint"))
o:depends("type", "hysteria2")
o.rmempty = true

-- [[ Mux.Cool ]] --
o = s:option(Flag, "mux", translate("Mux"), translate("Enable Mux.Cool"))
o.rmempty = false
o.default = false
if xray_version_val and xray_version_val > 261109 then
	o:depends({type = "v2ray", v2ray_protocol = "vless"})
	o:depends({type = "v2ray", v2ray_protocol = "vmess"})
else
	o:depends({type = "v2ray", v2ray_protocol = "vless", transport = "raw"})
	o:depends({type = "v2ray", v2ray_protocol = "vless", transport = "ws"})
	o:depends({type = "v2ray", v2ray_protocol = "vless", transport = "kcp"})
	o:depends({type = "v2ray", v2ray_protocol = "vless", transport = "httpupgrade"})
	o:depends({type = "v2ray", v2ray_protocol = "vless", transport = "h2"})
	o:depends({type = "v2ray", v2ray_protocol = "vless", transport = "quic"})
	o:depends({type = "v2ray", v2ray_protocol = "vless", transport = "grpc"})
	o:depends({type = "v2ray", v2ray_protocol = "vmess"})
	o:depends({type = "v2ray", v2ray_protocol = "trojan"})
	o:depends({type = "v2ray", v2ray_protocol = "shadowsocks"})
	o:depends({type = "v2ray", v2ray_protocol = "socks"})
	o:depends({type = "v2ray", v2ray_protocol = "http"})
end

-- [[ TCP 最大并发连接数 ]]--
o = s:option(Value, "concurrency", translate("concurrency"))
if xray_version_val and xray_version_val > 261109 then
	o.description = translate(
		"<ul>"
		.. "<li>" .. translate("Default: 0. Valid range: 0-32767. When omitted, the value defaults to 0.") .. "</li>"
		.. "<li>" .. translate("To disable Mux entirely, uncheck the Mux option above.") .. "</li>"
		.. "</ul>")
	o.datatype = "range(0,32767)"
	o.placeholder = "0"
	o:value("0", translate("default"))
	o:value("8", translate("8"))
	o:value("16", translate("16"))
	o:value("32", translate("32"))
else
	o.description = translate(
		"<ul>"
		.. "<li>" .. translate("Default: disable. When entering a negative number, such as -1, The Mux module will not be used to carry TCP traffic.") .. "</li>"
		.. "<li>" .. translate("Min value is 1, Max value is 128. When omitted or set to 0, it equals 8.") .. "</li>"
		.. "</ul>")
	o.datatype = "or(range(-128,-1), range(0,128))"
	o.default = "-1"
	o:value("-1", translate("disable"))
	o:value("8", translate("8"))
end
o.rmempty = true
o:depends("mux", true)

-- [[ UDP 最大并发连接数 ]]--
o = s:option(Value, "xudpConcurrency", translate("xudpConcurrency"))
if xray_version_val and xray_version_val > 261109 then
	o.description = translate(
		"<ul>"
		.. "<li>" .. translate("Default: 0. Valid range: 0-32767. 0 or empty means UDP traffic shares the TCP Mux path; a positive value sets a dedicated XUDP concurrency limit.") .. "</li>"
		.. "<li>" .. translate("To disable Mux entirely, uncheck the Mux option above.") .. "</li>"
		.. "</ul>")
	o.datatype = "range(0,32767)"
	o.placeholder = "0"
	o:value("0", translate("default"))
	o:value("8", translate("8"))
	o:value("16", translate("16"))
	o:value("32", translate("32"))
else
	o.description = translate(
		"<ul>"
		.. "<li>" .. translate("Default:16. When entering a negative number, such as -1, The Mux module will not be used to carry UDP traffic, Use original UDP transmission method of proxy protocol.") .. "</li>"
		.. "<li>" .. translate("Min value is 1, Max value is 1024. When omitted or set to 0, Will same path as TCP traffic.") .. "</li>"
		.. "</ul>")
	o.datatype = "or(range(-1,-1), range(0,1024))"
	o.default = "16"
	o:value("-1", translate("disable"))
	o:value("8", translate("8"))
	o:value("16", translate("16"))
end
o.rmempty = true
o:depends("mux", true)

-- [[ 对被代理的 UDP/443 流量处理方式 ]]--
o = s:option(ListValue, "xudpProxyUDP443", translate("xudpProxyUDP443"))
o.description = translate(
	"<ul>"
	.. "<li>" .. translate("Default reject rejects traffic.") .. "</li>"
	.. "<li>" .. translate("allow: Allows use Mux connection.") .. "</li>"
	.. "<li>" .. translate("skip: Not use Mux module to carry UDP 443 traffic, Use original UDP transmission method of proxy protocol.") .. "</li>"
	.. "</ul>")
o.rmempty = true
o.default = "reject"
o:value("reject", translate("reject"))
o:value("allow", translate("allow"))
o:value("skip", translate("skip"))
o:depends("mux", true)

if xray_version_val and xray_version_val > 261109 then
	-- [[ maxReuseTimes：TCP 连接复用上限 ]] --
	o = s:option(Value, "maxReuseTimes", translate("maxReuseTimes"))
	o.description = translate(
		"<ul>"
		.. "<li>" .. translate("Default: 1024. Maximum number of times each inner connection can be reused for TCP traffic.") .. "</li>"
		.. "<li>" .. translate("0 or empty: use the default value of 1024. Positive integer: set explicitly (recommended: 1024-8192).") .. "</li>"
		.. "</ul>")
	o.datatype = "range(0,2147483647)"
	o.rmempty = true
	o.placeholder = "1024"
	o:value("0", translate("default (1024)"))
	o:value("512", translate("512"))
	o:value("1024", translate("1024"))
	o:value("2048", translate("2048"))
	o:value("8192", translate("8192"))
	o:depends("mux", true)

	-- [[ xudpMaxReuseTimes：XUDP 连接复用上限 ]] --
	o = s:option(Value, "xudpMaxReuseTimes", translate("xudpMaxReuseTimes"))
	o.description = translate(
		"<ul>"
		.. "<li>" .. translate("Default: 1024. Maximum number of times each inner connection can be reused for XUDP traffic.") .. "</li>"
		.. "<li>" .. translate("0 or empty: use the default value of 1024. Positive integer: set explicitly (recommended: 1024-8192).") .. "</li>"
		.. "</ul>")
	o.datatype = "range(0,2147483647)"
	o.rmempty = true
	o.placeholder = "1024"
	o:value("0", translate("default (1024)"))
	o:value("512", translate("512"))
	o:value("1024", translate("1024"))
	o:value("2048", translate("2048"))
	o:value("8192", translate("8192"))
	o:depends("mux", true)
end

-- [[ XHTTP TCP Fast Open ]]--
--o = s:option(Flag, "tcpfastopen", translate("TCP Fast Open"), translate("Enabling TCP Fast Open Requires Server Support."))
--o.rmempty = true
--o.default = "0"
--o:depends({type = "v2ray", v2ray_protocol = "vless", transport = "xhttp"})

-- [[ MPTCP ]]--
o = s:option(Flag, "mptcp", translate("MPTCP"), translate("Enable Multipath TCP, need to be enabled in both server and client configuration."))
o.rmempty = true
o.default = "0"
o:depends({type = "v2ray", v2ray_protocol = "vless"})
o:depends({type = "v2ray", v2ray_protocol = "vmess"})
o:depends({type = "v2ray", v2ray_protocol = "trojan"})
o:depends({type = "v2ray", v2ray_protocol = "shadowsocks"})
o:depends({type = "v2ray", v2ray_protocol = "socks"})
o:depends({type = "v2ray", v2ray_protocol = "http"})
o:depends({type = "v2ray", v2ray_protocol = "masque"})

-- [[ TESTPRE ]]--
o = s:option(Value, "preconns", translate("Pre-connections"), translate("Number of early established connections to reduce latency."))
o.datatype = "uinteger"
o.placeholder = 0
o:depends({type = "v2ray", v2ray_protocol = "vless"})

-- [[ custom_tcpcongestion 连接服务器节点的 TCP 拥塞控制算法 ]]--
o = s:option(ListValue, "custom_tcpcongestion", translate("custom_tcpcongestion"))
o.rmempty = true
o.default = ""
o:value("", translate("comment_tcpcongestion_disable"))
o:value("bbr", translate("BBR"))
o:value("brutal", translate("BRUTAL"))
o:value("cubic", translate("CUBIC"))
o:value("reno", translate("Reno"))
o:depends({type = "v2ray", v2ray_protocol = "vless"})
o:depends({type = "v2ray", v2ray_protocol = "vmess"})
o:depends({type = "v2ray", v2ray_protocol = "trojan"})
o:depends({type = "v2ray", v2ray_protocol = "shadowsocks"})
o:depends({type = "v2ray", v2ray_protocol = "socks"})
o:depends({type = "v2ray", v2ray_protocol = "http"})

-- [[ HYSTERIA2_tcpcongestion 连接服务器节点的 TCP 拥塞控制算法 ]]--
o = s:option(ListValue, "hy2_tcpcongestion", translate("custom_tcpcongestion"))
o.rmempty = true
o.default = ""
o:value("", translate("comment_tcpcongestion_disable"))
o:value("bbr", translate("BBR"))
o:value("brutal", translate("BRUTAL"))
o:value("force-brutal", translate("FORCE BRUTAL"))
o:value("reno", translate("Reno"))
o:value("cubic", translate("CUBIC"))
o:depends({type = "v2ray", v2ray_protocol = "hysteria2"})

-- [[ Cert ]]--
o = s:option(Flag, "certificate", translate("Self-signed Certificate"))
o.rmempty = true
o.default = "0"
o:depends("type", "tuic")
o:depends({type = "hysteria2", insecure = false})
o:depends({type = "trojan", tls = true, insecure = false})
o:depends({type = "v2ray", v2ray_protocol = "vmess", tls = true, insecure = false})
o:depends({type = "v2ray", v2ray_protocol = "vless", tls = true, insecure = false})
o.description = translate("If you have a self-signed certificate,please check the box")

o = s:option(DummyValue, "upload", translate("Upload"))
o.template = "shadowsocksr/certupload"
o:depends("certificate", 1)

local cert_dir = "/etc/ssl/private/"
local path
local fd

luci.http.setfilehandler(function(meta, chunk, eof)
	if not meta or meta.name ~= "ulfile" or not meta.file then
		return
	end
	local safe_name = tostring(meta.file):gsub("\\", "/"):match("([^/]+)$")
	if not safe_name or not safe_name:match("^[%w%.%-%_]+$") then
		path = translate("Invalid upload file name.")
		return
	end
	if not fd and chunk then
		nixio.fs.mkdirr(cert_dir)
		fd = nixio.open(cert_dir .. safe_name, "w")
		if not fd then
			path = translate("Create upload file error.")
			return
		end
	end
	if chunk and fd then
		fd:write(chunk)
	end
	if eof and fd then
		fd:close()
		fd = nil
		path = cert_dir .. safe_name
	end
end)
if luci.http.formvalue("upload") then
	local f = luci.http.formvalue("ulfile")
	if type(f) ~= "string" or #f <= 0 then
		path = translate("No specify upload file.")
	end
end

o = s:option(Value, "certpath", translate("Current Certificate Path"))
o:depends("certificate", 1)
o:value("/etc/ssl/private/ca.crt")
o.description = translate("Please confirm the current certificate path")
o.default = "/etc/ssl/private/ca.crt"

o = s:option(Flag, "fast_open", translate("TCP Fast Open"), translate("Enabling TCP Fast Open Requires Server Support."))
o.rmempty = true
o.default = "0"
o:depends("type", "ssr")
o:depends("type", "ss")
o:depends("type", "ss-rust")
o:depends("type", "trojan")
o:depends("type", "hysteria2")
o:depends({type = "v2ray", v2ray_protocol = "vless", transport = "xhttp"})
o:depends({type = "v2ray", v2ray_protocol = "masque"})
o:depends({type = "v2ray", v2ray_protocol = "hysteria2"})

o = s:option(Flag, "switch_enable", translate("Enable Auto Switch"))
o.rmempty = false
o.default = "1"

if is_finded("kcptun-client") then
	o = s:option(Flag, "kcp_enable", translate("KcpTun Enable"))
	o.rmempty = true
	o.default = "0"
	o:depends("type", "ssr")
	o:depends("type", "ss-rust")
	o:depends("type", "ss")

	o = s:option(Value, "kcp_port", translate("KcpTun Port"))
	o.datatype = "portrange"
	o.default = 4000
	o:depends("type", "ssr")
	o:depends("type", "ss-rust")
	o:depends("type", "ss")

	o = s:option(Value, "kcp_password", translate("KcpTun Password"))
	o.password = true
	o:depends("type", "ssr")
	o:depends("type", "ss-rust")
	o:depends("type", "ss")

	o = s:option(Value, "kcp_param", translate("KcpTun Param"))
	o.default = "--nocomp"
	o:depends("type", "ssr")
	o:depends("type", "ss-rust")
	o:depends("type", "ss")
end


-- Naive uses Cronet TLS and multiplexing, independently of Xray stream TLS.
for _, field in ipairs({
    {"naive_quic", "Naive HTTP/3 (QUIC)"},
    {"naive_udp_over_tcp", "Naive UDP over TCP (server support required)"}
}) do
    o = s:option(Flag, field[1], translate(field[2]))
    o.default = "0"
    o:depends({type = "v2ray", v2ray_protocol = "naive"})
end

for _, field in ipairs({
    {"naive_certificate_file", "Naive trusted CA certificate file"},
    {"naive_ech_config", "Naive ECH config list (base64)"}
}) do
    o = s:option(Value, field[1], translate(field[2]))
    o.rmempty = true
    o:depends({type = "v2ray", v2ray_protocol = "naive"})
end

return m
