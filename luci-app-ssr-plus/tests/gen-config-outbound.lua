#!/usr/bin/lua
-- Run on OpenWrt with the installed Lua dependencies; UCI and Xray are replaced, nothing is changed.
-- lua gen-config-outbound.lua /path/to/gen_config.lua
local path = arg[1] or "/usr/share/shadowsocksr/gen_config.lua"
require "luci.sys"
local json = require "luci.jsonc"
local version, node, output
luci.sys.exec = function(cmd)
	return cmd:find("xray version", 1, true) and ("Xray " .. version .. " (test)\n") or "/usr/bin/xray\n"
end
require("luci.model.uci").cursor = function()
	return {
		get_all = function(_, _, section) return section == "node" and node or nil end,
		get_first = function(_, _, _, _, default) return default end
	}
end
local print_orig, count = print, 0
local function settings(xray, options)
	version, node = xray, {type="v2ray", server="srv.example.com", server_port="443", transport="raw"}
	for key, value in pairs(options) do node[key] = value end
	arg = {[0]=path, "node", "tcp", "1234", "0"}
	print = function(text) output = text end
	local ok, err = pcall(dofile, path)
	print = print_orig
	assert(ok, err)
	return json.parse(output).outbounds[1].settings
end
local function check(label, options, expected)
	-- Xray 26.12.22 only takes the server fields directly in "settings".
	local flat = settings("26.12.22", options)
	assert(flat.servers == nil and flat.vnext == nil, label .. ": nested format for the new Xray")
	-- Older versions keep the nested format.
	local nested = settings("26.11.9", options)
	local target = assert((nested.servers or nested.vnext or {})[1], label .. ": flat format for the old Xray")
	local user = (target.users or {})[1] or {}
	for _,entry in ipairs({flat, target}) do
		assert(entry.address == "srv.example.com" and entry.port == 443, label .. ": incorrect address")
	end
	for key, value in pairs(expected) do
		assert(flat[key] == value, label .. ": incorrect " .. key .. " for the new Xray")
		assert((target[key] or user[key]) == value, label .. ": incorrect " .. key .. " for the old Xray")
	end
	if not next(expected) then
		assert(flat.user == nil and flat.pass == nil and target.users == nil, label .. ": unexpected credentials")
	end
	count = count + 1
end
local id = "11111111-1111-1111-1111-111111111111"
check("VMess", {v2ray_protocol="vmess", vmess_id=id, security="auto"}, {id=id, security="auto"})
check("VLESS", {v2ray_protocol="vless", vmess_id=id}, {id=id, encryption="none"})
check("Trojan", {v2ray_protocol="trojan", password="secret"}, {password="secret"})
check("Shadowsocks", {v2ray_protocol="shadowsocks", password="secret", encrypt_method_ss="aes-256-gcm"}, {password="secret", method="aes-256-gcm"})
for _,protocol in ipairs({"socks", "http"}) do
	check(protocol, {v2ray_protocol=protocol, username="name", password="secret"}, {})
	check(protocol .. " with login", {v2ray_protocol=protocol, auth_enable="1", username="name", password="secret"}, {user="name", pass="secret"})
end
print("Xray outbound settings: " .. count .. " cases passed")
