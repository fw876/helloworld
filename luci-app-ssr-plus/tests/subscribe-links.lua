#!/usr/bin/lua
-- Run on OpenWrt with the installed Lua dependencies; reads UCI, never updates it.
-- lua subscribe-links.lua /path/to/subscribe.lua
local path = arg[1] or "/usr/share/shadowsocksr/subscribe.lua"
local file = assert(io.open(path))
local source = file:read("*a")
file:close()
source = source:gsub("^#![^\n]*", "")
local boundary = assert(source:find("\nlocal function md5_string", 1, true))
-- Load only the parser definitions, stopping before subscription execution.
local parse = assert(loadstring(source:sub(1, boundary - 1) .. [[
has_xray, has_ss_rust, has_mihomo, tuic_type = true, false, true, "tuic"
return processData
]], "@" .. path))()
local count = 0
local function check(label, szType, link, expected)
	local ok, node = pcall(parse, szType, link)
	assert(ok, label .. ": parser raised an error")
	assert(node, label .. ": node rejected")
	for key, value in pairs(expected) do
		assert(tostring(node[key]) == tostring(value), label .. ": incorrect " .. key .. ": " .. tostring(node[key]))
	end
	count = count + 1
end
local uuid = "11111111-1111-1111-1111-111111111111"
check("trojan, encoded path", "trojan", "pass@a.example.com:443?path=%2Flive%3Fed%3D2560&type=ws&sni=b.example.com#name", {server="a.example.com", server_port=443, password="pass", transport="ws", ws_path="/live?ed=2560", tls_host="b.example.com", alias="name"})
check("trojan, raw '?' and '=' in path", "trojan", "pass@a.example.com:443?path=/live?ed=2560&type=ws&sni=b.example.com", {server="a.example.com", transport="ws", ws_path="/live?ed=2560", tls_host="b.example.com"})
check("trojan, raw '@' in path", "trojan", "pass@a.example.com:443/?path=/@channel&type=ws&sni=b.example.com", {server="a.example.com", server_port=443, transport="ws", ws_path="/@channel", tls_host="b.example.com"})
check("trojan, '+' and '@' in password", "trojan", "p+a@s%2Fs@a.example.com:443/#name", {server="a.example.com", server_port=443, password="p+a@s/s"})
check("trojan, IPv6", "trojan", "pass@[2001:db8::1]:8443?sni=b.example.com", {server="2001:db8::1", server_port=8443, tls_host="b.example.com"})
check("vless, raw '+' in ech", "vless", uuid .. "@a.example.com:443?security=tls&ech=example.com+https://dns.example.com/dns-query&type=ws&path=/", {vmess_id=uuid, ech_config="example.com+https://dns.example.com/dns-query", transport="ws"})
check("hysteria2, encoded password", "hysteria2", "pa%2Fss%3D@a.example.com:443?sni=b.example.com", {server="a.example.com", hy2_auth="pa/ss="})
check("hysteria2, user and password", "hysteria2", "user:pa+ss@a.example.com:443?sni=b.example.com", {server="a.example.com", hy2_auth="user:pa+ss"})
check("tuic, '+' and ':' in password", "tuic", uuid .. ":pa+ss%3Aword@a.example.com:443?sni=b.example.com", {server="a.example.com", server_port=443, tuic_uuid=uuid, tuic_passwd="pa+ss:word"})
check("tuic, encoded separator", "tuic", uuid .. "%3Apa%2Bss@a.example.com:443", {tuic_uuid=uuid, tuic_passwd="pa+ss"})
print("Subscription link parser: " .. count .. " cases passed")
