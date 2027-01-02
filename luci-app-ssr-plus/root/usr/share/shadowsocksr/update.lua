#!/usr/bin/lua

------------------------------------------------
-- This file is part of the luci-app-ssr-plus update.lua
-- By Mattraks
------------------------------------------------
require "luci.sys"
require "luci.util"
require "luci.model.uci"
local nixio = require "nixio"
local icount = 0
local args = arg[1]
local uci = require "luci.model.uci".cursor()
local pid = tostring(nixio.getpid())
local tmp_work = "/tmp/ssr-update." .. pid .. ".tmp"

io.stdout:setvbuf("line")

-- 以下设置更新数据库至 DNSMASQ 配置路径
local DNSMASQ_UCI_CONFIG = uci:get_first("dhcp", "dnsmasq", ".name") or "cfg01411c"
local DNSMASQ_CONF_PATH = "/tmp/etc/dnsmasq.conf." .. DNSMASQ_UCI_CONFIG
local DNSMASQ_CONF_DIR = "/tmp/dnsmasq.d"

if nixio.fs.access(DNSMASQ_CONF_PATH) then
    local f = io.open(DNSMASQ_CONF_PATH, "r")
    if f then
        for line in f:lines() do
            local conf_dir = line:match("^conf%-dir=(.+)")
            if conf_dir then
                DNSMASQ_CONF_DIR = conf_dir:gsub("%s+", "")
                break
            end
        end
        f:close()
    end
end

-- 设置 dnsmasq-ssrplus.d 目录路径，并去除路径末尾的斜杠
local TMP_DNSMASQ_PATH = DNSMASQ_CONF_DIR:match("^(.-)/?$") .. "/dnsmasq-ssrplus.d"

local TMP_PATH = "/var/etc/ssrplus"
-- match comments/title/whitelist/ip address/excluded_domain
local comment_pattern = "^[!\\[@]+"
local ip_pattern = "^%d+%.%d+%.%d+%.%d+"
local domain_pattern = "([%w%-%_]+%.[%w%.%-%_]+)[%/%*]*"
local excluded_domain = {
    "apple.com", "sina.cn", "sina.com.cn", "baidu.com", "byr.cn", "jlike.com", 
    "weibo.com", "zhongsou.com", "youdao.com", "sogou.com", "so.com", "soso.com", 
    "aliyun.com", "taobao.com", "jd.com", "qq.com"
}
-- gfwlist parameter
local mydnsip = '127.0.0.1'
local mydnsport = '5335'
local ipsetname = 'gfwlist'
local new_appledns = uci:get_first("shadowsocksr", "global", "apple_dns", "")
local bc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
-- base64decoding
local function base64_dec(data)
	data = string.gsub(data, '[^' .. bc .. '=]', '')
	return (data:gsub('.', function(x)
		if (x == '=') then
			return ''
		end
		local r, f = '', (bc:find(x) - 1)
		for i = 6, 1, -1 do
			r = r .. (f % 2 ^ i - f % 2 ^ (i - 1) > 0 and '1' or '0')
		end
		return r;
	end):gsub('%d%d%d?%d?%d?%d?%d?%d?', function(x)
		if (#x ~= 8) then
			return ''
		end
		local c = 0
		for i = 1, 8 do
			c = c + (x:sub(i, i) == '1' and 2 ^ (8 - i) or 0)
		end
		return string.char(c)
	end))
end
-- check if domain is excluded
local function check_excluded_domain(value)
	for _, domain in ipairs(excluded_domain) do
		if value:find(domain, 1, true) then
			return true
		end
	end
end
-- gfwlist转码至dnsmasq格式
local function generate_gfwlist(tmp_file)
    local domains, domains_map = {}, {}
    local out = io.open(tmp_file, "w")
    if not out then return end
    for line in io.lines(tmp_work) do
        if not (string.find(line, comment_pattern) or string.find(line, ip_pattern) or check_excluded_domain(line)) then
            local start, finish, match = string.find(line, domain_pattern)
            if start and not domains_map[match] then
                domains_map[match] = true
                table.insert(domains, match)
            end
        end
    end
    for _, domain in ipairs(domains) do
        out:write(string.format("server=/%s/%s#%s\n", domain, mydnsip, mydnsport))
        out:write(string.format("ipset=/%s/%s\n", domain, ipsetname))
    end
    out:close()
    os.remove(tmp_work)
end

-- 更换 Apple dns
local function generate_apple(tmp_file)
	local domains, domains_map = {}, {}
	local out = io.open(tmp_file, "w")
	if not out then return end
	for line in io.lines(tmp_work) do
		if not (string.find(line, comment_pattern)) then
			local start, finish, match = string.find(line, domain_pattern)
			if start and not domains_map[match] then
				domains_map[match] = true
				match = string.gsub(match, "%s", "") --从域名中去除所有空白字符
				table.insert(domains, match)
			end
		end
	end
	for _, domain in ipairs(domains) do
		out:write(string.format("server=/%s/%s\n", domain, new_appledns))
	end
	out:close()
	os.remove(tmp_work)
end

-- adblock转码至dnsmasq格式
local function generate_adblock(tmp_file)
	local domains, domains_map = {}, {}
	local out = io.open(tmp_file, "w")
	if not out then return end
	for line in io.lines(tmp_work) do
		if not (string.find(line, comment_pattern)) then
			local start, finish, match = string.find(line, domain_pattern)
			if start and not domains_map[match] then
				domains_map[match] = true
				table.insert(domains, match)
			end
		end
	end
	for _, domain in ipairs(domains) do
		out:write(string.format("address=/%s/\n", domain))
	end
	out:close()
	os.remove(tmp_work)
end

local log = function(...)
	if args then
		print("{ret=" .. table.concat({...}, ",retcount=") .. "}")
	else
		print(os.date("%Y-%m-%d %H:%M:%S ") .. table.concat({...}, " "))
	end
	io.stdout:flush()
end

local function update(url, file, type, file2)
	local Num = 1
	local tmp_file = "/tmp/ssr-update." .. pid .. "." .. type
	if not url or url == "" then
		if args then log(-1) else log("更新失败：未配置下载地址！") end
		return
	end
	local refresh_cmd = "curl -fsSL --insecure --connect-timeout 15 --max-time 60 --retry 2 -o " .. luci.util.shellquote(tmp_file) .. " " .. luci.util.shellquote(url)
	local sret = luci.sys.call(refresh_cmd)
	if sret == 0 and nixio.fs.access(tmp_file) then
		if type == "ip6_data" then
			local ip = require "luci.ip"
			local entries = {}
			for line in io.lines(tmp_file) do
				line = line:gsub("#.*$", ""):match("^%s*(.-)%s*$")
				if line ~= "" then
					if not ip.IPv6(line) then
						os.remove(tmp_file)
						log(-1)
						return
					end
					table.insert(entries, line)
				end
			end
			if #entries == 0 then
				os.remove(tmp_file)
				log(-1)
				return
			end
			local out = io.open(tmp_file, "w")
			if out then
				out:write(table.concat(entries, "\n"), "\n")
				out:close()
			end
		end
		if type == "gfw_data" then
			local gfwlist = io.open(tmp_file, "r")
			local decode = gfwlist and gfwlist:read("*a") or ""
			if gfwlist then gfwlist:close() end
			if not decode:find("google", 1, true) then
				decode = base64_dec(decode)
			end
			-- 写回gfwlist
			gfwlist = io.open(tmp_work, "w")
			if gfwlist then
				gfwlist:write(decode)
				gfwlist:close()
			end
			generate_gfwlist(tmp_file)
			Num = 2
		end
		if type == "apple_data" then
			local apple = io.open(tmp_file, "r")
			local decode = apple and apple:read("*a") or ""
			if apple then apple:close() end
			if not decode:find("apple", 1, true) then
				decode = base64_dec(decode)
			end
			-- 写回applechina
			apple = io.open(tmp_work, "w")
			if apple then
				apple:write(decode)
				apple:close()
			end
			if new_appledns and new_appledns ~= "" then
				generate_apple(tmp_file)
			else
				os.remove(tmp_work)
			end
		end
		if type == "ad_data" then
			local adblock = io.open(tmp_file, "r")
			local decode = adblock and adblock:read("*a") or ""
			if adblock then adblock:close() end
			if not decode:find("address=", 1, true) then
				-- 写回adblock
				adblock = io.open(tmp_work, "w")
				if adblock then
					adblock:write(decode)
					adblock:close()
				end
				generate_adblock(tmp_file)
			end
		end
		local new_md5 = luci.sys.exec("md5sum " .. luci.util.shellquote(tmp_file) .. " 2>/dev/null | awk '{print $1}'"):gsub("%s+", "")
		local old_md5 = nixio.fs.access(file) and luci.sys.exec("md5sum " .. luci.util.shellquote(file) .. " 2>/dev/null | awk '{print $1}'"):gsub("%s+", "") or ""
		if new_md5 == "" then
			if args then log(-1) else log("更新失败！") end
		elseif new_md5 == old_md5 then
			if args then
				log(1)
			else
				log("你已经是最新数据，无需更新！")
			end
		else
			icount = tonumber(((luci.sys.exec("wc -l < " .. luci.util.shellquote(tmp_file) .. " 2>/dev/null") or ""):gsub("%s+", ""))) or 0
			local dir1 = file:match("^(.+)/[^/]+$")
			if dir1 then nixio.fs.mkdirr(dir1) end
			luci.sys.call("cp -f " .. luci.util.shellquote(tmp_file) .. " " .. luci.util.shellquote(file))
			local ssr_dns_active = nixio.fs.access(DNSMASQ_CONF_DIR .. "/dnsmasq-ssrplus.conf") and nixio.fs.access(TMP_DNSMASQ_PATH)
			if file2 then
				local dir2 = file2:match("^(.+)/[^/]+$")
				if dir2 == TMP_DNSMASQ_PATH then
					if ssr_dns_active then
						luci.sys.call("cp -f " .. luci.util.shellquote(tmp_file) .. " " .. luci.util.shellquote(file2))
					end
				else
					if dir2 then nixio.fs.mkdirr(dir2) end
					luci.sys.call("cp -f " .. luci.util.shellquote(tmp_file) .. " " .. luci.util.shellquote(file2))
				end
			end
			if type == "ip6_data" then
				luci.sys.call("/usr/share/shadowsocksr/chinaipset.sh /etc/ssrplus/china6_ssr.txt 6 >/dev/null 2>&1")
			elseif type == "gfw_data" or type == "ad_data" or type == "apple_data" then
				if ssr_dns_active then
					if type == "gfw_data" or type == "ad_data" then
						luci.sys.call("/usr/share/shadowsocksr/gfw2ipset.sh >/dev/null 2>&1")
					end
					luci.sys.call("/etc/init.d/dnsmasq restart >/dev/null 2>&1")
				end
			elseif type == "ip_data" then
				if luci.sys.call("command -v fw4 >/dev/null 2>&1 && command -v nft >/dev/null 2>&1") == 0 then
					luci.sys.call("SKIP_INET=0 /usr/share/shadowsocksr/chinaipset.sh " .. luci.util.shellquote(TMP_PATH .. "/china_ssr.txt") .. " >/dev/null 2>&1")
				elseif luci.sys.call("command -v ipset >/dev/null 2>&1") == 0 then
					luci.sys.call("/usr/share/shadowsocksr/chinaipset.sh " .. luci.util.shellquote(TMP_PATH .. "/china_ssr.txt") .. " >/dev/null 2>&1")
				end
			end
			if args then
				log(0, icount / Num)
			else
				log("更新成功！ 新的总记录数：" .. tostring(icount / Num))
			end
		end
	else
		if args then
			log(-1)
		else
			log("更新失败！")
		end
	end
	os.remove(tmp_file)
	os.remove(tmp_work)
end

local function update_ipv6()
	update(uci:get_first("shadowsocksr", "global", "chnroute6_url",
		"https://raw.githubusercontent.com/1715173329/IPCIDR-CHINA/master/ipv6.txt"),
		"/etc/ssrplus/china6_ssr.txt", "ip6_data")
end

if args then
	if args == "ip6_data" then
		update_ipv6()
		os.exit(0)
	end
	if args == "gfw_data" then
		update(uci:get_first("shadowsocksr", "global", "gfwlist_url"), "/etc/ssrplus/gfw_list.conf", args, TMP_DNSMASQ_PATH .. "/gfw_list.conf")
		os.exit(0)
	end
	if args == "ip_data" then
		update(uci:get_first("shadowsocksr", "global", "chnroute_url"), "/etc/ssrplus/china_ssr.txt", args, TMP_PATH .. "/china_ssr.txt")
		os.exit(0)
	end
	if args == "apple_data" then
		update(uci:get_first("shadowsocksr", "global", "apple_url"), "/etc/ssrplus/applechina.conf", args, TMP_DNSMASQ_PATH .. "/applechina.conf")
		os.exit(0)
	end
	if args == "ad_data" then
		update(uci:get_first("shadowsocksr", "global", "adblock_url"), "/etc/ssrplus/ad.conf", args, TMP_DNSMASQ_PATH .. "/ad.conf")
		os.exit(0)
	end
else
	log("正在更新【GFW列表】数据库")
	update(uci:get_first("shadowsocksr", "global", "gfwlist_url"), "/etc/ssrplus/gfw_list.conf", "gfw_data", TMP_DNSMASQ_PATH .. "/gfw_list.conf")
	if uci:get_first("shadowsocksr", "global", "ipv6_support", "0") == "1" then
		log("正在更新【国内IPv6段】数据库")
		update_ipv6()
	end
	log("正在更新【国内IP段】数据库")
	update(uci:get_first("shadowsocksr", "global", "chnroute_url"), "/etc/ssrplus/china_ssr.txt", "ip_data", TMP_PATH .. "/china_ssr.txt")
	if uci:get_first("shadowsocksr", "global", "apple_optimization", "0") == "1" then
		log("正在更新【Apple域名】数据库")
		update(uci:get_first("shadowsocksr", "global", "apple_url"), "/etc/ssrplus/applechina.conf", "apple_data", TMP_DNSMASQ_PATH .. "/applechina.conf")
	end
	if uci:get_first("shadowsocksr", "global", "adblock", "0") == "1" then
		log("正在更新【广告屏蔽】数据库")
		update(uci:get_first("shadowsocksr", "global", "adblock_url"), "/etc/ssrplus/ad.conf", "ad_data", TMP_DNSMASQ_PATH .. "/ad.conf")
	end
end
