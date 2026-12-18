require "luci.util"
require "nixio"
require "nixio.fs"
require "luci.sys"
require "luci.http"

local f = SimpleForm("logview")
f.reset = false
f.submit = false
f:append(Template("shadowsocksr/log"))

-- 自定义 log 函数
local function log(...)
    local result = os.date("%Y-%m-%d %H:%M:%S: ") .. table.concat({...}, " ")
    local fh, err = io.open("/var/log/ssrplus.log", "a")
    if fh and err == nil then
        fh:write(result .. "\n")
        fh:close()
    end
end

-- 创建备份与恢复表单
local fb = SimpleForm('backup-restore')
fb.reset = false
fb.submit = false
local s = fb:section(SimpleSection, translate("Backup and Restore"), translate("Backup or Restore Client and Server Configurations.") ..
                            "<br><font style='color:red'><b>" ..
                            translate("Note: Restoring configurations across different versions may cause compatibility issues.") ..
                            "</b></font>")
s.anonymous = true
s:append(Template("shadowsocksr/backup_restore"))

-- 定义备份目标文件和目录
local backup_targets = {
    files = {
        "/etc/config/shadowsocksr"
    },
    dirs = {
        "/etc/ssrplus"
    }
}

local pid = tostring(nixio.getpid())
local file_path = '/tmp/shadowsocksr_upload_' .. pid .. '.tar.gz'
local temp_dir = '/tmp/shadowsocksr_bak_' .. pid
local fd

local function is_safe_tar(archive_path)
    local list = luci.sys.exec("tar -tzf " .. luci.util.shellquote(archive_path) .. " 2>/dev/null")
    if not list or list == "" then
        return false
    end
    for entry in list:gmatch("[^\r\n]+") do
        local norm = entry:gsub("^%./", "")
        if norm:sub(1, 1) == "/" or norm == ".." or norm:find("^%.%./") or norm:find("/%.%./") or norm:find("/%.%.$") then
            return false
        end
    end
    return true
end

-- 处理文件上传
luci.http.setfilehandler(function(meta, chunk, eof)
    if not meta or meta.name ~= "ulfile" then
        return
    end
    if not fd and chunk then
        luci.sys.call("rm -rf " .. luci.util.shellquote(temp_dir))
        nixio.fs.remove(file_path)
        fd = nixio.open(file_path, "w")
        if not fd then
            return
        end
        local iter = nixio.fs.glob("/tmp/sub_md5_*")
        if iter then
            for fpath in iter do nixio.fs.remove(fpath) end
        end
        nixio.fs.writefile("/var/log/ssrplus.log", "")
    end

    if fd and chunk then
        fd:write(chunk)
    end

    if eof and fd then
        fd:close()
        fd = nil
        if nixio.fs.access(file_path) then
            log(" * shadowsocksr 配置文件上传成功…")
            if not is_safe_tar(file_path) then
                log(" * 检测到不安全的备份归档路径，已拒绝还原！")
            else
                nixio.fs.mkdirr(temp_dir)
                if luci.sys.call("tar --no-same-owner -xzf " .. luci.util.shellquote(file_path) .. " -C " .. luci.util.shellquote(temp_dir) .. " >/dev/null 2>&1") == 0 then
                    -- 删除归档中的任何符号链接，防止目录穿越覆盖
                    luci.sys.call("find " .. luci.util.shellquote(temp_dir) .. " -type l -delete 2>/dev/null")
                    -- 处理文件还原
                    for _, target in ipairs(backup_targets.files) do
                        local temp_file = temp_dir .. target
                        local st = nixio.fs.lstat(temp_file)
                        if st and st.type == "reg" then
                            luci.sys.call("cp -f " .. luci.util.shellquote(temp_file) .. " " .. luci.util.shellquote(target))
                            log(" * 文件 " .. target .. " 还原成功…")
                        end
                    end

                    -- 处理目录还原
                    for _, target in ipairs(backup_targets.dirs) do
                        local temp_dir_path = temp_dir .. target
                        local st = nixio.fs.lstat(temp_dir_path)
                        if st and st.type == "dir" then
                            nixio.fs.mkdirr(target)
                            luci.sys.call("cp -rf " .. luci.util.shellquote(temp_dir_path) .. "/. " .. luci.util.shellquote(target .. "/"))
                            log(" * 目录 " .. target .. " 还原成功…")
                        end
                    end

                    log(" * shadowsocksr 配置还原成功…")
                    log(" * 重启 shadowsocksr 服务中…\n")
                    luci.sys.call('/etc/init.d/shadowsocksr restart > /dev/null 2>&1 &')
                else
                    log(" * shadowsocksr 配置文件解压失败，请重试！")
                end
            end
        else
            log(" * shadowsocksr 配置文件上传失败，请重试！")
        end

        -- 清理临时文件
        luci.sys.call("rm -rf " .. luci.util.shellquote(temp_dir))
        nixio.fs.remove(file_path)
        local iter = nixio.fs.glob("/tmp/sub_md5_*")
        if iter then
            for fpath in iter do nixio.fs.remove(fpath) end
        end
    end
end)

return f, fb
