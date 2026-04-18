module("luci.controller.gfsingbox", package.seeall)

local fs = require "nixio.fs"
local sys = require "luci.sys"
local jsonc = require "luci.jsonc"
local http = require "luci.http"
local util = require "luci.util"
local uci = require "luci.model.uci".cursor()

local DEFAULT_CONFIG = "/etc/sing-box/config.json"
local DEFAULT_TUN_CONFIG = "/etc/sing-box/config.tun.json"
local DEFAULT_TPROXY_CONFIG = "/etc/sing-box/config.tproxy.json"
local DEFAULT_LOG_LINES = "200"

local detect_file_mode

local function cfg(section, key, default)
  local v = uci:get("gfsingbox", section, key)
  if v == nil or v == "" then
    return default
  end
  return v
end

local function config_path()
  return cfg("main", "config_path", DEFAULT_CONFIG)
end

local function tun_config_path()
  return cfg("main", "tun_config_path", DEFAULT_TUN_CONFIG)
end

local function tproxy_config_path()
  return cfg("main", "tproxy_config_path", DEFAULT_TPROXY_CONFIG)
end

local function log_lines()
  return cfg("main", "log_lines", DEFAULT_LOG_LINES)
end

local function service_script()
  if fs.access("/etc/init.d/sing-box") then
    return "/etc/init.d/sing-box"
  end
  return nil
end

local function singbox_bin()
  local path = sys.exec("command -v sing-box 2>/dev/null | tr -d '\n'")
  if path == nil or path == "" then
    return nil
  end
  return path
end

local function shellquote(s)
  return util.shellquote(s or "")
end

local function now_string()
  return os.date("%Y-%m-%d %H:%M:%S")
end

local function set_cfg(section, key, value)
  uci:set("gfsingbox", section, key, value or "")
  uci:commit("gfsingbox")
end

local function subscription_info()
  return {
    name = cfg("main", "subscription_name", "默认订阅"),
    url = cfg("main", "subscription_url", ""),
    last_update = cfg("main", "subscription_last_update", ""),
    last_result = cfg("main", "subscription_last_result", "")
  }
end

local function json_response(data)
  http.prepare_content("application/json")
  http.write_json(data)
end
local function passthrough_json_script(path, extra)
  if not path or not fs.access(path) then
    return false, "script not found"
  end
  local cmd = shellquote(path)
  if extra and extra ~= "" then
    cmd = cmd .. " " .. extra
  end
  local out = sys.exec(cmd)
  if not out or out == "" then
    return false, "script returned empty output"
  end
  local parsed = jsonc.parse(out)
  if type(parsed) ~= "table" then
    return false, out
  end
  http.prepare_content("application/json")
  http.write(out)
  return true
end


local function read_body_json()
  local raw = http.content() or ""
  if raw == "" then
    return nil
  end
  return jsonc.parse(raw)
end

local function readlink(path)
  local target = sys.exec("readlink " .. shellquote(path) .. " 2>/dev/null | tr -d '\n'")
  if target == nil or target == "" then
    return nil
  end
  return target
end

local function is_symlink(path)
  return readlink(path) ~= nil
end

local function active_config_path()
  local cpath = config_path()
  local target = readlink(cpath)
  if target and target ~= "" then
    return target
  end
  return cpath
end

local function selector_default(outbounds, name)
  if type(outbounds) ~= "table" then return nil end
  for _, ob in ipairs(outbounds) do
    if ob.tag == name and ob.type == "selector" then
      return ob.default or (type(ob.outbounds) == "table" and ob.outbounds[1]) or nil
    end
  end
  return nil
end

local function parse_config_stats(content)
  local stats = {
    inbounds = 0,
    outbounds = 0,
    selectors = 0,
    rule_sets = 0,
    dns_servers = 0,
    route_final = nil,
    config_bytes = #(content or ""),
    node_tags = {},
    selector_tags = {}
  }

  local data = jsonc.parse(content or "")
  if type(data) ~= "table" then
    return stats
  end

  if type(data.inbounds) == "table" then
    stats.inbounds = #data.inbounds
  end

  if type(data.outbounds) == "table" then
    stats.outbounds = #data.outbounds
    for _, ob in ipairs(data.outbounds) do
      local obtype = ob.type
      if obtype == "selector" or obtype == "urltest" or obtype == "fallback" then
        stats.selectors = stats.selectors + 1
        table.insert(stats.selector_tags, {
          tag = ob.tag,
          default = ob.default or (type(ob.outbounds) == "table" and ob.outbounds[1]) or nil,
          members = ob.outbounds or {}
        })
      elseif ob.tag and obtype ~= "direct" and obtype ~= "block" and obtype ~= "dns" then
        local looks_like_node = (ob.server ~= nil and ob.server ~= "") or obtype == "wireguard" or obtype == "socks" or obtype == "http" or obtype == "hysteria2" or obtype == "tuic" or obtype == "trojan" or obtype == "vmess" or obtype == "vless" or obtype == "shadowsocks"
        if looks_like_node then
          table.insert(stats.node_tags, {
            tag = ob.tag,
            type = ob.type,
            server = ob.server,
            server_port = ob.server_port
          })
        end
      end
    end
  end

  if type(data.dns) == "table" and type(data.dns.servers) == "table" then
    stats.dns_servers = #data.dns.servers
  end

  if type(data.route) == "table" then
    if type(data.route.rule_set) == "table" then
      stats.rule_sets = #data.route.rule_set
    end
    stats.route_final = data.route.final
  end

  stats.node_count = #stats.node_tags
  stats.outbound_total = stats.outbounds

  return stats
end

local function detect_inbound_mode_from_data(data)
  if type(data) ~= "table" or type(data.inbounds) ~= "table" then
    return "unknown"
  end
  local has_tun = false
  local has_tproxy = false
  for _, ib in ipairs(data.inbounds) do
    if ib.type == "tun" then has_tun = true end
    if ib.type == "tproxy" then has_tproxy = true end
  end
  if has_tun and not has_tproxy then return "tun" end
  if has_tproxy and not has_tun then return "tproxy" end
  if has_tun and has_tproxy then return "mixed" end
  return "unknown"
end

function detect_file_mode(path)
  if not path or not fs.access(path) then
    return "missing"
  end
  local content = fs.readfile(path) or ""
  local parsed = jsonc.parse(content)
  return detect_inbound_mode_from_data(parsed)
end

local function validate_config_text(text)
  local parsed = jsonc.parse(text or "")
  if type(parsed) ~= "table" then
    return false, "JSON parse failed"
  end

  local bin = singbox_bin()
  if not bin then
    return true, "JSON valid, sing-box binary not found so syntax check skipped"
  end

  local tmp = "/tmp/gfsingbox-check.json"
  fs.writefile(tmp, text)
  local cmd = string.format("%s check -c %s >/tmp/gfsingbox-check.out 2>/tmp/gfsingbox-check.err", shellquote(bin), shellquote(tmp))
  local ok = sys.call(cmd) == 0
  local err = fs.readfile("/tmp/gfsingbox-check.err") or ""
  local out = fs.readfile("/tmp/gfsingbox-check.out") or ""
  fs.remove(tmp)
  fs.remove("/tmp/gfsingbox-check.out")
  fs.remove("/tmp/gfsingbox-check.err")

  if ok then
    return true, (out ~= "" and out) or "sing-box check passed"
  end

  return false, (err ~= "" and err) or "sing-box check failed"
end

local function validate_config_path(path)
  if not path or path == "" then
    return false, "Missing config path"
  end
  if not fs.access(path) then
    return false, "Config file not found: " .. path
  end
  return validate_config_text(fs.readfile(path) or "")
end


local function service_uptime()
  local pid = sys.exec("pidof sing-box 2>/dev/null | awk '{print $1}' | tr -d '\n'")
  if not pid or pid == "" then
    return nil
  end
  local etimes = sys.exec("ps -o etimes= -p " .. shellquote(pid) .. " 2>/dev/null | tr -d ' \n'")
  local n = tonumber(etimes)
  if not n then return nil end
  return n
end

local function list_config_files()
  local cpath = config_path()
  local dir = cpath:match("^(.+)/[^/]+$") or "/etc/sing-box"
  local files = {}
  local active = active_config_path()

  if fs.access(dir) then
    for name in fs.dir(dir) do
      if name ~= "." and name ~= ".." and name:lower():match("%.json$") then
        local path = dir .. "/" .. name
        local st = fs.stat(path)
        if st and st.type == "reg" then
          table.insert(files, {
            path = path,
            name = name,
            mode = detect_file_mode(path),
            active = (path == active)
          })
        end
      end
    end
    table.sort(files, function(a, b)
      return (a.name or "") < (b.name or "")
    end)
  end

  return files
end

local function service_state()
  local script = service_script()
  local running = sys.call("pidof sing-box >/dev/null 2>&1") == 0
  local enabled = false
  if script then
    enabled = sys.call(shellquote(script) .. " enabled >/dev/null 2>&1") == 0
  end
  return running, enabled, script
end

local function restart_service_with_log()
  local script = service_script()
  if not script then
    return false, "sing-box init script not found"
  end

  local cmd = string.format("%s restart >/tmp/gfsingbox-switch.out 2>/tmp/gfsingbox-switch.err", shellquote(script))
  local ok = sys.call(cmd) == 0
  local out = fs.readfile("/tmp/gfsingbox-switch.out") or ""
  local err = fs.readfile("/tmp/gfsingbox-switch.err") or ""
  fs.remove("/tmp/gfsingbox-switch.out")
  fs.remove("/tmp/gfsingbox-switch.err")

  local running = sys.call("pidof sing-box >/dev/null 2>&1") == 0
  if ok and running then
    return true, (out ~= "" and out) or "service restarted"
  end

  local msg = err ~= "" and err or out
  if msg == "" then msg = "service failed to start" end
  return false, msg
end

local function switch_config_mode(mode)
  local cpath = config_path()
  local target = mode == "tun" and tun_config_path() or tproxy_config_path()
  local expected = mode

  if mode ~= "tun" and mode ~= "tproxy" then
    return false, "Unsupported mode"
  end

  local actual_mode = detect_file_mode(target)
  if actual_mode ~= expected then
    return false, string.format("Target file inbound mode is %s, expected %s", actual_mode, expected)
  end

  local ok, msg = validate_config_path(target)
  if not ok then
    return false, msg
  end

  local old_is_link = is_symlink(cpath)
  local old_target = old_is_link and readlink(cpath) or nil
  local old_content = nil
  if not old_is_link and fs.access(cpath) then
    old_content = fs.readfile(cpath)
  end

  local switched = sys.call("ln -sfn " .. shellquote(target) .. " " .. shellquote(cpath)) == 0
  if not switched then
    return false, "Failed to switch config symlink"
  end

  local started, smsg = restart_service_with_log()
  if started then
    return true, smsg
  end

  if old_is_link and old_target and old_target ~= "" then
    sys.call("ln -sfn " .. shellquote(old_target) .. " " .. shellquote(cpath))
  elseif old_content ~= nil then
    fs.writefile(cpath, old_content)
  end
  restart_service_with_log()

  return false, "service start failed: " .. smsg
end


local function urldecode(str)
  str = tostring(str or "")
  str = str:gsub("+", " ")
  str = str:gsub("%%(%x%x)", function(h)
    return string.char(tonumber(h, 16) or 0)
  end)
  return str
end

local function parse_query_string(qs)
  local t = {}
  for pair in tostring(qs or ""):gmatch("[^&]+") do
    local k, v = pair:match("^([^=]+)=(.*)$")
    if k then
      t[urldecode(k)] = urldecode(v)
    else
      t[urldecode(pair)] = ""
    end
  end
  return t
end

local function sanitize_tag(tag, fallback)
  tag = urldecode(tag or "")
  tag = tag:gsub("^%s+", ""):gsub("%s+$", "")
  if tag == "" then tag = fallback or "Imported Node" end
  return tag
end

local function parse_vless_uri(uri)
  if type(uri) ~= "string" or not uri:match("^vless://") then
    return nil, "只支持 vless:// 节点链接"
  end
  local body = uri:gsub("^vless://", "")
  local frag = ""
  if body:find("#", 1, true) then
    body, frag = body:match("^(.-)#(.*)$")
  end
  local main, query = body, ""
  if body:find("?", 1, true) then
    main, query = body:match("^(.-)%?(.*)$")
  end
  local uuid, hostport = main:match("^([^@]+)@(.+)$")
  if not uuid or not hostport then
    return nil, "vless 节点格式错误：缺少 uuid 或地址"
  end
  local host, port = hostport:match("^%[([^%]]+)%]:(%d+)$")
  if not host then
    host, port = hostport:match("^([^:]+):(%d+)$")
  end
  if not host or not port then
    return nil, "vless 节点格式错误：地址或端口无效"
  end
  local q = parse_query_string(query)
  local ob = {
    type = "vless",
    tag = sanitize_tag(frag, "Imported VLESS"),
    server = host,
    server_port = tonumber(port),
    uuid = uuid
  }
  local transport = q.type or "tcp"
  if transport ~= "tcp" then ob.network = transport end
  if q.flow and q.flow ~= "" then ob.flow = q.flow end
  if q.packet_encoding and q.packet_encoding ~= "" then ob.packet_encoding = q.packet_encoding end
  local security = q.security or ""
  if security == "reality" or q.pbk or q.public_key then
    ob.tls = {
      enabled = true,
      server_name = q.sni or q.serverName or q.host or host,
      insecure = false,
      reality = {
        enabled = true,
        public_key = q.pbk or q.public_key or "",
        short_id = q.sid or q.short_id or ""
      }
    }
    if q.fp and q.fp ~= "" then
      ob.tls.utls = { enabled = true, fingerprint = q.fp }
    end
  elseif security == "tls" or q.sni or q.serverName then
    ob.tls = {
      enabled = true,
      server_name = q.sni or q.serverName or host,
      insecure = false
    }
    if q.fp and q.fp ~= "" then
      ob.tls.utls = { enabled = true, fingerprint = q.fp }
    end
  end
  return ob
end

local function decode_subscription_blob(raw)
  raw = tostring(raw or "")
  local trimmed = raw:gsub("^%s+", ""):gsub("%s+$", "")
  if trimmed:find("://", 1, true) or trimmed:find("\n", 1, true) then
    return trimmed
  end
  local tmp = "/tmp/gfsingbox-sub.b64"
  fs.writefile(tmp, trimmed)
  local decoded = sys.exec("cat " .. shellquote(tmp) .. " | tr '_-' '/+' | tr -d '\r\n\t ' | base64 -d 2>/dev/null") or ""
  fs.remove(tmp)
  decoded = tostring(decoded or "")
  decoded = decoded:gsub("^%s+", ""):gsub("%s+$", "")
  if decoded ~= "" then return decoded end
  return trimmed
end

local function parse_node_lines(raw)
  local text = decode_subscription_blob(raw)
  local nodes, errors = {}, {}
  for line in text:gmatch("[^\r\n]+") do
    line = line:gsub("^%s+", ""):gsub("%s+$", "")
    if line ~= "" then
      if line:match("^vless://") then
        local node, err = parse_vless_uri(line)
        if node then table.insert(nodes, node) else table.insert(errors, err or ("无法解析节点：" .. line)) end
      elseif line:find("://", 1, true) then
        table.insert(errors, "暂不支持的节点链接：" .. line:match("^[^:]+"))
      end
    end
  end
  return nodes, errors
end

local function selector_contains_real_node(selector, node_tags)
  if type(selector) ~= "table" or type(selector.outbounds) ~= "table" then return false end
  for _, tag in ipairs(selector.outbounds) do
    if node_tags[tag] then return true end
  end
  return false
end

local function merge_nodes_into_current_config(raw)
  local current_path = active_config_path()
  local current_obj = jsonc.parse(fs.readfile(current_path) or "{}")
  if type(current_obj) ~= "table" then
    current_obj = {}
  end
  if type(current_obj.outbounds) ~= "table" then current_obj.outbounds = {} end
  if type(current_obj.dns) ~= "table" then current_obj.dns = {} end
  if type(current_obj.route) ~= "table" then current_obj.route = {} end

  local nodes, errors = parse_node_lines(raw)
  if #nodes == 0 then
    return false, (#errors > 0 and table.concat(errors, "；")) or "没有识别到可导入节点"
  end

  local real_node_tags = {}
  local existing_map = {}
  for idx, ob in ipairs(current_obj.outbounds) do
    if ob and ob.tag then
      existing_map[ob.tag] = idx
      local t = ob.type or ""
      if t ~= "selector" and t ~= "urltest" and t ~= "fallback" and t ~= "direct" and t ~= "block" and t ~= "dns" then
        real_node_tags[ob.tag] = true
      end
    end
  end

  local imported_tags = {}
  for _, node in ipairs(nodes) do
    imported_tags[#imported_tags + 1] = node.tag
    real_node_tags[node.tag] = true
    if existing_map[node.tag] then
      current_obj.outbounds[existing_map[node.tag]] = node
    else
      table.insert(current_obj.outbounds, node)
      existing_map[node.tag] = #current_obj.outbounds
    end
  end

  for _, ob in ipairs(current_obj.outbounds) do
    if type(ob) == "table" and (ob.type == "selector" or ob.type == "urltest" or ob.type == "fallback") and type(ob.outbounds) == "table" then
      local is_node_group = selector_contains_real_node(ob, real_node_tags) or tostring(ob.tag or ""):find("手动",1,true) or tostring(ob.tag or ""):find("tiktok",1,true)
      if is_node_group then
        local seen = {}
        for _, tag in ipairs(ob.outbounds) do seen[tag] = true end
        for _, tag in ipairs(imported_tags) do
          if not seen[tag] then table.insert(ob.outbounds, tag) end
        end
      end
    end
  end

  return true, {
    content = jsonc.stringify(current_obj, true),
    kind = "nodes",
    imported_count = #nodes,
    imported_tags = imported_tags,
    warnings = errors
  }
end

local function normalize_subscription_content(raw)
  local parsed = jsonc.parse(raw or "")
  if type(parsed) == "table" then
    local looks_like_config = (type(parsed.outbounds) == "table") or (type(parsed.inbounds) == "table") or (type(parsed.dns) == "table") or (type(parsed.route) == "table")
    if looks_like_config then
      return true, { content = jsonc.stringify(parsed, true), kind = "config" }
    end
  end
  return merge_nodes_into_current_config(raw)
end

local function fetch_subscription(source, apply)
  if type(source) ~= "string" or source == "" then
    return false, "缺少订阅地址或节点链接"
  end

  local timeout = tonumber(cfg("main", "import_timeout", "30")) or 30
  if timeout < 5 then timeout = 5 end
  if timeout > 120 then timeout = 120 end

  local raw = source
  if source:match("^https?://") then
    local tmp = "/tmp/gfsingbox-subscription.raw"
    local cmd = string.format("curl -L --fail --max-time %d -o %s %s 2>/tmp/gfsingbox-subscription.err", timeout, shellquote(tmp), shellquote(source))
    if sys.call(cmd) ~= 0 then
      local err = fs.readfile("/tmp/gfsingbox-subscription.err") or "订阅下载失败"
      fs.remove("/tmp/gfsingbox-subscription.err")
      fs.remove(tmp)
      return false, err
    end
    raw = fs.readfile(tmp) or ""
    fs.remove(tmp)
    fs.remove("/tmp/gfsingbox-subscription.err")
  end

  local ok, normalized = normalize_subscription_content(raw)
  if not ok then
    return false, normalized
  end

  local content = normalized.content or ""
  local v_ok, v_msg = validate_config_text(content)
  if not v_ok then
    return false, "生成的配置不可用：" .. (v_msg or "校验失败")
  end

  local result = {
    content = content,
    kind = normalized.kind or "config",
    imported_count = normalized.imported_count or 0,
    imported_tags = normalized.imported_tags or {},
    warnings = normalized.warnings or {},
    message = normalized.kind == "nodes" and ("已生成合并配置，共导入 " .. tostring(normalized.imported_count or 0) .. " 个节点") or "订阅拉取成功"
  }

  if apply then
    local cpath = active_config_path()
    local backup = cpath .. ".bak"
    local old = fs.readfile(cpath)
    if old then fs.writefile(backup, old) end
    local tmpout = cpath .. ".tmp"
    if not fs.writefile(tmpout, content) then
      return false, "无法写入当前配置文件"
    end
    fs.rename(tmpout, cpath)
    local restarted, smsg = restart_service_with_log()
    if not restarted then
      return false, "订阅已写入，但 sing-box 重启失败：" .. (smsg or "未知错误")
    end
    result.backup = backup
    result.message = normalized.kind == "nodes" and ("已导入节点并写入当前配置，共 " .. tostring(normalized.imported_count or 0) .. " 个") or "订阅已写入当前配置并重启 sing-box"
  end

  set_cfg("main", "subscription_last_update", now_string())
  set_cfg("main", "subscription_last_result", result.message)
  return true, result
end


function index()
  if not fs.access("/etc/config/gfsingbox") then
    return
  end

  entry({"admin", "services", "gfsingbox"}, template("gfsingbox/index"), _("GFSingBox"), 65).dependent = true
  entry({"admin", "services", "gfsingbox", "status"}, call("action_status")).leaf = true
  entry({"admin", "services", "gfsingbox", "config_get"}, call("action_config_get")).leaf = true
  entry({"admin", "services", "gfsingbox", "config_save"}, call("action_config_save")).leaf = true
  entry({"admin", "services", "gfsingbox", "validate"}, call("action_validate")).leaf = true
  entry({"admin", "services", "gfsingbox", "service"}, call("action_service")).leaf = true
  entry({"admin", "services", "gfsingbox", "logs"}, call("action_logs")).leaf = true
  entry({"admin", "services", "gfsingbox", "import_url"}, call("action_import_url")).leaf = true
  entry({"admin", "services", "gfsingbox", "subscription_get"}, call("action_subscription_get")).leaf = true
  entry({"admin", "services", "gfsingbox", "subscription_save"}, call("action_subscription_save")).leaf = true
  entry({"admin", "services", "gfsingbox", "subscription_fetch"}, call("action_subscription_fetch")).leaf = true
  entry({"admin", "services", "gfsingbox", "switch_mode"}, call("action_switch_mode")).leaf = true
end

function action_status()
  local ok = passthrough_json_script("/usr/libexec/gfsingbox/status")
  if ok then return end

  local running, enabled, script = service_state()
  local cpath = config_path()
  local apath = active_config_path()
  local exists = fs.access(apath)
  local content = exists and (fs.readfile(apath) or "") or ""
  local stats = parse_config_stats(content)

  json_response({
    running = running,
    enabled = enabled,
    uptime_seconds = service_uptime(),
    config_path = cpath,
    active_target = apath,
    config_is_symlink = is_symlink(cpath),
    config_exists = exists,
    service_script = script,
    singbox_bin = singbox_bin(),
    current_mode = detect_file_mode(apath),
    tun_config_path = tun_config_path(),
    tun_config_mode = detect_file_mode(tun_config_path()),
    tproxy_config_path = tproxy_config_path(),
    tproxy_config_mode = detect_file_mode(tproxy_config_path()),
    config_files = list_config_files(),
    stats = stats,
    subscription = subscription_info()
  })
end

function action_config_get()
  local ok = passthrough_json_script("/usr/libexec/gfsingbox/config_get")
  if ok then return end

  local cpath = config_path()
  local apath = active_config_path()
  local content = fs.readfile(apath) or ""
  json_response({
    config_path = cpath,
    active_target = apath,
    content = content,
    current_mode = detect_file_mode(apath),
    stats = parse_config_stats(content)
  })
end

function action_validate()
  local body = read_body_json()
  if type(body) ~= "table" or type(body.content) ~= "string" then
    json_response({ ok = false, message = "Missing content" })
    return
  end

  local ok, msg = validate_config_text(body.content)
  json_response({ ok = ok, message = msg })
end

function action_config_save()
  local body = read_body_json()
  if type(body) ~= "table" or type(body.content) ~= "string" then
    json_response({ ok = false, message = "Missing content" })
    return
  end

  local ok, msg = validate_config_text(body.content)
  if not ok then
    json_response({ ok = false, message = msg })
    return
  end

  local cpath = active_config_path()
  local backup = cpath .. ".bak"
  local old = fs.readfile(cpath)
  if old then
    fs.writefile(backup, old)
  end

  local tmp = cpath .. ".tmp"
  if not fs.writefile(tmp, body.content) then
    json_response({ ok = false, message = "Failed to write temporary file" })
    return
  end

  fs.rename(tmp, cpath)

  local restarted = false
  local script = service_script()
  if script and (body.restart == true or body.restart == "1") then
    restarted = sys.call(shellquote(script) .. " restart >/tmp/gfsingbox-restart.out 2>/tmp/gfsingbox-restart.err") == 0
  end

  json_response({
    ok = true,
    restarted = restarted,
    backup = backup,
    message = restarted and "Saved and restarted sing-box" or "Saved config successfully"
  })
end

function action_service()
  local cmd = http.formvalue("cmd") or "status"
  local allowed = {
    start = true,
    stop = true,
    restart = true,
    enable = true,
    disable = true,
    status = true
  }

  if not allowed[cmd] then
    json_response({ ok = false, message = "Unsupported command" })
    return
  end

  local script = service_script()
  if not script then
    json_response({ ok = false, message = "sing-box init script not found" })
    return
  end

  local output = ""
  if cmd ~= "status" then
    local shell = string.format("%s %s 2>&1", shellquote(script), shellquote(cmd))
    output = sys.exec(shell)
  end

  local running = sys.call("pidof sing-box >/dev/null 2>&1") == 0
  local enabled = sys.call(shellquote(script) .. " enabled >/dev/null 2>&1") == 0
  json_response({
    ok = true,
    running = running,
    enabled = enabled,
    output = output,
    message = string.format("Executed: %s", cmd)
  })
end

function action_logs()
  local lines = tonumber(http.formvalue("lines") or log_lines()) or 200
  if lines < 50 then lines = 50 end
  if lines > 500 then lines = 500 end
  local output = sys.exec(string.format("logread | grep -i 'sing-box' | tail -n %d", lines))
  json_response({ ok = true, logs = output or "" })
end

function action_import_url()
  local body = read_body_json()
  local url = body and body.url or nil
  if type(url) ~= "string" or url == "" then
    json_response({ ok = false, message = "Missing URL" })
    return
  end

  local timeout = tonumber(cfg("main", "import_timeout", "30")) or 30
  if timeout < 5 then timeout = 5 end
  if timeout > 120 then timeout = 120 end

  local tmp = "/tmp/gfsingbox-import.json"
  local cmd = string.format("curl -L --fail --max-time %d -o %s %s 2>/tmp/gfsingbox-import.err", timeout, shellquote(tmp), shellquote(url))
  if sys.call(cmd) ~= 0 then
    local err = fs.readfile("/tmp/gfsingbox-import.err") or "Failed to download URL"
    fs.remove("/tmp/gfsingbox-import.err")
    fs.remove(tmp)
    json_response({ ok = false, message = err })
    return
  end

  local content = fs.readfile(tmp) or ""
  fs.remove(tmp)
  fs.remove("/tmp/gfsingbox-import.err")

  local parsed = jsonc.parse(content)
  if type(parsed) ~= "table" then
    json_response({ ok = false, message = "Downloaded content is not valid JSON" })
    return
  end

  json_response({ ok = true, content = content, stats = parse_config_stats(content) })
end


function action_subscription_get()
  json_response({ ok = true, subscription = subscription_info() })
end

function action_subscription_save()
  local body = read_body_json() or {}
  local name = type(body.name) == "string" and body.name or "默认订阅"
  local url = type(body.url) == "string" and body.url or ""
  set_cfg("main", "subscription_name", name)
  set_cfg("main", "subscription_url", url)
  json_response({ ok = true, message = "订阅已保存", subscription = subscription_info() })
end

function action_subscription_fetch()
  local body = read_body_json() or {}
  local source = body.url or body.source or cfg("main", "subscription_url", "")
  local apply = body.apply == true or body.apply == "1"
  local ok, result = fetch_subscription(source, apply)
  if not ok then
    json_response({ ok = false, message = result })
    return
  end
  json_response({
    ok = true,
    message = result.message,
    content = result.content,
    kind = result.kind,
    imported_count = result.imported_count,
    imported_tags = result.imported_tags,
    warnings = result.warnings,
    subscription = subscription_info()
  })
end

function action_switch_mode()
  local body = read_body_json() or {}
  local mode = body.mode or http.formvalue("mode")
  if mode ~= "tun" and mode ~= "tproxy" then
    json_response({ ok = false, message = "mode must be tun or tproxy" })
    return
  end

  local ok, msg = switch_config_mode(mode)
  json_response({
    ok = ok,
    message = msg,
    current_mode = detect_file_mode(active_config_path()),
    active_target = active_config_path(),
    running = sys.call("pidof sing-box >/dev/null 2>&1") == 0
  })
end
