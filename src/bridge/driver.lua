-- Copyright (c) 2026-2027 Steven Stogrin and THEORY. MIT licence, see LICENSE in the source repository.
--[[
  Midea Bridge Agent for Control4
  Manufacturer: THEORY   Creator: Steven Stogrin

  Owns everything needed to talk to Midea (MSmartHome / NetHome Plus) heat pump
  heads on the LAN:
    * UDP discovery (unicast per zone + broadcast scan)
    * Cloud login (built-in shared account or the homeowner's account) used ONLY
      to fetch each head's V3 token/key, which is then cached on the controller
    * V3 "8370" handshake and AES encrypted LAN sessions (port 6444)
    * Polling, command queueing and reconnects
  Installs as a Control4 Agent. Midea Thermostat drivers find this agent by
  name and pick their zone from a "Midea Unit" list the agent provides; messages travel with
  C4:SendToDevice in both directions (no bindings).

  Licence notices (MIT): the Midea LAN protocol code is ported from
    msmart-ng   Copyright (c) 2022-2026 Tucker Kern; (c) 2020 Colin Kuebler; (c) 2020 Mac_Zhou
    midea-local Copyright (c) 2021 George Zhao
  Full licence texts: THIRD_PARTY_LICENSES.md in the source repository.
]]

DRIVER_VERSION = "2027.01.01.3"

require("hub_reporter")   -- Driver Hub add-on (no-op when no hub is installed)
require("theory_updater")  -- updates from GitHub releases
UPDATE_REPO = "theoryav/control4-midea"

local MAX_ZONES = 16
local UDP_BASE = 6000          -- network binding for zone n discovery = 6000 + n
local SCAN_PORT = 16445        -- local UDP port used for broadcast scan replies
local REQUEST_TIMEOUT_MS = 4000
local REQUEST_RETRIES = 2
local AUTH_LIFETIME_S = 11 * 3600   -- device local key lasts 12 h; renew at 11 h

-- =============================================================================
-- Logging / helpers
-- =============================================================================
local function Debug() return Properties["Debug Mode"] == "On" end
function dbg(...)
  if Debug() then
    local t = {}
    for i = 1, select("#", ...) do t[#t + 1] = tostring(select(i, ...)) end
    print("[MideaBridge] " .. table.concat(t, " "))
  end
end
local function log(...)
  local t = {}
  for i = 1, select("#", ...) do t[#t + 1] = tostring(select(i, ...)) end
  print("[MideaBridge] " .. table.concat(t, " "))
end

local function SetProp(name, value)
  if Properties[name] ~= nil and Properties[name] ~= value then
    C4:UpdateProperty(name, value)
  elseif Properties[name] == nil then
    pcall(C4.UpdateProperty, C4, name, value)
  end
end

-- ---- byte helpers (pure arithmetic: no reliance on a bit library) ----------
local function bxor(a, b)
  local r, m = 0, 1
  while a > 0 or b > 0 do
    local x, y = a % 2, b % 2
    if x ~= y then r = r + m end
    a, b, m = (a - x) / 2, (b - y) / 2, m * 2
  end
  return r
end
local function band(a, b)
  local r, m = 0, 1
  while a > 0 and b > 0 do
    local x, y = a % 2, b % 2
    if x == 1 and y == 1 then r = r + m end
    a, b, m = (a - x) / 2, (b - y) / 2, m * 2
  end
  return r
end
local function bor(a, b)
  local r, m = 0, 1
  while a > 0 or b > 0 do
    local x, y = a % 2, b % 2
    if x == 1 or y == 1 then r = r + m end
    a, b, m = (a - x) / 2, (b - y) / 2, m * 2
  end
  return r
end
local function shr(a, n) return math.floor(a / (2 ^ n)) end

function tohex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
function fromhex(h)
  h = h:gsub("%s", "")
  return (h:gsub("..", function(cc) return string.char(tonumber(cc, 16)) end))
end
local function xorstr(a, b)
  local t = {}
  for i = 1, #a do t[i] = string.char(bxor(a:byte(i), b:byte(i))) end
  return table.concat(t)
end
local function u16be(n) return string.char(shr(n, 8) % 256, n % 256) end
local function u16le(n) return string.char(n % 256, shr(n, 8) % 256) end
local function rd16be(s, i) return s:byte(i) * 256 + s:byte(i + 1) end
local function rd16le(s, i) return s:byte(i) + s:byte(i + 1) * 256 end
local function randbytes(n)
  local t = {}
  for i = 1, n do t[i] = string.char(math.random(0, 255)) end
  return table.concat(t)
end
local function randhex(nbytes) return tohex(randbytes(nbytes)) end
local function trim(s) return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", "")) end
-- zone property names ("Zone 3: IP Address"); renamed in 1.11.1 so Composer lays
-- the fields out in the new order (Update Driver keeps old properties' positions)
function ZP(n, field) return "Zone " .. n .. ": " .. field end

-- =============================================================================
-- Crypto (Control4 OpenSSL wrappers; everything passed as HEX to stay binary-safe)
-- =============================================================================
Crypto = {}
local HEXOPT = { return_encoding = "HEX", key_encoding = "HEX", iv_encoding = "HEX",
                 data_encoding = "HEX", padding = false }
local ZERO_IV = string.rep("00", 16)

local function pkcs7_pad(s)
  local n = 16 - (#s % 16)
  return s .. string.rep(string.char(n), n)
end
local function pkcs7_unpad(s)
  local n = s:byte(#s)
  if not n or n < 1 or n > 16 or n > #s then return nil end
  for i = #s - n + 1, #s do if s:byte(i) ~= n then return nil end end
  return s:sub(1, #s - n)
end

local function cbc_cipher(key) return (#key == 32) and "AES-256-CBC" or "AES-128-CBC" end

function Crypto.ecb_encrypt(key, data)
  local r, err = C4:Encrypt("AES-128-ECB", tohex(key), "", tohex(pkcs7_pad(data)), HEXOPT)
  if not r then error("AES-ECB encrypt failed: " .. tostring(err)) end
  return fromhex(r)
end
function Crypto.ecb_decrypt(key, data)
  local r, err = C4:Decrypt("AES-128-ECB", tohex(key), "", tohex(data), HEXOPT)
  if not r then return nil, "AES-ECB decrypt failed: " .. tostring(err) end
  return pkcs7_unpad(fromhex(r))
end
function Crypto.cbc_encrypt(key, data)   -- zero IV, no padding (caller pads)
  local r, err = C4:Encrypt(cbc_cipher(key), tohex(key), ZERO_IV, tohex(data), HEXOPT)
  if not r then error("AES-CBC encrypt failed: " .. tostring(err)) end
  return fromhex(r)
end
function Crypto.cbc_decrypt(key, data)
  local r, err = C4:Decrypt(cbc_cipher(key), tohex(key), ZERO_IV, tohex(data), HEXOPT)
  if not r then return nil, "AES-CBC decrypt failed: " .. tostring(err) end
  return fromhex(r)
end
-- AES-128-CBC with ASCII key/iv and PKCS7 (Midea app2base session crypto)
function Crypto.cbc128(encrypt, key, iv, data)
  local opt = HEXOPT
  if encrypt then
    local r = C4:Encrypt("AES-128-CBC", tohex(key:sub(1, 16)), tohex(iv:sub(1, 16)), tohex(pkcs7_pad(data)), opt)
    return r and fromhex(r)
  end
  local r = C4:Decrypt("AES-128-CBC", tohex(key:sub(1, 16)), tohex(iv:sub(1, 16)), tohex(data), opt)
  return r and pkcs7_unpad(fromhex(r))
end
function Crypto.sha256(data)
  return fromhex(C4:Hash("SHA256", tohex(data), { return_encoding = "HEX", data_encoding = "HEX" }))
end
function Crypto.md5(data)
  return fromhex(C4:Hash("MD5", tohex(data), { return_encoding = "HEX", data_encoding = "HEX" }))
end
function Crypto.sha256hex(str) return tohex(Crypto.sha256(str)) end
function Crypto.md5hex(str) return tohex(Crypto.md5(str)) end
function Crypto.hmac_sha256hex(key, msg)
  local r = C4:HMAC("SHA256", tohex(key), tohex(msg),
    { return_encoding = "HEX", key_encoding = "HEX", data_encoding = "HEX" })
  return string.lower(r)
end

function Crypto.SelfTest()
  local ok, res = pcall(function()
    local key = fromhex("6a92ef406bad2f0359baad994171ea6d")
    local enc = Crypto.ecb_encrypt(key, fromhex("000102030405060708090a0b0c0d0e0f"))
    if tohex(enc:sub(1, 16)) ~= "570e44c8d6bfb83a6d6c8cfc72ac330c" then return "AES mismatch" end
    if Crypto.md5hex("xhdiwjnchekd4d512chdjx5d8e4c394D2D7S") ~= "6a92ef406bad2f0359baad994171ea6d" then
      return "MD5 mismatch"
    end
    local k32 = string.rep("k", 32)
    local blk = string.rep("A", 32)
    if Crypto.cbc_decrypt(k32, Crypto.cbc_encrypt(k32, blk)) ~= blk then return "AES-256-CBC round trip failed" end
    return "OK"
  end)
  if not ok then return "Error: " .. tostring(res) end
  return res
end

-- =============================================================================
-- Midea LAN protocol
-- =============================================================================
Midea = {}
Midea.SIGN_KEY = "xhdiwjnchekd4d512chdjx5d8e4c394D2D7S"
Midea.DISCOVERY_MSG = fromhex(
  "5a5a011148009200000000000000000000000000000000000000000000000000" ..
  "000000000000000000000000000000007f75bd6b3e4f8b762e849c6e578d6590" ..
  "036e9d4342a50f1f569eb8ec918e92e5")

local CRC8 = {}
for i = 0, 255 do
  local c = i
  for _ = 1, 8 do
    if c % 2 == 1 then c = bxor((c - 1) / 2, 0x8C) else c = c / 2 end
  end
  CRC8[i] = c
end
function Midea.crc8(s)
  local c = 0
  for i = 1, #s do c = CRC8[bxor(c, s:byte(i))] end
  return c
end
function Midea.checksum(s)
  local sum = 0
  for i = 1, #s do sum = sum + s:byte(i) end
  return (256 - (sum % 256)) % 256
end

local function enc_key()
  if not Midea._enc_key then Midea._enc_key = Crypto.md5(Midea.SIGN_KEY) end
  return Midea._enc_key
end

local msg_id = 0
-- Build an AC (0xAC) frame: AA hdr + body + msgid + crc8 + checksum
function Midea.BuildFrame(body, frame_type)
  msg_id = (msg_id + 1) % 256
  local payload = body .. string.char(msg_id)
  payload = payload .. string.char(Midea.crc8(payload))
  local header = string.char(0xAA, #payload + 10, 0xAC, 0, 0, 0, 0, 0, 0, frame_type)
  local frame = header .. payload
  return frame .. string.char(Midea.checksum(frame:sub(2)))
end

function Midea.GetStateFrame()
  return Midea.BuildFrame(string.char(
    0x41, 0x81, 0x00, 0xFF, 0x03, 0xFF, 0x00, 0x02,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03), 0x03)
end

-- st: power(bool) mode(1-6) target(C) fan(0-102) swing eco turbo sleep fahrenheit
--     freeze follow_me purifier humidity aux_heat independent_aux beep
function Midea.SetStateFrame(st)
  local t = tonumber(st.target) or 25
  local ti = math.floor(t)
  local frac = t - ti
  local temp, temp_alt
  if ti >= 17 and ti <= 30 then
    temp, temp_alt = (ti - 16) % 16, 0
  else
    temp, temp_alt = 0, (ti - 12) % 32
  end
  if frac > 0 then temp = temp + 0x10 end
  local mode = ((tonumber(st.mode) or 5) % 8) * 32
  local b1 = 0x02 + (st.beep and 0x40 or 0) + (st.power and 0x01 or 0)
  local swing = bor(0x30, band(tonumber(st.swing) or 0, 0x3F))
  local b8 = (st.follow_me and 0x80 or 0) + (st.turbo and 0x20 or 0)
  local b9 = (st.eco and 0x80 or 0) + (st.purifier and 0x20 or 0) + (st.aux_heat and 0x08 or 0)
  local b10 = (st.sleep and 0x01 or 0) + (st.turbo and 0x02 or 0) + (st.fahrenheit and 0x04 or 0) +
              (st.filter_reset and 0x80 or 0)   -- common filter reset
  local hum = band(tonumber(st.humidity) or 40, 0x7F)
  local freeze = st.freeze and 0x80 or 0
  local indep = st.independent_aux and 0x08 or 0
  return Midea.BuildFrame(string.char(
    0x40, b1, temp + mode, tonumber(st.fan) or 102,
    0x7F, 0x7F, 0x00, swing, b8, b9, b10,
    0, 0, 0, 0, 0, 0, 0,
    temp_alt, hum, 0x00, freeze, indep, 0x00), 0x02)
end

-- Group 1 diagnostic query: reply C1/0x41
-- carries T1 indoor (return air) temperature at data byte 6: (x - 30) / 2
function Midea.GroupOneQueryFrame()
  local body = string.char(0x41, 0x21, 0x01, 0x41, 0x00, 0x01)
  body = body .. string.char(Midea.crc8(body))
  local header = string.char(0xAA, #body + 10, 0xAC, 0, 0, 0, 0, 0, 0, 0x03)
  local frame = header .. body
  return frame .. string.char(Midea.checksum(frame:sub(2)))
end

-- Group data query in the long (22-byte) form
-- (group_data_four/five); used only by the Zone Report diagnostics
function Midea.GroupQueryLongFrame(sub)
  local t = { 0x41, 0x21, 0x01, sub }
  for i = 5, 20 do t[i] = 0 end
  t[21] = math.random(1, 254)
  local body = string.char(unpack(t))
  body = body .. string.char(Midea.crc8(body))
  local header = string.char(0xAA, #body + 10, 0xAC, 0, 0, 0, 0, 0, 0, 0x03)
  local frame = header .. body
  return frame .. string.char(Midea.checksum(frame:sub(2)))
end

-- New-protocol (B1) query for the filter status tag 0x003D
function Midea.NewProtocolQueryFrame(tag)
  return Midea.BuildFrame(string.char(0xB1, 0x01, tag % 256, math.floor(tag / 256)), 0x03)
end
function Midea.FilterQueryFrame() return Midea.NewProtocolQueryFrame(0x003D) end
-- indoor humidity (tag 0x0015): value byte 1 = %RH; 0 and 0xFF mean no sensor
function Midea.HumidityQueryFrame() return Midea.NewProtocolQueryFrame(0x0015) end

-- New-protocol (B0) filter reset
function Midea.FilterResetB0Frame()
  local function pack(tag, value) return string.char(tag % 256, math.floor(tag / 256), #value) .. value end
  local body = string.char(0xB0, 4) ..
    pack(0x00B8, "\1") ..                    -- dust_full_time_reset
    pack(0x003D, string.rep("\0", 5)) ..     -- filter_status cleared
    pack(0x0085, "\1") ..                    -- fresh_filter_reset
    pack(0x00CC, "\1")                       -- wet_film_reset
  return Midea.BuildFrame(body, 0x02)
end

-- Parse B0/B1 new-protocol params: { [tag] = value } (5-byte headers: tag, 0x00, len)
function Midea.ParseNewProtocol(p)
  local out = {}
  local count, pos = p:byte(2) or 0, 3
  for _ = 1, count do
    if pos + 3 > #p then break end
    local tag = p:byte(pos) + p:byte(pos + 1) * 256
    local len = p:byte(pos + 3)
    out[tag] = p:sub(pos + 4, pos + 3 + len)
    pos = pos + 4 + len
  end
  return out
end

-- Validate an AA frame; return frame_type, payload (from response id, without crc) or nil
function Midea.ValidateFrame(f)
  if #f < 13 or f:byte(1) ~= 0xAA then return nil, "not a frame" end
  if Midea.checksum(f:sub(2, -2)) ~= f:byte(#f) then return nil, "frame checksum" end
  if f:byte(3) ~= 0xAC then return nil, string.format("device type 0x%02X", f:byte(3)) end
  local p = f:sub(11, -2)           -- payload incl. crc
  local body = p:sub(1, -2)
  if Midea.crc8(body) ~= p:byte(#p) and Midea.checksum(body) ~= p:byte(#p) and body:byte(1) == 0xC0 then
    return nil, "payload crc"
  end
  return f:byte(10), f:sub(11, -3)  -- payload without crc and frame checksum
end

local function parse_temp(data, decimals, fahrenheit)
  if data == 0xFF then return nil end
  local t = (data - 50) / 2
  local ip = (t >= 0) and math.floor(t) or -math.floor(-t)
  if not fahrenheit and decimals > 0 then
    return ip + ((t >= 0) and decimals or -decimals)
  end
  if decimals >= 0.5 then return ip + ((t >= 0) and 0.5 or -0.5) end
  return t
end

-- Parse 0xC0 state payload (p[1] == 0xC0); returns table
function Midea.ParseState(p)
  if #p < 17 or p:byte(1) ~= 0xC0 then return nil end
  local b = function(i) return p:byte(i + 1) end   -- python-style 0-based index
  local s = {}
  s.power = band(b(1), 0x01) == 1
  s.target = band(b(2), 0x0F) + 16 + ((band(b(2), 0x10) > 0) and 0.5 or 0)
  s.mode = band(shr(b(2), 5), 0x07)
  s.fan = band(b(3), 0x7F)
  s.swing = band(b(7), 0x0F)
  s.turbo = band(b(8), 0x20) > 0
  s.independent_aux = band(b(8), 0x40) > 0
  s.follow_me = band(b(8), 0x80) > 0
  s.eco = band(b(9), 0x10) > 0
  s.purifier = band(b(9), 0x20) > 0
  s.aux_heat = band(b(9), 0x08) > 0
  s.sleep = band(b(10), 0x01) > 0
  s.turbo = s.turbo or band(b(10), 0x02) > 0
  s.fahrenheit = band(b(10), 0x04) > 0
  s.indoor = parse_temp(b(11), band(b(15), 0x0F) / 10, s.fahrenheit)
  s.outdoor = parse_temp(b(12), shr(b(15), 4) / 10, s.fahrenheit)
  local alt = band(b(13), 0x1F)
  if alt ~= 0 then s.target = alt + 12 + ((band(b(2), 0x10) > 0) and 0.5 or 0) end
  s.filter = band(b(13), 0x20) > 0          -- "Please clean the filter"
  s.filter_replace = band(b(13), 0x40) > 0  -- "Please replace the filter"
  s.display = b(14) ~= 0x70
  s.error = b(16)
  if #p >= 20 then s.humidity = band(b(19), 0x7F) end
  if #p >= 22 then s.freeze = band(b(21), 0x80) > 0 end
  -- sleep-curve ("comfort sleep") fields per the Midea Lua profile
  s.sleep_level = band(b(8), 0x03)
  s.sleep_curve = band(b(9), 0x40) > 0
  s.sleep_time = b(17)
  return s
end

-- ---- 5A5A packet ----------------------------------------------------------
local function timestamp()
  local d = os.date("!*t")
  return string.char(0, d.sec, d.min, d.hour, d.day, d.month, d.year % 100, math.floor(d.year / 100))
end
function Midea.EncodePacket(device_id6, frame)
  local enc = Crypto.ecb_encrypt(enc_key(), frame)
  local length = 40 + #enc + 16
  local header = string.char(0x5A, 0x5A, 0x01, 0x11) .. u16le(length) .. string.char(0x20, 0x00) ..
                 string.rep("\0", 4) .. timestamp() .. device_id6 .. "\0\0" .. string.rep("\0", 12)
  local pkt = header .. enc
  return pkt .. Crypto.md5(pkt .. Midea.SIGN_KEY)
end
function Midea.DecodePacket(data)
  if #data < 56 or data:byte(1) ~= 0x5A or data:byte(2) ~= 0x5A then return nil, "not 5A5A" end
  local length = rd16le(data, 5)
  if #data < length then return nil, "truncated" end
  data = data:sub(1, length)
  if Crypto.md5(data:sub(1, -17) .. Midea.SIGN_KEY) ~= data:sub(-16) then return nil, "md5 sign" end
  return Crypto.ecb_decrypt(enc_key(), data:sub(41, -17))
end

-- ---- 8370 (V3) -------------------------------------------------------------
function Midea.V3Header(length, typebyte)
  return string.char(0x83, 0x70) .. u16be(length) .. string.char(0x20, typebyte)
end
function Midea.V3Handshake(packet_id, token)
  return Midea.V3Header(#token, 0x00) .. u16be(packet_id) .. token
end
function Midea.V3Encrypted(packet_id, data, local_key)
  local rem = (#data + 2) % 16
  local pad = (rem ~= 0) and (16 - rem) or 0
  local header = Midea.V3Header(#data + pad + 32, pad * 16 + 0x06)
  local payload = u16be(packet_id) .. data .. randbytes(pad)
  local hash = Crypto.sha256(header .. payload)
  return header .. Crypto.cbc_encrypt(local_key, payload) .. hash
end
-- Decode one complete 8370 packet. Returns kind, data
function Midea.V3Decode(pkt, local_key)
  if pkt:byte(5) ~= 0x20 then return "error", "bad magic" end
  local ptype = pkt:byte(6) % 16
  if ptype == 0x01 then
    return "handshake", pkt:sub(9)
  elseif ptype == 0x03 then
    if not local_key then return "error", "no session key" end
    local header, payload, rxhash = pkt:sub(1, 6), pkt:sub(7, -33), pkt:sub(-32)
    local dec, err = Crypto.cbc_decrypt(local_key, payload)
    if not dec then return "error", err end
    if Crypto.sha256(header .. dec) ~= rxhash then return "error", "sha256 mismatch" end
    local pad = shr(pkt:byte(6), 4)
    return "data", dec:sub(3, #dec - pad)
  elseif ptype == 0x0F then
    return "error", "device returned error packet"
  end
  return "error", "unexpected packet type " .. ptype
end
function Midea.V3LocalKey(key, data)
  if #data ~= 64 then return nil, "bad handshake length " .. #data end
  local dec = Crypto.cbc_decrypt(key, data:sub(1, 32))
  if not dec or Crypto.sha256(dec) ~= data:sub(33, 64) then return nil, "handshake hash mismatch (wrong token/key)" end
  return xorstr(dec, key)
end

-- ---- discovery reply --------------------------------------------------------
function Midea.ParseDiscovery(data)
  if data:sub(1, 1) == "<" then return nil, "V1 (XML) device - not supported" end
  local version
  if data:byte(1) == 0x5A and data:byte(2) == 0x5A then version = 2
  elseif data:byte(1) == 0x83 and data:byte(2) == 0x70 then version = 3; data = data:sub(9, -17)
  else return nil, "unknown reply" end
  if #data < 72 then return nil, "short reply" end
  local id6 = data:sub(21, 26)
  local dec, err = Crypto.ecb_decrypt(enc_key(), data:sub(41, -17))
  if not dec then return nil, err or "decrypt failed" end
  local ip = string.format("%d.%d.%d.%d", dec:byte(4), dec:byte(3), dec:byte(2), dec:byte(1))
  local port = rd16le(dec, 5)
  local sn = dec:sub(9, 40)
  local nlen = dec:byte(41) or 0
  local name = dec:sub(42, 41 + nlen)
  local typ = name:match("^[^_]*_(%x%x)") or "??"
  local idnum = 0
  for i = 6, 1, -1 do idnum = idnum * 256 + id6:byte(i) end
  return {
    version = version, id6hex = tohex(id6), id = string.format("%.0f", idnum),
    reported_ip = ip, port = port, sn = sn, name = name, type = string.upper(typ),
  }
end

function Midea.UdpId(id6, big_endian)
  local s = id6
  if big_endian then s = s:reverse() end
  local h = Crypto.sha256(s)
  return tohex(xorstr(h:sub(1, 16), h:sub(17, 32)))
end

-- =============================================================================
-- Cloud (only used to fetch V3 token/key)
-- =============================================================================
Cloud = { busy = false, queue = {}, session = nil }
local BUILTIN = {
  US = { "nethome+us@mailinator.com", "password1" },
  DE = { "nethome+de@mailinator.com", "password1" },
  KR = { "nethome+sea@mailinator.com", "password1" },
}
local NETHOME = { app_id = "1017", base = "https://mapp.appsmb.com", app_key = "3742e9e5842d4ad59c2db887e12449f9" }
local SMARTHOME = {
  app_id = "1010", base = "https://mp-prod.appsmb.com", hmac_key = "PROD_VnoClJI9aikS8dyy",
  iot_key = "meicloud", login_key = "ac21b9f9cbfe4ca5a88562ef25e2b768",
}
Cloud.device_id = nil

local function urlencode(s)
  return (tostring(s):gsub("[^%w%-%._~]", function(c) return string.format("%%%02X", c:byte()) end))
end
local function bytesort(a, b)
  for i = 1, math.min(#a, #b) do
    local x, y = a:byte(i), b:byte(i)
    if x ~= y then return x < y end
  end
  return #a < #b
end
local function stamp() return os.date("!%Y%m%d%H%M%S") end
local function token_urlsafe(n)
  local cs = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
  local t = {}
  for i = 1, n do local k = math.random(1, #cs); t[i] = cs:sub(k, k) end
  return table.concat(t)
end

function Cloud.Mode()
  local sel = Properties["Cloud Account"] or "My MSmartHome account"
  if sel == "My MSmartHome account" then return "smarthome" end
  return "nethome"
end
function Cloud.Credentials()
  local sel = Properties["Cloud Account"] or "My MSmartHome account"
  if sel == "Built-in shared account" then
    local c = BUILTIN[Properties["Cloud Region"] or "US"] or BUILTIN.US
    return c[1], c[2]
  end
  return trim(Properties["Cloud Email"]), Properties["Cloud Password"] or ""
end

function Cloud.SetStatus(s) SetProp("Cloud Status", s) end

local function http_post(url, body, headers, cb)
  dbg("POST", url, body)
  C4:url()
    :SetOptions({ fail_on_error = false, timeout = 20, connect_timeout = 10 })
    :OnDone(function(_, responses, errCode, errMsg)
      if errCode ~= 0 then cb(nil, "HTTP error " .. tostring(errCode) .. " " .. tostring(errMsg)); return end
      local resp = responses[#responses]
      dbg("HTTP", resp.code, resp.body)
      if resp.code ~= 200 then cb(nil, "HTTP " .. tostring(resp.code)); return end
      local ok, js = pcall(C4.JsonDecode, C4, resp.body)
      if not ok or type(js) ~= "table" then cb(nil, "bad JSON"); return end
      cb(js)
    end)
    :Post(url, body, headers)
end

-- NetHome Plus -----------------------------------------------------------------
function Cloud.NetHomeSign(path, body)
  local keys = {}
  for k in pairs(body) do keys[#keys + 1] = k end
  table.sort(keys, bytesort)
  local q = {}
  for _, k in ipairs(keys) do q[#q + 1] = k .. "=" .. tostring(body[k]) end
  return Crypto.sha256hex(path .. table.concat(q, "&") .. NETHOME.app_key)
end
function Cloud.NetHomeBody(extra)
  local b = { appId = NETHOME.app_id, src = NETHOME.app_id, format = "2", clientType = "1",
              language = "en_US", deviceId = Cloud.device_id, stamp = stamp(),
              sessionId = (Cloud.session and Cloud.session.sessionId) or "" }
  for k, v in pairs(extra) do b[k] = v end
  return b
end
function Cloud.NetHomeRequest(path, body, cb)
  body.sign = Cloud.NetHomeSign(path, body)
  local parts = {}
  for k, v in pairs(body) do parts[#parts + 1] = urlencode(k) .. "=" .. urlencode(v) end
  http_post(NETHOME.base .. path, table.concat(parts, "&"),
    { ["Content-Type"] = "application/x-www-form-urlencoded" }, function(js, err)
      if not js then cb(nil, err); return end
      if tostring(js.errorCode) ~= "0" then cb(nil, "Cloud error " .. tostring(js.errorCode) .. ": " .. tostring(js.msg)); return end
      cb(js.result or {})
    end)
end

-- SmartHome (MSmartHome app) ---------------------------------------------------
function Cloud.SmartHomeRequest(endpoint, body, cb, extra_headers)
  local contents = C4:JsonEncode(body)
  local random = randhex(16)
  local sign = Crypto.hmac_sha256hex(SMARTHOME.hmac_key, SMARTHOME.iot_key .. contents .. random)
  local headers = { ["Content-Type"] = "application/json", secretVersion = "1", sign = sign,
                    random = random, accessToken = (Cloud.session and Cloud.session.accessToken) or "" }
  for k, v in pairs(extra_headers or {}) do headers[k] = v end
  http_post(SMARTHOME.base .. "/mas/v5/app/proxy?alias=" .. endpoint, contents, headers, function(js, err)
    if not js then cb(nil, err); return end
    if tostring(js.code) ~= "0" then cb(nil, "Cloud error " .. tostring(js.code) .. ": " .. tostring(js.msg)); return end
    cb(js.data or {})
  end)
end
function Cloud.SmartHomeBody(extra)
  local b = { appId = SMARTHOME.app_id, src = SMARTHOME.app_id, format = 2, clientType = 1,
              language = "en_US", deviceId = Cloud.device_id, stamp = stamp(), reqId = randhex(16) }
  for k, v in pairs(extra) do b[k] = v end
  return b
end

-- Login gate ---------------------------------------------------------------------
-- Midea locks an account after too many logins in an hour (code 7610). All
-- zones share one session, and after a failure no further login is attempted
-- until the pause expires (credential changes or Test Cloud Login override it).
Cloud.pause_until = 0
Cloud.pause_reason = nil

function Cloud.PauseRemaining()
  return math.max(0, (Cloud.pause_until or 0) - os.time())
end

function Cloud.ClearPause()
  Cloud.pause_until, Cloud.pause_reason = 0, nil
end

function Cloud.Login(cb, force)
  if Cloud.login_waiters then table.insert(Cloud.login_waiters, cb); return end   -- join the login in progress
  if not force and Cloud.PauseRemaining() > 0 then
    cb(false, Cloud.pause_reason or "Cloud logins paused")
    return
  end
  Cloud.login_waiters = { cb }
  cb = function(ok, err)
    local w = Cloud.login_waiters or {}
    Cloud.login_waiters = nil
    for _, f in ipairs(w) do pcall(f, ok, err) end
  end
  Cloud.DoLogin(function(ok, err)
    if ok then
      Cloud.ClearPause()
      Cloud.devices = nil
      C4:SetTimer(500, function() Cloud.FetchDevices(function() Zone_RetryUndiscovered() end) end)
    else
      local e = tostring(err)
      local secs, reason
      if e:find("7610", 1, true) then
        secs, reason = 75 * 60, "Midea blocked logins: too many in the last hour (7610)"
      elseif e:find("3102", 1, true) or e:find("3106", 1, true) or e:find("3101", 1, true) then
        secs, reason = 6 * 3600, "Wrong cloud email or password (" .. e .. ")"
      elseif e:find("not set", 1, true) then
        secs, reason = 6 * 3600, e
      else
        secs, reason = 15 * 60, "Cloud login failed (" .. e .. ")"
      end
      Cloud.pause_until, Cloud.pause_reason = os.time() + secs, reason
      Cloud.SetStatus(reason .. ". Next try " .. os.date("%H:%M", Cloud.pause_until))
      err = reason
    end
    cb(ok, err)
  end)
end

-- Login --------------------------------------------------------------------------
function Cloud.DoLogin(cb)
  local account, password = Cloud.Credentials()
  if account == "" or password == "" then cb(false, "Cloud email/password not set"); return end
  Cloud.device_id = Cloud.device_id or randhex(8)
  Cloud.SetStatus("Logging in...")
  if Cloud.Mode() == "nethome" then
    Cloud.NetHomeRequest("/v1/user/login/id/get", Cloud.NetHomeBody({ loginAccount = account }), function(r, err)
      if not r then cb(false, err); return end
      local login_id = r.loginId
      local pw = Crypto.sha256hex(login_id .. Crypto.sha256hex(password) .. NETHOME.app_key)
      Cloud.NetHomeRequest("/v1/user/login", Cloud.NetHomeBody({ loginAccount = account, password = pw }), function(r2, err2)
        if not r2 or not r2.sessionId then cb(false, err2 or "no sessionId"); return end
        Cloud.session = { sessionId = r2.sessionId }
        cb(true)
      end)
    end)
  else
    Cloud.SmartHomeRequest("/v1/user/login/id/get", Cloud.SmartHomeBody({ loginAccount = account }), function(r, err)
      if not r then cb(false, err); return end
      local login_id = r.loginId
      local body = {
        data = { platform = 2, deviceId = Cloud.device_id },
        iotData = {
          appId = SMARTHOME.app_id, src = SMARTHOME.app_id, clientType = 1, loginAccount = account,
          iampwd = Crypto.sha256hex(login_id .. Crypto.md5hex(Crypto.md5hex(password)) .. SMARTHOME.login_key),
          password = Crypto.sha256hex(login_id .. Crypto.sha256hex(password) .. SMARTHOME.login_key),
          pushToken = token_urlsafe(160), stamp = stamp(), reqId = randhex(16),
        },
      }
      Cloud.SmartHomeRequest("/mj/user/login", body, function(r2, err2)
        local tok = r2 and r2.mdata and r2.mdata.accessToken
        if not tok then cb(false, err2 or "no accessToken"); return end
        -- long accessToken + randomData: app2base session key material
        Cloud.session = { accessToken = tok, uid = r2.uid, aesToken = r2.accessToken, aesRandom = r2.randomData }
        cb(true)
      end)
    end)
  end
end

-- Cloud device list (best effort): lets the user see which heads the account
-- has, and gives the TCP fallback a list of device IDs to try.
Cloud.devices = nil
local function id_to_id6hex(idnum)
  local t = {}
  for i = 1, 6 do t[i] = string.char(idnum % 256); idnum = math.floor(idnum / 256) end
  return tohex(table.concat(t))
end
Cloud.IdToId6Hex = id_to_id6hex

function Cloud.ShowDevices()
  if not Cloud.devices then return end
  if #Cloud.devices == 0 then SetProp("Cloud Devices", "Account has no devices"); return end
  local parts = {}
  for _, d in ipairs(Cloud.devices) do
    local zone = ""
    for i = 1, MAX_ZONES do
      local z = Zones[i]
      if z and z.info and z.info.id == d.id then
        zone = " -> Zone " .. i
        z.info.name = d.name
      end
    end
    parts[#parts + 1] = string.format("%s (type %s, ID %s, %s)%s", d.name, d.type, d.id, d.online and "online" or "offline", zone)
  end
  SetProp("Cloud Devices", table.concat(parts, " | "))
  PushZoneLists()
end

function Cloud.DeviceName(id)
  for _, d in ipairs(Cloud.devices or {}) do if d.id == id then return d.name end end
end

function Cloud.FetchDevices(cb)
  local function done(list, err)
    if list then
      Cloud.devices = list
      Cloud.ShowDevices()
    else
      SetProp("Cloud Devices", "Could not read device list: " .. tostring(err))
    end
    if cb then cb(Cloud.devices, err) end
  end
  local function parse(rows)
    local list = {}
    for _, a in ipairs(rows or {}) do
      local idnum = tonumber(a.id or a.applianceCode)
      if idnum then
        local typ = tostring(a.type or ""):gsub("^0[xX]", ""):upper()
        list[#list + 1] = { id = string.format("%.0f", idnum), idnum = idnum, name = tostring(a.name or ("Device " .. idnum)),
                            type = typ, online = tostring(a.onlineStatus) == "1", raw = a }
      end
    end
    return list
  end
  local sel = Properties["Cloud Account"] or "My MSmartHome account"
  if sel == "Built-in shared account" then done(nil, "not available with the built-in shared account"); return end
  if Cloud.Mode() == "smarthome" then
    Cloud.SmartHomeRequest("/v1/appliance/user/list/get", Cloud.SmartHomeBody({}), function(r, err)
      if not r then done(nil, err) else done(parse(r.list)) end
    end)
  else
    Cloud.NetHomeRequest("/v1/appliance/user/list/get", Cloud.NetHomeBody({}), function(r, err)
      if not r then done(nil, err) else done(parse(r.list)) end
    end)
  end
end

-- Make sure we have the device list (logs in if needed, respecting the pause)
function Cloud.EnsureDevices(cb)
  if Cloud.devices then cb(Cloud.devices); return end
  if Cloud.dev_waiters then table.insert(Cloud.dev_waiters, cb); return end
  Cloud.dev_waiters = { cb }
  local function finish(d, err)
    local w = Cloud.dev_waiters or {}
    Cloud.dev_waiters = nil
    for _, f in ipairs(w) do pcall(f, d, err) end
  end
  if Cloud.session then Cloud.FetchDevices(finish); return end
  Cloud.Login(function(ok, err)
    if ok then
      if Cloud.devices then finish(Cloud.devices) else Cloud.FetchDevices(finish) end
    else
      finish(nil, err)
    end
  end)
end

-- =============================================================================
-- Midea cloud filter service (what the SmartHome app's filter screen uses):
-- /v1/app2base/data/transmit with param.serviceUrl and an AES-128-CBC
-- encrypted payload.
-- MSmartHome account only.
-- =============================================================================
local function find_key(t, key, depth)
  if type(t) ~= "table" or (depth or 0) > 6 then return nil end
  if t[key] ~= nil then return t[key] end
  for _, v in pairs(t) do
    local r = find_key(v, key, (depth or 0) + 1)
    if r ~= nil then return r end
  end
end

local function session_keys()
  local sess = Cloud.session
  if not sess or not sess.aesToken or not sess.aesRandom then return nil end
  if not sess.dataKey then
    local d = Crypto.sha256hex(SMARTHOME.login_key)
    local k, i = d:sub(1, 16), d:sub(17, 32)
    local ok1, key = pcall(Crypto.cbc128, false, k, i, fromhex(sess.aesToken))
    local ok2, iv = pcall(Crypto.cbc128, false, k, i, fromhex(sess.aesRandom))
    if not (ok1 and ok2 and key and iv) then return nil end
    sess.dataKey, sess.dataIv = key, iv
  end
  return sess.dataKey, sess.dataIv
end

function Cloud.Transmit(service_url, payload, cb, retried)
  if Cloud.Mode() ~= "smarthome" then
    cb(nil, "needs Cloud Account = My MSmartHome account"); return
  end
  local function go()
    local key, iv = session_keys()
    if not key then cb(nil, "no session keys from login"); return end
    local function send()
      local body = {
        proType = "0xAC", appVersion = "3.20.0", appVNum = "3.20.0", clientVersion = "3.20.0",
        data = tohex(Crypto.cbc128(true, key, iv, (C4:JsonEncode(payload):gsub('"__null__"', "null")))),
        src = "10", retryCount = "3", format = 2, androidApiLevel = "29", stamp = stamp(),
        language = "en", deviceId = Cloud.tx_device_id, reqId = randhex(16), uid = Cloud.session.uid,
        clientType = 1, param = { serviceUrl = service_url }, appId = SMARTHOME.app_id,
        homegroupId = Cloud.session.homeId,
      }
      local headers = {
        ["x-recipe-app"] = SMARTHOME.app_id, uid = Cloud.session.uid or "",
        authorization = "Basic " .. C4:Base64Encode(SMARTHOME.login_key .. ":" .. SMARTHOME.iot_key),
        sourceSystem = "mjapp", userUnitRegion = "1", version = "3.20.0", platform = "0",
      }
      Cloud.SmartHomeRequest("/v1/app2base/data/transmit", body, function(r, err)
        if not r then
          -- a stale session gives an auth error: log in again, but at most once
          -- every 6 hours so hourly polling can never hit Midea's login limit
          if not retried and not tostring(err):find("4050", 1, true)
             and os.time() - (Cloud.transmit_relogin or 0) > 21600 then
            Cloud.transmit_relogin = os.time()
            Cloud.session = nil
            Cloud.Login(function(ok, lerr)
              if ok then Cloud.Transmit(service_url, payload, cb, true) else cb(nil, lerr) end
            end)
            return
          end
          cb(nil, err); return
        end
        local data = r
        if type(r) == "string" then local ok, j = pcall(C4.JsonDecode, C4, r); data = ok and j or {} end
        if tostring(data.errCode or "0") ~= "0" then cb(nil, "service error " .. tostring(data.errCode) .. ": " .. tostring(data.errMsg)); return end
        cb(data.result or data)
      end, headers)
    end
    if Cloud.session.homeId then send(); return end
    Cloud.SmartHomeRequest("/v1/homegroup/list/get", Cloud.SmartHomeBody({ uid = Cloud.session.uid }), function(r)
      Cloud.session.homeId = r and find_key(r, "homegroupId") and tostring(find_key(r, "homegroupId")) or nil
      send()
    end, { ["x-recipe-app"] = SMARTHOME.app_id, uid = Cloud.session.uid or "" })
  end
  Cloud.tx_device_id = Cloud.tx_device_id or randhex(16)
  if Cloud.session then go() else
    Cloud.Login(function(ok, err) if ok then go() else cb(nil, err) end end)
  end
end

-- Log in shortly after credentials change (debounced so typing email then
-- password costs one login, not two), then let waiting zones fetch tokens.
Cloud.init_done = false
function Cloud.ScheduleLogin()
  if Cloud.login_timer then Cloud.login_timer:Cancel(); Cloud.login_timer = nil end
  if not Cloud.init_done then return end           -- ignore property replay at startup
  local account, password = Cloud.Credentials()
  if account == "" then Cloud.SetStatus("Enter the cloud email"); return end
  if password == "" then Cloud.SetStatus("Enter the cloud password"); return end
  Cloud.SetStatus("Credentials changed - logging in shortly...")
  Cloud.login_timer = C4:SetTimer(3000, function()
    Cloud.login_timer = nil
    Cloud.Login(function(ok)
      if not ok then return end                    -- Login already set the status
      Cloud.SetStatus("Login OK " .. os.date("%m/%d %H:%M"))
      for i = 1, MAX_ZONES do
        local z = Zones[i]
        if z.info and z.info.version == 3 and not (z.token and z.key) and not z.ready then
          z:Timer("retry", 1000 + i * 1500, function() z:Connect() end)
        end
      end
    end, true)
  end)
end

-- Public: fetch token/key for a udpid. Requests are serialised.
function Cloud.GetToken(udpid, appliance_id, cb)
  table.insert(Cloud.queue, { udpid = udpid, appliance = appliance_id, cb = cb, relogin = true })
  Cloud.Pump()
end
function Cloud.Pump()
  if Cloud.busy or #Cloud.queue == 0 then return end
  Cloud.busy = true
  local job = table.remove(Cloud.queue, 1)
  local function finish(token, key, err)
    Cloud.busy = false
    job.cb(token, key, err)
    Cloud.Pump()
  end
  local function fetch()
    local extra = { udpid = job.udpid, applianceCodes = job.appliance }
    local handler = function(r, err)
      if not r then
        if job.relogin then          -- session may have expired: log in again once
          job.relogin = false
          Cloud.session = nil
          Cloud.Login(function(ok, lerr) if ok then fetch() else finish(nil, nil, lerr) end end)
        else
          finish(nil, nil, err)
        end
        return
      end
      for _, t in ipairs(r.tokenlist or {}) do
        if string.lower(t.udpId or "") == job.udpid then
          Cloud.SetStatus("OK (token retrieved " .. os.date("%m/%d %H:%M") .. ")")
          finish(t.token, t.key); return
        end
      end
      finish(nil, nil, "Cloud returned no token for this device")
    end
    if Cloud.Mode() == "nethome" then
      Cloud.NetHomeRequest("/v1/iot/secure/getToken", Cloud.NetHomeBody(extra), handler)
    else
      Cloud.SmartHomeRequest("/v1/iot/secure/getToken", Cloud.SmartHomeBody(extra), handler)
    end
  end
  if Cloud.session then
    fetch()
  else
    job.relogin = false
    Cloud.Login(function(ok, err)
      if ok then fetch() else finish(nil, nil, err) end
    end)
  end
end

-- =============================================================================
-- Zones
-- =============================================================================
function Zone_RetryUndiscovered()
  for i = 1, MAX_ZONES do
    local z = Zones[i]
    if z and z.ip ~= "" and not z.info and not z.probe and z.timers.retry then
      z:Timer("retry", nil)
      z:OnDiscoveryFailed()
    end
  end
end

-- C4:GetDevicesByC4iName returns { [deviceId] = "device name" }
function ThermostatIds()
  local ids = {}
  local ok, devs = pcall(C4.GetDevicesByC4iName, C4, "midea_thermostat.c4z")
  if ok and type(devs) == "table" then
    for k in pairs(devs) do
      local id = tonumber(k)
      if id then ids[#ids + 1] = id end
    end
  end
  return ids
end

-- Thermostat registry: zone number -> { [deviceId] = true }
Subscribers = {}
local THERMOSTAT_C4Z = "midea_thermostat.c4z"

function ZoneSend(n, cmd, params)
  for dev in pairs(Subscribers[n] or {}) do
    C4:SendToDevice(dev, cmd, params or {}, true)
  end
end

local function ShowLinks()
  local parts = {}
  for n = 1, MAX_ZONES do
    local c = 0
    for _ in pairs(Subscribers[n] or {}) do c = c + 1 end
    if c > 0 then parts[#parts + 1] = "Zone " .. n .. (c > 1 and (" (" .. c .. ")") or "") end
  end
  SetProp("Linked Thermostats", #parts > 0 and table.concat(parts, ", ") or "None")
end

function Subscribe(dev, n)
  for z, set in pairs(Subscribers) do set[dev] = nil end
  if n and Zones[n] then
    Subscribers[n] = Subscribers[n] or {}
    Subscribers[n][dev] = true
  end
  ShowLinks()
  PushZoneLists()
end

-- ---- unit list shown in each thermostat's "Midea Unit" dropdown ------------------
local function clean(s) return (tostring(s or ""):gsub("[,|\r\n]", " "):gsub("%s+", " ")) end

function ZoneLabel(z, forDev)
  local name = z.info and (z.info.name or z.info.ssid)
  local label = "Zone " .. z.n .. " - " .. clean(name or "Midea unit") .. " (" .. clean(z.ip) .. ")"
  for dev in pairs(Subscribers[z.n] or {}) do
    if dev ~= forDev then label = label .. " - linked"; break end
  end
  return label
end

function SendZoneList(dev)
  local items = { "None" }
  for i = 1, MAX_ZONES do
    local z = Zones[i]
    if z and z.ip ~= "" then items[#items + 1] = ZoneLabel(z, dev) end
  end
  -- "|" separated: newlines may not survive Director's command transport
  C4:SendToDevice(dev, "MIDEA_ZONE_LIST", { ITEMS = table.concat(items, "|") }, true)
end

-- debounced push to every Midea Thermostat in the project
function PushZoneLists()
  if PushTimer then PushTimer:Cancel() end
  PushTimer = C4:SetTimer(2000, function()
    PushTimer = nil
    for _, dev in ipairs(ThermostatIds()) do SendZoneList(dev) end
  end)
end

-- Ask every Midea Thermostat in the project to (re)announce itself
function CallThermostats()
  for _, dev in ipairs(ThermostatIds()) do
    C4:SendToDevice(dev, "MIDEA_BRIDGE_READY", { BRIDGE = tostring(C4:GetDeviceID()) }, true)
  end
end

-- =============================================================================
-- Weekly filter reminder: at the chosen day/time, if any unit's filter needs
-- cleaning, fire the "Filter Reminder" event (program it to an announcement
-- and/or push notification), set FILTER_REMINDER_TEXT and record a History event.
-- =============================================================================
Reminder = {}
local DAYS = { Sunday = 1, Monday = 2, Tuesday = 3, Wednesday = 4, Thursday = 5, Friday = 6, Saturday = 7 }

local function reminder_minutes(label)      -- "2:00 PM" -> minutes after midnight
  local h, m, ap = tostring(label or ""):match("^(%d+):(%d+)%s*([AaPp])")
  h, m = tonumber(h), tonumber(m)
  if not h then return nil end
  ap = ap:upper()
  if ap == "A" and h == 12 then h = 0 elseif ap == "P" and h < 12 then h = h + 12 end
  return h * 60 + m
end

function Reminder.DueNames()
  local names = {}
  for n = 1, MAX_ZONES do
    local z = Zones[n]
    if z and z.filter_due then names[#names + 1] = (z.info and z.info.name) or ("Zone " .. n) end
  end
  return names
end

function Reminder.Update()
  local names = Reminder.DueNames()
  local txt = #names > 0 and ("Filters need cleaning: " .. table.concat(names, ", ")) or "All filters OK"
  SetProp("Filters Needing Cleaning", #names > 0 and table.concat(names, ", ") or "None")
  pcall(C4.SetVariable, C4, "FILTER_REMINDER_TEXT", txt)
  pcall(C4.SetVariable, C4, "FILTERS_DUE_COUNT", tostring(#names))
  return names, txt
end

function Reminder.Fire(manual)
  local names, txt = Reminder.Update()
  if #names == 0 and not manual then return end
  DiagLog("filter reminder: " .. txt)
  C4:FireEvent("Filter Reminder")
  -- History event (OS 3.4+): can be turned into a push notification in the Control4 app
  if type(C4.RecordHistory) == "function" then
    pcall(C4.RecordHistory, C4, tostring(C4:GetDeviceID()), "Info", "Filter Reminder", "Comfort", "Midea", txt, nil)
  end
end

function Reminder.Tick()
  local day = Properties["Filter Reminder Day"] or "Off"
  if day == "Off" then return end
  local at = reminder_minutes(Properties["Filter Reminder Time"] or "2:00 PM")
  if not at then return end
  local t = os.date("*t")
  if day ~= "Every day" and DAYS[day] ~= t.wday then return end
  local now = t.hour * 60 + t.min
  local key = os.date("%Y-%m-%d")
  if now >= at and now < at + 5 and Reminder.last ~= key then   -- 5-minute window covers a busy controller
    Reminder.last = key
    C4:PersistSetValue("FilterReminderLast", key)
    Reminder.Fire(false)
  end
end

function Reminder.RegisterHistory()
  if type(C4.RegisterEvents) ~= "function" then return end
  local xml = '<events><device id="' .. tostring(C4:GetDeviceID()) .. '"/><categories><category name="Comfort">' ..
    '<subcategories><subcategory name="Midea"><types><type name="Filter Reminder"/></types></subcategory>' ..
    '</subcategories></category></categories></events>'
  local ok, res = pcall(C4.RegisterEvents, C4, xml)
  if not ok or res == false or res == -6 then
    C4:SetTimer(30000, function() Reminder.RegisterHistory() end)   -- History Agent not ready yet
  end
end

-- =============================================================================
-- TCP network scan (used by Scan Network). Many controllers never deliver UDP
-- discovery replies to drivers, but TCP to the units works, so:
--   1) find hosts with TCP 6444 open on the controller's and zones' /24s
--   2) identify each unknown host by which cloud device's token it accepts
-- =============================================================================
TcpScan = { running = false, tokens = {} }

-- connect to ip:6444; cb(true) if it accepted, cb(false) otherwise
local function tcp_open(ip, cb)
  local cli, done, timer = C4:CreateTCPClient(), false, nil
  local function fin(ok)
    if done then return end
    done = true
    if timer then timer:Cancel() end
    pcall(function() cli:Close() end)
    cb(ok)
  end
  cli:OnConnect(function() fin(true) end):OnError(function() fin(false) end)
     :OnDisconnect(function() fin(false) end):Connect(ip, 6444)
  timer = C4:SetTimer(2500, function() fin(false) end)
end

-- V3 handshake test: cb(true) if this token/key is the unit's
local function tcp_handshake(ip, token, key, cb)
  local cli, done, rx, timer = C4:CreateTCPClient(), false, "", nil
  local function fin(ok)
    if done then return end
    done = true
    if timer then timer:Cancel() end
    pcall(function() cli:Close() end)
    cb(ok)
  end
  cli:OnConnect(function(c) c:ReadUpTo(4096); c:Write(Midea.V3Handshake(0, token)) end)
     :OnRead(function(c, data)
        rx = rx .. data
        if #rx >= 6 and rx:byte(1) == 0x83 and rx:byte(2) == 0x70 then
          local total = rd16be(rx, 3) + 8
          if #rx >= total then
            local kind, payload = Midea.V3Decode(rx:sub(1, total), nil)
            fin(kind == "handshake" and Midea.V3LocalKey(key, payload) ~= nil)
            return
          end
        end
        c:ReadUpTo(4096)
      end)
     :OnError(function() fin(false) end):OnDisconnect(function() fin(false) end)
     :Connect(ip, 6444)
  timer = C4:SetTimer(4000, function() fin(false) end)
end

-- token/key for a cloud device id + byte order (cached for this session)
local function device_token(d, endian, cb)
  local k = d.id .. endian
  if TcpScan.tokens[k] then cb(TcpScan.tokens[k]); return end
  local udpid = Midea.UdpId(fromhex(Cloud.IdToId6Hex(d.idnum)), endian == "big")
  Cloud.GetToken(udpid, d.id, function(token, key)
    if token then TcpScan.tokens[k] = { token = fromhex(token), key = fromhex(key) } end
    cb(TcpScan.tokens[k])
  end)
end

function TcpScan.Start()
  if TcpScan.running then return end
  TcpScan.running = true
  -- subnets: the controller's own plus every configured zone's
  local nets, order = {}, {}
  local function add(ip)
    local a, b, c = tostring(ip or ""):match("^(%d+)%.(%d+)%.(%d+)%.%d+$")
    if a then local n = a .. "." .. b .. "." .. c; if not nets[n] then nets[n] = true; order[#order + 1] = n end end
  end
  add(select(2, pcall(C4.GetControllerNetworkAddress, C4)))
  for i = 1, MAX_ZONES do if Zones[i] then add(Zones[i].ip) end end
  if #order == 0 then TcpScan.running = false; DiagLog("TCP scan: no subnet known"); return end
  local hosts = {}
  for _, n in ipairs(order) do for h = 1, 254 do hosts[#hosts + 1] = n .. "." .. h end end
  DiagLog("TCP scan: checking " .. #hosts .. " addresses on " .. table.concat(order, ".x, ") .. ".x for port 6444")
  SetProp("Discovered Devices", "Scanning " .. table.concat(order, ".x, ") .. ".x over TCP...")

  -- phase 1: open ports (16 at a time)
  local open, nexti, active = {}, 1, 0
  local phase2
  local function pump()
    while active < 16 and nexti <= #hosts do
      local ip = hosts[nexti]; nexti = nexti + 1; active = active + 1
      tcp_open(ip, function(ok)
        active = active - 1
        if ok then open[#open + 1] = ip end
        pump()
      end)
    end
    if active == 0 and nexti > #hosts then phase2() end
  end

  -- phase 2: identify each open host
  phase2 = function()
    DiagLog("TCP scan: port 6444 open on " .. #open .. " host(s)")
    local known = {}
    for i = 1, MAX_ZONES do
      local z = Zones[i]
      if z and z.ready and z.info then
        known[z.ip] = true
        Scan.found[z.ip] = { id = z.info.id, version = z.info.version, type = z.info.type, name = z.info.name }
      end
    end
    local unknown = {}
    for _, ip in ipairs(open) do if not known[ip] then unknown[#unknown + 1] = ip end end
    Cloud.EnsureDevices(function(devs, err)
      local cands = {}
      for _, d in ipairs(devs or {}) do
        local used = false
        for _, f in pairs(Scan.found) do if f.id == d.id then used = true end end
        if not used then cands[#cands + 1] = d end
      end
      local hi = 0
      local function next_host()
        hi = hi + 1
        local ip = unknown[hi]
        if not ip then
          TcpScan.running = false
          for _, ip2 in ipairs(open) do
            if not Scan.found[ip2] then Scan.found[ip2] = { id = "?", version = 3, type = "?", name = "port 6444 open, not on this account" } end
          end
          Scan.Show(true)
          DiagLog("TCP scan finished")
          ScanAutoAssign()
          return
        end
        local ci, endian = 0, "big"
        local function next_try()
          if endian == "big" then ci = ci + 1; endian = "little" else endian = "big" end
          local d = cands[ci]
          if not d then next_host(); return end
          device_token(d, endian, function(t)
            if not t then next_try(); return end
            tcp_handshake(ip, t.token, t.key, function(ok)
              if ok then
                DiagLog("TCP scan: " .. ip .. " is '" .. d.name .. "' (ID " .. d.id .. ")")
                Scan.found[ip] = { id = d.id, version = 3, type = d.type, name = d.name }
                Scan.Show(false)
                for k = #cands, 1, -1 do if cands[k] == d then table.remove(cands, k) end end
                next_host()
              else
                next_try()
              end
            end)
          end)
        end
        next_try()
      end
      if not devs then DiagLog("TCP scan: cloud device list unavailable (" .. tostring(err) .. ")") end
      next_host()
    end)
  end
  pump()
end

-- =============================================================================
-- Auto-relocate: a known unit stopped answering at its IP (e.g. DHCP gave it a
-- new address). Scan the zone's /24 for TCP 6444 and try this zone's saved
-- token on each host: only the right unit completes the V3 handshake.
-- Uses TCP only. One scan at a time.
-- =============================================================================
Relocate = { busy = nil, queue = {} }
local RELOC_CONCURRENCY = 16
local RELOC_TIMEOUT_MS = 2500

function Relocate.Request(z)
  if Properties["Auto-Relocate Units"] == "No" then return end
  if not (z.info and z.info.version == 3 and z.token and z.key) then return end
  if z.last_relocate and os.time() - z.last_relocate < 1800 then return end   -- at most every 30 min
  if Relocate.busy == z then return end
  for _, q in ipairs(Relocate.queue) do if q == z then return end end
  table.insert(Relocate.queue, z)
  Relocate.Pump()
end

function Relocate.Pump()
  if Relocate.busy or #Relocate.queue == 0 then return end
  local z = table.remove(Relocate.queue, 1)
  if z.ready or not z.info then Relocate.Pump(); return end
  Relocate.busy = z
  z.last_relocate = os.time()
  local a, b, c = z.ip:match("^(%d+)%.(%d+)%.(%d+)%.%d+$")
  if not a then Relocate.busy = nil; Relocate.Pump(); return end
  -- candidates: every host in the /24 except the old IP and IPs of connected zones
  local taken = { [z.ip] = true }
  for i = 1, MAX_ZONES do local o = Zones[i]; if o and o.ready then taken[o.ip] = true end end
  local hosts = {}
  for h = 1, 254 do
    local ip = a .. "." .. b .. "." .. c .. "." .. h
    if not taken[ip] then hosts[#hosts + 1] = ip end
  end
  local token, key = fromhex(z.token), fromhex(z.key)
  local next_i, active, done, open = 1, 0, false, 0
  local old_ip = z.ip
  DiagLog("Zone " .. z.n .. ": not answering at " .. old_ip .. " - scanning " .. a .. "." .. b .. "." .. c .. ".x for it")
  z:Status("Not answering at " .. old_ip .. " - searching the network for this unit...")

  local function finish(found_ip)
    if done then return end
    done = true
    Relocate.busy = nil
    if found_ip then
      DiagLog("Zone " .. z.n .. ": unit found at " .. found_ip .. " (was " .. old_ip .. ")")
      log("Zone", z.n, "relocated from", old_ip, "to", found_ip)
      z.ip = found_ip
      C4:UpdateProperty(ZP(z.n, "IP Address"), found_ip)
      z:SaveCache()
      z:Timer("reconnect", nil)
      z.fails = 0
      z:Status("Unit moved from " .. old_ip .. " to " .. found_ip .. " - reconnecting")
      PushZoneLists()
      z:Connect()
    else
      DiagLog("Zone " .. z.n .. ": unit not found on the network (" .. open .. " hosts had port 6444 open)")
      z:Status("Not answering at " .. old_ip .. " and not found elsewhere on the network (unit off or offline?). Will keep retrying")
    end
    C4:SetTimer(1000, function() Relocate.Pump() end)
  end

  local launch
  local function try(ip)
    active = active + 1
    local cli = C4:CreateTCPClient()
    local closed, rx, opened = false, "", false
    local timer
    local function close()
      if closed then return end
      closed = true
      if timer then timer:Cancel() end
      pcall(function() cli:Close() end)
      active = active - 1
      launch()
    end
    cli:OnConnect(function(client)
        if done then close(); return end
        opened = true
        open = open + 1
        client:ReadUpTo(4096)
        client:Write(Midea.V3Handshake(0, token))
      end)
      :OnRead(function(client, data)
        rx = rx .. data
        if #rx >= 8 and rx:byte(1) == 0x83 and rx:byte(2) == 0x70 then
          local total = rd16be(rx, 3) + 8
          if #rx >= total then
            local kind, payload = Midea.V3Decode(rx:sub(1, total), nil)
            if kind == "handshake" and Midea.V3LocalKey(key, payload) then
              close(); finish(ip); return
            end
            close(); return
          end
        end
        client:ReadUpTo(4096)
      end)
      :OnDisconnect(function() close() end)
      :OnError(function() close() end)
      :Connect(ip, 6444)
    timer = C4:SetTimer(RELOC_TIMEOUT_MS, function() close() end)
  end

  launch = function()
    if done then return end
    while active < RELOC_CONCURRENCY and next_i <= #hosts do
      local ip = hosts[next_i]
      next_i = next_i + 1
      try(ip)
    end
    if active == 0 and next_i > #hosts then finish(nil) end
  end
  launch()
end

Zones = {}
local Zone = {}
Zone.__index = Zone

local MODE_NAMES = { [1] = "Auto", [2] = "Cool", [3] = "Dry", [4] = "Heat", [5] = "Fan", [6] = "Smart Dry" }

function Zone.new(n)
  local z = setmetatable({ n = n, ip = "", rx = "", queue = {}, packet_id = 0, fails = 0,
                           online = false, state = nil, timers = {} }, Zone)
  return z
end

function Zone:Status(text)
  self.status = text
  SetProp(ZP(self.n, "Status"), text)
  ZoneSend(self.n, "MIDEA_ZONE_STATUS", { TEXT = text })
  dbg("Zone", self.n, text)
end

function Zone:Timer(name, ms, fn, rep)
  if self.timers[name] then self.timers[name]:Cancel(); self.timers[name] = nil end
  if ms then
    self.timers[name] = C4:SetTimer(ms, function(t)
      if not rep then self.timers[name] = nil end
      local ok, err = pcall(fn, t)
      if not ok then log("Zone", self.n, "timer", name, "error:", err) end
    end, rep or false)
  end
end

function Zone:PersistKey() return "MideaZone" .. self.n end
function Zone:LoadCache()
  local c = C4:PersistGetValue(self:PersistKey())
  if type(c) == "table" and c.ip == self.ip then return c end
  return nil
end
function Zone:SaveCache()
  C4:PersistSetValue(self:PersistKey(), {
    ip = self.ip, info = self.info, token = self.token, key = self.key, endian = self.endian,
  }, true)
end

function Zone:Stop()
  for k in pairs(self.timers) do self:Timer(k, nil) end
  if self.tcp then pcall(function() self.tcp:Close() end); self.tcp = nil end
  self:CloseDiscovery()
  self.probe = nil
  ProbeForget(self)
  self.local_key, self.ready, self.connecting = nil, false, false
  for _, r in ipairs(self.queue) do if r.cb then pcall(r.cb, nil, "stopped") end end
  self.queue, self.inflight, self.rx = {}, nil, ""
  self:SetOnline(false)
end

function Zone:Start()
  self:Stop()
  self.ip = trim(Properties[ZP(self.n, "IP Address")])
  if self.ip == "" then self:Status("Not configured"); return end
  local devid = trim(Properties[ZP(self.n, "Device ID")]):gsub("%D", "")
  local c = self:LoadCache()
  if c and c.info and devid ~= "" and c.info.id ~= devid then c = nil end   -- ID changed: ignore cache
  if not (c and c.info) and devid ~= "" and tonumber(devid) then
    -- Device ID entered by hand: skip discovery, go straight to the cloud token + TCP 6444
    self.info = { version = 3, id = devid, id6hex = Cloud.IdToId6Hex(tonumber(devid)), port = 6444,
                  type = "AC", via = "manual", name = Cloud.DeviceName(devid) }
    self.token, self.key, self.endian = nil, nil, nil
    self:Status("Using entered Device ID " .. devid .. " (skipping discovery)")
    self:Connect()
  elseif c and c.info then
    self.info, self.token, self.key, self.endian = c.info, c.token, c.key, c.endian
    self:Status("Using cached device info (ID " .. self.info.id .. ")")
    self:Connect()
  else
    self.info, self.token, self.key, self.endian = nil, nil, nil, nil
    self:Discover()
  end
  local interval = math.max(10, tonumber(Properties["Poll Interval (seconds)"]) or 30)
  -- stagger polls so five heads aren't queried at the same instant
  self:Timer("pollstart", 1000 + self.n * 1500, function()
    self:Timer("poll", interval * 1000, function() self:Poll() end, true)
  end)
end

-- ---- discovery -------------------------------------------------------------------
local DISC_PORTS = { 6445, 20086 }
local function disc_binding(n, k) return UDP_BASE + (k - 1) * 100 + n end   -- 6001-6016, 6101-6116

function Zone:CloseDiscovery()
  for k, port in ipairs(DISC_PORTS) do pcall(C4.NetDisconnect, C4, disc_binding(self.n, k), port) end
end

function Zone:Discover()
  if self.probe then self.probe = nil; ProbeForget(self) end
  self:Status("Discovering " .. self.ip .. " (UDP 6445/20086)...")
  for k, port in ipairs(DISC_PORTS) do
    C4:CreateNetworkConnection(disc_binding(self.n, k), self.ip, "UDP")
    C4:NetConnect(disc_binding(self.n, k), port, "UDP")
  end
  self.disc_tries = 0
  DiagLog("Zone " .. self.n .. ": UDP discovery to " .. self.ip .. " ports 6445/20086")
  Scan.Broadcast("zone " .. self.n)
  self:Timer("disc", 1000, function()
    self.disc_tries = self.disc_tries + 1
    if self.info then self:Timer("disc", nil); return end
    if self.disc_tries > 6 then
      self:Timer("disc", nil)
      self:CloseDiscovery()
      DiagLog("Zone " .. self.n .. ": no discovery reply from " .. self.ip)
      self:OnDiscoveryFailed()
      return
    end
    for k, port in ipairs(DISC_PORTS) do C4:SendToNetwork(disc_binding(self.n, k), port, Midea.DISCOVERY_MSG) end
  end, true)
end

-- Cloud matching runs ONE zone at a time. If several zones probe at once,
-- each zone's tentative candidate looks "taken" to the others and they skip
-- their real device (seen on a real 5-zone system).
ProbeQ, ProbeActive = {}, nil

function ProbeEnqueue(z)
  if ProbeActive == z then return end
  for _, q in ipairs(ProbeQ) do if q == z then return end end
  table.insert(ProbeQ, z)
  ProbePump()
end

function ProbePump()
  if ProbeActive then return end
  while #ProbeQ > 0 do
    local z = table.remove(ProbeQ, 1)
    if z.ip ~= "" and not z.info and not z.probe then
      ProbeActive = z
      z:BuildProbe()
      return
    end
  end
end

function ProbeDone(z, matched)
  if ProbeActive == z then ProbeActive = nil end
  if matched then
    -- a device is now confirmed; zones that failed earlier get another go
    for i = 1, MAX_ZONES do
      local o = Zones[i]
      if o ~= z and o.ip ~= "" and not o.info and not o.probe and o.timers.retry then
        o:Timer("retry", nil)
        table.insert(ProbeQ, o)
      end
    end
  end
  C4:SetTimer(500, function() ProbePump() end)
end

function ProbeForget(z)
  for i = #ProbeQ, 1, -1 do if ProbeQ[i] == z then table.remove(ProbeQ, i) end end
  if ProbeActive == z then ProbeDone(z) end
end

-- UDP discovery got no answer: try the cloud's device list over TCP instead
function Zone:OnDiscoveryFailed()
  if self.info then return end
  local ahead = #ProbeQ + (ProbeActive and 1 or 0)
  self:Status("No UDP discovery reply from " .. self.ip .. " - matching against cloud device list over TCP" ..
    (ahead > 0 and (" (queued, " .. ahead .. " ahead)") or "") .. "...")
  ProbeEnqueue(self)
end

function Zone:BuildProbe()
  self:Status("No UDP discovery reply from " .. self.ip .. " - matching against cloud device list over TCP...")
  Cloud.EnsureDevices(function(devs, err)
    if self.info or self.probe then ProbeDone(self); return end
    local cands = {}
    for _, d in ipairs(devs or {}) do
      local claimed = false
      for i = 1, MAX_ZONES do
        local z = Zones[i]
        -- only zones with a confirmed device count; a zone mid-probe holds nothing
        if i ~= self.n and z.info and not z.probe and z.info.id == d.id then claimed = true end
      end
      if not claimed then cands[#cands + 1] = d end
    end
    -- try AC-type devices first, then everything else on the account
    table.sort(cands, function(a, b)
      -- online AC devices first, then other AC, then everything else
      local aa = ((a.type == "AC") and 0 or 2) + (a.online and 0 or 1)
      local bb = ((b.type == "AC") and 0 or 2) + (b.online and 0 or 1)
      if aa ~= bb then return aa < bb end
      return a.id < b.id
    end)
    if #cands == 0 and not devs and Cloud.PauseRemaining() > 0 then
      local delay = Cloud.PauseRemaining() + 20 * self.n
      self:Status("No UDP discovery reply from " .. self.ip .. "; cloud fallback waiting (" .. tostring(err) .. "). Retrying at " .. os.date("%H:%M", os.time() + delay))
      self:Timer("retry", delay * 1000, function() self:Discover() end)
      ProbeDone(self)
      return
    end
    if #cands == 0 then
      local why = devs and "no unassigned devices in the cloud list" or ("cloud list unavailable: " .. tostring(err))
      self:Status("No UDP discovery reply from " .. self.ip .. " and " .. why .. ". Check the IP. Retrying in 2 min")
      self:Timer("retry", 120000, function() self:Discover() end)
      ProbeDone(self)
      return
    end
    self.probe = { cands = cands, i = 0, endian = "little", reached = false }
    self:ProbeNext()
  end)
end

function Zone:ProbeNext()
  local p = self.probe
  if not p then return end
  if p.endian == "little" and p.i > 0 and p.retry_big then
    p.retry_big = false
    p.endian = "big"
  else
    p.i = p.i + 1
    p.endian = "little"
    p.retry_big = true
  end
  local c = p.cands[p.i]
  if not c then
    self.probe = nil
    self.info, self.token, self.key = nil, nil, nil
    if p.reached then
      self:Status(self.ip .. " answers on TCP 6444 but no cloud device's token matched. Is this head on this account? Retrying in 10 min")
      self:Timer("retry", 600000, function() self:Discover() end)
    else
      self:Status("Could not reach " .. self.ip .. " on UDP or TCP 6444. Check the IP / network. Retrying in 2 min")
      self:Timer("retry", 120000, function() self:Discover() end)
    end
    ProbeDone(self)
    return
  end
  self.info = { version = 3, id = c.id, id6hex = Cloud.IdToId6Hex(c.idnum), port = 6444, type = "AC",
                name = c.name, via = "cloud" }
  self.token, self.key, self.endian = nil, nil, p.endian
  self:Status(string.format("Trying '%s' at %s (%d of %d)...", c.name, self.ip, p.i, #p.cands))
  self:FetchToken(p.endian, function() self:Connect() end)
end

-- a probe attempt failed (wrong token, no TCP, token fetch error)
function Zone:ProbeFail(why, tcp_stage)
  dbg("Zone", self.n, "probe attempt failed:", why)
  if self.tcp then local t = self.tcp; self.tcp = nil; pcall(function() t:Close() end) end
  self.connecting, self.ready, self.local_key, self.rx, self.awaiting_handshake = false, false, nil, "", false
  self:Timer("connect", nil)
  if tcp_stage and not self.probe.reached then
    -- TCP never connected, so no other candidate will work either
    self.probe.cands = { }
    self.probe.retry_big = false
  end
  self:ProbeNext()
end

function Zone:OnDiscovery(data, via)
  if self.info then return end
  local info, err = Midea.ParseDiscovery(data)
  if not info then
    DiagLog("Zone " .. self.n .. ": reply not usable: " .. tostring(err))
    self:Status("Discovery reply unusable: " .. tostring(err)); return
  end
  DiagLog("Zone " .. self.n .. ": discovered ID " .. info.id .. " via " .. (via or "unicast"))
  self:Timer("disc", nil)
  self:CloseDiscovery()
  info.ssid = info.name                  -- module SSID, e.g. net_ac_7708
  info.name = Cloud.DeviceName(info.id)
  if info.type ~= "AC" then
    log("Zone", self.n, "device type is 0x" .. info.type .. "; this driver speaks the AC (0xAC) protocol")
  end
  self.info = info
  self:SaveCache()
  self:Status(string.format("Found V%d device ID %s (type %s)%s", info.version, info.id, info.type,
    info.name and (" '" .. info.name .. "'") or ""))
  Cloud.ShowDevices()
  self:Connect()
end

-- ---- token ------------------------------------------------------------------------
function Zone:FetchToken(endian, cb)
  local id6 = fromhex(self.info.id6hex)
  local udpid = Midea.UdpId(id6, endian == "big")
  self:Status("Fetching token from Midea cloud (" .. endian .. "-endian)...")
  Cloud.GetToken(udpid, self.info.id, function(token, key, err)
    if not token then
      if self.probe then
        if Cloud.PauseRemaining() > 0 then
          self.probe = nil; self.info = nil
          ProbeDone(self)
          self:Status("Cloud login paused (" .. tostring(err) .. "). Will retry discovery at " .. os.date("%H:%M", os.time() + Cloud.PauseRemaining() + 20 * self.n))
          self:Timer("retry", (Cloud.PauseRemaining() + 20 * self.n) * 1000, function() self:Discover() end)
          return
        end
        self:ProbeFail("token: " .. tostring(err)); return
      end
      -- wait out any login pause (staggered per zone) instead of hammering the cloud
      local delay = math.max(300, Cloud.PauseRemaining() + 20 * self.n)
      self:Status("Token fetch failed: " .. tostring(err) .. ". Retrying at " .. os.date("%H:%M", os.time() + delay))
      self:Timer("retry", delay * 1000, function() self:Connect() end)
      return
    end
    self.token, self.key, self.endian = token, key, endian
    self:SaveCache()
    cb()
  end)
end

-- ---- TCP session --------------------------------------------------------------------
function Zone:Connect()
  if not self.info then self:Discover(); return end
  if self.connecting then return end
  if self.info.version == 3 and not (self.token and self.key) then
    self:FetchToken(self.endian or "little", function() self:Connect() end)
    return
  end
  self.connecting, self.ready, self.local_key, self.rx = true, false, nil, ""
  self:Status("Connecting to " .. self.ip .. ":" .. self.info.port .. "...")
  local zone = self
  local cli = C4:CreateTCPClient()
  self.tcp = cli
  cli:OnConnect(function(client)
      if zone.tcp ~= client then return end
      if zone.probe then zone.probe.reached = true end
      client:ReadUpTo(4096)
      if zone.info.version == 3 then
        zone:Handshake()
      else
        zone:OnReady()
      end
    end)
    :OnRead(function(client, data)
      if zone.tcp ~= client then return end
      zone:OnData(data)
      client:ReadUpTo(4096)
    end)
    :OnDisconnect(function(client, code, msg)
      if zone.tcp ~= client then return end
      zone:OnLost("Disconnected" .. (code ~= 0 and (" (" .. tostring(msg) .. ")") or ""))
    end)
    :OnError(function(client, code, msg)
      if zone.tcp ~= client then return end
      zone:OnLost("Connection error " .. tostring(code) .. ": " .. tostring(msg))
    end)
    :Connect(self.ip, self.info.port)
  self:Timer("connect", 8000, function()
    if not self.ready then self:OnLost("Connect/handshake timeout") end
  end)
end

function Zone:OnLost(why)
  if self.probe and not self.ready then self:ProbeFail(why, true); return end
  if self.tcp then local t = self.tcp; self.tcp = nil; pcall(function() t:Close() end) end
  self.connecting, self.ready, self.local_key, self.rx = false, false, nil, ""
  self:Timer("connect", nil)
  self:Timer("req", nil)
  if self.inflight then table.insert(self.queue, 1, self.inflight); self.inflight = nil end
  self.fails = self.fails + 1
  if self.fails >= 3 then self:SetOnline(false) end
  if self.fails == 3 or (self.fails > 3 and self.fails % 20 == 0) then Relocate.Request(self) end
  local delay = math.min(60, 5 * self.fails)
  self:Status(why .. " - reconnecting in " .. delay .. " s")
  self:Timer("reconnect", delay * 1000, function() self:Connect() end)
end

function Zone:Write(data)
  if self.tcp then
    dbg("Zone", self.n, "TX", tohex(data))
    self.tcp:Write(data)
  end
end

function Zone:NextPacketId()
  local id = self.packet_id
  self.packet_id = (self.packet_id + 1) % 4096
  return id
end

function Zone:Handshake()
  self:Status("Authenticating (V3 handshake)...")
  self.awaiting_handshake = true
  self:Write(Midea.V3Handshake(self:NextPacketId(), fromhex(self.token)))
end

function Zone:OnHandshake(data)
  self.awaiting_handshake = false
  local lk, err = Midea.V3LocalKey(fromhex(self.key), data)
  if not lk and self.probe then self:ProbeFail("handshake: " .. tostring(err)); return end
  if not lk then
    -- wrong token: try the other byte order once, then give up until "Reset Tokens"
    if self.endian ~= "big" then
      self.token, self.key = nil, nil
      self.endian = "big"
      if self.tcp then local t = self.tcp; self.tcp = nil; pcall(function() t:Close() end) end
      self.connecting = false
      self:Timer("connect", nil)
      self:FetchToken("big", function() self:Connect() end)
    else
      self.token, self.key, self.endian = nil, nil, nil
      self:SaveCache()
      self:OnLost("Authentication failed: " .. tostring(err))
    end
    return
  end
  self.local_key = lk
  self:OnReady()
end

function Zone:OnReady()
  self:Timer("connect", nil)
  self.connecting, self.ready, self.fails = false, true, 0
  self.auth_time = os.time()
  if self.probe then
    self.probe = nil
    log("Zone", self.n, "matched cloud device", self.info.id, self.info.name, "by TCP handshake")
    ProbeDone(self, true)
  end
  self:SaveCache()
  self:Status("Connected" .. (self.info.name and (" ('" .. self.info.name .. "')") or ""))
  RememberZone(self.info.id, self.n)
  Cloud.ShowDevices()
  PushZoneLists()
  -- give the module a moment after auth (1 s)
  self:Timer("first", 1000, function()
    if #self.queue == 0 and not self.inflight then
      self:Request(Midea.GetStateFrame())
      if self.t1_supported ~= false then self:QueryT1() end
      if self.b1_supported ~= false then self:QueryFilter() end
      if self.hum_supported ~= false then self:QueryHumidity() end
    end
    self:Pump()
    -- Midea cloud filter life shortly after connecting (then hourly from Poll)
    if not self.cloud_filter_next then
      self.cloud_filter_next = os.time() + 3600 + self.n * 30
      self:Timer("cloudfilter", 3000 + self.n * 2000, function() self:QueryCloudFilter() end)
    end
  end)
end

function Zone:OnData(data)
  dbg("Zone", self.n, "RX", tohex(data))
  self.rx = self.rx .. data
  while #self.rx > 0 do
    if self.info.version == 3 then
      local s = self.rx:find("\131\112", 1, true)   -- 0x83 0x70
      if not s then self.rx = ""; return end
      if s > 1 then self.rx = self.rx:sub(s) end
      if #self.rx < 6 then return end
      local total = rd16be(self.rx, 3) + 8
      if #self.rx < total then return end
      local pkt = self.rx:sub(1, total)
      self.rx = self.rx:sub(total + 1)
      local kind, payload = Midea.V3Decode(pkt, self.local_key)
      if kind == "handshake" and self.awaiting_handshake then
        self:OnHandshake(payload)
      elseif kind == "data" then
        self:OnPacket(payload)
      elseif kind == "error" then
        log("Zone", self.n, "V3 packet error:", payload)
        if payload == "device returned error packet" and self.awaiting_handshake then
          self:OnHandshake("")
        end
      end
    else
      local s = self.rx:find("ZZ", 1, true)            -- 0x5A 0x5A
      if not s then self.rx = ""; return end
      if s > 1 then self.rx = self.rx:sub(s) end
      if #self.rx < 6 then return end
      local total = rd16le(self.rx, 5)
      if #self.rx < total then return end
      local pkt = self.rx:sub(1, total)
      self.rx = self.rx:sub(total + 1)
      self:OnPacket(pkt)
    end
  end
end

function Zone:OnPacket(pkt)
  local frame, err = Midea.DecodePacket(pkt)
  if not frame then log("Zone", self.n, "packet decode failed:", err); return end
  dbg("Zone", self.n, "frame", tohex(frame))
  local ftype, payload = Midea.ValidateFrame(frame)
  if not ftype then
    local dt = tostring(payload):match("^device type 0x(%x%x)")
    if dt then
      -- authenticated fine, but the unit speaks a different Midea appliance protocol
      self.unsupported_type = dt
      self:Status("Connected and authenticated, but this unit reports device type 0x" .. dt ..
        " (this driver controls type 0xAC). Send this status to the driver author.")
      log("Zone", self.n, "unsupported device type 0x" .. dt .. " frame:", tohex(frame))
      if self.inflight then
        local r = self.inflight
        self.inflight = nil
        self:Timer("req", nil)
        if r.cb then pcall(r.cb, nil, "unsupported type") end
        self:Pump()
      end
    else
      dbg("Zone", self.n, "invalid frame:", payload)
    end
    return
  end
  if payload:byte(1) == 0xC0 then
    self.last_c0 = tohex(payload)
    local st = Midea.ParseState(payload)
    if st then self:OnState(st) end
    if self.inflight then
      local r = self.inflight
      self.inflight = nil
      self:Timer("req", nil)
      if r.cb then pcall(r.cb, st) end
      self:Pump()
    end
  else
    local bt = payload:byte(1)
    if bt ~= 0xB1 and bt ~= 0xB0 then self.last_other = tohex(payload) end
    if bt == 0xC1 and payload:byte(4) then
      self.c1_by = self.c1_by or {}
      self.c1_by[payload:byte(4)] = tohex(payload)
    end
    -- group 1 reply; some units clear the 0x40 bit of the group byte
    if bt == 0xC1 and band(payload:byte(4) or 0, 0x0F) == 0x01 and #payload >= 11 then
      self.last_c1 = tohex(payload)
      self.t1_raw = payload:byte(11)
      self.t1_seen = os.time()
      -- a reply whose data is all zeros means the unit has no return-air reading to give
      local empty = true
      for i = 5, #payload - 1 do if payload:byte(i) ~= 0 then empty = false; break end end
      if empty ~= self.t1_empty then
        self.t1_empty = empty
        if empty then log("Zone", self.n, "return-air (T1) reply is empty; this unit doesn't report it") end
      end
      local raw = payload:byte(11)
      local t1 = (raw ~= 0 and raw ~= 0xFF) and (raw - 30) / 2 or nil
      dbg("Zone", self.n, "T1 return air:", tostring(t1))
      if t1 ~= self.t1 then
        self.t1 = t1
        if self.state then self:OnState(self.state) end
      end
    end
    if bt == 0xB1 or bt == 0xB0 then
      local params = Midea.ParseNewProtocol(payload)
      self.last_np = params
      local fs = params[0x003D]
      if fs and #fs == 5 then
        local full = fs:byte(5) > 0
        dbg("Zone", self.n, "filter status (new protocol):", tohex(fs))
        if full ~= self.b1_filter then
          self.b1_filter = full
          if self.state then self:OnState(self.state) end
        end
      end
    end
    -- other responses (capabilities, properties ACK) just complete the request
    if self.inflight and ftype ~= 0x05 then
      local r = self.inflight
      self.inflight = nil
      self:Timer("req", nil)
      if r.cb then pcall(r.cb, nil) end
      self:Pump()
    end
  end
end

function Zone:SetOnline(on)
  if self.online ~= on then
    self.online = on
    ZoneSend(self.n, "MIDEA_ZONE_ONLINE", { ONLINE = on and "1" or "0" })
    if not on then C4:FireEvent("Zone Offline") end
  end
end

function Zone:OnState(st)
  self.state = st
  self.last_state_time = os.time()
  self:SetOnline(true)
  ZoneSend(self.n, "MIDEA_ZONE_STATE", self:StateParams())
end

function Zone:StateParams()
  local s = self.state or {}
  local function b(v) return v and "1" or "0" end
  return {
    ONLINE = b(self.online), POWER = b(s.power), MODE = tostring(s.mode or 0),
    MODE_NAME = MODE_NAMES[s.mode] or "Unknown",
    TARGET_C = tostring(s.target or ""), INDOOR_C = tostring(s.indoor or ""),
    OUTDOOR_C = tostring(s.outdoor or ""), FAN = tostring(s.fan or ""),
    SWING = tostring(s.swing or 0), ECO = b(s.eco), TURBO = b(s.turbo), SLEEP = b(s.sleep),
    FAHRENHEIT_DISPLAY = b(s.fahrenheit), FILTER = b(s.filter or s.filter_replace or self.b1_filter), ERROR = tostring(s.error or 0),
    FOLLOW_ME = b(s.follow_me),
    SLEEP_CURVE = (self.curve and self.curve.running) and "1" or "0",
    SLEEP_CURVE_KNOWN = self.curve and "1" or "0",
    RETURN_AIR_C = tostring(self.t1 or ""),
    HUMIDITY = tostring(self.humidity or ""),
    FILTER_REPLACE = b(s.filter_replace),
    CLOUD_FILTER_LIFE = tostring(self.cloud_filter and self.cloud_filter.life or ""),
    CLOUD_FILTER_REMAIN = tostring(self.cloud_filter and self.cloud_filter.remain or ""),
    CLOUD_FILTER_SINCE = tostring(self.cloud_filter and self.cloud_filter.since or ""),
    CLOUD_FILTER_ERROR = self.cloud_filter_err or "",
    CLOUD_LAST_CLEAN = tostring(self.cloud_last_clean or ""),
    CLOUD_CLEAN_TYPE = tostring(self.cloud_clean_type or ""),
    CLOUD_CLEAN_COUNT = tostring(self.cloud_clean_count or ""),
    HUMIDITY_SUPPORTED = (self.hum_supported == false) and "0" or ((self.hum_supported == true) and "1" or ""),
    RETURN_AIR_SUPPORTED = (self.t1_supported == false or self.t1_empty) and "0" or "1",
    DEVICE_ID = self.info and self.info.id or "", STATUS = self.status or "",
  }
end

-- ---- request queue -------------------------------------------------------------
function Zone:Request(frame, cb, optional)
  table.insert(self.queue, { frame = frame, cb = cb, tries = optional and REQUEST_RETRIES or 0, optional = optional })
  self:Pump()
end

function Zone:Pump()
  if self.inflight or not self.ready or #self.queue == 0 then
    if not self.ready and not self.connecting and self.info and #self.queue > 0 then self:Connect() end
    return
  end
  -- renew the V3 session before the 12 h local key expires
  if self.info.version == 3 and self.auth_time and os.time() - self.auth_time > AUTH_LIFETIME_S then
    self.fails = 0
    self:OnLost("Session renewal")
    return
  end
  local r = table.remove(self.queue, 1)
  self.inflight = r
  self:Send(r)
end

function Zone:Send(r)
  r.tries = r.tries + 1
  local pkt = Midea.EncodePacket(fromhex(self.info.id6hex), r.frame)
  if self.info.version == 3 then
    pkt = Midea.V3Encrypted(self:NextPacketId(), pkt, self.local_key)
  end
  self:Write(pkt)
  self:Timer("req", REQUEST_TIMEOUT_MS, function()
    if self.inflight ~= r then return end
    if r.tries <= REQUEST_RETRIES then
      dbg("Zone", self.n, "timeout, resending")
      self:Send(r)
    else
      self.inflight = nil
      if r.cb then pcall(r.cb, nil, "timeout") end
      if r.optional then
        dbg("Zone", self.n, "optional request not answered; continuing")
        self:Pump()
      else
        self:OnLost("No response from unit")
      end
    end
  end)
end

function Zone:Poll()
  if not self.info then return end
  if not self.ready then
    if not self.connecting and not self.timers.reconnect and not self.timers.retry then self:Connect() end
    return
  end
  -- don't stack polls behind pending commands
  if #self.queue == 0 and not self.inflight then
    self:Request(Midea.GetStateFrame())
    self.polls = (self.polls or 0) + 1
    -- units that didn't answer the return-air query are re-tried every 30 polls
    if self.t1_supported ~= false or self.polls % 30 == 0 then self:QueryT1() end
    if self.b1_supported ~= false and self.polls % 10 == 1 then self:QueryFilter() end
    if self.hum_supported ~= false and self.polls % 4 == 1 then self:QueryHumidity() end
    if not self.cloud_filter_next or os.time() >= self.cloud_filter_next then
      self.cloud_filter_next = os.time() + 3600 + self.n * 30
      self:QueryCloudFilter()
    end
    if Cloud.session and (not self.curve_next or os.time() >= self.curve_next) then
      -- every 5 min so a keypad LED / Extras checkbox follows changes made in the Midea app
      self.curve_next = os.time() + 300 + self.n * 20
      self:QueryCurve()
    end
  end
end

-- Return-air (T1) temperature; units that never answer aren't asked again
function Zone:QueryT1()
  self:Request(Midea.GroupOneQueryFrame(), function(_, err)
    if err == "timeout" then
      self.t1_timeouts = (self.t1_timeouts or 0) + 1
      if self.t1_supported ~= false then
        log("Zone", self.n, "no reply to return-air (T1) query; will retry occasionally")
      end
      self.t1_supported = false
      if self.state then self:OnState(self.state) end
    else
      self.t1_supported = not self.t1_empty
      if self.state then self:OnState(self.state) end
    end
  end, true)
end

-- Indoor humidity (only on heads with a humidity sensor). A reply without a
-- valid value, or no reply, means no sensor: stop asking.
function Zone:QueryHumidity()
  self.last_np = nil
  self:Request(Midea.HumidityQueryFrame(), function(_, err)
    local v = self.last_np and self.last_np[0x0015]
    local h = v and v:byte(1)
    if err == "timeout" or not h or h == 0 or h == 0xFF or h > 100 then
      if self.hum_supported ~= false then
        self.hum_supported = false
        self.humidity = nil
        log("Zone", self.n, "no indoor humidity reported (no sensor on this unit)")
        if self.state then self:OnState(self.state) end
      end
    else
      self.hum_supported = true
      if h ~= self.humidity then
        self.humidity = h
        if self.state then self:OnState(self.state) end
      end
    end
  end, true)
end

-- Filter life as Midea's cloud (and the SmartHome app) sees it
function Zone:QueryCloudFilter(cb)
  if not (self.info and self.info.id) then return end
  if Cloud.Mode() ~= "smarthome" then return end
  Cloud.Transmit("/orac-airapp/filter/life/detail", { applianceId = self.info.id }, function(r, err)
    self.cloud_filter_raw = r or { error = tostring(err) }
    if r and r.life then
      self.cloud_filter = { life = tonumber(r.life), remain = tonumber(r.remainLife),
                            ratio = tonumber(r.remainRatio), since = r.lastActiveTime, at = os.time() }
      self.cloud_filter_err = nil
    else
      self.cloud_filter_err = tostring(err or "no data")
      dbg("Zone", self.n, "cloud filter:", self.cloud_filter_err)
    end
    if not r then
      if self.state then self:OnState(self.state) end
      if cb then cb(r, err) end
      return
    end
    -- latest cleaning on record (same history as the SmartHome app)
    Cloud.Transmit("/orac-airapp/filter/listMaintenance", { applianceId = self.info.id, page = 1, pageSize = 20 },
      function(m, merr)
        self.cloud_maint_raw = m or { error = tostring(merr) }
        if m and type(m.list) == "table" then
          local newest
          for _, rec in ipairs(m.list) do
            local t = tostring(rec.maintenanceTime or "")
            if t ~= "" and (not newest or t > newest.time) then newest = { time = t, type = rec.type } end
          end
          self.cloud_last_clean = newest and newest.time:sub(1, 10) or "none"
          self.cloud_clean_type = newest and newest.type or nil
          self.cloud_clean_count = tonumber(m.total) or #m.list
        end
        if self.state then self:OnState(self.state) end
        if cb then cb(r, err) end
      end)
  end)
end

-- Controller's local offset from UTC in seconds at time t (daylight saving included).
local function UtcOffset(t)
  t = t or os.time()
  local u = os.date("!*t", t)
  u.isdst = os.date("*t", t).isdst
  return os.difftime(t, os.time(u))
end

-- IANA zone name for the controller's own time zone, used when Time Zone is blank.
local ZONE_BY_STD = { [-3.5] = "America/St_Johns", [-4] = "America/Halifax", [-5] = "America/New_York",
  [-6] = "America/Chicago", [-7] = "America/Denver", [-8] = "America/Los_Angeles", [-9] = "America/Anchorage",
  [-10] = "Pacific/Honolulu", [0] = "Europe/London", [1] = "Europe/Paris", [2] = "Europe/Athens", [5.5] = "Asia/Kolkata", [9] = "Asia/Tokyo" }
local function ControllerZone()
  local y = os.date("*t").year
  local jan = UtcOffset(os.time({ year = y, month = 1, day = 15, hour = 12 })) / 3600
  local jul = UtcOffset(os.time({ year = y, month = 7, day = 15, hour = 12 })) / 3600
  local std = math.min(jan, jul)
  if std == -7 and jan == jul then return "America/Phoenix" end
  if ZONE_BY_STD[std] then return ZONE_BY_STD[std] end
  if std == math.floor(std) then return string.format("Etc/GMT%+d", -std) end
  return "UTC"
end

function Zone:CloudFilterReset(cb)
  local tz = trim(Properties["Time Zone"])
  if tz == "" then tz = ControllerZone() end
  Cloud.Transmit("/orac-airapp/filter/reset", { applianceId = self.info.id, date = os.date("%Y-%m-%d"), zoneId = tz },
    function(r, err)
      DiagLog("Zone " .. self.n .. ": cloud filter reset " .. (r and "OK" or ("failed: " .. tostring(err))))
      self:QueryCloudFilter()
      if cb then cb(r ~= nil, err) end
    end)
end

-- Ask for the new-protocol filter status (what the SmartHome app shows).
-- Units that never answer are remembered and not asked again.
function Zone:QueryFilter()
  self:Request(Midea.FilterQueryFrame(), function(_, err)
    if err == "timeout" then
      self.b1_supported = false
      log("Zone", self.n, "no reply to new-protocol filter query; using the basic filter flag only")
    else
      self.b1_supported = true
    end
  end, true)
end

-- Reset the filter reminder: classic flag on a normal set, then the new-protocol reset
function Zone:FilterReset(beep)
  local function go()
    local s = self.state or {}
    local st = {
      power = s.power, mode = s.mode or 5, target = s.target or 24, fan = s.fan or 102,
      swing = s.swing or 0, eco = s.eco, turbo = s.turbo, sleep = s.sleep, fahrenheit = s.fahrenheit,
      freeze = s.freeze, purifier = s.purifier, follow_me = s.follow_me, humidity = s.humidity or 40,
      aux_heat = s.aux_heat, independent_aux = s.independent_aux, beep = beep, filter_reset = true,
    }
    self:Request(Midea.SetStateFrame(st))
    self:Request(Midea.FilterResetB0Frame(), nil, true)
    self:Request(Midea.GetStateFrame())
    if self.b1_supported ~= false then self:QueryFilter() end
    DiagLog("Zone " .. self.n .. ": filter reset sent")
  end
  if self.state then go() else self:Request(Midea.GetStateFrame(), function() go() end) end
end

-- Apply a partial change from a thermostat: merge with last known state
function Zone:Apply(p)
  local function go()
    local s = self.state or {}
    local function flag(name, cur)
      if p[name] == nil then return cur end
      return p[name] == "1" or p[name] == "true" or p[name] == true
    end
    local st = {
      power = flag("POWER", s.power),
      mode = tonumber(p.MODE) or s.mode or 5,
      target = tonumber(p.TARGET_C) or s.target or 24,
      fan = tonumber(p.FAN) or s.fan or 102,
      swing = tonumber(p.SWING) or s.swing or 0,
      eco = flag("ECO", s.eco),
      turbo = flag("TURBO", s.turbo),
      sleep = flag("SLEEP", s.sleep),
      fahrenheit = s.fahrenheit,
      freeze = s.freeze, purifier = s.purifier,
      -- keep Follow Me as the unit reports it: wall-controller systems (e.g. KJR-120W)
      -- use it so the head regulates on the wall thermostat's sensor
      -- changed only when a thermostat explicitly sends FOLLOW_ME (user command)
      follow_me = flag("FOLLOW_ME", s.follow_me),
      humidity = s.humidity or 40, aux_heat = s.aux_heat, independent_aux = s.independent_aux,
      beep = p.BEEP == "1",       -- each thermostat decides (per unit, day/night)
    }
    if st.target < 16 then st.target = 16 elseif st.target > 30 then st.target = 30 end
    st.target = math.floor(st.target * 2 + 0.5) / 2
    -- eco/turbo are cool-only features on most heads; never send them with power off
    if not st.power then st.turbo = false end
    self:Request(Midea.SetStateFrame(st))
  end
  if self.state then go() else self:Request(Midea.GetStateFrame(), function() go() end) end
end

-- =============================================================================
-- Broadcast scan
-- =============================================================================
-- ---- zone layout: show zones in use plus one empty zone ------------------------
local ZONE_FIELDS = { "Status", "IP Address", "Device ID" }

local function zone_in_use(n)
  return trim(Properties[ZP(n, "IP Address")]) ~= "" or trim(Properties[ZP(n, "Device ID")]) ~= ""
end

function UpdateZoneVisibility()
  local blank_shown = false
  for n = 1, MAX_ZONES do
    local show = zone_in_use(n)
    if not show and not blank_shown then show, blank_shown = true, true end
    pcall(C4.SetPropertyAttribs, C4, "Zone " .. n, show and 0 or 1)
    for _, f in ipairs(ZONE_FIELDS) do
      pcall(C4.SetPropertyAttribs, C4, ZP(n, f), show and 0 or 1)
    end
  end
end

-- Remember which zone each unit lives in, so a clear + rescan puts every unit
-- back in the same zone (thermostats are linked by zone number)
local function load_hints() return C4:PersistGetValue("MideaZoneHints") or {} end
function RememberZone(id, n)
  if not id or id == "" or id == "?" then return end
  local h = load_hints()
  if h[id] ~= n then h[id] = n; C4:PersistSetValue("MideaZoneHints", h) end
end

-- Put discovered units that aren't in any zone into zones (previous zone first)
function ScanAutoAssign()
  local hints = load_hints()
  local assigned = {}
  for n = 1, MAX_ZONES do
    local z = Zones[n]
    if z and z.info and z.info.id then assigned[z.info.id] = n end
    local d = trim(Properties[ZP(n, "Device ID")])
    if d ~= "" then assigned[d] = n end
  end
  local added = {}
  local ips = {}
  for ip in pairs(Scan.found) do ips[#ips + 1] = ip end
  table.sort(ips)
  for _, ip in ipairs(ips) do
    local f = Scan.found[ip]
    local id = f and tostring(f.id or "")
    if id:match("^%d+$") and not assigned[id] then
      local n = hints[id]
      if not (n and Zones[n] and not zone_in_use(n)) then
        n = nil
        for k = 1, MAX_ZONES do if not zone_in_use(k) then n = k; break end end
      end
      if n then
        C4:UpdateProperty(ZP(n, "IP Address"), ip)
        C4:UpdateProperty(ZP(n, "Device ID"), id)
        assigned[id] = n
        RememberZone(id, n)
        added[#added + 1] = "Zone " .. n .. " = " .. ip .. (f.name and (" '" .. f.name .. "'") or "")
        local zn = n
        C4:SetTimer(500 + #added * 1500, function() Zones[zn]:Start() end)
      end
    end
  end
  if #added > 0 then
    DiagLog("added to zones: " .. table.concat(added, ", "))
    UpdateZoneVisibility()
    PushZoneLists()
  end
  return #added
end

-- Clear every zone (settings and cached device info), then rediscover
function ClearAllZones()
  DiagLog("clearing all zones")
  for n = 1, MAX_ZONES do
    local z = Zones[n]
    if z then z:Stop(); z.info, z.token, z.key = nil, nil, nil end
    C4:PersistDeleteValue("MideaZone" .. n)
    C4:UpdateProperty(ZP(n, "IP Address"), "")
    C4:UpdateProperty(ZP(n, "Device ID"), "")
    if z then z.ip = ""; z:Status("Not configured") end
  end
  UpdateZoneVisibility()
  PushZoneLists()
  C4:SetTimer(1500, function() Scan.Start() end)
end

-- ---- discovery diagnostics (visible in Composer, no Lua log needed) ------------
Diag = { lines = {} }
function DiagLog(msg)
  table.insert(Diag.lines, 1, os.date("%H:%M:%S") .. " " .. msg)
  while #Diag.lines > 14 do table.remove(Diag.lines) end
  SetProp("Discovery Log", table.concat(Diag.lines, " | "))
  dbg("DIAG", msg)
end

-- ---- broadcast discovery (same method that works from a PC) --------------------
-- A UDP server on SCAN_PORT receives replies; broadcasts are sent FROM that port
-- (C4:SendBroadcast sourcePort, OS 4.0+) so units answer to it. Replies are
-- matched to zones by sender IP; anything else is listed in Discovered Devices.
Scan = { found = {}, server = false }

function Scan.EnsureServer()
  if Scan.server then return true end
  local ok, err = C4:CreateServer(SCAN_PORT, "", true, "midea_scan")
  if ok == false then
    DiagLog("UDP listen on port " .. SCAN_PORT .. " FAILED: " .. tostring(err))
    return false
  end
  Scan.server = true
  DiagLog("UDP listen on port " .. SCAN_PORT .. " requested")
  return true
end

function Scan.Broadcast(reason)
  if Scan.last and os.time() - Scan.last < 8 then return end   -- debounce
  Scan.last = os.time()
  if not Scan.EnsureServer() then return end
  C4:SetTimer(300, function()
    local ok1, e1 = pcall(C4.SendBroadcast, C4, Midea.DISCOVERY_MSG, 6445, SCAN_PORT)
    local ok2, e2 = pcall(C4.SendBroadcast, C4, Midea.DISCOVERY_MSG, 20086, SCAN_PORT)
    DiagLog("broadcast sent (" .. (reason or "scan") .. ")" ..
      ((ok1 and ok2) and "" or (" ERROR: " .. tostring(e1 or e2))))
  end)
end

function Scan.Start()
  Scan.found = {}
  Scan.last = nil
  SetProp("Discovered Devices", "Scanning...")
  Scan.Broadcast("Scan Network action")
  -- UDP replies often never reach drivers on the controller; TCP always runs too
  C4:SetTimer(3000, function() TcpScan.Start() end)
end

function Scan.Show(final)
  local lines = {}
  for ip, info in pairs(Scan.found) do
    local zone = ""
    for i = 1, MAX_ZONES do if Zones[i] and Zones[i].ip == ip then zone = " -> Zone " .. i end end
    local nm = info.name and (" '" .. info.name .. "'") or ""
    lines[#lines + 1] = string.format("%s%s - ID %s%s", ip, nm, tostring(info.id), zone)
  end
  table.sort(lines)
  if #lines > 0 then
    SetProp("Discovered Devices", table.concat(lines, " | "))
  elseif final then
    SetProp("Discovered Devices", "Nothing found. See Discovery Log.")
  end
end

function Scan.OnData(data, ip, port)
  local info, err = Midea.ParseDiscovery(data)
  if not info then
    DiagLog("reply from " .. tostring(ip) .. ":" .. tostring(port) .. " (" .. #data .. " bytes) not usable: " .. tostring(err))
    return
  end
  DiagLog("reply from " .. tostring(ip) .. " via broadcast: ID " .. info.id)
  Scan.found[ip] = info
  Scan.Show(false)
  for i = 1, MAX_ZONES do
    local z = Zones[i]
    if z and z.ip == ip and not z.info then z:OnDiscovery(data, "broadcast") end
  end
end

-- =============================================================================
-- Zone report: prints everything the agent knows about each zone plus the cached
-- cloud replies. Uses cached cloud data only (no new login, see error 7610).
-- Secrets (tokens, keys, passwords, signatures, account ids) are left out.
-- =============================================================================
local SECRET_KEYS = { "token", "key", "secret", "password", "passwd", "sign", "random", "session", "uid", "userid", "email", "account",
  "mac", "homegroup", "roomid", "tsn", "serial", "register", "address" }
local SECRET_EXACT = { sn = true }
local function is_secret(k)
  k = tostring(k):lower()
  if SECRET_EXACT[k] then return true end
  for _, w in ipairs(SECRET_KEYS) do if k:find(w, 1, true) then return true end end
  return false
end
local function show(v, depth)
  depth = depth or 0
  if type(v) ~= "table" then return tostring(v) end
  if depth > 3 then return "{...}" end
  local keys = {}
  for k in pairs(v) do keys[#keys + 1] = k end
  table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
  local parts, count = {}, 0
  for _, k in ipairs(keys) do
    count = count + 1
    if count > 40 then parts[#parts + 1] = "..."; break end
    local val = is_secret(k) and "<hidden>" or show(v[k], depth + 1)
    parts[#parts + 1] = tostring(k) .. "=" .. val
  end
  return "{" .. table.concat(parts, ", ") .. "}"
end

-- Step 1: ask every connected unit for group data 0-5 (long form), then print
function DumpZones(done)
  SetProp("Last Zone Report", "Querying units, report prints in about 10 seconds")
  local any = false
  for n = 1, MAX_ZONES do
    local z = Zones[n]
    if z and z.ready then
      any = true
      z.c1_by = {}
      for sub = 0x40, 0x45 do z:Request(Midea.GroupQueryLongFrame(sub), nil, true) end
    end
  end
  C4:SetTimer(any and 10000 or 10, function() PrintZoneReport(done) end)
end

-- done(lines): hand the report to a caller (Driver Hub) instead of printing it
function PrintZoneReport(done)
  local out = {}
  local function p(...)
    local t = {}
    for i = 1, select("#", ...) do t[#t + 1] = tostring(select(i, ...)) end
    out[#out + 1] = table.concat(t, " ")
  end
  local function age(t) return t and (os.time() - t .. " s ago") or "never" end
  p("===== Midea Bridge Agent " .. DRIVER_VERSION .. " zone report " .. os.date("%Y-%m-%d %H:%M:%S") .. " =====")
  p("Cloud account:", Properties["Cloud Account"], "| region:", Properties["Cloud Region"],
    "| logged in:", Cloud.session and "yes" or "no", "| Cloud Status:", Properties["Cloud Status"])
  for n = 1, MAX_ZONES do
    local z = Zones[n]
    if z and (z.ip ~= "" or z.info) then
      local s = z.state or {}
      p("")
      p("--- Zone " .. n .. " ---")
      p("Status:", z.status, "| IP:", z.ip, "| Device ID:", z.info and z.info.id or "",
        "| name:", z.info and z.info.name or "", "| online:", tostring(z.online), "| session:", z.ready and ("ready, " .. age(z.auth_time)) or "not connected")
      p("Last state:", age(z.last_state_time))
      p("State (C0): power=" .. tostring(s.power), "mode=" .. tostring(s.mode) .. " (" .. tostring(MODE_NAMES[s.mode]) .. ")",
        "target=" .. tostring(s.target) .. "C", "indoor=" .. tostring(s.indoor) .. "C", "outdoor=" .. tostring(s.outdoor) .. "C",
        "fan=" .. tostring(s.fan), "swing=" .. tostring(s.swing))
      p("Flags: follow_me=" .. tostring(s.follow_me), "eco=" .. tostring(s.eco), "turbo=" .. tostring(s.turbo),
        "sleep=" .. tostring(s.sleep), "fahrenheit_display=" .. tostring(s.fahrenheit), "aux_heat=" .. tostring(s.aux_heat),
        "purifier=" .. tostring(s.purifier), "freeze=" .. tostring(s.freeze), "display=" .. tostring(s.display),
        "humidity_setpoint=" .. tostring(s.humidity), "error=" .. tostring(s.error))
      local c = z.curve
      p("Midea sleep curve:", c and ((c.running and "running" or "off") .. ", " .. tostring(c.duration) .. " h, temps " ..
        tostring(c.temps) .. ", " .. tostring(c.startTime) .. "-" .. tostring(c.endTime)) or ("not read" .. (z.curve_err and (" (" .. z.curve_err .. ")") or "")))
      p("Sleep: basic flag=" .. tostring(s.sleep), "curve switch=" .. tostring(s.sleep_curve),
        "level=" .. tostring(s.sleep_level), "time byte=" .. tostring(s.sleep_time))
      p("Filter: unit clean flag=" .. tostring(s.filter), "unit replace flag=" .. tostring(s.filter_replace),
        "new-protocol full=" .. tostring(z.b1_filter), "new-protocol supported=" .. tostring(z.b1_supported))
      p("Return air (T1): value=" .. tostring(z.t1) .. "C", "raw byte=" .. tostring(z.t1_raw),
        "supported=" .. tostring(z.t1_supported), "empty=" .. tostring(z.t1_empty), "timeouts=" .. tostring(z.t1_timeouts or 0), "last reply " .. age(z.t1_seen))
      p("Humidity: value=" .. tostring(z.humidity), "supported=" .. tostring(z.hum_supported))
      p("Raw C0:", z.last_c0 or "none")
      p("Raw C1 (group 1):", z.last_c1 or "none")
      p("Raw last other reply:", z.last_other or "none")
      if z.c1_by then
        for sub = 0x40, 0x45 do
          local hex = z.c1_by[sub] or z.c1_by[sub - 0x40]
          p(string.format("Group %d (long query):", sub - 0x40), hex or "no reply")
        end
      end
      if z.last_np then
        local np = {}
        for tag, v in pairs(z.last_np) do np[#np + 1] = string.format("0x%04X=%s", tag, tohex(v)) end
        table.sort(np)
        p("New-protocol tags:", table.concat(np, " "))
      end
      p("Cloud filter life:", show(z.cloud_filter_raw or "not read yet"))
      local m = z.cloud_maint_raw
      if type(m) == "table" and type(m.list) == "table" then
        local short = { total = m.total, list = {} }
        for i = 1, math.min(3, #m.list) do short.list[i] = m.list[i] end
        m = short
      end
      p("Cloud maintenance (newest 3):", show(m or "not read yet"))
      p("Last cleaning:", tostring(z.cloud_last_clean), "| type:", tostring(z.cloud_clean_type), "| count:", tostring(z.cloud_clean_count))
    end
  end
  p("")
  p("--- Cloud device list (cached) ---")
  if not Cloud.devices then
    p("Not read yet (use Refresh Cloud Device List; keep logins rare)")
  else
    for _, d in ipairs(Cloud.devices) do
      p(d.name, "| type", d.type, "| ID", d.id, "|", d.online and "online" or "offline")
      p("  cloud data:", show(d.raw or {}))
    end
  end
  p("===== end of report =====")
  if done then
    SetProp("Last Zone Report", os.date("%Y-%m-%d %H:%M:%S") .. " - sent to the Driver Hub (" .. #out .. " lines)")
    done(out)
    return
  end
  for _, line in ipairs(out) do print(line) end
  HubReporter.Report("Zone Report", HubMask(table.concat(out, "\n")))
  SetProp("Last Zone Report", os.date("%Y-%m-%d %H:%M:%S") .. " - printed to the Lua output (" .. #out .. " lines)")
end

-- Read-only probe of the Midea app's sleep curves (cloud /orac-airapp/sleep/curve/*).
-- Asks detail for every unit (status shows which curve is running) and recommend for
-- the first unit.
-- Replies printed with secrets hidden. Reuses the shared cloud login (error 7610).
function ProbeSleepCurves(done, args)
  local function early(msg)
    if done then done({ msg }) else print("[MideaBridge] " .. msg) end
  end
  if Cloud.Mode() ~= "smarthome" then early("Sleep curve probe needs Cloud Account = My MSmartHome account"); return end
  local out = { "===== Midea sleep curve probe " .. os.date("%Y-%m-%d %H:%M:%S") .. " =====" }
  for n = 1, MAX_ZONES do
    local z = Zones[n]
    if z and z.info and z.state then
      local s = z.state
      out[#out + 1] = string.format("Zone %d (%s) local: power=%s mode=%s target=%sC basic sleep=%s curve switch=%s level=%s time byte=%s raw C0=%s",
        n, z.info.name or "", tostring(s.power), tostring(MODE_NAMES[s.mode]), tostring(s.target), tostring(s.sleep),
        tostring(s.sleep_curve), tostring(s.sleep_level), tostring(s.sleep_time), z.last_c0 or "none")
    end
  end
  -- Fields the Midea cloud sleep-curve service expects:
  -- detail/recommend { curveId (left out on first ask), applianceId, sn (plain serial number:
  -- the cloud list's sn decrypted with the session key), duration 8, userId, mode
  -- ("heat"/"cool"/...), area (country code), scale (1 = 0.5 C, 2 = 1 C), appId "1020" }.
  -- Tries area/scale combinations on one unit, stops at the first that works, then uses it
  -- for every unit.
  local uid = Cloud.session and Cloud.session.uid
  local MODE_TEXT = { [1] = "auto", [2] = "cool", [3] = "dry", [4] = "heat", [5] = "fan", [6] = "dry" }
  local key, iv = session_keys()
  local units = {}
  for n = 1, MAX_ZONES do
    local c = Zones[n]
    if c and c.info and c.info.id then
      local row
      for _, d in ipairs(Cloud.devices or {}) do if d.id == c.info.id then row = d.raw end end
      local sn, snNote = "", "no sn"
      if row and row.sn and key then
        local ok, plain = pcall(Crypto.cbc128, false, key, iv, fromhex(row.sn))
        if ok and plain and plain ~= "" then sn, snNote = plain, "sn decrypted (" .. #plain .. " chars)"
        else snNote = "sn decrypt failed" end
      end
      local st = c.state or {}
      local u = { n = n, name = c.info.name or "", id = c.info.id, sn = sn, snNote = snNote, rawSn = row and row.sn or "",
                  userId = (row and row.userId) or uid, userNote = (row and row.userId) and "device list" or "login uid",
                  mode = MODE_TEXT[st.mode] or "heat" }
      units[#units + 1] = u
    end
  end
  if #units == 0 then early("Sleep curve probe: no zone with a device ID"); return end
  if not Cloud.devices then out[#out + 1] = "Note: cloud device list not read yet, so sn is empty (run Refresh Cloud Device List first)" end
  local first = units[1]
  -- null fields are left out, so curveId is not sent on a first ask
  args = type(args) == "table" and args or {}
  local function params(u, combo)
    local p = { applianceId = u.id, sn = u.sn, duration = 8, userId = u.userId,
                mode = u.mode, area = combo.area, scale = combo.scale, appId = "1020" }
    -- Driver Hub overrides (read-only calls only): field = value, "omit" to drop it,
    -- userId = "login" for the login uid, sn = "raw" for the cloud list's encrypted sn
    for k, v in pairs(combo.over or {}) do
      if k == "userId" and v == "login" then p.userId = uid
      elseif k == "sn" and v == "raw" then p.sn = u.rawSn
      elseif v == "omit" then p[k] = nil
      elseif k ~= "zone" and k ~= "service" then p[k] = v end
    end
    return p
  end
  local function desc(u, combo)
    local p = params(u, combo)
    local keys = {}
    for k, v in pairs(p) do
      if k == "sn" then keys[#keys + 1] = "sn=" .. ((v == u.sn and u.sn ~= "") and "plain" or (v == u.rawSn and "raw" or "?"))
      elseif k == "userId" then keys[#keys + 1] = "userId=" .. ((v == uid) and "login" or "device list")
      elseif k ~= "applianceId" then keys[#keys + 1] = k .. "=" .. tostring(v) end
    end
    table.sort(keys)
    return table.concat(keys, " ")
  end
  local region = trim(Properties["Cloud Region"]); if region == "" then region = "US" end
  local combos = { { area = region, scale = 2 }, { area = region, scale = 1 } }
  if region ~= "CA" then combos[#combos + 1] = { area = "CA", scale = 2 }; combos[#combos + 1] = { area = "CA", scale = 1 } end
  local jobs = {}
  if next(args) then
    -- one call with the given overrides (from the Driver Hub)
    local u = first
    for _, c in ipairs(units) do if tonumber(args.zone) == c.n then u = c end end
    local svc = (args.service == "recommend") and "recommend" or "detail"
    combos = { { area = args.area or region, scale = tonumber(args.scale) or 2, over = args } }
    jobs[1] = { u = u, svc = svc, combo = combos[1], trial = true }
  else
    for _, cmb in ipairs(combos) do jobs[#jobs + 1] = { u = first, svc = "detail", combo = cmb, trial = true } end
  end
  local working
  SetProp("Last Zone Report", "Sleep curve probe running (" .. #jobs .. " cloud calls)")
  local i = 0
  local function nextJob()
    i = i + 1
    local j = jobs[i]
    if not j then
      if not working then out[#out + 1] = "No combination worked." end
      out[#out + 1] = "===== end of sleep curve probe ====="
      if done then
        SetProp("Last Zone Report", os.date("%Y-%m-%d %H:%M:%S") .. " - sleep curve probe sent to the Driver Hub")
        done(out)
        return
      end
      for _, line in ipairs(out) do print(line) end
      HubReporter.Report("Sleep Curve Probe", HubMask(table.concat(out, "\n")))
      SetProp("Last Zone Report", os.date("%Y-%m-%d %H:%M:%S") .. " - sleep curve probe printed to the Lua output")
      return
    end
    if j.trial and working then nextJob(); return end   -- already found one
    Cloud.Transmit("/orac-airapp/sleep/curve/" .. j.svc, params(j.u, j.combo), function(r, err)
      out[#out + 1] = string.format("Zone %d (%s) %s [%s]: %s", j.u.n, j.u.name, j.svc, desc(j.u, j.combo),
        r and show(r) or ("error: " .. tostring(err)))
      if r and j.trial and not working and next(args) then
        working = j.combo
      elseif r and j.trial and not working then
        working = j.combo
        out[#out + 1] = "Working combination: area=" .. working.area .. " scale=" .. working.scale
        for _, u in ipairs(units) do
          if u ~= j.u then jobs[#jobs + 1] = { u = u, svc = "detail", combo = working } end
        end
        jobs[#jobs + 1] = { u = j.u, svc = "recommend", combo = working }
      end
      C4:SetTimer(1500, function() nextJob() end)
    end)
  end
  nextJob()
end

-- =============================================================================
-- Midea app sleep curve (cloud). The SmartHome app runs it from Midea's cloud, which
-- changes the unit's setpoint over the night; the unit's own sleep bits stay off.
-- userId is the login uid, sn the decrypted serial, curveId left out on a first ask.
-- =============================================================================
local CURVE_MODE = { [1] = "auto", [2] = "cool", [3] = "dry", [4] = "heat", [5] = "fan", [6] = "dry" }

function Zone:CurveBase()
  if Cloud.Mode() ~= "smarthome" then return nil, "needs Cloud Account = My MSmartHome account" end
  if not (self.info and self.info.id) then return nil, "unit not linked" end
  local key, iv = session_keys()
  local row
  for _, d in ipairs(Cloud.devices or {}) do if d.id == self.info.id then row = d.raw end end
  if not (row and row.sn) then return nil, "cloud device list not read yet" end
  if not key then return nil, "not logged in to the Midea cloud" end
  local ok, sn = pcall(Crypto.cbc128, false, key, iv, fromhex(row.sn))
  if not ok or not sn or sn == "" then return nil, "could not read the unit's serial number" end
  return { applianceId = self.info.id, sn = sn, userId = Cloud.session.uid, appId = "1020" }
end

-- The cloud gives curve start/end as UTC "HH:MM"; show them in the controller's local time.
local function CurveLocalTime(hhmm)
  local h, m = tostring(hhmm or ""):match("^(%d+):(%d+)")
  if not h then return hhmm end
  local now = os.time()
  local offset = UtcOffset(now)   -- local - UTC, seconds (daylight saving included)
  local mins = (tonumber(h) * 60 + tonumber(m) + math.floor(offset / 60 + 0.5)) % 1440
  return string.format("%02d:%02d", math.floor(mins / 60), mins % 60)
end

-- cb(info or nil, err): info = { curveId, running, temps, duration, startTime, endTime } (times local)
function Zone:QueryCurve(cb)
  local function go()
    local base, err = self:CurveBase()
    if not base then if cb then cb(nil, err) end; return end
    local area = trim(Properties["Cloud Region"]); if area == "" then area = "US" end
    local p = { duration = 8, mode = CURVE_MODE[(self.state or {}).mode] or "heat", area = area, scale = 2 }
    for k, v in pairs(base) do p[k] = v end
    if self.curve and self.curve.curveId then p.curveId = self.curve.curveId end
    Cloud.Transmit("/orac-airapp/sleep/curve/detail", p, function(r, e)
      if r and r.curveId then
        local old = self.curve and self.curve.running
        self.curve = { curveId = r.curveId, running = tostring(r.status) == "1", temps = r.tempCurve,
                       duration = r.duration, startTime = CurveLocalTime(r.startTime), endTime = CurveLocalTime(r.endTime), at = os.time() }
        self.curve_err = nil
        if old ~= self.curve.running and self.state then self:OnState(self.state) end
        if cb then cb(self.curve) end
      else
        self.curve_err = tostring(e or "no curve data")
        if cb then cb(nil, self.curve_err) end
      end
    end)
  end
  if Cloud.devices then go() else Cloud.EnsureDevices(function() go() end) end
end

-- Start (on = true) or stop the app's sleep curve; cb(ok, text)
function Zone:SetCurve(on, cb)
  local s = self.state or {}
  if on and not (s.power and (s.mode == 4 or s.mode == 2)) then
    cb(false, "The Midea sleep curve runs only in Heat or Cool"); return
  end
  self:QueryCurve(function(c, err)
    if not c then cb(false, "Could not read the sleep curve: " .. tostring(err)); return end
    local base = self:CurveBase()
    if not base then cb(false, "Midea cloud not ready"); return end
    base.curveId = c.curveId
    local url = "/orac-airapp/sleep/curve/stop"
    if on then
      url = "/orac-airapp/sleep/curve/run"
      local now = os.time()
      local offset = UtcOffset(now) / 3600   -- local - UTC, hours (daylight saving included)
      base.time = os.date("!%Y-%m-%d %H:%M:%S", now)
      base.timezone = math.floor(offset + 0.5)
    end
    Cloud.Transmit(url, base, function(r, e)
      local ok = r ~= nil
      DiagLog("Zone " .. self.n .. ": sleep curve " .. (on and "start" or "stop") .. (ok and " OK" or (" failed: " .. tostring(e))))
      -- read back the real status shortly after
      self:Timer("curve", 3000, function() self:QueryCurve() end)
      cb(ok, ok and ("Midea sleep curve " .. (on and "started" or "stopped")) or ("Midea sleep curve " .. (on and "start" or "stop") .. " failed: " .. tostring(e)))
    end)
  end)
end

-- =============================================================================
-- Driver Hub (hub_reporter.lua): read-only actions and a state summary for Claude.
-- Device IDs and IP addresses are masked; tokens/keys/logins never leave the driver.
-- =============================================================================
function HubMask(text)
  text = tostring(text or "")
  -- LAN addresses: keep only the last number
  text = text:gsub("%f[%d](%d+)%.(%d+)%.(%d+)%.(%d+)%f[%D]", "x.x.x.%4")
  -- long decimal IDs (device, appliance, home, user): keep the last 4 digits; hex frames untouched
  text = text:gsub("%f[%w](%d+)%f[%W]", function(d) return (#d >= 10) and ("..." .. d:sub(-4)) or d end)
  return text
end

local function HubState()
  local zones = {}
  for n = 1, MAX_ZONES do
    local z = Zones[n]
    if z and (z.ip ~= "" or z.info) then
      local s = z.state or {}
      zones[#zones + 1] = {
        zone = n, name = z.info and z.info.name or "", status = HubMask(z.status or ""),
        online = z.online == true, power = s.power == true, mode = MODE_NAMES[s.mode] or "Unknown",
        target_c = s.target, indoor_c = s.indoor, outdoor_c = s.outdoor, fan = s.fan,
        follow_me = s.follow_me == true, sleep = s.sleep == true,
        sleep_curve = z.curve and (z.curve.running and "running" or "off") or "unknown", eco = s.eco == true, turbo = s.turbo == true,
        filter_flag = (s.filter or s.filter_replace or z.b1_filter) == true, error = s.error,
        return_air = z.t1_empty and "not reported by unit" or (z.t1 or "none"),
        cloud_filter_remaining_h = z.cloud_filter and z.cloud_filter.remain or nil,
        last_state_s_ago = z.last_state_time and (os.time() - z.last_state_time) or nil,
      }
    end
  end
  return { driver_version = DRIVER_VERSION, cloud_logged_in = Cloud.session ~= nil,
           cloud_status = HubMask(Properties["Cloud Status"] or ""), zones = zones }
end

local function HubSetup()
  HubReporter.Setup({
    name = "Midea Bridge Agent",
    version = DRIVER_VERSION,
    actions = {
      { id = "zone_report", label = "Zone Report", readonly = true,
        description = "Every zone's state, raw unit replies, diagnostic groups and cached cloud data (IDs masked, no secrets). Takes about 10 s.",
        run = function(args, ctx)
          DumpZones(function(lines) HubReporter.ActionResult(ctx, HubMask(table.concat(lines, "\n")), true) end)
          return nil
        end },
      { id = "sleep_curves", label = "Sleep Curve Probe", readonly = true,
        description = "Read-only Midea cloud sleep-curve detail for every unit plus the suggested curve (uses the existing cloud login). Optional args for one test call: zone, service (detail/recommend), any request field = value or \"omit\", userId = \"login\", sn = \"raw\".",
        run = function(args, ctx)
          ProbeSleepCurves(function(lines) HubReporter.ActionResult(ctx, HubMask(table.concat(lines, "\n")), true) end, args)
          return nil
        end },
    },
    state = HubState,
    capturePrint = false,   -- Lua log lines carry device IDs; reports and state are masked instead
  })
end

-- =============================================================================
-- Control4 entry points
-- =============================================================================
function OnDriverInit()
  math.randomseed(os.time() + math.floor((os.clock() * 1000) % 1000))
  for n = 1, MAX_ZONES do Zones[n] = Zone.new(n) end
end

-- Debug output slows the controller: Debug Mode always switches itself off after 10 minutes
-- (also after a controller restart that left it On).
local DebugTimer
function StartDebugTimer()
  if DebugTimer then DebugTimer:Cancel(); DebugTimer = nil end
  if Properties["Debug Mode"] == "On" then
    DebugTimer = C4:SetTimer(10 * 60 * 1000, function()
      DebugTimer = nil
      C4:UpdateProperty("Debug Mode", "Off")
    end)
  end
end

function OnDriverLateInit()
  C4:UpdateProperty("Driver Version", DRIVER_VERSION)
  StartDebugTimer()
  pcall(ShowHide)
  local st = Crypto.SelfTest()
  SetProp("Crypto Self-Test", st)
  if st ~= "OK" then log("Crypto self-test failed:", st) end
  -- one-time move of zone settings from the pre-1.11.1 property names
  if not C4:PersistGetValue("ZoneNamesMigrated") then
    for n = 1, MAX_ZONES do
      local c = C4:PersistGetValue("MideaZone" .. n)
      local old_ip = trim(Properties["Zone " .. n .. " IP Address"])
      local old_id = trim(Properties["Zone " .. n .. " Device ID"])
      local ip = old_ip ~= "" and old_ip or (type(c) == "table" and c.ip) or ""
      local id = old_id ~= "" and old_id or (type(c) == "table" and c.info and c.info.id) or ""
      if trim(Properties[ZP(n, "IP Address")]) == "" and ip ~= "" then
        C4:UpdateProperty(ZP(n, "IP Address"), ip)
        if trim(Properties[ZP(n, "Device ID")]) == "" and id ~= "" then C4:UpdateProperty(ZP(n, "Device ID"), id) end
        log("Zone", n, "settings moved to renamed properties:", ip, id)
      end
    end
    C4:PersistSetValue("ZoneNamesMigrated", true)
  end
  for n = 1, MAX_ZONES do
    local zn = n
    C4:SetTimer(500 + zn * 300, function() Zones[zn]:Start() end)
  end
  ShowLinks()
  UpdateZoneVisibility()
  C4:SetTimer(3000, function() CallThermostats() end)
  C4:SetTimer(300000, function() CallThermostats() end, true)
  C4:SetTimer(10000, function() Cloud.init_done = true end)
  C4:AddVariable("FILTER_REMINDER_TEXT", "", "STRING")
  C4:AddVariable("FILTERS_DUE_COUNT", "0", "NUMBER")
  Reminder.last = C4:PersistGetValue("FilterReminderLast")
  C4:SetTimer(60000, function() Reminder.Tick() end, true)
  C4:SetTimer(5000, function() Reminder.RegisterHistory() end)
  TheoryUpdater.Setup({ repo = UPDATE_REPO, version = DRIVER_VERSION, file = "midea_bridge_agent.c4z" })
  HubSetup()
end

function OnDriverDestroyed()
  if DebugTimer then DebugTimer:Cancel(); DebugTimer = nil end
  pcall(C4.DestroyServer, C4, SCAN_PORT)
  for n = 1, MAX_ZONES do if Zones[n] then Zones[n]:Stop() end end
end

-- Hide settings the current choices leave unused (shown again as soon as they
-- matter). Runs at start-up, because Composer shows every property again after
-- an update or a restart, and after every change of a controlling setting.
function ShowHide()
  local function show(name, on) pcall(C4.SetPropertyAttribs, C4, name, on and 0 or 1) end
  local own = (Properties["Cloud Account"] or "My MSmartHome account") ~= "Built-in shared account"
  show("Cloud Email", own)
  show("Cloud Password", own)
  show("Filter Reminder Time", (Properties["Filter Reminder Day"] or "Off") ~= "Off")
end

function OnPropertyChanged(name)
  if name == "Cloud Account" or name == "Filter Reminder Day" then pcall(ShowHide) end
  if name == "Debug Mode" then StartDebugTimer(); return end
  local n = tonumber(name:match("^Zone (%d+): IP Address$") or name:match("^Zone (%d+): Device ID$"))
  if n and Zones[n] and name:find("IP Address", 1, true) and trim(Properties[name]) == Zones[n].ip
     and (Zones[n].ready or Zones[n].connecting) then
    return   -- unchanged (e.g. the agent just relocated this unit itself)
  end
  if n and Zones[n] then Zones[n]:Start(); PushZoneLists(); UpdateZoneVisibility(); return end
  if name == "Cloud Account" or name == "Cloud Email" or name == "Cloud Password" or name == "Cloud Region" then
    Cloud.session = nil
    Cloud.ClearPause()
    Cloud.ScheduleLogin()
  elseif name == "Poll Interval (seconds)" then
    for i = 1, MAX_ZONES do if Zones[i].ip ~= "" then Zones[i]:Start() end end
  end
end

function ReceivedFromNetwork(idBinding, nPort, strData, from)
  local n = idBinding - UDP_BASE
  if n > 100 then n = n - 100 end
  DiagLog("unicast reply on binding " .. idBinding .. " port " .. tostring(nPort) .. " (" .. #strData .. " bytes" ..
    (from and (", from " .. tostring(from)) or "") .. ")")
  if Zones[n] then Zones[n]:OnDiscovery(strData, "unicast") end
end

function OnConnectionStatusChanged(idBinding, nPort, strStatus)
  if idBinding > UDP_BASE and idBinding < UDP_BASE + 200 then
    DiagLog("UDP binding " .. idBinding .. ":" .. tostring(nPort) .. " " .. tostring(strStatus))
  end
end

function OnServerDataIn(nHandle, strData, strclientAddress, strPort)
  Scan.OnData(strData, strclientAddress, strPort)
end
function OnServerStatusChanged(port, status, identifier)
  if tonumber(port) == SCAN_PORT or identifier == "midea_scan" then
    DiagLog("UDP listen port " .. tostring(port) .. " " .. tostring(status))
    if status ~= "ONLINE" then Scan.server = false end
  end
end
function OnServerConnectionStatusChanged() end

-- Actions
function ExecuteCommand(strCommand, tParams)
  if strCommand == "LUA_ACTION" and tParams and tParams.ACTION then
    strCommand = tParams.ACTION
  end
  tParams = tParams or {}
  -- Messages from Midea Thermostat drivers (C4:SendToDevice)
  if strCommand == "MIDEA_LIST_REQUEST" then
    local dev = tonumber(tParams.DEVICE)
    if dev then SendZoneList(dev) end
    return
  end
  if strCommand:sub(1, 11) == "MIDEA_ZONE_" then
    local dev = tonumber(tParams.DEVICE)
    local n = tonumber(tParams.ZONE)
    if not dev then return end
    if strCommand == "MIDEA_ZONE_BYE" then Subscribe(dev, nil); return end
    local z = n and Zones[n]
    if not z then
      Subscribe(dev, nil)
      C4:SendToDevice(dev, "MIDEA_ZONE_STATUS", { TEXT = "Zone " .. tostring(tParams.ZONE) .. " is not valid on this bridge" }, true)
      return
    end
    dbg("From thermostat", dev, "zone", n, strCommand)
    if strCommand == "MIDEA_ZONE_HELLO" or strCommand == "MIDEA_ZONE_REFRESH" then
      if not (Subscribers[n] and Subscribers[n][dev]) then Subscribe(dev, n) end
      if strCommand == "MIDEA_ZONE_HELLO" then SendZoneList(dev) end
      C4:SendToDevice(dev, "MIDEA_ZONE_STATUS", { TEXT = z.status or "" }, true)
      if z.state then C4:SendToDevice(dev, "MIDEA_ZONE_STATE", z:StateParams(), true) end
      if strCommand == "MIDEA_ZONE_REFRESH" then z:Poll() end
    elseif strCommand == "MIDEA_ZONE_FILTER_DUE" then
      z.filter_due = tParams.DUE == "1"
      Reminder.Update()
    elseif strCommand == "MIDEA_ZONE_FILTER_RESET" then
      if not (Subscribers[n] and Subscribers[n][dev]) then Subscribe(dev, n) end
      if not z.ready then
        C4:SendToDevice(dev, "MIDEA_ZONE_STATUS", { TEXT = "Zone " .. n .. " not connected - filter reset not sent" }, true)
        return
      end
      z:FilterReset(tParams.BEEP == "1")
      if tParams.CLOUD == "1" then
        z:CloudFilterReset(function(ok, err)
          C4:SendToDevice(dev, "MIDEA_ZONE_FILTER_RESULT", { OK = ok and "1" or "0", TEXT = ok and "Midea cloud reset OK" or ("Midea cloud reset failed: " .. tostring(err)) }, true)
        end)
      end
    elseif strCommand == "MIDEA_ZONE_SLEEP_CURVE" then
      if not (Subscribers[n] and Subscribers[n][dev]) then Subscribe(dev, n) end
      z:SetCurve(tParams.ON == "1", function(ok, text)
        C4:SendToDevice(dev, "MIDEA_ZONE_CURVE_RESULT", { OK = ok and "1" or "0", TEXT = text }, true)
        if z.state then z:OnState(z.state) end
      end)
    elseif strCommand == "MIDEA_ZONE_SET" then
      if not (Subscribers[n] and Subscribers[n][dev]) then Subscribe(dev, n) end
      if not z.info then
        C4:SendToDevice(dev, "MIDEA_ZONE_STATUS", { TEXT = "Zone " .. n .. " not connected yet" }, true)
        return
      end
      z:Apply(tParams)
    end
    return
  end
  if strCommand == "SCAN_NETWORK" then
    Scan.Start()
  elseif strCommand == "RECONNECT_ALL" then
    for n = 1, MAX_ZONES do Zones[n]:Start() end
  elseif strCommand == "RESET_TOKENS" then
    Cloud.session = nil
    for n = 1, MAX_ZONES do
      C4:PersistDeleteValue(Zones[n]:PersistKey())
      Zones[n]:Start()
    end
  elseif strCommand == "DUMP_ZONES" then
    DumpZones()
  elseif strCommand == "PROBE_SLEEP_CURVES" then
    ProbeSleepCurves()
  elseif strCommand == "TEST_FILTER_REMINDER" then
    Reminder.Fire(true)
  elseif strCommand == "CLEAR_ZONES" then
    ClearAllZones()
  elseif strCommand == "RELOCATE_OFFLINE" then
    for i = 1, MAX_ZONES do
      local z = Zones[i]
      if z.info and not z.ready and z.ip ~= "" then z.last_relocate = nil; Relocate.Request(z) end
    end
  elseif strCommand == "REFRESH_CLOUD_DEVICES" then
    Cloud.devices = nil
    Cloud.EnsureDevices(function(d, err) if not d then SetProp("Cloud Devices", "Could not read device list: " .. tostring(err)) end end)
  elseif strCommand == "TEST_CLOUD_LOGIN" then
    Cloud.session = nil
    Cloud.Login(function(ok, err)
      if ok then Cloud.SetStatus("Login OK " .. os.date("%m/%d %H:%M")) end
    end, true)
  end
end
