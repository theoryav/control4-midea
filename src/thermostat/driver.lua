-- Copyright (c) 2026-2027 Steven Stogrin and THEORY. MIT licence, see LICENSE in the source repository.
--[[
  Midea Thermostat (zone) for Control4
  Manufacturer: THEORY   Creator: Steven Stogrin

  One instance per Midea indoor head. Finds the Midea Bridge Agent (an Agent in
  the project) automatically; pick the head from the "Midea Unit" list, which the
  agent fills with its zones' names and IPs.
  Presents a thermostatV2 proxy.
]]

DRIVER_VERSION = "2027.01.01.4"
require("hub_reporter")   -- Driver Hub add-on (no-op when no hub is installed)
require("theory_updater")  -- updates from GitHub releases
UPDATE_REPO = "theoryav/control4-midea"

local PROXY = 5001
local SLEEP_BUTTON = 300   -- keypad button link: press toggles Smart Sleep, LED follows the curve
local BRIDGE_C4Z = "midea_bridge_agent.c4z"

-- Midea operational modes
local MODE_TO_C4 = { [1] = "Auto", [2] = "Cool", [3] = "Dry", [4] = "Heat", [5] = "Fan", [6] = "Dry" }
local C4_TO_MODE = { Auto = 1, Cool = 2, Dry = 3, Heat = 4, Fan = 5 }
local HVAC_MODES = "Off,Heat,Cool,Auto,Dry,Fan"

-- Midea fan speeds
local FAN_LIST = {
  { name = "Auto", value = 102 }, { name = "Low", value = 40 },
  { name = "Medium", value = 60 }, { name = "High", value = 80 },
}
local SWING = { Off = 0, Vertical = 12, Horizontal = 3, Both = 15 }
local SWING_NAME = { [0] = "Off", [12] = "Vertical", [3] = "Horizontal", [15] = "Both" }

local S = { scale = "FAHRENHEIT", online = false, bridge = nil }   -- last state from bridge

-- ---------------------------------------------------------------------------
local function dbg(...)
  if Properties["Debug Mode"] == "On" then
    local t = {}
    for i = 1, select("#", ...) do t[#t + 1] = tostring(select(i, ...)) end
    print("[MideaTstat] " .. table.concat(t, " "))
  end
end

local function SetProp(name, value)
  value = tostring(value)
  if Properties[name] ~= value then C4:UpdateProperty(name, value) end
end

local function Notify(cmd, params)
  dbg("NOTIFY", cmd)
  C4:SendToProxy(PROXY, cmd, params, "NOTIFY")
end

local function c2f(c) return c * 9 / 5 + 32 end
local function f2c(f) return (f - 32) * 5 / 9 end
local function round(x, step) step = step or 1; return math.floor(x / step + 0.5) * step end

-- value in the proxy's current scale
local function scaled(c, isSetpoint)
  if c == nil then return nil end
  if S.scale == "FAHRENHEIT" then return round(c2f(c), 1) end
  return round(c, isSetpoint and 0.5 or 0.1)
end

local function fanName(v)
  v = tonumber(v) or 102
  if v > 100 then return "Auto" end
  if v <= 40 then return "Low" end    -- includes Silent (20)
  if v <= 60 then return "Medium" end
  return "High"                       -- 80 or 100 depending on model
end
local function fanValue(name)
  for _, f in ipairs(FAN_LIST) do if string.lower(f.name) == string.lower(tostring(name)) then return f.value end end
  return nil
end
local function fanModes()
  local t = {}
  for _, f in ipairs(FAN_LIST) do t[#t + 1] = f.name end
  return table.concat(t, ",")
end

-- Convert a setpoint coming from the proxy/programming to Celsius in 0.5 steps
local function targetFromParams(p)
  local c
  if p.FAHRENHEIT and S.scale == "FAHRENHEIT" then
    c = f2c(tonumber(p.FAHRENHEIT))
  elseif p.CELSIUS then
    c = tonumber(p.CELSIUS)
  elseif p.FAHRENHEIT then
    c = f2c(tonumber(p.FAHRENHEIT))
  elseif p.SETPOINT or p.VALUE then
    local v = tonumber(p.SETPOINT or p.VALUE)
    if v then c = (v > 40) and f2c(v) or v end   -- >40 can only be Fahrenheit
  end
  if not c then return nil end
  c = round(c, 0.5)
  if c < 16 then c = 16 elseif c > 30 then c = 30 end
  return c
end

-- ---------------------------------------------------------------------------
-- Talking to the bridge
-- ---------------------------------------------------------------------------
local SetOnline
local function Zone() return S.zone end
local UNIT_PROP = "Midea Unit"

local function SetZone(n)
  S.zone = n
  C4:PersistSetValue("Zone", n or 0)
end

-- Locate the Midea Bridge Agent in the project
local function FindBridge()
  local ok, devs = pcall(C4.GetDevicesByC4iName, C4, BRIDGE_C4Z)
  local found = {}
  if ok and type(devs) == "table" then
    -- returns { [deviceId] = "device name" }
    for k in pairs(devs) do
      local id = tonumber(k)
      if id then found[#found + 1] = id end
    end
  end
  S.bridge = found[1]
  if S.bridge then
    SetProp("Bridge", "Midea Bridge Agent (device " .. S.bridge .. ")" ..
      (#found > 1 and " - WARNING: more than one bridge in project" or ""))
  else
    SetProp("Bridge", "Midea Bridge Agent not found - add it under Agents")
  end
  return S.bridge
end

local function ToBridge(cmd, params)
  params = params or {}
  if not S.bridge and not FindBridge() then
    SetProp("Status", "Midea Bridge Agent not found")
    return false
  end
  local z = Zone()
  if not z then
    SetProp("Status", "Pick a unit in the Midea Unit property")
    return false
  end
  params.ZONE = tostring(z)
  params.DEVICE = tostring(C4:GetDeviceID())
  C4:SendToDevice(S.bridge, cmd, params, true)
  return true
end

local function RequestList()
  if S.bridge or FindBridge() then
    C4:SendToDevice(S.bridge, "MIDEA_LIST_REQUEST", { DEVICE = tostring(C4:GetDeviceID()) }, true)
  end
end

-- Agent sent the unit list: rebuild the dropdown, keeping our current pick
local function OnZoneList(text)
  local items, current = {}, "None"
  S.listReceived = true
  for line in tostring(text or ""):gmatch("[^|\n]+") do
    items[#items + 1] = line
    if S.zone and tonumber(line:match("^Zone (%d+)")) == S.zone then current = line end
  end
  if #items == 0 then items = { "None" } end
  if S.zone and current == "None" then
    -- our zone is no longer configured on the agent; keep it selectable
    current = "Zone " .. S.zone .. " - not configured on the agent"
    items[#items + 1] = current
  end
  C4:UpdatePropertyList(UNIT_PROP, table.concat(items, ","), current)
  Properties[UNIT_PROP] = current
end

local function Hello()
  if not Zone() then
    SetProp("Status", "Pick a unit in the Midea Unit property")
    SetOnline(false)
    RequestList()
    return
  end
  if S.bridge or FindBridge() then
    SetProp("Status", "Waiting for bridge (zone " .. Zone() .. ")...")
    ToBridge("MIDEA_ZONE_HELLO")
  else
    SetProp("Status", "Midea Bridge Agent not found")
  end
end

-- "7:00 AM" -> 7, "12:00 AM" -> 0, "12:00 PM" -> 12
local function hourOf(label, default)
  local h, ap = tostring(label or ""):match("^(%d+):%d+%s*([AaPp])")
  h = tonumber(h)
  if not h then return default end
  ap = ap:upper()
  if ap == "A" then return (h == 12) and 0 or h end
  return (h == 12) and 12 or h + 12
end

-- Should this unit beep for a command right now?
function BeepNow()
  local mode = Properties["Beep on Commands"] or "Never"
  if mode == "Always" then return true end
  if mode ~= "Daytime only" then return false end
  local startH = hourOf(Properties["Daytime Starts"], 8)
  local endH = hourOf(Properties["Daytime Ends"], 21)
  local h = tonumber(os.date("%H"))
  if startH == endH then return true end
  if startH < endH then return h >= startH and h < endH end
  return h >= startH or h < endH        -- window crosses midnight
end

-- ---- holds -----------------------------------------------------------------
-- Midea units have no schedule, so a hold means "put the settings from before
-- my change back when the hold ends": 2 Hours, Hold Until <time>, Permanent.
local HOLD_MODES = "Off,2 Hours,Hold Until,Permanent"
local H = { mode = "Off" }        -- { mode, snap = {POWER,MODE,TARGET_C,FAN}, expires }
local holdTimer

local function settingsNow()
  if S.mode == nil then return nil end
  return { POWER = S.power and "1" or "0", MODE = tostring(S.mode), TARGET_C = tostring(S.target or ""),
           FAN = tostring(S.fan or "") }
end

local function ShowHold()
  local txt = H.mode
  if H.mode ~= "Off" and H.expires then txt = txt .. " (ends " .. os.date("%a %H:%M", H.expires) .. ")" end
  if H.mode ~= "Off" and H.note then txt = txt .. " - " .. H.note end
  SetProp("Hold", txt)
end

local function SaveHold() C4:PersistSetValue("Hold", H) end

local EndHold   -- forward

local function ArmHoldTimer()
  if holdTimer then holdTimer:Cancel(); holdTimer = nil end
  if H.mode ~= "Off" and H.expires then
    local ms = (H.expires - os.time()) * 1000
    if ms < 1000 then ms = 1000 end
    -- long holds are re-checked every hour so a clock change can't strand them
    holdTimer = C4:SetTimer(math.min(ms, 3600000), function()
      holdTimer = nil
      if H.expires and os.time() >= H.expires - 1 then EndHold(true) else ArmHoldTimer() end
    end)
  end
end

local SendSet  -- forward

EndHold = function(restore)
  local snap = H.snap
  H = { mode = "Off" }
  if holdTimer then holdTimer:Cancel(); holdTimer = nil end
  SaveHold(); ShowHold()
  Notify("HOLD_MODE_CHANGED", { MODE = "Off" })
  if restore and snap then
    local p = {}
    for k, v in pairs(snap) do if v ~= "" then p[k] = v end end
    SendSet(p)
  end
end

-- "Hold Until" end time: the proxy's parameter isn't documented, so accept the
-- common shapes (epoch s/ms, "YYYY-MM-DD HH:MM", "HH:MM") and record what came in.
local function parseUntil(t)
  local raw = {}
  for k, v in pairs(t or {}) do raw[#raw + 1] = tostring(k) .. "=" .. tostring(v) end
  table.sort(raw)
  SetProp("Last Hold Params", table.concat(raw, ", "))
  for k, v in pairs(t or {}) do
    if k ~= "MODE" then
      local sv = tostring(v)
      local n = tonumber(sv)
      if n and n > 1e12 then return math.floor(n / 1000) end
      if n and n > 1e9 then return math.floor(n) end
      local Y, M, D, h, mi = sv:match("(%d%d%d%d)%-(%d%d)%-(%d%d)[T ](%d%d?):(%d%d)")
      if Y then return os.time({ year = Y, month = M, day = D, hour = h, min = mi, sec = 0 }) end
      local h2, m2, ap = sv:match("^(%d%d?):(%d%d)%s*([AaPp]?)")
      if h2 then
        h2 = tonumber(h2)
        if ap ~= "" then
          ap = ap:upper()
          if ap == "A" and h2 == 12 then h2 = 0 elseif ap == "P" and h2 < 12 then h2 = h2 + 12 end
        end
        local d = os.date("*t")
        local tt = os.time({ year = d.year, month = d.month, day = d.day, hour = h2, min = tonumber(m2), sec = 0 })
        if tt <= os.time() then tt = tt + 86400 end
        return tt
      end
    end
  end
  return nil
end

local function SetHold(mode, params)
  mode = tostring(mode or "Off")
  if mode == "Off" then EndHold(true); return end
  -- the settings to go back to: from before the latest change if it was recent
  local snap = H.snap
  if H.mode == "Off" then
    snap = (S.preChange and os.time() - S.preChange.at < 600) and S.preChange.snap or settingsNow()
  end
  local expires, note = nil, nil
  if mode:find("Hour") then
    expires = os.time() + (tonumber(mode:match("(%d+)")) or 2) * 3600
  elseif mode:find("Until") then
    expires = parseUntil(params)
    if not expires then note = "end time not understood; holding until Off" end
  end
  H = { mode = mode, snap = snap, expires = expires, note = note }
  SaveHold(); ShowHold(); ArmHoldTimer()
  Notify("HOLD_MODE_CHANGED", { MODE = mode })
end

SendSet = function(params)
  if H.mode == "Off" then
    S.preChange = { at = os.time(), snap = settingsNow() }   -- remembered for a hold started next
  end
  params.BEEP = BeepNow() and "1" or "0"
  dbg("ZONE_SET", params.POWER, params.MODE, params.TARGET_C, params.FAN, "beep", params.BEEP)
  ToBridge("MIDEA_ZONE_SET", params)
end

-- ---- filter runtime (Control4 keeps its own count: the SmartHome app's hours
-- counter isn't exposed on the local protocol) --------------------------------
local F = { hours = 0, lastTime = nil, lastPower = false, savedAt = 0 }
local PushState   -- defined below

local function FilterLimit() return tonumber(Properties["Filter Runtime Limit (hours)"]) or 250 end

local function SaveFilter(force)
  if force or os.time() - F.savedAt > 300 then
    C4:PersistSetValue("FilterHours", F.hours)
    F.savedAt = os.time()
  end
end

local function ShowFilterHours()
  F.shown = string.format("%.0f", F.hours)
  SetProp("Filter Runtime (hours)", F.shown)
end

-- called on every state report from the unit
local function CountFilterRuntime(power)
  local now = os.time()
  if F.lastTime and F.lastPower then
    local dt = math.min(now - F.lastTime, 900)   -- never count long gaps (offline, reboot)
    if dt > 0 then F.hours = F.hours + dt / 3600 end
  end
  F.lastTime, F.lastPower = now, power
  SaveFilter(false)
  if string.format("%.0f", F.hours) ~= F.shown then ShowFilterHours() end
end

-- Where the filter reminder comes from
local function UseCloud()
  return Properties["Filter Reminder Source"] ~= "Control4 runtime count" and S.cloudLife ~= nil
end

-- Re-evaluate the filter alert from the selected source (unit flags always count)
local function EvalFilter()
  if UseCloud() then
    S.runtimeDue = false
    S.cloudDue = (S.cloudRemain or 0) <= 0
  else
    S.cloudDue = false
    local limit = FilterLimit()
    S.runtimeDue = limit > 0 and F.hours >= limit
  end
  S.filter = (S.unitFilter or false) or S.runtimeDue or S.cloudDue
  if S.filter ~= S.reportedDue and S.zone then
    S.reportedDue = S.filter
    ToBridge("MIDEA_ZONE_FILTER_DUE", { DUE = S.filter and "1" or "0" })
  end
end

local function ResetFilter()
  SetProp("Last Filter Reset", os.date("%Y-%m-%d %H:%M"))
  F.hours = 0
  SaveFilter(true)
  ShowFilterHours()
  local cloud = Properties["Filter Reminder Source"] ~= "Control4 runtime count"
  if cloud and S.cloudLife then S.cloudRemain = S.cloudLife end   -- optimistic until the cloud confirms
  EvalFilter()
  PushState()
  ToBridge("MIDEA_ZONE_FILTER_RESET", { BEEP = BeepNow() and "1" or "0", CLOUD = cloud and "1" or "0" })
end

local function SetHvacMode(name)
  if name == "Off" then
    SendSet({ POWER = "0" })
  elseif C4_TO_MODE[name] then
    SendSet({ POWER = "1", MODE = tostring(C4_TO_MODE[name]) })
  else
    dbg("Unknown HVAC mode", name)
  end
end

local function SetTarget(c)
  if c then SendSet({ TARGET_C = tostring(c) }) end
end

local function SetFan(name)
  local v = fanValue(name)
  if v then SendSet({ FAN = tostring(v) }) end
end

-- ---------------------------------------------------------------------------
-- State from bridge -> proxy
-- ---------------------------------------------------------------------------
local function PushScale()
  Notify("SCALE_CHANGED", { SCALE = S.scale })
end

-- Smart Sleep schedule: start times every 30 min from 5:00 PM to 2:00 AM
local SCHED_TIMES = {}
for i = 0, 18 do
  local mins = (17 * 60 + i * 30) % 1440
  local h, m = math.floor(mins / 60), mins % 60
  local h12 = h % 12; if h12 == 0 then h12 = 12 end
  SCHED_TIMES[#SCHED_TIMES + 1] = { text = string.format("%d:%02d %s", h12, m, h < 12 and "AM" or "PM"), mins = mins }
end
local SCHED_NIGHTS = { "Every night", "Sunday to Thursday nights", "Friday and Saturday nights" }
local function esc(t) return (tostring(t):gsub("&", "&amp;"):gsub('"', "&quot;"):gsub("<", "&lt;")) end
local function SchedOn() return Properties["Smart Sleep Schedule"] == "On" end
local function SchedTime()
  for _, t in ipairs(SCHED_TIMES) do if t.text == Properties["Smart Sleep Start Time"] then return t end end
  return SCHED_TIMES[10]   -- 9:30 PM
end
local function SchedNights()
  local v = Properties["Smart Sleep Nights"]
  for _, n in ipairs(SCHED_NIGHTS) do if n == v then return n end end
  return SCHED_NIGHTS[1]
end

-- Extras: filter status + reset button (thermostat proxy Extras format)
local function PushExtras()
  -- hours used; once the interval is used up show "<interval>>" (e.g. "250> h")
  local used, limit
  if UseCloud() then
    limit = S.cloudLife
    used = math.max(0, (S.cloudLife or 0) - (S.cloudRemain or 0))
  else
    limit = FilterLimit()
    used = F.hours
  end
  local label
  if limit and limit > 0 and used >= limit then
    label = "Filter: " .. limit .. "> h"
  else
    label = "Filter: " .. string.format("%.0f", used) .. " h"
  end
  if S.filter and not (limit and limit > 0 and used >= limit) then label = label .. " - clean" end   -- unit's own flag
  local function tf(v) return v and "true" or "false" end
  -- Unit section: Follow Me and Smart Sleep checkboxes
  local function unitSection(withValues)
    local fm = withValues and (' value="' .. tf(S.followMe) .. '"') or ""
    local sl = withValues and (' value="' .. tf(S.curve) .. '"') or ""
    local sc = withValues and (' value="' .. tf(SchedOn()) .. '"') or ""
    local st = withValues and (' value="' .. esc(SchedTime().text) .. '"') or ""
    local sn = withValues and (' value="' .. esc(SchedNights()) .. '"') or ""
    local times, nights = {}, {}
    for _, t in ipairs(SCHED_TIMES) do times[#times + 1] = '<item text="' .. t.text .. '" value="' .. t.text .. '"/>' end
    for _, n in ipairs(SCHED_NIGHTS) do nights[#nights + 1] = '<item text="' .. n .. '" value="' .. n .. '"/>' end
    return '<section label="Unit">' ..
      '<object type="checkbox" id="followMe" label="Follow Me (use wall controller sensor)" command="MIDEA_FOLLOW_ME"' .. fm .. '/>' ..
      '<object type="checkbox" id="smartSleep" label="Smart Sleep now (Midea sleep curve)" command="MIDEA_SMART_SLEEP"' .. sl .. '/>' ..
      '</section><section label="Smart Sleep schedule">' ..
      '<object type="checkbox" id="smartSleepSched" label="Start Smart Sleep on a schedule" command="MIDEA_SLEEP_SCHEDULE"' .. sc .. '/>' ..
      '<object type="list" id="smartSleepTime" label="Start time" command="MIDEA_SLEEP_TIME"' .. st .. '>' ..
      '<list maxselections="1" minselections="1">' .. table.concat(times) .. '</list></object>' ..
      '<object type="list" id="smartSleepNights" label="Nights" command="MIDEA_SLEEP_NIGHTS"' .. sn .. '>' ..
      '<list maxselections="1" minselections="1">' .. table.concat(nights) .. '</list></object>' ..
      '</section>'
  end
  local filter = '<section label="Filter">' ..
    '<object type="button" id="filterReset" label="' .. label .. '" command="MIDEA_FILTER_RESET">' ..
    '<buttontext>Reset</buttontext></object></section>'
  -- re-send the setup only when its layout/labels change; checkbox values go by EXTRAS_STATE
  local key = filter .. unitSection(false)
  if key ~= S.lastExtras then
    S.lastExtras = key
    S.lastExtrasState = nil
    Notify("EXTRAS_SETUP_CHANGED", { XML = '<extras_setup><extra>' .. filter .. unitSection(true) .. '</extra></extras_setup>' })
  end
  local state = '<extras_state><extra><object id="followMe" value="' .. tf(S.followMe) .. '"/>' ..
    '<object id="smartSleep" value="' .. tf(S.curve) .. '"/>' ..
    '<object id="smartSleepSched" value="' .. tf(SchedOn()) .. '"/>' ..
    '<object id="smartSleepTime" value="' .. esc(SchedTime().text) .. '"/>' ..
    '<object id="smartSleepNights" value="' .. esc(SchedNights()) .. '"/></extra></extras_state>'
  if state ~= S.lastExtrasState then
    S.lastExtrasState = state
    Notify("EXTRAS_STATE_CHANGED", { XML = state })
  end
end

-- the UI waits for a state reply after a checkbox change; re-send it even if unchanged
-- Midea app sleep curve, started/stopped through the agent (Midea cloud)
local function UpdateSleepLed()
  C4:SendToProxy(SLEEP_BUTTON, "MATCH_LED_STATE", { STATE = S.curve and "1" or "0" })
end

function SetSleepCurve(on)
  if on and not (S.power and (S.mode == 4 or S.mode == 2)) then
    SetProp("Status", "The Midea sleep curve runs only in Heat or Cool")
    UpdateSleepLed()
    return false
  end
  S.curve = on
  S.curvePending = os.time() + 20   -- keep the requested value until the agent reads it back
  UpdateSleepLed()
  ToBridge("MIDEA_ZONE_SLEEP_CURVE", { ON = on and "1" or "0" })
  return true
end

-- Scheduled start: checked every minute. Uses the curve's saved length (same as the
-- Midea app's quick start). A start after midnight belongs to the evening before.
-- If the unit isn't in Heat or Cool at the start time, that night is skipped (the
-- driver never changes the mode itself) and the Smart Sleep Skipped event fires.
local function CheckSleepSchedule()
  if not SchedOn() or not S.zone then return end
  local now = os.time()
  local t = os.date("*t", now)
  local mins = t.hour * 60 + t.min
  local start = SchedTime().mins
  local late = (mins - start) % 1440
  if late > 5 then return end                         -- only within 5 min of the start time
  local night = os.date("*t", now - (start < 12 * 60 and 86400 or 0))   -- the evening's date
  local key = string.format("%04d-%02d-%02d", night.year, night.month, night.day)
  if S.schedDone == key then return end
  local wd = night.wday                                -- 1 = Sunday ... 7 = Saturday
  local nights = SchedNights()
  if nights == SCHED_NIGHTS[2] and wd >= 6 then return end
  if nights == SCHED_NIGHTS[3] and wd < 6 then return end
  S.schedDone = key
  C4:PersistSetValue("SleepSchedDone", key)
  local stamp = os.date("%Y-%m-%d %H:%M", now)
  if S.curve then
    SetProp("Last Smart Sleep Schedule", stamp .. " - already running")
  elseif not S.online then
    SetProp("Last Smart Sleep Schedule", stamp .. " - skipped: unit offline")
    C4:FireEvent("Smart Sleep Skipped")
  elseif not (S.power and (S.mode == 4 or S.mode == 2)) then
    local why = S.power and ((MODE_TO_C4[S.mode] or "another mode") .. " mode") or "unit off"
    SetProp("Last Smart Sleep Schedule", stamp .. " - skipped: " .. why .. " (the curve runs only in Heat or Cool)")
    C4:FireEvent("Smart Sleep Skipped")
  else
    SetSleepCurve(true)
    SetProp("Last Smart Sleep Schedule", stamp .. " - started")
    C4:FireEvent("Smart Sleep Started")
  end
  PushExtras()
end

local function AckExtras()
  S.lastExtrasState = nil
  PushExtras()
end

local function PushCapabilities()
  Notify("ALLOWED_HOLD_MODES_CHANGED", { MODES = HOLD_MODES })
  Notify("ALLOWED_HVAC_MODES_CHANGED", { MODES = HVAC_MODES })
  Notify("ALLOWED_FAN_MODES_CHANGED", { MODES = fanModes() })
  PushScale()
  S.lastExtras = nil
  S.hasOutdoor = nil      -- re-send HAS_OUTDOOR_TEMPERATURE with the next reading
  PushExtras()
end

-- Sensor variables for other drivers and programming (e.g. a bathroom fan timer).
-- Readings are only what the unit really reports; "" = not available or stale.
-- Stale = unit offline or no report for SENSOR_STALE_S seconds.
local SENSOR_STALE_S = 180
local function fmtC(c) return c and tostring(round(c, 0.5)) or "" end
local function fmtF(c) return c and string.format("%d", round(c2f(c))) or "" end
local function PublishSensors()
  local valid = S.online == true and S.lastState ~= nil and os.time() - S.lastState < SENSOR_STALE_S
  local function v(x) if valid then return x end return nil end
  local room, out, hum = v(S.indoor), v(S.outdoor), v(S.hasHum and S.humidity or nil)
  local vals = {
    ROOM_TEMP_C = fmtC(room), ROOM_TEMP_F = fmtF(room),
    OUTDOOR_TEMP_C = fmtC(out), OUTDOOR_TEMP_F = fmtF(out),
    HUMIDITY = hum and string.format("%d", round(hum)) or "",
    INDOOR_TEMP = room and tostring(scaled(room)) or "",
    OUTDOOR_TEMP = out and tostring(scaled(out)) or "",
    HUMIDITY_AVAILABLE = S.hasHum and "1" or "0",
    SENSORS_VALID = valid and "1" or "0",
    SENSORS_UPDATED = S.lastState and os.date("%Y-%m-%d %H:%M:%S", S.lastState) or "",
    ROOM_TEMP_SOURCE = (Properties["Room Temperature Source"] == "Return air sensor (T1)" and S.returnAir) and "Indoor unit return-air sensor (T1)"
      or (S.followMe and "Indoor unit report; Follow Me is on, so the unit may be using the wall controller's sensor" or "Indoor unit"),
  }
  S.sensorVals = S.sensorVals or {}
  for k, x in pairs(vals) do
    if S.sensorVals[k] ~= x then S.sensorVals[k] = x; C4:SetVariable(k, x) end
  end
end

SetOnline = function(on)
  if S.online ~= on then
    S.online = on
    Notify("CONNECTION", { CONNECTED = on and "true" or "false" })
    C4:SetVariable("ONLINE", on and "1" or "0")
    C4:FireEvent(on and "Zone Online" or "Zone Offline")
  end
  PublishSensors()
end

PushState = function()
  if not S.mode then return end
  local hvacMode = S.power and (MODE_TO_C4[S.mode] or "Auto") or "Off"
  Notify("HVAC_MODE_CHANGED", { MODE = hvacMode })

  if S.indoor then
    Notify("TEMPERATURE_CHANGED", { TEMPERATURE = tostring(scaled(S.indoor)), SCALE = S.scale })
  end
  -- outdoor temperature from the unit (instead of Control4's weather service)
  local useOutdoor = Properties["Show Unit Outdoor Temperature"] ~= "No" and S.outdoor ~= nil
  if useOutdoor ~= S.hasOutdoor then
    S.hasOutdoor = useOutdoor
    -- the proxy wants string booleans; a Lua boolean is ignored (capability stays off)
    Notify("DYNAMIC_CAPABILITIES_CHANGED", { HAS_OUTDOOR_TEMPERATURE = tostring(useOutdoor),
      OUTDOOR_TEMPERATURE_RESOLUTION_C = "0.5", OUTDOOR_TEMPERATURE_RESOLUTION_F = "1" })
    S.lastExtras = nil   -- a capability change can reset the proxy's Extras
  end
  if useOutdoor then
    -- short scale ("C"/"F") for outdoor
    Notify("OUTDOOR_TEMPERATURE_CHANGED", { TEMPERATURE = tostring(scaled(S.outdoor)),
                                            SCALE = (S.scale == "FAHRENHEIT") and "F" or "C" })
  end
  if S.target then
    local sp = tostring(scaled(S.target, true))
    Notify("SINGLE_SETPOINT_CHANGED", { SETPOINT = sp, SCALE = S.scale })
    Notify("HEAT_SETPOINT_CHANGED", { SETPOINT = sp, SCALE = S.scale })
    Notify("COOL_SETPOINT_CHANGED", { SETPOINT = sp, SCALE = S.scale })
  end
  Notify("FAN_MODE_CHANGED", { MODE = fanName(S.fan) })
  Notify("FAN_STATE_CHANGED", { STATE = S.power and "On" or "Off" })

  -- What the unit is doing right now (best estimate: Midea doesn't report compressor state)
  local hs = "Off"
  if S.power then
    if hvacMode == "Auto" and S.indoor and S.target then
      hs = (S.indoor < S.target) and "Heat" or "Cool"
    elseif hvacMode == "Heat" or hvacMode == "Cool" or hvacMode == "Dry" or hvacMode == "Fan" then
      hs = hvacMode
    end
  end
  Notify("HVAC_STATE_CHANGED", { STATE = hs })

  -- Properties and variables
  local unit = (S.scale == "FAHRENHEIT") and "°F" or "°C"
  SetProp("HVAC Mode", hvacMode)
  SetProp("Setpoint", S.target and (scaled(S.target, true) .. unit) or "")
  SetProp("Indoor Temperature", S.indoor and (scaled(S.indoor) .. unit) or "")
  SetProp("Reported Temperature", S.reported and (scaled(S.reported) .. unit) or "")
  SetProp("Return Air Temperature (T1)", S.returnAir and (scaled(S.returnAir) .. unit) or
    (S.returnAirSupported and "Waiting for unit" or "Not available from this unit"))
  SetProp("Outdoor Temperature", S.outdoor and (scaled(S.outdoor) .. unit) or "Not reported")
  SetProp("Fan Speed", fanName(S.fan))
  SetProp("Swing", SWING_NAME[S.swing] or tostring(S.swing))
  SetProp("Eco", S.eco and "On" or "Off")
  SetProp("Follow Me", S.followMe and "On (unit uses the wall controller's sensor)" or "Off (unit uses its own return-air sensor)")
  SetProp("Turbo", S.turbo and "On" or "Off")
  SetProp("Sleep", S.sleep and "On" or "Off")
  SetProp("Midea Sleep Curve", S.curve and "Running" or "Off")
  local why = {}
  if S.unitFilter then why[#why + 1] = S.unitReplace and "unit reports replace filter" or "unit reports cleaning needed" end
  if S.cloudDue then why[#why + 1] = string.format("Midea cloud: %d h interval used", S.cloudLife or 0) end
  if S.runtimeDue then why[#why + 1] = string.format("%.0f of %d h runtime", F.hours, FilterLimit()) end
  SetProp("Filter Alert", S.filter and ("Yes - " .. table.concat(why, ", ")) or "No")
  PushExtras()
  SetProp("Error Code", tostring(S.error or 0))

  C4:SetVariable("HVAC_MODE", hvacMode)
  C4:SetVariable("SETPOINT", tostring(S.target and scaled(S.target, true) or ""))
  PublishSensors()   -- INDOOR_TEMP, OUTDOOR_TEMP, HUMIDITY and the sensor variables
  C4:SetVariable("POWER", S.power and "1" or "0")
  C4:SetVariable("ECO", S.eco and "1" or "0")
  C4:SetVariable("FOLLOW_ME", S.followMe and "1" or "0")
  C4:SetVariable("SLEEP", S.sleep and "1" or "0")
  C4:SetVariable("SLEEP_CURVE", S.curve and "1" or "0")
  UpdateSleepLed()
  if HubReporter and HubReporter.PushState and os.time() - (S.hubPushed or 0) >= 60 then
    S.hubPushed = os.time(); pcall(HubReporter.PushState)
  end
  C4:SetVariable("FILTER_ALERT", S.filter and "1" or "0")

  if S.filter and not S.filterFired then C4:FireEvent("Filter Alert") end
  if S.filterFired and not S.filter then C4:FireEvent("Filter Alert Cleared") end
  S.filterFired = S.filter
  local err = tonumber(S.error) or 0
  if err ~= 0 and err ~= S.lastError then C4:FireEvent("Unit Error") end
  S.lastError = err
end

local function OnZoneState(p)
  local function n(v) return tonumber(v) end
  S.power = p.POWER == "1"
  S.mode = n(p.MODE)
  S.target = n(p.TARGET_C)
  S.reported = n(p.INDOOR_C)
  S.returnAir = n(p.RETURN_AIR_C)
  S.returnAirSupported = p.RETURN_AIR_SUPPORTED ~= "0"
  if not S.returnAirSupported then S.returnAir = nil end   -- falls back to the reported temperature
  if S.returnAirSupported ~= S.returnAirShown then
    -- hide the return-air options on units that can't supply it (shown again if a unit does)
    S.returnAirShown = S.returnAirSupported
    local attr = S.returnAirSupported and 0 or 1
    pcall(C4.SetPropertyAttribs, C4, "Room Temperature Source", attr)
    pcall(C4.SetPropertyAttribs, C4, "Return Air Temperature (T1)", attr)
  end
  -- indoor humidity: only heads with a sensor report it. The humidity display is
  -- switched on/off at runtime.
  local h = n(p.HUMIDITY)
  if h then
    if not S.hasHum then
      S.hasHum = true
      Notify("DYNAMIC_CAPABILITIES_CHANGED", { HAS_HUMIDITY = "true" })
      S.lastExtras = nil
    end
    if h ~= S.humidity then
      S.humidity = h
      Notify("HUMIDITY_CHANGED", { HUMIDITY = h })
    end
    SetProp("Indoor Humidity", h .. "%")
  else
    if S.hasHum and p.HUMIDITY_SUPPORTED == "0" then
      S.hasHum = false
      Notify("DYNAMIC_CAPABILITIES_CHANGED", { HAS_HUMIDITY = "false" })
      S.lastExtras = nil
    end
    S.humidity = nil
    SetProp("Indoor Humidity", p.HUMIDITY_SUPPORTED == "0" and "Not available from this unit" or "Waiting for unit")
  end
  -- room temperature shown in Control4: reported value or the head's return-air sensor
  if Properties["Room Temperature Source"] == "Return air sensor (T1)" and S.returnAir then
    S.indoor = S.returnAir
  else
    S.indoor = S.reported
  end
  S.outdoor = n(p.OUTDOOR_C)
  S.fan = n(p.FAN)
  S.swing = n(p.SWING) or 0
  S.eco = p.ECO == "1"
  S.followMe = p.FOLLOW_ME == "1"
  S.sleep = p.SLEEP == "1"
  if p.SLEEP_CURVE_KNOWN == "1" and not (S.curvePending and os.time() < S.curvePending) then S.curve = p.SLEEP_CURVE == "1" end
  S.turbo = p.TURBO == "1"
  S.unitFilter = p.FILTER == "1"
  S.unitReplace = p.FILTER_REPLACE == "1"
  CountFilterRuntime(p.POWER == "1")
  S.cloudLife = n(p.CLOUD_FILTER_LIFE)
  S.cloudRemain = n(p.CLOUD_FILTER_REMAIN)
  if S.cloudLife then
    SetProp("Midea Filter Life", string.format("%d of %d h left%s", S.cloudRemain or 0, S.cloudLife,
      (p.CLOUD_FILTER_SINCE or "") ~= "" and (" (since " .. p.CLOUD_FILTER_SINCE .. ")") or ""))
  else
    SetProp("Midea Filter Life", (p.CLOUD_FILTER_ERROR or "") ~= "" and ("Not available: " .. p.CLOUD_FILTER_ERROR) or "Waiting for Midea cloud")
  end
  -- latest filter cleaning on record in Midea's cloud (kept across restarts)
  local lc = p.CLOUD_LAST_CLEAN or ""
  if lc ~= "" then
    local txt
    if lc == "none" then
      txt = "None on record"
    else
      txt = lc .. ((p.CLOUD_CLEAN_TYPE or "") ~= "" and (" (" .. p.CLOUD_CLEAN_TYPE .. ")") or "")
      local cnt = tonumber(p.CLOUD_CLEAN_COUNT)
      if cnt and cnt > 1 then txt = txt .. " - " .. cnt .. " on record" end
    end
    if txt ~= S.lastCleanTxt then
      S.lastCleanTxt = txt
      C4:PersistSetValue("LastCleaning", txt)
      SetProp("Last Cleaning on Record", txt)
      C4:SetVariable("LAST_CLEANING", lc == "none" and "" or lc)
    end
  end
  EvalFilter()
  S.error = n(p.ERROR) or 0
  if p.DEVICE_ID and p.DEVICE_ID ~= "" then SetProp("Device ID", p.DEVICE_ID) end
  SetOnline(p.ONLINE ~= "0")
  PushState()
end

-- ---------------------------------------------------------------------------
-- Control4 entry points
-- ---------------------------------------------------------------------------
function OnDriverInit()
  C4:AddVariable("ONLINE", "0", "BOOL")
  C4:AddVariable("POWER", "0", "BOOL")
  C4:AddVariable("ECO", "0", "BOOL")
  C4:AddVariable("FOLLOW_ME", "0", "BOOL")
  C4:AddVariable("HUMIDITY", "", "STRING")
  C4:AddVariable("LAST_CLEANING", "", "STRING")
  C4:AddVariable("SLEEP", "0", "BOOL")
  C4:AddVariable("SLEEP_CURVE", "0", "BOOL")
  C4:AddVariable("SLEEP_SCHEDULE", "0", "BOOL")
  C4:AddVariable("FILTER_ALERT", "0", "BOOL")
  C4:AddVariable("HVAC_MODE", "", "STRING")
  C4:AddVariable("SETPOINT", "", "STRING")
  C4:AddVariable("INDOOR_TEMP", "", "STRING")
  C4:AddVariable("OUTDOOR_TEMP", "", "STRING")
  C4:AddVariable("ROOM_TEMP_C", "", "STRING")
  C4:AddVariable("ROOM_TEMP_F", "", "STRING")
  C4:AddVariable("OUTDOOR_TEMP_C", "", "STRING")
  C4:AddVariable("OUTDOOR_TEMP_F", "", "STRING")
  C4:AddVariable("HUMIDITY_AVAILABLE", "0", "BOOL")
  C4:AddVariable("SENSORS_VALID", "0", "BOOL")
  C4:AddVariable("SENSORS_UPDATED", "", "STRING")
  C4:AddVariable("ROOM_TEMP_SOURCE", "", "STRING")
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

-- Driver Hub: state summary and a read-only status action (no IDs or addresses)
local function HubState()
  return {
    driver_version = DRIVER_VERSION, zone = S.zone, online = S.online == true, power = S.power == true,
    mode = S.power and (MODE_TO_C4[S.mode] or tostring(S.mode)) or "Off",
    setpoint_c = S.target, indoor_c = S.indoor, reported_c = S.reported, outdoor_c = S.outdoor,
    fan = fanName(S.fan), follow_me = S.followMe == true, eco = S.eco == true, turbo = S.turbo == true,
    sleep = S.sleep == true, smart_sleep = S.curve == true,
    smart_sleep_schedule = Properties["Smart Sleep Schedule"] == "On" and
      (tostring(Properties["Smart Sleep Start Time"]) .. ", " .. tostring(Properties["Smart Sleep Nights"])) or "Off",
    last_schedule = Properties["Last Smart Sleep Schedule"] or "",
    filter_alert = S.filter == true, error = S.error, hold = H and H.mode or "Off",
    status = Properties["Status"] or "",
  }
end

local function HubSetup()
  HubReporter.Setup({
    name = "Midea Thermostat",
    version = DRIVER_VERSION,
    actions = {
      { id = "status", label = "Thermostat Status", readonly = true,
        description = "Current state, Smart Sleep and schedule, filter and hold, as this thermostat sees them.",
        run = function()
          local st, lines = HubState(), {}
          local keys = {}
          for k in pairs(st) do keys[#keys + 1] = k end
          table.sort(keys)
          for _, k in ipairs(keys) do lines[#lines + 1] = k .. " = " .. tostring(st[k]) end
          return table.concat(lines, "\n")
        end },
    },
    state = HubState,
    capturePrint = false,
  })
end

function OnDriverLateInit()
  C4:UpdateProperty("Driver Version", DRIVER_VERSION)
  StartDebugTimer()
  pcall(ShowHide)
  S.scale = C4:PersistGetValue("Scale") or "FAHRENHEIT"
  F.hours = tonumber((C4:PersistGetValue("FilterHours"))) or 0
  S.lastCleanTxt = C4:PersistGetValue("LastCleaning")
  if S.lastCleanTxt then SetProp("Last Cleaning on Record", S.lastCleanTxt) end
  ShowFilterHours()
  local z = tonumber((C4:PersistGetValue("Zone")))
  if not z or z == 0 then z = tonumber(Properties["Zone Number"]) end   -- migrate from v1.2
  S.zone = (z and z > 0) and z or nil
  PushCapabilities()
  local hs = C4:PersistGetValue("Hold")
  if type(hs) == "table" and hs.mode and hs.mode ~= "Off" then
    H = hs
    if H.expires and os.time() >= H.expires then
      C4:SetTimer(20000, function() EndHold(true) end)     -- expired while restarting: revert once connected
    else
      ArmHoldTimer()
    end
  end
  ShowHold()
  Notify("HOLD_MODE_CHANGED", { MODE = H.mode })
  Notify("CONNECTION", { CONNECTED = "false" })
  C4:SetTimer(2000, function() Hello() end)
  S.schedDone = C4:PersistGetValue("SleepSchedDone")
  C4:SetVariable("SLEEP_SCHEDULE", SchedOn() and "1" or "0")
  C4:SetTimer(60000, function() CheckSleepSchedule(); PublishSensors() end, true)
  local tries = 0
  C4:SetTimer(15000, function(t)
    tries = tries + 1
    if S.listReceived or tries > 20 then t:Cancel(); return end
    S.bridge = nil
    RequestList()
  end, true)
  -- keep-alive: re-announce if the bridge has gone quiet (e.g. bridge reloaded)
  C4:SetTimer(300000, function()
    if not S.lastState or os.time() - S.lastState > 300 then Hello() end
  end, true)
  TheoryUpdater.Setup({ repo = UPDATE_REPO, version = DRIVER_VERSION, file = "midea_thermostat.c4z" })
  HubSetup()
end

local lastPress = 0
-- Hide settings the current choices leave unused (shown again as soon as they
-- matter). Runs at start-up, because Composer shows every property again after
-- an update or a restart, and after every change of a controlling setting.
function ShowHide()
  local function show(name, on) pcall(C4.SetPropertyAttribs, C4, name, on and 0 or 1) end
  local sched = Properties["Smart Sleep Schedule"] == "On"
  show("Smart Sleep Start Time", sched)
  show("Smart Sleep Nights", sched)
  show("Last Smart Sleep Schedule", sched)
  local daytime = Properties["Beep on Commands"] == "Daytime only"
  show("Daytime Starts", daytime)
  show("Daytime Ends", daytime)
end

local function SetSchedProp(name, value)
  C4:UpdateProperty(name, value)   -- UpdateProperty doesn't call OnPropertyChanged
  C4:SetVariable("SLEEP_SCHEDULE", SchedOn() and "1" or "0")
  pcall(ShowHide)
end

function ReceivedFromProxy(idBinding, strCommand, tParams)
  tParams = tParams or {}
  dbg("RFP", idBinding, strCommand)
  if idBinding == SLEEP_BUTTON then
    if strCommand == "DO_PUSH" then
      local now = os.time()
      if now - lastPress < 1 then return end   -- ignore a repeated press within the same second
      lastPress = now
      SetSleepCurve(not S.curve)
      AckExtras()
    elseif strCommand == "REQUEST_BUTTON_COLORS" or strCommand == "REQUEST_LED_STATE" then
      UpdateSleepLed()
    end
    return
  end
  if idBinding ~= PROXY then return end
  SetProp("Last Proxy Command", strCommand .. " " .. (tParams.MODE or tParams.CELSIUS or tParams.FAHRENHEIT or tParams.SCALE or ""))
  if strCommand == "MIDEA_FILTER_RESET" then
    ResetFilter()
  elseif strCommand == "MIDEA_FOLLOW_ME" or strCommand == "MIDEA_SMART_SLEEP" then
    -- Extras checkboxes; the unit's next state report updates the checkbox
    local on = tostring(tParams.value or tParams.VALUE or ""):lower() == "true"
    -- show the requested value right away; the unit's next report confirms or corrects it
    if strCommand == "MIDEA_FOLLOW_ME" then
      S.followMe = on
      SendSet({ FOLLOW_ME = on and "1" or "0" })
    else
      SetSleepCurve(on)
    end
    AckExtras()
  elseif strCommand == "MIDEA_SLEEP_SCHEDULE" then
    SetSchedProp("Smart Sleep Schedule", tostring(tParams.value or tParams.VALUE or ""):lower() == "true" and "On" or "Off")
    AckExtras()
  elseif strCommand == "MIDEA_SLEEP_TIME" or strCommand == "MIDEA_SLEEP_NIGHTS" then
    local v = tostring(tParams.value or tParams.VALUE or "")
    local ok = false
    if strCommand == "MIDEA_SLEEP_TIME" then
      for _, t in ipairs(SCHED_TIMES) do if t.text == v then ok = true end end
      if ok then SetSchedProp("Smart Sleep Start Time", v) end
    else
      for _, n in ipairs(SCHED_NIGHTS) do if n == v then ok = true end end
      if ok then SetSchedProp("Smart Sleep Nights", v) end
    end
    AckExtras()
  elseif strCommand == "SET_MODE_HVAC" then
    SetHvacMode(tParams.MODE)
  elseif strCommand == "SET_SETPOINT_SINGLE" or strCommand == "SET_SETPOINT_HEAT" or strCommand == "SET_SETPOINT_COOL" then
    SetTarget(targetFromParams(tParams))
  elseif strCommand == "SET_MODE_FAN" then
    SetFan(tParams.MODE)
  elseif strCommand == "SET_MODE_HOLD" then
    SetHold(tParams.MODE, tParams)
  elseif strCommand == "SET_SCALE" then
    if tParams.SCALE == "FAHRENHEIT" or tParams.SCALE == "CELSIUS" then
      S.scale = tParams.SCALE
      C4:PersistSetValue("Scale", S.scale)
      PushScale()
      PushState()
    end
  elseif strCommand == "GET_STATE" or strCommand == "REFRESH" then
    ToBridge("MIDEA_ZONE_REFRESH")
  end
end

function OnBindingChanged(idBinding, strClass, bIsBound)
  if idBinding == SLEEP_BUTTON and bIsBound then C4:SetTimer(500, function() UpdateSleepLed() end) end
end

function OnPropertyChanged(name)
  if name == "Smart Sleep Schedule" or name == "Beep on Commands" then pcall(ShowHide) end
  if name == "Debug Mode" then StartDebugTimer(); return end
  if name == "Smart Sleep Schedule" or name == "Smart Sleep Start Time" or name == "Smart Sleep Nights" then
    C4:SetVariable("SLEEP_SCHEDULE", SchedOn() and "1" or "0")
    AckExtras()
    return
  end
  if name == "Filter Runtime (hours)" then
    local v = tonumber((tostring(Properties[name] or ""):gsub("[^%d%.]", "")))
    if v and string.format("%.0f", v) ~= F.shown then
      F.hours = v
      SaveFilter(true)
      ShowFilterHours()
      EvalFilter()
      PushState(); PushExtras()
    end
    return
  end
  if name == "Show Unit Outdoor Temperature" then
    PushState()
    return
  end
  if name == "Room Temperature Source" then
    if Properties[name] == "Return air sensor (T1)" and S.returnAir then
      S.indoor = S.returnAir
    else
      S.indoor = S.reported
    end
    PushState()
    return
  end
  if name == "Filter Runtime Limit (hours)" or name == "Filter Reminder Source" then
    EvalFilter()
    PushState(); PushExtras()
    return
  end
  if name == UNIT_PROP then
    local n = tonumber(tostring(Properties[UNIT_PROP] or ""):match("^Zone (%d+)"))
    if n == S.zone then return end
    SetZone(n)
    S.mode = nil
    if not Zone() and S.bridge then
      C4:SendToDevice(S.bridge, "MIDEA_ZONE_BYE", { DEVICE = tostring(C4:GetDeviceID()) }, true)
    end
    SetOnline(false)
    Hello()
  end
end

function OnDriverDestroyed()
  if DebugTimer then DebugTimer:Cancel(); DebugTimer = nil end
  if S.bridge then
    pcall(C4.SendToDevice, C4, S.bridge, "MIDEA_ZONE_BYE", { DEVICE = tostring(C4:GetDeviceID()) }, true)
  end
end

-- Programming commands
function ExecuteCommand(strCommand, tParams)
  tParams = tParams or {}
  if strCommand == "LUA_ACTION" and tParams.ACTION then strCommand = tParams.ACTION end
  dbg("ExecuteCommand", strCommand)
  -- Messages from the Midea Bridge Agent (C4:SendToDevice)
  if strCommand == "MIDEA_ZONE_STATE" then S.lastState = os.time(); OnZoneState(tParams); return
  elseif strCommand == "MIDEA_ZONE_STATUS" then SetProp("Status", tParams.TEXT or ""); return
  elseif strCommand == "MIDEA_ZONE_CURVE_RESULT" then
    -- a refused start/stop: drop the optimistic value so the next state shows the real one
    SetProp("Status", tParams.TEXT or "")
    if tParams.OK ~= "1" then S.curvePending = nil end
    return
  elseif strCommand == "MIDEA_ZONE_ONLINE" then SetOnline(tParams.ONLINE == "1"); return
  elseif strCommand == "MIDEA_BRIDGE_READY" then
    S.bridge = tonumber(tParams.BRIDGE) or S.bridge
    if S.bridge then SetProp("Bridge", "Midea Bridge Agent (device " .. S.bridge .. ")") end
    Hello(); RequestList(); return
  elseif strCommand == "MIDEA_ZONE_LIST" then
    OnZoneList(tParams.ITEMS)
    if S.filter ~= nil and S.zone then ToBridge("MIDEA_ZONE_FILTER_DUE", { DUE = S.filter and "1" or "0" }) end
    return
  elseif strCommand == "MIDEA_ZONE_FILTER_RESULT" then
    SetProp("Last Filter Reset", os.date("%Y-%m-%d %H:%M") .. " - " .. tostring(tParams.TEXT or ""))
    return
  end
  if strCommand == "SET_MODE" then
    SetHvacMode(tParams["Mode"])
  elseif strCommand == "SET_SETPOINT" then
    local v = tonumber(tParams["Setpoint"])
    if v then
      local c = (S.scale == "FAHRENHEIT") and f2c(v) or v
      SetTarget(targetFromParams({ CELSIUS = tostring(c) }))
    end
  elseif strCommand == "SET_FAN" then
    SetFan(tParams["Fan Speed"])
  elseif strCommand == "SET_ECO" then
    SendSet({ ECO = (tParams["State"] == "On") and "1" or "0" })
  elseif strCommand == "SET_SLEEP_CURVE" then
    SetSleepCurve(tParams["State"] == "On")
    AckExtras()
  elseif strCommand == "TOGGLE_SLEEP_CURVE" then
    SetSleepCurve(not S.curve)
    AckExtras()
  elseif strCommand == "SET_SLEEP_SCHEDULE" then
    C4:UpdateProperty("Smart Sleep Schedule", tParams["State"] == "On" and "On" or "Off")
    C4:SetVariable("SLEEP_SCHEDULE", SchedOn() and "1" or "0")
    pcall(ShowHide)
    AckExtras()
  elseif strCommand == "SET_FOLLOW_ME" or strCommand == "FOLLOW_ME_ON" or strCommand == "FOLLOW_ME_OFF" then
    -- only on an explicit user command or programming; the driver never changes it itself
    local on = (strCommand == "FOLLOW_ME_ON") or (strCommand == "SET_FOLLOW_ME" and tParams["State"] == "On")
    SendSet({ FOLLOW_ME = on and "1" or "0" })
  elseif strCommand == "SET_HOLD" then
    SetHold(tParams["Hold"] or "Off", tParams)
  elseif strCommand == "RESET_FILTER" then
    ResetFilter()
  elseif strCommand == "SET_SLEEP" then
    local on = tParams["State"] == "On"
    if on and not S.power then
      SetProp("Status", "Sleep needs the unit on (Heat, Cool or Auto)")
      return
    end
    SendSet({ SLEEP = on and "1" or "0" })
  elseif strCommand == "SET_TURBO" then
    SendSet({ TURBO = (tParams["State"] == "On") and "1" or "0" })
  elseif strCommand == "SET_SWING" then
    local v = SWING[tParams["Swing"] or "Off"]
    if v then SendSet({ SWING = tostring(v) }) end
  elseif strCommand == "TURN_OFF" then
    SendSet({ POWER = "0" })
  elseif strCommand == "TURN_ON" then
    SendSet({ POWER = "1" })
  elseif strCommand == "REFRESH" then
    ToBridge("MIDEA_ZONE_REFRESH")
  elseif strCommand == "REFRESH_UNIT_LIST" then
    S.bridge = nil
    RequestList()
  end
end
