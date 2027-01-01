# Midea API reference

Endpoint notes for the Midea family (Midea Bridge Agent, Midea Thermostat). Last updated 2027-01-01.
Every endpoint, frame and message we know of, whether the drivers use it today or not. No real tokens, keys, ids or account details.

**Used**: a driver calls it today. **Not used**: known, not called. **Confirmed**: seen working on real heat pumps (date). **Simulated**: only in tests or never run on a real unit.

## Transport and auth

- Control is **local**: each indoor head (appliance type `0xAC`) with a Midea Wi-Fi module talks on the home network. The cloud is only used for three things: fetching each head's LAN token and key once, the filter service, and the sleep-curve service.
- Local protocol version 3 ("8370"): TCP port **6444**, a token/key handshake, then AES encrypted frames. Versions 1 (XML) and 2 are recognised in discovery; only V3 is supported and tested.
- Discovery: UDP to the head on ports **6445** and **20086**, or a broadcast scan answered to local UDP port 16445. On the tested controller UDP replies never arrived, so the bridge also scans the /24 network for TCP 6444.
- Two cloud services, picked by the bridge's **Cloud Account** property: MSmartHome (the current Midea app, needed for filter and sleep curve) and NetHome Plus (older app, token fetch only). A built-in shared NetHome account can be used for token fetch only.
- Midea locks an account for about an hour after too many sign-ins (error code `7610`). The bridge shares one session for all heads and pauses sign-in after a failure.
- App ids, signing keys and the built-in account are fixed values in the source; they are not repeated here.

## MSmartHome cloud (current app)

All calls are `POST https://mp-prod.appsmb.com/mas/v5/app/proxy?alias=<path>` with a JSON body. Headers: `Content-Type: application/json`, `secretVersion: 1`, `random` (32 hex), `sign` (HMAC-SHA256 of the body and `random`), `accessToken` after sign-in. Every body carries `appId`, `src`, `format`, `clientType`, `language`, `deviceId` (random per controller), `stamp` (UTC `YYYYMMDDhhmmss`) and `reqId`. Answers are `{code, msg, data}`; `code` `0` is success.

### /v1/user/login/id/get
- Request: `loginAccount` (email).
- Returns: `loginId`, a salt used to build the password hash for the next call.
- Used: yes. Confirmed 2026-12-30.

### /mj/user/login
- Request: `loginAccount`, the hashed password, a random `pushToken`, device fields.
- Returns: `mdata.accessToken` (the session token for the `accessToken` header), `uid` (the login user id), `accessToken` and `randomData` (used to derive the AES key and IV for `data/transmit` and to decrypt serials).
- Used: yes. Confirmed 2026-12-30.

### /v1/appliance/user/list/get
- Returns: `list[]`, one per appliance. Fields read: `id` or `applianceCode` (appliance id), `name`, `type` (`0xAC` for air conditioners), `onlineStatus` (1 = online), `sn` (serial, AES encrypted with the session key), plus room and home fields (shown in the Zone Report with ids hidden).
- Used: yes (device list shown in the bridge, names for zones). Confirmed 2026-12-30.

### /v1/iot/secure/getToken
- Request: `udpid` (derived from the appliance id), `applianceCodes`.
- Returns: `tokenlist[]` with `udpId`, `token` and `key`: the pair used for the V3 LAN handshake. The bridge caches it on the controller, so the cloud is not needed again unless the head changes.
- Used: yes. Confirmed 2026-12-30.

### /v1/homegroup/list/get
- Request: `uid`.
- Returns: the user's homes; field read: `homegroupId`.
- Used: yes (needed once before `data/transmit`). Confirmed 2026-12-30.

### /v1/app2base/data/transmit
- A wrapper that forwards a request to a Midea app service. Body: `proType` `0xAC`, app version fields, `param.serviceUrl` (the service path below), `data` (the service request as JSON, AES-128-CBC encrypted with the session key and IV, hex), `uid`, `homegroupId`. Extra headers: `x-recipe-app`, `uid`, `authorization` (Basic, fixed app values), `sourceSystem`, `version`, `platform`.
- Returns: `{errCode, errMsg, result}`; `errCode` `0` is success. On an auth error the bridge signs in again at most once every 6 hours.
- Used: yes, for the services below.

Filter services (serviceUrl):

| Path | Request | Returns | Used | Confirmed |
|---|---|---|---|---|
| `/orac-airapp/filter/life/detail` | `applianceId` | `life` (hours), `remainLife`, `remainRatio`, `lastActiveTime` | yes (weekly Filter Reminder and Zone Report) | 2026-12-30 |
| `/orac-airapp/filter/listMaintenance` | `applianceId`, `page`, `pageSize` | `list[]` of cleanings with `time` | yes (last cleaning date) | 2026-12-30 |
| `/orac-airapp/filter/reset` | `applianceId`, `date` (`YYYY-MM-DD`), `zoneId` (time zone) | ok / error | yes (thermostat filter reset) | 2026-12-30, the app showed full filter life again |

Sleep curve ("Smart Sleep") services (serviceUrl). Common fields: `applianceId`, `sn` (the plain serial, decrypted from the list row), `userId` (the login `uid`, not the one in the device list), `appId`. A missing value must be left out, not sent as null.

| Path | Extra request fields | Returns | Used | Confirmed |
|---|---|---|---|---|
| `/orac-airapp/sleep/curve/detail` | `duration` (hours, 8), `mode` (`heat`/`cool`), `area` (country, `US`), `scale` (2 = 1 degree, 1 = 0.5 degree), optional `curveId` | `curveId`, `status` (1 = running), `tempCurve` (comma list of hourly setpoints), `duration`, `startTime`/`endTime` (UTC `HH:MM`), `timezone`, `fanSpeed`, `endClose`, `currentPoint` | yes (every 5 min) | 2026-12-30 |
| `/orac-airapp/sleep/curve/recommend` | same as detail | comma list of recommended setpoints | only in the Print Sleep Curves diagnostic | 2026-12-30 |
| `/orac-airapp/sleep/curve/run` | `curveId`, `time` (UTC `YYYY-MM-DD HH:MM:SS`), `timezone` (hours) | ok / error | yes (Smart Sleep on; Heat or Cool only, refused in Auto) | 2026-12-30 |
| `/orac-airapp/sleep/curve/stop` | `curveId` | ok / error | yes (Smart Sleep off, any mode) | 2026-12-30 |

Run starts the curve now for its saved length. The app's own scheduled start is not in these services.

## NetHome Plus cloud (older app)

`POST https://mapp.appsmb.com<path>`, form encoded. Body fields `appId`, `src`, `format`, `clientType`, `language`, `deviceId`, `stamp`, `sessionId`, and `sign` (SHA-256 over the path, the sorted fields and the app key). Answers are `{errorCode, msg, result}`.

| Path | Request | Returns | Used |
|---|---|---|---|
| `/v1/user/login/id/get` | `loginAccount` | `loginId` | yes (NetHome or built-in account) |
| `/v1/user/login` | `loginAccount`, hashed password | `sessionId` | yes |
| `/v1/appliance/user/list/get` | | `list[]` as above | yes (own NetHome account only) |
| `/v1/iot/secure/getToken` | `udpid`, `applianceCodes` | `tokenlist[]` as above | yes |

Confirmed: not on the tested system (it uses MSmartHome); Simulated.

## Local LAN protocol (V3)

### Discovery (UDP 6445 / 20086)
- Request: a fixed discovery message.
- Reply: starts `83 70` (V3) or `5A 5A` (V2). Holds the 6-byte device id, and after decryption the IP, port, serial, Wi-Fi name of the module, appliance type and protocol version.
- Used: yes (per zone, and a broadcast scan). Replies did not reach the tested controller, so the TCP scan is the working path. Confirmed 2026-12-30 (TCP scan).

### Handshake (TCP 6444)
- The bridge sends packet type `0x00` with the 64-byte cloud token. The head answers type `0x01` with 64 bytes; decrypted with the cloud key it gives the **local key** for this session (lasts 12 h; the bridge renews at 11 h).
- Then every message is packet type `0x03`: header `83 70`, length, `0x20`, pad/type byte, then AES-CBC (local key) payload, then a SHA-256 of header and payload. Type `0x0F` is an error packet.
- Inside the encrypted payload is a `5A 5A` packet (AES-ECB with a fixed key, MD5 signed) holding the `AA` appliance frame.
- Used: yes. Confirmed 2026-12-30.

### Appliance frames (`AA` frames, type `0xAC`)

| Frame | Frame type | What it does | Reply | Used | Confirmed |
|---|---|---|---|---|---|
| `0x41` state query | 0x03 | Ask for full state | `0xC0` state | yes (every poll) | 2026-12-30 |
| `0x40` set state | 0x02 | Power, mode, setpoint, fan, swing, eco, turbo, sleep, follow me, aux heat, purifier, humidity target, freeze protection, beep, display scale, filter reset flag | `0xC0` state | yes | 2026-12-30 (power, mode, setpoint, fan) |
| `0x41 0x21 0x01 0x41` group 1 query | 0x03 | Return air (T1) and extra sensors | `0xC1` | yes, once at start and every 30 polls | all-zero on the tested heads, so T1 is hidden |
| `0x41 0x21 0x01 <n>` long group query (groups 0 to 5) | 0x03 | Power use, humidity and other groups | `0xC1` | only in the Zone Report | groups all zero on the tested heads |
| `0xB1` property query, tag `0x003D` | 0x03 | Filter status | `0xB1` tag list | yes | 2026-12-30 |
| `0xB1` property query, tag `0x0015` | 0x03 | Indoor humidity | `0xB1` tag list | yes | no humidity on the tested heads |
| `0xB0` property set (tags `0x00B8`, `0x003D`, `0x0085`, `0x00CC`) | 0x02 | Local filter reset | `0xB0` | backup for the cloud filter reset | not confirmed |

`0xC0` state fields: `power`, `target` (setpoint, 0.5 degree steps), `mode` (1 Auto, 2 Cool, 3 Dry, 4 Heat, 5 Fan, 6 Smart Dry), `fan` (102 Auto, lower numbers are fixed speeds), `swing`, `turbo`, `eco`, `sleep`, `sleep_level`, `sleep_curve`, `sleep_time`, `follow_me`, `aux_heat`, `independent_aux`, `purifier`, `fahrenheit` (display unit), `indoor` and `outdoor` temperature, `filter` (clean filter), `filter_replace`, `display` (on/off), `error` (error code), `humidity` (longer frames), `freeze` (freeze protection). Confirmed: indoor, outdoor, mode, setpoint, power, fan, follow me on the tested heads; humidity and T1 not available on them.

The unit's own "comfort sleep" fields in the `0x40` frame (level, curve switch, 10 hourly setpoints, sleep time) are known but not used: the app's Smart Sleep runs from the cloud (see above), and the local sleep bytes stay off while it runs.

## Messages between the drivers

Control4 `SendToDevice` messages; all parameters are strings.

Thermostat to bridge:

| Message | Parameters | Meaning |
|---|---|---|
| `MIDEA_LIST_REQUEST` | `DEVICE` | Ask for the Midea Unit list |
| `MIDEA_ZONE_HELLO` | zone | The thermostat is set to a zone; send state |
| `MIDEA_ZONE_BYE` | `DEVICE` | The thermostat left its zone |
| `MIDEA_ZONE_SET` | the settings to change (power, mode, setpoint, fan, follow me and so on) | Change the unit |
| `MIDEA_ZONE_REFRESH` | zone | Poll now |
| `MIDEA_ZONE_FILTER_RESET` | `BEEP` | Reset the filter (cloud, then local) |
| `MIDEA_ZONE_SLEEP_CURVE` | `ON` (1/0) | Start or stop Smart Sleep |
| `MIDEA_ZONE_FILTER_DUE` | `DUE` (1/0) | Filter reminder state |

Bridge to thermostat:

| Message | Parameters | Meaning |
|---|---|---|
| `MIDEA_BRIDGE_READY` | `BRIDGE` | Bridge started; thermostats say hello again |
| `MIDEA_ZONE_LIST` | `ITEMS` (`|`-separated) | Zone list for the Midea Unit property |
| `MIDEA_ZONE_STATE` | the decoded state (power, mode, setpoint, temperatures, fan, filter, sleep curve, return air support and so on) | New state after each poll |
| `MIDEA_ZONE_ONLINE` | `ONLINE` (1/0) | Unit reachable or not |
| `MIDEA_ZONE_STATUS` | `TEXT` | Status line |
| `MIDEA_ZONE_FILTER_RESULT` | `OK`, `TEXT` | Filter reset result |
| `MIDEA_ZONE_CURVE_RESULT` | `OK`, `TEXT` | Smart Sleep start/stop result |

Used: all. Confirmed 2026-12-30 on the tested heads (KJR-120W/MBF wall controllers, US-SK107 Wi-Fi modules).
