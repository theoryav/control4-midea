# Control4 drivers for Midea ductless heat pumps

Control Midea ductless heat pumps and mini-splits from Control4 over the local network. The Midea cloud is used only to get each unit's local key, for filter life and filter reset, and for the Midea app's Smart Sleep curve. Each indoor unit shows up as a normal Control4 thermostat.

> These drivers are unofficial. They are not made, endorsed or supported by Midea or by Snap One / Control4. Midea, MSmartHome, NetHome Plus and other product names are trademarks of their owners.

## Drivers in this repo

| Driver | File | Type | Version | Status | What it does |
|---|---|---|---|---|---|
| Midea Bridge Agent | `midea_bridge_agent.c4z` | Agent | 2027.01.01.3 | beta | Finds the units on the network, gets their keys from the Midea cloud, keeps an encrypted local session to each one (up to 16), polls and sends commands. |
| Midea Thermostat | `midea_thermostat.c4z` | thermostatV2 | 2027.01.01.3 | beta | One per indoor unit: mode, setpoint, fan, holds, outdoor temperature, filter status, Follow Me and Smart Sleep in Navigator. |

Status is the release status the updater sees in `releases.json` (beta, release candidate or stable). `python3 tools/readme_status.py` checks this table against it, and `--fix` updates it.

## Features

- Local control (TCP 6444, Midea V3 protocol): power, mode (Heat, Cool, Auto, Dry, Fan), setpoint, fan speed (Auto, Low, Medium, High), swing, Eco, Turbo and the unit's own Sleep mode.
- Network scan that finds units and names them from the Midea account; units that change IP address are found again automatically.
- Holds (2 hours, Hold Until, Permanent) that put the earlier settings back when they end.
- Outdoor temperature from the unit's outdoor sensor, shown in Navigator (optional).
- Indoor humidity on units that have a sensor.
- Sensor readings for other drivers and programming: room and outdoor temperature (Celsius and Fahrenheit), humidity on units with a sensor, and SENSORS_VALID. Missing or stale readings are empty, never made up.
- Filter: life and cleaning history from the Midea cloud, runtime count, the unit's own filter flag, a Reset button in Navigator Extras (also resets the life in the Midea app), Filter Alert events and a weekly Filter Reminder event on the agent.
- Follow Me (whether the unit regulates on the wall controller's sensor or its own): shown, and set on/off from Extras, actions or programming. The driver never changes it on its own.
- Smart Sleep (the Midea app's sleep curve, run from the Midea cloud): start or stop it from Extras, programming or a keypad button. A schedule in Extras can start it on chosen nights at a chosen time. The keypad LED follows the real curve state, including changes made in the Midea app.
- Zone Report action that prints every unit's state and raw replies, with IDs and secrets hidden, for diagnosing new models.
- Debug Mode turns itself off after 10 minutes.
- Updates from this repo (see Updates below).
- Optional: reports state and diagnostics to the THEORY Driver Hub ([control4-driver-hub](https://github.com/theoryav/control4-driver-hub)) when one is installed.

## Graphics

![Midea driver icons](docs/icons.png)

Composer icons for the bridge agent (an indoor unit linked to the network) and the thermostat (an indoor unit with airflow). The thermostat uses Control4's standard thermostat screen in Navigator, so it has no tile icons of its own. Rebuild this picture with `python3 tools/icon_sheet.py` after icons change.

## Tested equipment

Confirmed working on real hardware.

| Model | Type | Firmware / app version | Driver version | Verified | Notes |
|---|---|---|---|---|---|
| Midea ductless indoor units, model codes (sn8) 00000Q14, 00000Q15, 00000Q1B; 9,000, 12,000 and 18,000 BTU | Wall-mounted heads, device type 0xAC, V3 protocol | MSmartHome app account | 1.17 bridge / 1.13 thermostat (the builds before date versions) | Status and control (power, mode, setpoint, fan); outdoor temperature reading; Follow Me state; cloud filter life and filter reset; Smart Sleep curve start and stop | These units don't report a separate return-air (T1) temperature over the network, so the driver hides that option for them. |
| KJR-120W/MBF | Wired wall controller | | same | Follow Me changes made at the wall controller are shown in Control4 | A wired wall controller may switch Follow Me back on. |
| US-SK107 | Wi-Fi module in the indoor unit | | same | Local V3 sessions | |

Control4 controller tested: CORE 3 running OS 4.3.0

## Untested or partly tested

These should work from the protocol, but nobody has confirmed them yet. Reports are welcome.

| Model / feature | Status | Notes |
|---|---|---|
| Smart Sleep schedule and keypad button | Untested on hardware | Added in 2026.12.30.1; tested in simulation only. |
| Setting Follow Me from Control4 | Untested on hardware | Reading it is confirmed. |
| Outdoor temperature in Navigator | Partly tested | The reading is confirmed; showing it in place of the weather service not yet confirmed. |
| Indoor humidity | Untested | The tested units have no humidity sensor. |
| Return-air (T1) temperature | Untested | Not reported by the tested units. |
| Units with the older V2 protocol (no key) | Untested | |
| NetHome Plus account and the built-in shared account | Untested | The MSmartHome account option is the tested one. |
| Ducted, portable and window units, dehumidifiers | Not supported | Only device type 0xAC (air conditioner / heat pump) is handled. |

## Known limitations

- The Midea app's own scheduled Smart Sleep start is not used. The Control4 schedule starts the curve for its saved length, like the app's quick timer.
- Smart Sleep runs only in Heat or Cool. A start in another mode is refused, and a scheduled start that night is skipped (the Smart Sleep Skipped event fires). The driver never changes the mode itself.
- Midea locks an account for a while after too many logins (error 7610). The agent logs in rarely, caches the unit keys and reuses one cloud session.
- The units don't report whether the compressor is running, so the HVAC state shown follows the mode.

## Requirements

- Control4 OS 3.2 or later (tested on 4.3.0).
- The units on the same network as the controller, set up in the MSmartHome app.
- A Midea MSmartHome account (needed for filter life, filter reset and Smart Sleep). NetHome Plus or the built-in shared account can be used to fetch keys only.

## Installation

1. Download `midea_bridge_agent.c4z` and `midea_thermostat.c4z` from the [`c4z/`](c4z/) folder (newest version folder).
2. In Composer Pro, add **Midea Bridge Agent** under Agents.
3. Choose **Cloud Account**, enter the account email and password, then run **Scan Network for Midea Units** (or enter each unit's IP address in the zone fields).
4. Add one **Midea Thermostat** per indoor unit in its room and pick the unit in **Midea Unit**.
5. Optional: bind a keypad button to the thermostat's **Smart Sleep Button** connection.
6. Refresh Navigators.

Full instructions are in each driver's Documentation tab ([bridge](src/bridge/www/documentation.html), [thermostat](src/thermostat/www/documentation.html)).

## Updates

Both drivers check this repo's `releases.json` shortly after start and every 6 hours. **Current Version** shows the installed version and **Server Version** the newest stable release. **Available Versions** lists every newer release with its status (beta, rc, stable); pick one and run **Install Selected Version**, or run **Update to Latest Stable**. **Automatic Updates** (off by default) installs stable releases between 2 and 5 AM once they have been stable for **Stable Days**; critical releases install at the next window. Downloads are checked against their SHA-256 before install.

Versions are dates: `YYYY.MM.DD.N` (N = build number that day).

## Adding a new device or model

- **Agent** (`src/bridge/driver.lua`): discovery, cloud key fetch, V3 sessions, the C0 state parser (`Midea.ParseState`), the 0x40 set frame (`Midea.SetStateFrame`) and the cloud filter and sleep-curve services.
- **Thermostat** (`src/thermostat/driver.lua`): maps state to the thermostatV2 proxy; modes in `MODE_TO_C4`, fan speeds in `FAN_LIST`, swing in `SWING`.

To add a model:

1. Install the drivers and add the unit.
2. Run **Print Zone Report (Lua output)** on the agent's Actions tab. It prints the unit's state, raw replies and cloud data with IDs and secrets hidden.
3. Open an issue with the model number, what works, what doesn't, and that report.

## Reporting problems

Open an issue with: driver versions, Control4 OS version, the unit's model number, what you expected, what happened, and the Zone Report or Lua output with Debug Mode on. Remove anything personal (email, IP addresses, serial numbers) before posting.

## Building from source

Each `.c4z` is a zip of its driver folder:

```
cd src/bridge && zip -X -r ../../midea_bridge_agent.c4z driver.xml driver.lua hub_reporter.lua theory_updater.lua www
cd src/thermostat && zip -X -r ../../midea_thermostat.c4z driver.xml driver.lua hub_reporter.lua theory_updater.lua www
```

Set `DRIVER_VERSION` in driver.lua (`YYYY.MM.DD.N`) and `<version>` in driver.xml (`YYYYMMDDNN`) for every build. Add a release with `tools/releases.py`.

Documentation: each driver's Documentation tab (`src/<driver>/www/documentation.html`) is made by `python3 tools/docgen.py` from `src/<driver>/doc.yaml`, driver.xml and driver.lua. Edit doc.yaml, not the HTML. Run `python3 tools/docgen.py --check` before every build: it fails if any property, action, command, event, variable or connection is not documented, or if the version history doesn't match the driver's version.

## Licence

Copyright (c) 2026-2027 Steven Stogrin and THEORY. Released under the MIT licence, see [LICENSE](LICENSE): anyone may use, change, share or sell this code, as long as the copyright and licence notice stay with it. It comes with no warranty.

The Midea LAN protocol code is ported from msmart-ng (MIT, Copyright (c) 2022-2026 Tucker Kern, (c) 2020 Colin Kuebler, (c) 2020 Mac_Zhou) and midea-local (MIT, Copyright (c) 2021 George Zhao); see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
