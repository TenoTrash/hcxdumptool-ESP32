# Compiler patch — raw 802.11 frame injection

> ⚠️ **Educational & authorized use only.**
> These scripts patch the ESP32 Arduino core to allow transmission of raw
> 802.11 frames (deauth, disassoc, custom management frames). They are intended
> for research, lab testing, and authorized environments only.

`HCXDUMPTOOL-ESP32` needs raw frame injection to run its automatic attack
(association requests that solicit PMKIDs, plus deauthentication /
disassociation frames).

The ESP32 Arduino core performs sanity checks that block such frames through
the weak function `ieee80211_raw_frame_sanity_check()`. The firmware already
overrides that symbol at runtime (see `src/main.cpp`) and, for PlatformIO,
links with `-Wl,-z,muldefs` (already in `platformio.ini`) so the override wins.

**If you build with the Arduino IDE instead of PlatformIO**, run one of these
scripts once. They relax the same check in the core's `platform.txt`:

| Platform | Script |
| -------- | ------ |
| Linux / macOS | `patch-esp32-arduino-all.sh` |
| Windows       | `patch-esp32-arduino-all.ps1` |
| Windows (bat) | `patch-esp32-arduino-all.bat` |

After patching:

1. Restart the Arduino IDE.
2. Re-select your ESP32 board (the patch re-runs the core's `platform.txt`).
3. Compile and upload as usual.

Re-running the patch is required every time the ESP32 boards package is
updated.

## What the runtime override looks like

```cpp
extern "C" int ieee80211_raw_frame_sanity_check(int32_t arg, int32_t, int32_t) {
    return (arg == 31337) ? 1 : 0;   /* n0xa magic value */
}
```

## Credits

All original concepts and early implementations are based on the excellent
[n0xa / NEMO project](https://github.com/n0xa/m5stick-nemo/tree/main/deauth_prerequisites).
This copy is taken from the
[Evil-M5Project](https://github.com/7h30th3r0n3/Evil-M5Project)
`utilities/compilation_prerequisites` directory, which extends that work to
ESP32 2.x / 3.x / 3.3.x, ESP32-C5, multiple vendors, and Windows/Linux/macOS.

- **n0xa** — original NEMO deauthentication work.
- **@bmorcelli** — deauthentication support, SD fixes, core improvements (PR #84).
- **@danny8972** — macOS & Linux patcher adaptations.
- **Spacehuhn** — original patch: https://github.com/SpacehuhnTech/esp8266_deauther
