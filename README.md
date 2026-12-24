# HCXDUMPTOOL-ESP32

A portable port of [hcxdumptool](https://github.com/ZerBea/hcxdumptool) to the
**ESP32-S3**, targeting the **M5Stack Cardputer / Cardputer ADV**.

It captures WPA/WPA2/WPA3 key material on 2.4 GHz — **PMKIDs** (including the
AP-less / client attack) and **EAPOL handshakes** — and writes them as standard
**pcapng** files on the microSD card, ready to be converted with
[`hcxpcapngtool`](https://github.com/ZerBea/hcxtools) and cracked with
hashcat / JtR.

> ⚠️ **Authorized testing only.**
> This tool actively sends deauthentication / disassociation frames and
> provokes client reassociations. Use it **only** on networks you own or are
> explicitly authorized to test. Unauthorized use is illegal in most
> jurisdictions. You are solely responsible for how you use it.
>
> **It is armed by default**: the device starts attacking as soon as it boots
> (no key press, no confirmation). Prepare the lab and obtain the necessary
> permissions **before** powering it on.

---

## Features

- Promiscuous 2.4 GHz capture of all 802.11 management **and** data frames.
- Channel hopping (1–13) weighted toward the non-overlapping channels 1/6/11,
  with a channel hold that re-arms only on real progress (new client, M1 sent,
  or a new EAPOL handshake) and is hard-capped at 12 s per hold.
- **Automatic attack, no keys needed**: once it sees a WPA-PSK beacon it
  associates to that AP to solicit a PMKID (AP-less attack) and sends
  disassociations to force EAPOL handshakes. Gateable off with
  `-DAUTO_ATTACK=0` for a 100% passive build; APs that require PMF (MFPR) are
  skipped for deauth/disassoc (protected management frames reject them).
- **Client-side PMKID** capture from (re)association requests.
- PMKID detection in both **vendor IE (0xDD)** and **RSN IE (0x30)** formats.
- pcapng output (`SHB`/`IDB`/`EPB` + radiotap + hcxdumptool custom block) on the
  microSD under `/hcxdumptool-esp32/`.
- **Write filtering keeps the pcapng small**: only the first beacon/probe
  response per BSSID is stored, probe requests are never written, and
  (re)association requests are deduped per client+BSSID (any that carry a PMKID
  are always kept). EAPOL messages are deduped by AP + client + message +
  replay counter, so identical retransmissions are dropped while one copy of
  each distinct handshake message (M1/M2/M3/M4) is preserved. The attack
  tracking and UI counters still see every frame regardless of what reaches
  the file.
- **Lazy capture-file open**: the pcapng is created only when the first frame
  is actually written (not at boot), so a reset right after power-on no longer
  leaves empty 300-byte orphan files on the SD card.
- Anti-flicker status screen (8-bit sprite) with a channel-coverage strip,
  live "loot" counters (distinct handshakes and distinct PMKID sources), and
  channel-hold/REC indicators, plus verbose USB serial telemetry.
- The HANDSHAKES tile now counts crackable pairs `(M1|M3)+(M2|M4)` — including
  the rogue-AP M1+M2 pair — so it matches `hcxpcapngtool`'s pair rule.
- Per-channel dwell telemetry (`[coverage]` line every 30 s) to verify the hop
  sequence actually covers the whole band and does not get stuck on one channel.
- Display sleeps after 30 s idle; wake with any key.

## Hardware

- M5Stack **Cardputer** or **Cardputer ADV** (ESP32-S3).
- A microSD card (any size; a few MB per session is enough).
- USB-C cable for serial / flashing.

## Repository layout

```
.
├── firmware/        PlatformIO project (the port itself)
│   ├── src/main.cpp
│   ├── include/     vendored 802.11 / pcapng headers (from hcxdumptool)
│   ├── lib/hcxpcap/ EAPOL / attack / pcapng writers + IE parsing (host-testable)
│   ├── test/        host test for the IE parser (`make -C test`)
│   └── merge_bin.py post-build: versioned merged image into dist/
├── patcher/         Compiler patch to allow raw frame injection (Arduino IDE)
├── dist/            Prebuilt merged images (ready to flash)
├── README.md
└── LICENSE
```

## Build (PlatformIO)

```bash
cd firmware
pio run
```

The post-build script produces `dist/hcxdumptool-esp32s3-v0.8.2-merged.bin`
(`-rogueap-` when `APLESS_ROGUE_AP=1`), a single image containing bootloader +
partition table + application.

### Raw frame injection

The ESP32 Arduino core blocks transmission of "non-standard" 802.11 frames
(deauth, disassoc, raw association requests, …) inside the weak function
`ieee80211_raw_frame_sanity_check()`.

This port enables injection in two ways:

1. **PlatformIO (already configured)** — `src/main.cpp` overrides the sanity
   check symbol, and `platformio.ini` passes `-Wl,-z,muldefs` so the override
   wins over the weak core symbol. No patching required.
2. **Arduino IDE** — run the scripts in [`patcher/`](patcher/README.md). They
   relax the same check in the ESP32 core's `platform.txt`.

The runtime override (same in both cases) is:

```cpp
extern "C" int ieee80211_raw_frame_sanity_check(int32_t arg, int32_t, int32_t) {
    return (arg == 31337) ? 1 : 0;   /* n0xa magic value */
}
```

## Experimental: real AP-less (rogue AP)

> ⚠️ **Compiled OUT by default.** The *real* AP-less attack (impersonate an AP
> to solicit an EAPOL **M2** from a client) is gated by
> `#define APLESS_ROGUE_AP 0` in `firmware/src/main.cpp`. The default binary
> does **not** enable it.

Terminology note: what the default firmware calls "AP-less" (associating to an
AP to solicit its PMKID) is the *clientless* PMKID attack against the AP. The
*real* AP-less is the inverse: the device acts as a rogue AP, answers
probe/auth/(re)assoc requests from clients and sends an EAPOL **M1** as a
**data** frame with `addr2 = BSSID` spoofed, to make the client answer with M2.

- **Verified on hardware (v0.3).** In a field test a client associated with
  the rogue BSSID and answered M2, so the M1 data injection works on the
  ESP32-S3. It is still **experimental** and disabled by default: results
  depend on a client actually (re)associating while the device is on its
  channel.
- Probe/auth responses are rate-limited per client (1 s cooldown); assoc
  responses and M1 are limited to one per 2 s, and each client receives at
  most 3 M1 frames per minute, so the rogue AP does not flood clients or get
  stuck answering auth storms.
- The serial log prints the `esp_wifi_80211_tx` return code of every rogue
  frame (`[rogue] tx=probe|auth|assoc|m1 rc=…`), and
  `[rogue] custom block escrito (M2 de …)` when a client M2 is captured.
- The TX M1 is also written to the pcapng (radiotap without FCS), together
  with an hcxdumptool custom block (CBID `0xbad`) carrying the
  AP/client/ANonce/SNonce, so `hcxpcapngtool` can rebuild the handshake.

To enable (authorized lab testing only), set `#define APLESS_ROGUE_AP 0` to `1`
in `firmware/src/main.cpp` and rebuild, or pass `-DAPLESS_ROGUE_AP=1` as a build
flag (e.g. `PLATFORMIO_BUILD_FLAGS="-DAPLESS_ROGUE_AP=1" pio run`).

A prebuilt image with `APLESS_ROGUE_AP 1` is provided as
[`dist/hcxdumptool-esp32s3-v0.8.2-rogueap-merged.bin`](dist/hcxdumptool-esp32s3-v0.8.2-rogueap-merged.bin).
The regular [`dist/hcxdumptool-esp32s3-v0.8.2-merged.bin`](dist/hcxdumptool-esp32s3-v0.8.2-merged.bin)
stays at the default (rogue AP **off**).

## Flash

**M5Launcher (recommended):** put
[`dist/hcxdumptool-esp32s3-v0.8.2-merged.bin`](dist/hcxdumptool-esp32s3-v0.8.2-merged.bin) on
the SD card and launch it from M5Launcher.

**esptool:**

```bash
esptool.py --chip esp32s3 --port /dev/ttyACM0 --baud 921600 \
  write_flash 0x0 dist/hcxdumptool-esp32s3-v0.8.2-merged.bin
```

## Usage

> ⚠️ **Prepare the lab BEFORE powering on.** There is no arming toggle. The
> moment the device boots it begins sending deauthentication / disassociation
> frames and associating to every WPA-PSK AP it sees. Set up an isolated,
> authorized test environment and obtain any required permissions **before**
> connecting power.

1. Insert a microSD card.
2. Flash and power on. A splash screen shows for 4 s, then capture **and the
   automatic attack** start immediately — no key press, no confirmation.
3. The capture file is written to `/hcxdumptool-esp32/hcxdump.pcapng`
   (increments: `hcxdump1.pcapng`, `hcxdump2.pcapng`, …) on the SD card. The
   file is opened lazily — when the first frame to store arrives — and the
   serial `capture ACTIVE -> …` line marks that moment.
4. To stop, power off. Data is flushed periodically, so the pcapng stays valid
   even after an abrupt power-off.

### Main screen

```
CH 6 *                                     REC ●
▁▂▃▄▅▆████▆▅▄                            ← coverage 1–13 (current highlighted)

   HANDSHAKES            PMKID
       3                   12

APs 14   STA 7
deauth 28
heap 148K
pkt 1234  drop 0  tx 200/30
```

`*` = channel hold active. `●` = REC (writing to SD); before the first frame is
stored the indicator shows `WAIT` (capture file not open yet). The rogue build
(`APLESS_ROGUE_AP=1`) adds a third `ROGUE M2` tile. `drop` and `heap` turn
red when they exceed their thresholds.

### Serial output (115200 baud)

- `capture ACTIVE -> <file>` — the pcapng was opened lazily (on the first frame
  to write), not at boot.
- `NEW AP: bssid=… ch=… rssi=… ssid=…` — first time a beacon is seen.
- `ASSOC AP …` / `DISASSOC CLI …` — an attack was sent toward an AP or a
  broadcast to its clients.
- `EAPOL M1|M2|M3|M4 ap=… cli=… rc=…` — an EAPOL frame was captured; a
  `PMKID=<32 hex>` suffix appears when the M1 carries a PMKID.
- `PMKID-CLIENT ap=… cli=… pmkid=…` — a PMKID captured directly from a client
  (re)association request (AP-less).
- `[rogue] tx=probe|auth|assoc|m1 rc=…` — rogue AP response return code (only
  when `APLESS_ROGUE_AP 1`).
- `[rogue] custom block escrito (M2 de …)` — a client answered the rogue M1;
  the hcxdumptool custom block was written to the pcapng.
- `[coverage] c1=… c2=… … c13=…` — per-channel dwell time in ms, every 30 s.
- `[stats] ch=… pkts=… pps=… … tx=<ok>/<fail> … heap=…` — 1 Hz summary.

## Convert captures

```bash
hcxpcapngtool --all -o hashes.22000 hcxdump.pcapng
```

`WPA*01…` lines are PMKIDs, `WPA*02…` lines are EAPOL handshakes. Then crack
with hashcat mode 22000 or JtR.

> Use `--all` to also extract the rogue-AP (M1+M2 "challenge") handshakes;
> without it `hcxpcapngtool` keeps only the most complete handshakes and may
> skip them.

## Credits

- [**ZerBea**](https://github.com/ZerBea) — original `hcxdumptool`, the pcapng
  layout and the hash format used here.
- [**n0xa**](https://github.com/n0xa/m5stick-nemo) — NEMO project and the
  `ieee80211_raw_frame_sanity_check` bypass concept.
- [**Spacehuhn**](https://github.com/SpacehuhnTech/esp8266_deauther) — original
  raw-frame patch.
- **@bmorcelli** (PR #84) and **@danny8972** — patcher improvements.
- The patcher scripts in `patcher/` come from the
  [Evil-M5Project](https://github.com/7h30th3r0n3/Evil-M5Project) prerequisites
  directory.

## License

MIT. See [LICENSE](LICENSE). The vendored 802.11 / pcapng headers and the hash
format are derived from hcxdumptool (MIT, © 2000-2026 ZeroBeat).
