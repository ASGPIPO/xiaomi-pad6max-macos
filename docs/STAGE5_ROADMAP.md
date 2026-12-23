# Xiaomi Pad 6 Max 14 (`yudi`, SM8475) — Stage-5 Roadmap & Verified Hardware Blueprint

> **Last updated:** 2026-12-23  
> **Live Baseline:** `stage453-10g-v005-nativemetal` — **`UniXNU/NativeMetal V2` (`7b8620c`, zero Turnip / zero `m2v`, Parallel Shader Compilation + v425–v503 rendering fixes)** running live on Adreno 730v3 (`0x07030002`) at native `2880×1800 @ 120Hz` (`direct fl`, `cp=0`).

## 1. Completed Tonight (0% Cursor Quota)

| Feature | Status | Live Verification Evidence |
| :--- | :--- | :--- |
| **GPU: `NativeMetal V2` (`7b8620c`) on Adreno 730v3** | ✅ Live-verified | `/System/Library/Extensions/NativeAdrenoMetal.bundle/Contents/Resources/gpu-build.json`: `driver=NativeAdrenoMetalV2`, `driver_rev=7b8620c`, `m2v_runtime=false`, `turnip_runtime=false`, `page_size=4096`; `dpu 120Hz direct fl=2198 cp=0 mfail=0 slow=0` |
| **16K-Signed `NativeMetal V2` Addon (`pagesize=16384`)** | 🔄 Building on GitHub Actions | `RUN 51106795133` (`xiaomi-pad6max-macos`, free `macos-26` runner) |
| **Flip Pad Mode (Portrait / Landscape `0°/90°/180°/270°`)** | ✅ Live-verified | `MonitorPanel.framework` `MPDisplay` (`canChangeOrientation=1`, `0° -> 90° -> 0°` zero-blackout live switch), integrated into `YudiStats v2.1` (`⌘R` + angle submenu) |
| **Pad Virtual Keyboard (`Assistive Control`)** | ✅ Live-verified | `com.apple.AssistiveControl` (`virtualKeyboardOnOff=true`, PID 955 verified live), integrated into `YudiStats v2.1` (`⌘K` one-tap toggle) |
| **WCN6855 Bluetooth Firmware Extraction** | ✅ Extracted | 113 WCN6855 (`Hastings Prime`) firmware files extracted from stock HyperOS 4 `bluetooth.img` (`hpbtfw21.tlv` 143 KB, `hpnv21.bin` 6.4 KB, `hpnv21g.bin` 6.3 KB) |
| **USB-C External Display (`PS5169`) Hardware Audit** | ✅ Confirmed in DTBO/DTS | Stock `dtbo_34` (`Yudi SM8475`) + `capep.dts` confirm `mi,ps5169 @ 0x28` on `qupv3_se9_i2c (0xa84000)`, `enable=gpio58`, `cc_orientation=gpio91`, `sde_dp @ 0xae90000`, `usb_qmp_dp_phy @ 0x88e8000` |

## 2. Consolidated `Stage-5.0` Kernel Build Spec (Single Build)

To conserve cloud build quota, all kernel-level upgrades below are pre-audited and grouped into a single consolidated build (references: `UniXNU/UniXNU`, `UniXNU/UniXNU-sheng`, `zus12873/unixnu-huanmeng`, `SharkyWoA`):

1. **Deep Sleep Power Optimization (`Phase B`)**
   - Port `ShengSleepSystem` (`platform-sleep-psci=0x40000004`, `disp-standby=3`, `panel-bias-sleep=1`, `wifi-sleep-off=2`, `bright_save=3` burst filter, sleep bypass-charging clear).
   - **Mandatory Guard (`GopFramebuffer#20`)**: `bool yudi_display_standby_wait_awake(void)` must return `bool` (never `void`) and guard every `NativeLegacyDisplay` flip path so late WindowServer frames never touch gated `DISP_CC` clocks.
2. **CPU 4K → 16K Hybrid Page Table (`Phase C`)**
   - Port upstream `UniXNU#398` (16K `dyld`/`fsck` CS fix), `ShengUfs#21` (16K `PAGE_SIZE` vroot alignment), and `ArmSmmu4K` 16 KiB CPU / 4 KiB GPU hybrid SMMU engine.
   - Pair with `pagesize=16384` `NativeMetal V2` `desktop-addon.bin` (`RUN 51106795133`) and 16K-signed `trustcache`.
3. **USB-C DisplayPort Alt-Mode 4K@144Hz (`Phase D`)**
   - Port `QcomDwc3#3` + `ShengDp` (`dp=3`, DPU `CTL_1`/`INTF_0`) adapted to SM8475 `yudi`:
     - `PS5169` redriver: `qupv3_se9_i2c` (`0xa84000`), I2C addr `0x28`, `enable = gpio58`, `cc_orientation = gpio91`
     - `sde_dp`: `0xae90000` (AUX `0xae90200`, LINK `0xae90400`, P0 `0xae91000`, P1 `0xae91400`)
     - `usb_qmp_dp_phy`: `0x88e8000` (DP PHY `0x88ea000/200/600/a00`)
4. **WCN6855 Bluetooth + SM8475 DPU 8.0 VBlank + Apple Keystore Fix**
   - `QcaBluetooth`: add WCN6855 (`hpbtfw21.tlv` / `hpnv21.bin`) loader on `qupv3_se20_4uart @ 0x894000`, GPIOs `79/81/82`.
   - `DPU 8.0 VBlank`: use SM8475 DPU 8.0 (`0x80050000`) `INTF_1`/`INTF_2` (`0x0ae36000`/`0x0ae37000`) IRQ registers instead of SM8550 DPU 9.0 offsets.
   - `AppleKeyStore`: fix `offline-key-events=1` early `OSMetaClass` conflict and keep `aks-sls=0` on macOS.
5. **Kernel-Level Pure System (`unixnu-absentd` VFS Overlay Blocklist)**
   - Redirect non-essential ad, telemetry, AI-indexing, and OTA daemons directly to `/private/var/ngpu/bin/unixnu-absentd` in the kernel VFS layer so they consume zero CPU/RAM/disk from millisecond 0 of boot:
     - Ads & Telemetry: `promotedcontentd`, `adprivacyd`, `analyticsd`, `SubmitDiagInfo`, `PerfPowerServices`, `wifianalyticsd`, `audioanalyticsd`, `geoanalyticsd`, `inputanalyticsd`, `symptomsd-diag`, `spindump`, `spindump_agent`
     - AI / Indexing / OTA / HomeKit bloat: `mobileassetd`, `softwareupdated`, `triald`, `triald_system`, `intelligencetaskd`, `intelligenceflowd`, `intelligencecontextd`, `hybridsearchd`, `biomesyncd`, `homed`, `siriinferenced`, `siriactionsd`, `siriknowledged`
6. **ADSP QSH Light Sensor & Gravity Auto-Rotation (`ControlWidget`)**
   - Pair `ShengFastRpc.cpp` (`sensors` PD bring-up) with `QcomQshAls.h` (`ambient_light` + `accel` SUID) and `NativeLegacyDisplay` rotated-layer `verify_swap` support.
   - Expose native macOS 27 Control Center `ControlWidget` toggle ("重力翻转开关") inside Control Center ("编辑控制").
