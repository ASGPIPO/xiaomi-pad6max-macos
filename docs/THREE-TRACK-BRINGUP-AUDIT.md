# Xiaomi Pad 6 Max 14 (`yudi`, SM8475) Three-Track Bring-up Audit

> Scope: Offline hardware verification and porting blueprint for **Track 1 (ADSP + Battery)**, **Track 2 (Wi-Fi `QCA6490` / `ath11k`)**, and **Track 3 (8× `CS35L43` Speakers + 4× DMIC / `WCD938x` Microphones)** on macOS 27.3 (`26C5035r`, XNU `12377.121.6`).
> All hardware facts below are extracted directly from stock `yudi` `capep.dts` and `dtbo.img` entry `[40]` (`yudi-dtbo.dts`), plus mainline Linux `gcc-sm8450.c`, `pinctrl-sm8450.c`, and `qcom_aoss.c`. No proprietary firmware blobs are stored in this repository.

---

## Track 1: ADSP (`PAS 1`) + Battery (`PMIC_RTR_ADSP_APPS` GLINK)

### 1.1 Live Verified SM8475 Hardware Truths (`Stage-4.13c..f`)
- **【证据】** All 6 SM8475 ADSP hardware windows + UFS `modem_a` firmware verified live via Port 0:
  - `apps_rsc` DRV2: `0x17a20000` (`id = 0x00020700`, v2.7; TCS `0..2` = WAKE, TCS `3..4` = ACTIVE; GPU uses TCS 3, CPUFreq/USB/ADSP share TCS 4 under `sm8550_apps_smmu_lock`).
  - `smem_region`: `0x80900000 + 0x200000` (`$TOC`, v=1, n=19; APPS↔ADSP & Global partitions present; GLINK items 478/479 present).
  - `aoss_qmp`: `0x0c300000 + 0x400` (`"MAIL"`).
  - `tcsr_mutex[3]`: `0x01f43000` (`0x0`).
  - `ipcc`: `0x0ed18000` (`SPI 229 = 0xe5`, attached cleanly; answered 3 live AOP IRQs in `ph5`).
  - `cmd-db`: `0x80860000 + 0x20000` (`v=1, magic=0x0c0330db`).
  - `adsp_region`: `0x9fd00000 + 0x3100000` (exact match to signed `modem:adsp` 24.59 MB ELF, `reloc=1`, `segs=26`, `span=0x3100000`; SM8475 has NO SM8550 PAS 36 `adsp_dtb`).

### 1.2 Root Cause of Post-`ph5` SoC Reset
- **【证据】** In `Stage-4.13e`, `adsp phase 5` returned `ph5 ok qmp_load_state=on ipcc=3`, **no further command was sent for 11 seconds**, and the USB CDC device had already vanished before `adsp phase 6` could even run — proving the reset was triggered by `ph5` itself, NOT `ph6` (`vote()`) or `ph10` (`readCmdDb()`).
- **【证据】** Comparing `QcomQmp.h` against mainline Linux `drivers/soc/qcom/qcom_aoss.c`:
  - Mainline Linux `qcom_aoss.c` defines `#define QMP_MSG_LEN 64` (**`0x40`**) and writes `writel(64, msgram + offset)` followed by a readback before ringing the doorbell.
  - `UniXNU-sheng/package/QcomQmp.h` defined `#define QCOM_QMP_MESSAGE 0x64u` (**100 bytes** — hex vs decimal typo for `64`!).
- **【推测】** Writing `len = 100 (0x64)` into `yudi`'s AOP QMP mailbox overflows AOP's RX buffer right after AOP clears `r[box/4]` and fires IPCC #3, causing AOP to fault and hardware-reset the SoC 0.1–2 s later.
- **Fix in `Stage-4.13g`**:
  1. Patch `QCOM_QMP_MESSAGE` to `0x40u` (64 B) + readback before `kick(q)`.
  2. Split `ph5` into `adsp phase 11` (QMP open handshake ONLY, dumps `box`/`size`/`ucore`/`mcore`/`ipcc`) and `adsp phase 12` (`load_state` send ONLY with `0x40`), while keeping `ph1..10` intact.

### 1.3 Battery Driver (`IOPMPowerSource`) Plan
- **【证据】** `Stage-4.13a` (linking `ShengBattery.late.o`, `sizeof = 10,480 B`) failed 3/3 early boot even with `adsp=0`, whereas removing it (`Stage-4.13b..f`) immediately restored `T+18s` boot (`5/6`).
- **Plan**: Once `adsp phase 6..9` reaches `StReady` + `StGlink`, integrate lightweight read-only SM8475 `PongBattery.cpp` (`kMessage=64`, ~1.4 KiB, zero `ShengChargeAuth`) with Xiaomi `ShengBattmgr.c` property IDs, gated behind `battery=1` (opt-in) first.

---

## Track 2: Wi-Fi (`QCA6490` / `WCN6855`, PCIe0, `ath11k`)

### 2.1 Hardware Verification (`capep.dts` + `yudi-dtbo.dts`)
- **【证据】** 100% hardware match with SM8475 `PongWifiPlatform` (`pong-wifi-sm8475.json`):
  - **PCIe0 (`qcom,pcie@1c00000`)**: PARF `0x1c00000+0x3000`, QMP PHY v5 `0x1c06000+0x2000`, DBI `0x60000000`, ELBI `0x60000f20`, iATU `0x60001000`, CFG `0x60100000+0x100000`, BAR0 `0x60200000+0x200000`.
  - **QMP PHY Sequence**: All **82/82** `(offset, value, delay)` entries in `capep.dts` `qcom,phy-sequence` are byte-for-byte identical to SM8475 `Pong`.
  - **GPIOs**: `WLAN_EN = 80`, `BT_EN = 81`, `SW_CTRL = 82`, `XO_CLK = 204`, `PERST# = 94`, `CLKREQ# = 95 (func 1)`, `WAKE# = 96`.
  - **Power Rails**: `smpe2` (1012 mV), `smpb11` (966 mV), `smpb10` (1800 mV), `smpc1` (1900 mV), `smpb12` (1350 mV), `ldoe7` (2800 mV), `smpe3` (2200 mV), `ldoc10` (1200 mV), `ldob5` (880 mV) + `xo.lvl=3` + `SN7` BCM.
  - **Interrupt & SMMU**: Global IRQ SPI `140` (`0x8c`), RC SID `0x1c00`, EP SID `0x1c01`, GDSC `0x17b004`, collapse vote `0x162128` bit 0.
- **Firmware Sourcing (Zero Proprietary Blobs in Repo)**:
  - `Stage-4.13g` adds `modem check` to inspect `modem_a` FAT (`image/qca6490/*` and `image/*`) live from UFS.
  - Runtime driver will read `amss.bin`/`amss20.bin`, `m3.bin`, `regdb.bin`, and board data directly from the device's own UFS `modem_a` (or user-staged `/private/var/firmware/...`).

### 2.2 Porting Architecture for macOS 27.3 (`26C5035r`)
- **Stage 1 (included in `Stage-4.13g`, ZERO SMMU writes, bus master OFF)**:
  - `wifi status`: read-only PCIe0 GDSC/clocks/TLMM/SPMI v7 observer check.
  - `wifi link`: powers rails, trains PCIe0 Gen2x1, reads `cfg(0)` (`0x110317cb`), subsystem ID `cfg(0x2c)`, `msiCap`, and `bar(0x224)` TCSR HW rev.
- **Stage 2 (after explicit user approval for SID `0x1c01` SMMU bank)**:
  - Combine SM8475 `PongWifiPlatform.cpp` + Linux mainline `ath11k` (`build-pong-ath11k.py`, implementing `nw_abi.h`) + `UniXNU-sheng/package/WifiNet.cpp` (Darwin27 macOS `IO80211Family` + `ShengEthernet` `en0` bridge, which shares the exact same `nw_abi.h`!).

---

## Track 3: Audio Speakers (`8× CS35L43`) + Microphones (`4× DMIC` + `WCD938x`)

### 3.1 Speaker Hardware Map (`yudi-dtbo.dts` + `capep.dts` + `gcc-sm8450.c` + `pinctrl-sm8450.c`)
- **【证据】** `yudi` uses **8× Cirrus Logic `CS35L43`** SmartPA amplifiers (`wsa883x` disabled), controlled over 2× QUPv3 Wrap 2 GENI I2C buses at 400 kHz:
  - **GCC QUP2 Wrap 2 Vote (`0x00100000 + 0x62010`)**: `BIT(0)` core (`0x33280`), `BIT(1)` s_ahb (`0x2e008`), `BIT(2)` m_ahb (`0x2e004`), `BIT(3)` core_2x (`0x3328c`), `BIT(4)` SE0 (`0x2e00c`, RCG `0x2e014`), `BIT(6)` SE2 (`0x2e274`, RCG `0x2e27c`).
  - **Bus 0 (`qupv3_se15_i2c` @ `0x00880000`, TLMM GPIO 56/57 func 1)**:
    - `TLH @ 0x40` (reset GPIO `1`, IRQ `107`)
    - `TLL @ 0x41` (reset GPIO `3`, IRQ `63`)
    - `TRL @ 0x42` (reset GPIO `103`, IRQ `109`)
    - `TRH @ 0x43` (reset GPIO `106`, IRQ `104`)
  - **Bus 1 (`qupv3_se17_i2c` @ `0x00888000`, TLMM GPIO 64/65 func 1)**:
    - `BLH @ 0x40` (reset GPIO `87`, IRQ `88`)
    - `BLL @ 0x41` (reset GPIO `108`, IRQ `89`)
    - `BRL @ 0x42` (reset GPIO `92`, IRQ `90`)
    - `BRH @ 0x43` (reset GPIO `128`, IRQ `129`)
  - **Digital Audio Bus**: Tertiary TDM (`mi2s2_sck/data0/ws/data1` on TLMM GPIO `121, 122, 123, 124`, func 1; 8 slots).
  - **ADSP Audio SMMU SID**: `0x1801` (verified in `capep.dts` `msm-audio-ion` and `PongAudio.cpp`).

### 3.2 Microphone Hardware Map (`yudi-dtbo.dts` + `capep.dts`)
- **【证据】** `yudi` routes **4× Digital Microphones (`DMIC0..3`)** + `WCD938x` MIC BIAS (`MIC BIAS3` for DMIC0/1, `MIC BIAS1` for DMIC2/3; SWR DMIC disabled):
  - **LPASS Macro Bases (SM8475)**:
    - `lpi_pinctrl`: `0x03440000` (DMIC01 = LPI GPIO `6/7` func 1, DMIC23 = LPI GPIO `8/9` func 1)
    - `tx-macro`: `0x03220000`
    - `va-macro`: `0x033f0000`
    - `rx-macro`: `0x03200000`
    - `va_swr_master` (`swr2`, `WCD938x` TX slave): `0x033b0000`
  - **WCD938x Reset & Power**: TLMM GPIO `43`, rails `S10B` (`smpb10`, 1.8 V) + `BOB` (mic bias).
- **Driver Reuse**: `UniXNU-sheng/package/AudioProbe.cpp` + `ShengCs35l43.c` + `ShengAudioReach.c` + `ShengAudioService.cpp` + `ShengAudioPlugIn.c` ALREADY implement **both `CS35L43` speaker playback AND `WCD938x`/TX-macro AudioReach microphone capture (`AR_SG_MIC` + `AR_SG_CAPTURE`)** for Darwin27 macOS CoreAudio!
- **Porting Delta for `yudi`**:
  1. Stage 1 (`Stage-4.13g` `audio probe`): verify all 8× `CS35L43` I2C `DEVID`/`REVID` live via Port 0.
  2. Stage 2 (once ADSP `adsp_apps` GLINK is up + explicit user approval for SID `0x1801` SMMU bypass): port `AudioProbe.cpp` to 8× `CS35L43`, SM8475 QUP2 SE0/SE2, `TERTIARY_MI2S/TDM` (`mi2s2`), SID `0x1801`, and SM8475 LPASS (`0x03440000`/`0x03220000`/`0x033f0000`/`0x033b0000`) + DMIC0..3 decimator routing!
