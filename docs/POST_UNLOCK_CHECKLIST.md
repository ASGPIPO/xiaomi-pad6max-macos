# 小米 Pad 6 Max 14 (`yudi`) BL 已解锁后真机只读采集与收口清单

> **安全边界**：在真机 `F1–F9` 实采、`E6` 运行时验证、11 项 `CONFIG_XNU_*` 硬门与 `VROOTB01` 策略束全部闭合前，**任何候选镜像均为 `DO NOT BOOT`，禁止写入/刷写**。

## 0. 本清单前提与适用对象

- 设备：Xiaomi Pad 6 Max 14（代号 `yudi`，型号 `2307BRPDCC`，SM8475，MIUI `V14.0.3.0.TMHCNXM` / Android 13）
- 状态：**Bootloader 已解锁**
- 目标路线：`macOS 27.3 (26C5035r)` + 上游 `owner-signed-root-policies`（`VROOTB01` 逐块验签模式；不打开、不应用 `cs_enforcement_disable` 等签名放宽条目）

---

## 1. 宿主机工具准备（macOS）

1. 安装 `adb` 与 `fastboot`（若未安装）：
   ```sh
   brew install android-platform-tools
   adb --version
   fastboot --version
   ```
2. 使用可靠 USB 数据线**直连电脑**（不要经过扩展坞/集线器），Pad 电量保持在安全阈值以上并可供电。
3. 开启 60fps 录像设备对准 Pad 屏幕与终端窗口（注意避开序列号、账号、IMEI 画面）。

---

## 2. 安卓侧只读核对（ADB，可选）

在正常进入 MIUI 后执行（不存序列号）：

```sh
adb shell getprop ro.build.version.incremental   # 预期 V14.0.3.0.TMHCNXM
adb shell getprop ro.product.model               # 预期 2307BRPDCC
adb shell getprop ro.boot.slot_suffix            # 记录当前槽位 (_a / _b)
adb shell dumpsys battery | grep level           # 确认电量
```

---

## 3. Fastboot 只读采集与 BL/Anti/分区门禁（必做）

进入 Fastboot（`adb reboot bootloader` 或长按「电源 + 音量下」）：

```sh
fastboot devices
fastboot getvar all > capture_getvar.txt 2>&1
```

立即用本仓库门禁校验器检查（自动脱敏 `serialno` / `imei` / `unique-id`，严格检查 `unlocked == yes` 与 `anti <= 1`，**拒绝官方脚本的空值默认 0 陷阱**，并逐项比对 6-LUN 4KiB 分区尺寸）：

```sh
python3 yudi_cli.py post-unlock capture_getvar.txt --out post_unlock_report.json
```

若已从同版本原厂包 `images/gpt_both0.bin` 读取 `userdata` 的 `first_lba`（十六进制），可一并传入以计算准确的 `last_lba`：

```sh
python3 yudi_cli.py post-unlock capture_getvar.txt \
  --userdata-first-lba 0x<FIRST_LBA> \
  --out post_unlock_report.json
```

只有当 `status == "PASS"` 且 `anti_version <= 1` 时，才可继续下一步；**否则立即停手**。

---

## 4. 真机 UEFI 只读探针 `F1–F9` 采集（临时启动，零写入）

1. 使用单独审核通过的只读探针镜像（`probe/yudi-probe-v21.c` 对应的受控 EFI 镜像），先对镜像算 SHA-256 留档：
   ```sh
   shasum -a 256 boot-yudi-probe.img
   ```
2. 开启 60fps 录像后执行**临时启动**（只入内存，不 `flash`、不 `erase`、不 `set_active`）：
   ```sh
   fastboot boot boot-yudi-probe.img
   ```
3. 探针每 22 行会自动分页停顿（10 秒超时自动继续），按录像逐字转录 `[probe-v2/start]` 至 `[probe-v2/end]` 到 `capture_probe.txt`。
4. 立即重启回原安卓系统，确认开机、触控、Wi-Fi、充电正常。
5. 用本仓库解析器做 FNV-1a/32 校验（可抓出任何抄写漏行/错字）并生成 `F1–F9` 结构化报告：
   ```sh
   python3 yudi_cli.py parse-probe capture_probe.txt \
     --collection-environment "yudi real-device post-unlock UEFI" \
     --image-sha256 "<BOOT_IMG_SHA256>" \
     --time "2026-12-12T14:00:00+08:00" \
     --out parsed_probe.json
   ```

---

## 5. 回填 `E6` 运行时校验与 `macOS 26C5035r` 配置闭合

1. 根据 `parsed_probe.json` 中的 `e6_runtime_contract_v1` 补齐 `payload`、`fd` 与 `proposed` 分配区间，运行真机 `E6` 不重叠校验：
   ```sh
   python3 yudi_cli.py e6 --runtime runtime_e6.json --out e6_runtime_report.json
   ```
   仅当 `status == "PASS"` 且 `hardware_evidence == true` 时，才允许按 `firmware/entry-handoff/` 要求生成 `YudiRuntimeEvidence.h` 并解开 PrePi 硬门。
2. 构建并校验 `macOS 27.3 (26C5035r)` 的 owner-signed `VROOTB01` 策略束（`OS` / `Cryptex1,SystemOS` / `Cryptex1,AppOS`）：
   ```sh
   python3 yudi_cli.py root-policies root-policies.bin --windows-json windows.json
   ```
3. 完成 `configs/board-macos-26C5035r.toml` 中的 `components.include`、`device_tree.source`、`[userdata]`，以及 `configs/yudi_macos_26C5035r_defconfig` 中的 11 项 `CONFIG_XNU_*` 门禁，运行总审计：
   ```sh
   python3 yudi_cli.py audit \
     --getvar capture_getvar.txt \
     --probe-log capture_probe.txt \
     --collection-environment "yudi real-device post-unlock UEFI" \
     --image-sha256 "<BOOT_IMG_SHA256>" \
     --time "2026-12-12T14:00:00+08:00" \
     --e6-runtime runtime_e6.json \
     --vroot-bundle root-policies.bin
   ```

---

## 6. 回退与绝不碰分区红线

- **绝不触碰分区**：`persist`、`persistbak`、`modemst1`、`modemst2`、`fsg`、`fsc`、`devinfo`、`frp`、`keystore`、`countrycode`、`secdata`、`storsec`、`uefivarstore`、`cdt`、`ddr`、`splash` 及 6 份 GPT 主备分区表。
- **严禁脚本**：绝对禁止运行 `flash_all_lock.sh` / `flash_all_lock.bat`（含 `oem lock` 回锁指令）。可使用本仓库检查回退脚本安全性：
  ```sh
  python3 yudi_cli.py post-unlock capture_getvar.txt --rollback-script flash_all.sh
  ```
