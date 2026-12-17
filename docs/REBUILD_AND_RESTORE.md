# Xiaomi Pad 6 Max 14 (`yudi`) 从零重建与数据恢复指南 (`v0.0.1`)

> 本手册说明如何在**完全不依赖任何预编译闭源分发包**的前提下，使用本仓库的开源脚本 + 用户自行准备的合法原料，从零构建 `userdata-root.img` 与 `boot-yudi-macos-26C5035r.img`（`Stage-4.12k2 + vsync=120 + ethernet=1`），并在需要时恢复 APFS Data 卷备份。

---

## 一、用户需自行准备的本地原料与校验清单（SHA-256）

### 1. macOS 27.3 (`26C5035r`) IPSW 解包原料（置于 `$YUDI_IPSW_DIR`）

| 文件 | 大小（字节） | 预期 SHA-256 |
| :--- | ---: | :--- |
| `141-22233-021.dmg`（OS 卷，已解密） | `14,493,417,472` | `40d8282eb8650da9b4d7437a981764c48d47ee4bdc5b8b362248f25ecbce0e70` |
| `141-22145-021.dmg`（SystemOS 卷，已解密） | `2,917,138,432` | `14330ed990fe7022114b10718f4defe3049d49b6e5d52fd3ac71a487541cd1f3` |
| `141-22106-021.dmg`（App 卷） | `54,525,952` | `797bb1e07e354e80e75d3be2658d8f586b343dbdc05cb93cb880e772ab0d23d1` |
| `BuildManifest.plist` | `36,512,180` | `58f18ab4195aef17c4d398bc8d9275b64f245730f637cea935343b4dfc2dff4a` |
| `kernelcache.release.mac17j` | `32,709,948` | `66bbe2fa3edfae6fe7b479ce78a7e3935ea29ae2f155e0f4ef45cd5b03594720` |
| `DeviceTree.k114cap.im4p` | `106,603` | `7810505c5da4894725aed79b21ba673d651fc9fddaf04aafce58ab6f8cd65797` |

### 2. 从个人设备 `vendor` 分区提取的硬件固件（置于 `$YUDI_FIRMWARE_DIR`）

| 固件 | 预期 SHA-256 | 说明 |
| :--- | :--- | :--- |
| `novatek_nt36532_m80_fw_csot.bin` | `ae80f4f83041fb763293acc4cde7f656fcbacc5b566c3fe64f362dd8c8d7aae4` | NT36532 触控屏无闪存固件 |
| `qcom/sm8475/Xiaomi/yudi/a730_zap.mbn` | `96d42f2177664daed1383a678e7689f12a15e3bbf2e89012c433b93654134e62` | Adreno 730 ZAP 签名固件 |
| `qcom/gmu_gen70000.bin`（`linux-firmware`） | `b2d3f0e2a98fd6259ab9ffef16df63265542e6cc9a970d53d476e823d432042a` | Adreno 730 GMU 微码 |
| `qcom/a730_sqe.fw`（`linux-firmware`） | `4f8b288f340ff5b4881bed8dfea90bb4a1b967556ca2df6d07f4ed4e4a28d071` | Adreno 730 SQE 微码 |

---

## 二、重建步骤

### 步骤 1：构建 `SHNGROOT v2` `userdata-root.img`
（先用上游 UniXNU 工具生成 `$YUDI_VROOT_DIR/tables/{OS,SystemOS,App}.vroot` 与 `root-policies.bin`）

```bash
python3 scripts/build_yudi_userdata_root.py \
  --ipsw-dir "$YUDI_IPSW_DIR" \
  --vroot-dir "$YUDI_VROOT_DIR" \
  --out-dir "$YUDI_OUT_DIR"
```

### 步骤 2：刷入 `userdata-root.img`（仅裸机重建时执行，会清空 `userdata`）
```bash
fastboot flash userdata "$YUDI_OUT_DIR/userdata-root.img"
```

### 步骤 3：打包 `v0.0.1` 基线启动镜像（`Stage-4.12k2 + vsync=120 + ethernet=1`）
在具备 `mtools`（`mformat`/`mcopy`）的 Linux 环境中执行：

```bash
KARGS="-v vc-text=1 debug=0x14e kt_fixed_zones=120 -no_slto_panic use_contiguous_hint=0 native-source-storage=1 native-ufs-root=1 offline-mobile-graphics-load=1 offline-mobile-graphics-client=1 offline-legacy-register=1 offline-legacy-gop=1 offline-legacy-unit-scale=2 offline-legacy-pm=1 offline-legacy-validate=1 offline-legacy-transfer=1 offline-legacy-phase=4 aks=1 offline-hid-input=1 offline-hid-home=1 touch=4 touch-hid=1 touch-poll=1 keyboard=1 keyboard-rails=1 dpu=2 dpu-scanout=2 cpufreq=4 cpufreq-boost=0 cpufreq-min=1800 cpufreq-e-min=1400 cpufreq-e-shed=0 cpufreq-d1-lmh-cap=0 cpufreq-mem-bcm=2 vsync=120 vsync-fixed=1 gpu-perf=10 gpu-import-rw-coherent=1 ir3-debug=noaliastex yudi-cdc=1 yudi-cdc-smmu=1 autoreset=86400 lite=1 uefi-watchdog=0 timebase-hz=24000000 smp=1 armcpu-spi-ipi=1 armcpu-self-ipi=1 data-persist=2 apfs-boot-shim=1 ethernet=1 no-lc=1 gpu-power=9 gpu-ttbr=1 gpu-preempt=0 gpu-metal=1 fb-gpu=1 fb-bgra=1 fb-half=2 gpu-addon=1 ci-mps=0 ca-triple-buffer=1 ca-free-wakeup=1"

python3 scripts/build_yudi_boot_image.py \
  --bootshim "$YUDI_ASSETS/BootShim.bin" \
  --uefi-fd "$YUDI_ASSETS/SILICIUM_UEFI_yudi_darwinboot_6g.fd" \
  --stock-dtb "$YUDI_ASSETS/yudi-macos-26C5035r.dtb" \
  --kernel-macho "$YUDI_ASSETS/kernel-stage412k2-prepatched.macho" \
  --adt "$YUDI_ASSETS/kernel-desktop-6g-pure.adt" \
  --root-policies "$YUDI_VROOT_DIR/root-policies.bin" \
  --trustcache "$YUDI_ASSETS/trustcache-desktop-gpu-412d.bin" \
  --data-ramdisk "$YUDI_ASSETS/scratch-data.img" \
  --gpu-addon "$YUDI_ASSETS/desktop-addon-stage412i-a730.bin" \
  --mkbootimg "$YUDI_MKBOOTIMG" \
  --size-mib 192 \
  --kernel-args "$KARGS" \
  --out-dir "$YUDI_OUT_DIR/stage412k2-6g-kbd-lowcpu"
```

### 步骤 4：RAM 引导并验证
```bash
./tools/yudi_safe_boot.sh "$YUDI_OUT_DIR/stage412k2-6g-kbd-lowcpu/boot-yudi-macos-26C5035r.img"
```
约 20–60 秒后，USB-C 双口 CDC 串口上线：
- Port 0 遥测：`python3 tools/yudi_port0.py dpu` / `kbd` / `touch` / `clocks`
- Port 1 SSH：`./tools/yudi_ssh.sh "uptime; ifconfig en0 | head -n 4"`

### 步骤 5：（可选）恢复用户 Data 卷 `tar.gz` 备份
> 注：`tar.gz` 备份仅含可写 Data 卷内容，不能替代步骤 1 的只读 `OS`/`SystemOS`/`App` 卷。

```bash
# 先校验归档完整性
gzip -t "$BACKUP_DIR/yudi-data.tar.gz" "$BACKUP_DIR/yudi-dslocal-etc.tar.gz"

# 通过 USB SSH 解压回 /System/Volumes/Data 并 sync
cat "$BACKUP_DIR/yudi-data.tar.gz" | \
  ./tools/yudi_ssh.sh "sudo -n tar -xpf - -z -C /System/Volumes/Data --exclude='private/var/vm/*' --exclude='Library/Caches/*'"
cat "$BACKUP_DIR/yudi-dslocal-etc.tar.gz" | \
  ./tools/yudi_ssh.sh "sudo -n tar -xpf - -z -C /System/Volumes/Data"
./tools/yudi_ssh.sh "sudo -n sync"
```
