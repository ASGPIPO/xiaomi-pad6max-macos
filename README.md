# xiaomi-pad6max-macos (`v0.0.4`)

**Xiaomi Pad 6 Max 14 (`yudi` / Qualcomm SM8475 / Snapdragon 8+ Gen 1) — Bare-Metal macOS 27.3 (`26C5035r`, XNU `12377.121.6`) Porting Lab**

> **Release `v0.0.4` Baseline**: `Stage-4.21b` — **5 GHz Wi-Fi (`QCA6490` / `WCN6855` `ath11k`) auto-connect on boot with race-free `en0` MAC sync**, **modular `scripts/yudi_patches/` architecture** (-63% build script bloat + automated `BOOT_LINE_LENGTH <= 1023` / `ir3-debug=noaliastex` / `MSR 0xd51be228` boot-image safety guards + unit tests), **magnetic keyboard cover lid sleep/wake (`keyboard-hall=1`)**, **30 s keyboard backlight idle auto-sleep**, **responsive 1-finger left / 2-finger right trackpad tap-to-click**, **brightness slider minimum dim floor (`24/2047`)**, **dual-DSI panel ESD monitor (`YudiPanelEsd`)**, plus all `v0.0.3` 9.43 GiB RAM / 120 Hz zero-copy DPU / Adreno 730 Metal GPU / SSH / VNC Screen Sharing milestones.

---

## Legal & Compliance Notice (法律与合规声明)

- **Pure Source / Zero Proprietary Blobs**：本仓库仅包含开源代码、硬件适配补丁、构建脚本与技术文档。**不包含、不托管、不分发**任何 Apple macOS 系统镜像、IPSW、`.dmg`/`.aea`、trustcache、kernelcache、Apple 签名头/密钥，亦不分发小米/高通/联咏/Nanosic 闭源厂商固件或预编译二进制制品。
- **Bring Your Own Files**：所有构建脚本均要求用户自行提供合法获取的本地文件（包括从个人合法拥有的设备提取的硬件固件，并仅做 SHA-256 校验）。
- **Security Intact（安全红线）**：本工程**绝不**禁用或弱化 Code Signing / AMFI / SIP / APFS Seal 校验（明确禁止 `cs_enforcement_disable`、`amfi_get_out_of_my_way`、`allow_unauthenticated_root` 与 `CONFIG_XNU_NATIVE_AES`）。
- **Research & Trademarks**：本项目仅用于个人硬件互操作与操作系统底层研究，与 Apple Inc.、Xiaomi Inc.、Qualcomm Incorporated 无任何关联或背书关系。用户须自行遵守所在地区法律及各软件许可协议（包括 Apple macOS 软件许可协议）。详见 [NOTICE](NOTICE)。

---

## `v0.0.3` 硬件与实测基线（Hardware Matrix & Benchmarks）

### 已打通与实测指标（实机 `yudi` 12 GB SKU，10 GiB 高位单跨度窗口 → **`9.43 GiB` / `10.13 GB` 可用内存**）

| 子系统 | 状态 | 实测数据与说明 |
| :--- | :---: | :--- |
| **可用内存（12 GB LPDDR5 实机）** | 正常 | `Stage-4.12m` 将 4 KiB 启动页表池扩至 `32` 页并开放整个干净高位 DRAM `[0x800000000, 0xA80000000)`（自动挖空 `HYP Reserved`），`hw.memsize = 10,125,049,856`（**`9.43 GiB` / `10.13 GB`**，较 6 GiB 窗口净增 `+66%`）；开机后纯空闲 **`4.26 GiB`**、内存压缩 **`0 B`** |
| **显示管线（DPU 8.0.5 `0x80050000`）** | 正常 | `2880×1800` **真 120 Hz**（`per≈8.3 ms`），`NSScreen.maximumFramesPerSecond = 120`，**100% 零拷贝硬件直出**（`cp=0, fb=0, slow=0`，SMMU Bank 3 `0` fault）；无 VNC 实测桌面窗口拖拽 **`92.2 FPS`**、毛玻璃窗口拖拽 **`86.7 FPS`** |
| **硬件背光（双 KTZ8866 @ QUP0 SE1 / SE5）** | 正常 | `Stage-4.12l/m` 接入原生 `AppleARMBacklight` / `corebrightnessd` / 系统亮度滑块；实机滑块肉眼验证 **1,421 次平滑调光无闪烁、4,904 次双芯片 I2C 0 错误**，拉到最低物理关背光，空闲 CPU 0% |
| **GPU（Adreno 730v3 `0x07030002` + Metal Turnip）** | 正常 | 862 MHz (`gpu-perf=10`, `bw=9`)；防折叠 FP32 算力 **1,731.5 GFLOPS**（峰值 98.1%）；全屏合成 **398.3 FPS**；全屏 25-tap 毛玻璃 **294.6 FPS**；显存 Blit **51.21 GB/s**；**P0-1 已修复 OpenGL-on-Metal (`MTLGPUFamilyApple5`) 断言崩溃**，`CGLQueryRendererInfo err=0`，**Safari / Photos / 动态壁纸扩展 / 屏幕共享** 全部正常运行 |
| **CPU（SM8475 4×A510 + 3×A710 + 1×X2）** | 正常 | 8 核全在线，3 簇 EPSS 调频（最高 `2.02 / 2.75 / 3.19 GHz` + L3 `1.80 GHz` + DDR Tier-2）；单核 `memcpy` `7.19–7.94 GB/s`（`14.4–15.8 GB/s R+W`）；8 核 SHA-256 `5,505 MB/s` |
| **系统空闲功耗与调度** | 正常 | 空闲 `kernel_task` 稳定在 **`5.8%–5.9%`**（`WindowServer 1.4%`，`keyboard` 线程 `0.55%`），待机温度 `27.5–35.6 °C` |
| **触摸屏（Novatek NT36532 SPI4）** | 正常 | `28800×18000` 1:1 精准映射（四角对称偏差 `3–6 mm` 正常指腹半径，插线/电池态一致，15 分钟静置 0 漂移） |
| **磁吸键盘 & 触控板（Nanosic 803 I2C）** | 可用 | `ShengKeyboardCover` (`5593:163`) 自动注册，实测 `1,915` 条 HID 报告 `0` 失败、`0` 丢键；触控板以相对指针+滚轮工作（无 Apple 原生多指手势） |
| **USB-C 调试、网络与投屏** | 正常 | 自研轮询双口 USB2 CDC-ACM（Port 0 实时内核串口 + Port 1 直通本机 `sshd`），支持零按键 `reboot fastboot`、`ethernet=1`（`en0`），以及经 SSH 隧道 + [yudi_vnc_bridge.py](tools/yudi_vnc_bridge.py) 接入 macOS 原生屏幕共享（VNC） |
| **存储与安全** | 正常 | Native UFS 持久化 APFS Data 卷（`data-persist=2`，顺序读取 ~`1,275 MB/s`），SIP `enabled`，AMFI/CS 完整开启，SMMU 0 fault |
| **下一阶段规划** | 开发中 | **ADSP + PMIC GLINK 真实电池电量（状态栏电量与充电状态）**、AudioReach 机身扬声器音频、WCN6855 Wi-Fi/BT、Apple 原生多指触控手势。详见 [原生体验差距与路线图](docs/NATIVE_EXPERIENCE_GAP_AND_ROADMAP.md) |

---

## 仓库结构

- `package/`：核心驱动源码
  - `YudiTouchProbe.cpp`：SM8475 QUP0 SE4 SPI4 + Novatek NT36532 触控驱动（`BSD-2-Clause-Patent`）
  - `YudiUsbCdc.cpp`：DWC3 轮询双口 USB2 CDC-ACM（Port 0 控制台/遥测 + Port 1 `sshd` 桥接，`BSD-2-Clause-Patent`）
- `patches/`：`yudi-a730-errata.patch`（Mesa Turnip Adreno 730v3 勘误补丁）
- `scripts/`：板级内核/显示/Adreno730/启动镜像/`userdata-root.img` 纯开源构建脚本
- `tools/`：宿主机零持久化调试与诊断工具（[yudi_port0.py](tools/yudi_port0.py)、[yudi_cdc_pipe.py](tools/yudi_cdc_pipe.py)、[yudi_ssh.sh](tools/yudi_ssh.sh)、[yudi_safe_boot.sh](tools/yudi_safe_boot.sh)、[yudi_vnc_bridge.py](tools/yudi_vnc_bridge.py)、[yudi_touch_diag.py](tools/yudi_touch_diag.py)、[yudi_cpu_diag_collect.sh](tools/yudi_cpu_diag_collect.sh)）
- `configs/`：`sm8475_yudi_forbidden.json`、`board-macos-26C5035r.toml`、`yudi-macos-26C5035r.dts`、`yudi-adreno730-hw.json`、`yudi_macos_26C5035r_defconfig`
- `firmware/`：UEFI PrePi/MemoryInitPeiLib 入口交接参考与 UFS 源存储构建脚本
- `probe/`：只读 UEFI 探针 `yudi-probe-v21.c`
- `yudi_lab/` & `tests/`：离线内存窗口、探针解析、解锁门禁、配置预检与策略束结构测试套件
- `docs/`：
  - [原生体验全面检查与优化路线图](docs/NATIVE_EXPERIENCE_GAP_AND_ROADMAP.md)
  - [从零重建并恢复备份操作手册](docs/REBUILD_AND_RESTORE.md)
  - [Fastboot 引导成功率与早期启动竞态记录](docs/BOOT_RELIABILITY_LOG.md)
  - [BL 解锁后真机采集清单](docs/POST_UNLOCK_CHECKLIST.md) & [系统架构说明](docs/ARCHITECTURE.md)

---

## 快速自检（无第三方依赖，Python 3.9+）

```sh
python3 check_memory.py observed.json expected.json
python3 -m unittest -v test_memory
python3 -m unittest discover -s tests -t . -v

python3 yudi_cli.py e6
python3 yudi_cli.py preflight configs/board-macos-26C5035r.toml configs/yudi_macos_26C5035r_defconfig
python3 yudi_cli.py audit
```

## 许可证

本仓原创脚本、工具、配置与文档采用 [MIT 许可证](LICENSE)；内核驱动与 UEFI 衍生代码采用 `BSD-2-Clause-Patent`，完整第三方归属与声明见 [NOTICE](NOTICE)。
