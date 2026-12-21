<p align="center">
  <a href="https://github.com/UniXNU/UniXNU"><img alt="Upstream UniXNU" src="https://img.shields.io/badge/upstream-UniXNU-111111?logo=github&logoColor=white"></a>
  <a href="#硬件支持进度"><img alt="Device" src="https://img.shields.io/badge/device-Xiaomi%20Pad%206%20Max%2014%20(yudi)-FF6900"></a>
  <a href="#硬件支持进度"><img alt="SoC" src="https://img.shields.io/badge/SoC-Snapdragon%208+%20Gen%201%20(SM8475)-3253DC"></a>
  <a href="#硬件支持进度"><img alt="OS" src="https://img.shields.io/badge/OS-macOS%2027.3%20(26C5035r)-0A84FF"></a>
  <a href="#赞赏支持"><img alt="Sponsor" src="https://img.shields.io/badge/sponsor-WeChat-07C160?logo=wechat&logoColor=white"></a>
</p>

# xiaomi-pad6max-macos (`v0.0.4`)

**Xiaomi Pad 6 Max 14（`yudi` / Qualcomm SM8475 / Snapdragon 8+ Gen 1 / 12 GiB LPDDR5）裸机运行 macOS 27.3（`26C5035r`，XNU `12377.121.6`）的开源硬件移植工程。**

> **工程说明：** 本仓库仅托管纯开源板级驱动、SM8475 硬件补丁模块（`scripts/yudi_patches/`）、构建打包脚本、测试套件与架构文档。所有实机验证过的状态与仅主机编译/待实测项目均严格区分，不托管任何 Apple 系统文件或厂商闭源固件。

**最新实机里程碑（`v0.0.4` / `Stage-4.21b`）：**
- **5 GHz Wi-Fi（`QCA6490` / `WCN6855` `ath11k`）开机自动回连 + 无竞态 `en0` MAC 同步**（真实 DHCP 与 HTTPS 收发已验证）
- **模块化补丁架构重构**（`build-yudi-legacy-display-27.py` 缩减 63%，拆分为 `scripts/yudi_patches/` 独立子系统模块 + `BOOT_LINE_LENGTH <= 1023` / `ir3-debug=noaliastex` / `MSR 0xd51be228` 三道自动构建守护 + 6 项单元测试全过）
- **磁吸键盘合盖休眠 / 开盖唤醒（`keyboard-hall=1`）**、**键盘背光 30 秒空闲自动休眠**、**触控板轻点点击优化**、**系统亮度滑块最低亮度防熄灭保护（`24/2047`）**
- 继承 `v0.0.3` 全部实机基线：**`9.43 GiB` 可用内存**、**`2880×1800` 真 120 Hz 零拷贝 DPU**、**Adreno 730v3 Metal GPU（`1,731.5 GFLOPS` / 桌面拖拽 `92.2 FPS`）**、**原生背光滑块**、**双口 USB-C 调试串口 / SSH / 屏幕共享**。

---

## 硬件支持进度

已上机实测通过的功能与开发/适配中的功能严格分开标注。

| 子系统 | 状态 | 实测数据与技术说明 |
| --- | :---: | --- |
| **启动与内存（12 GiB SKU）** | 实机验证 | 10 GiB 高位单跨度窗口（自动挖空 `HYP Reserved`），`hw.memsize = 10,125,049,856`（**`9.43 GiB`** 可用内存），开机空闲 `4.26 GiB`，内存压缩 `0 B` |
| **GPU（Adreno 730v3 + Metal）** | 实机验证 | `862 MHz`（`gpu-perf=10`, `bw=9`）；FP32 实测 **`1,731.5 GFLOPS`**，全屏合成 **`398.3 FPS`**，25-tap 毛玻璃 **`294.6 FPS`**，显存 Blit **`51.21 GB/s`**；已修复 OpenGL-on-Metal 断言崩溃 |
| **显示管线（DPU 8.0.5）** | 实机验证 | `2880×1800` **真 120 Hz** 100% 零拷贝硬件直出（`cp=0, fb=0, slow=0`，SMMU Bank 3 `0` fault）；无 VNC 窗口拖拽 **`92.2 FPS`**；双 DSI 面板 ESD 自愈（`YudiPanelEsd` + DSC 1.1 PPS）联调中 |
| **硬件背光（双 KTZ8866）** | 实机验证 | 接入原生 `AppleARMBacklight` / `corebrightnessd` / 系统亮度滑块；支持最低亮度保护（`24/2047` 不熄灭）与合盖熄屏，双芯片 I2C 0 错误 |
| **Wi-Fi（QCA6490 / WCN6855）** | 实机验证 | `ath11k` 5 GHz 开机自动连接、无竞态 `en0` MAC 同步、真实 DHCP 与持续 HTTPS 流量稳定；附 `tools/yudi_perf_tune.sh` 一键关闭 IPv6 优化首包延迟 |
| **CPU 调频与温控（SM8475）** | 实机验证 | 8 核全在线（4×A510 + 3×A710 + 1×X2），3 簇 EPSS 调频（最高 `3.19 GHz`）+ L3 `1.80 GHz` + DDR Tier-2；空闲 `kernel_task ~5.8%`，待机 `27.5–35.6 °C` |
| **触摸屏（Novatek NT36532）** | 实机验证 | QUP0 SE4 SPI4 `28800×18000` 1:1 精准映射，插线/电池态一致，15 分钟静置 0 漂移 |
| **磁吸键盘 & 触控板（Nanosic 803）** | 实机验证 / 升级中 | `ShengKeyboardCover` 键盘 0 丢键、30 s 背光休眠、磁吸合盖休眠/开盖唤醒已实测；Apple 原生 `Magic Trackpad 2`（Frame `0x31`）多指手势驱动开发中 |
| **USB-C 调试、存储与安全** | 实机验证 | 自研轮询双口 USB2 CDC-ACM（Port 0 控制台 + Port 1 `sshd`）、Native UFS APFS 持久化（~`1,275 MB/s`）、SIP / AMFI / CS 完整开启 |
| **视频硬解 / 硬编（VideoToolbox）** | 开发中 | SM8475 Venus / Iris2（`0xaa00000`, `vpu20_4v`, SID `0x2180`, carveout `0x85700000`）：目标打通 **H.264 / HEVC / VP9 / AV1 4K VideoToolbox 硬解硬编 + Metal 零拷贝合成**（含动态壁纸） |
| **环境光传感器（ALS）** | 规划中 | SM8475 SSC/SLPI 传感器通道挂载至 macOS 自动亮度调节 |
| **实体按键（音量 / 电源键）** | 开发中 | PMK8350 PON（Power / Vol-）+ PM8350 GPIO6（Vol+）适配 SM8475 PDC v2.7（`0x20700`）中断使能 |
| **ADSP 音频 / 麦克风 / 电量 / 蓝牙** | 规划中 | PMIC GLINK 真实电池电量、AudioReach 扬声器/麦克风、WCN6855 蓝牙与 Wi-Fi 共存 |

---

## 仓库结构

- `package/`：板级内核驱动源码
  - `YudiTouchProbe.cpp`：SM8475 QUP0 SE4 SPI4 + Novatek NT36532 触控驱动
  - `YudiUsbCdc.cpp`：DWC3 轮询双口 USB2 CDC-ACM（Port 0 控制台/遥测 + Port 1 `sshd` 桥接）
  - `YudiPanelEsd.cpp` / `YudiDsiPacket.h` / `YudiPanelM80Init.h`：双 DSI 面板 ESD 监测与自愈引擎
- `scripts/`：构建与安全守护脚本
  - `scripts/yudi_patches/`：按子系统拆分的 SM8475 / `yudi` 模块化补丁（`keyboard.py`、`backlight.py`、`usb_dwc3.py`、`cpufreq_thermal.py`、`adsp.py`）
  - `build-yudi-legacy-display-27.py`、`build-yudi-adreno730-kits.py`、`build_yudi_boot_image.py`（内置 3 道防错守护）、`patch_yudi_adt.py`（无损 ADT 补丁工具）
- `patches/`：`yudi-a730-errata.patch`（Mesa Turnip Adreno 730v3 勘误补丁）
- `tools/`：宿主机零持久化调试、投屏与性能优化工具（`yudi_port0.py`、`yudi_ssh.sh`、`yudi_vnc_bridge.py`、`yudi_perf_tune.sh`、`yudi_browser_gpu.sh` 等）
- `configs/` / `firmware/` / `probe/` / `tests/`：板级配置、UEFI 交接脚本、只读探针与自动化测试套件
- `docs/`：[原生体验路线图](docs/NATIVE_EXPERIENCE_GAP_AND_ROADMAP.md)、[重建与恢复手册](docs/REBUILD_AND_RESTORE.md)、[启动可靠性记录](docs/BOOT_RELIABILITY_LOG.md)、[系统架构说明](docs/ARCHITECTURE.md)

---

## 快速自检（Python 3.9+，零第三方依赖）

```sh
python3 -m unittest discover -s tests -t . -v
python3 yudi_cli.py preflight configs/board-macos-26C5035r.toml configs/yudi_macos_26C5035r_defconfig
python3 yudi_cli.py audit
```

---

## 合规与安全声明

- **Pure Source / Zero Proprietary Blobs**：本仓库严格排除 Apple macOS 系统文件（IPSW / DMG / `.aea` / trustcache / kernelcache）、小米/高通/联咏/Nanosic 闭源固件、编译生成的启动镜像（`*.img`）、本机根卷策略、`unique_chip_id`、SSH 私钥与任何个人路径/局域网凭据。
- **Bring Your Own Files**：所有构建脚本均要求用户自行提供合法获取的本地文件，并仅做 SHA-256 校验。
- **Security Intact（安全红线）**：绝不弱化或禁用 Code Signing / AMFI / SIP / APFS Seal（禁止 `cs_enforcement_disable`、`amfi_get_out_of_my_way`、`CONFIG_XNU_NATIVE_AES`）。详见 [NOTICE](NOTICE)。

---

## 致谢

本项目深度受益于以下开源项目与社区探索：

- [UniXNU](https://github.com/UniXNU/UniXNU) 及 [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) 核心团队
- [unixnu-huanmeng](https://github.com/zus12873/unixnu-huanmeng) 在 macOS 27.3 工程化、显示/触控与多子系统上的持续推进
- [onepluspad-2pro-macos](https://github.com/yzddmr6/onepluspad-2pro-macos) 在模块化架构与原生多点触控板上的开源实践
- [macOS-DroidVM](https://github.com/Droid-VM/macOS-DroidVM) 与 [CrossDarwin](https://github.com/CrossDarwin) 社区

---

## 赞赏支持

如果本项目对你的 ARM64 / Qualcomm 移植探索有所帮助，欢迎扫码请我喝杯咖啡。

<p align="left">
  <img src="docs/assets/wechat_sponsor.jpg" alt="微信赞赏码" width="260">
</p>

## 许可证

本仓原创脚本、工具、配置与文档采用 [MIT 许可证](LICENSE)；内核驱动与 UEFI 衍生代码采用 `BSD-2-Clause-Patent`，完整第三方归属见 [NOTICE](NOTICE)。
