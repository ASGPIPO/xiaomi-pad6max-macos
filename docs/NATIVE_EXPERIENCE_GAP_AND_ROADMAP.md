# 小米平板 6 Max 14 (`yudi`) vs 原生 Apple Silicon Mac 全面对比与优化路线图 (`v0.0.2`)

> 本文基于 `Stage-4.12k2` 全系统只读基线与 **`Stage-4.12l + P0-1 + P0-2`** 实机验证结果更新，严格区分 **【证据】** 与 **【推测】**。

---

## 一、全子系统现状对比表（`yudi` macOS 27.3 vs 原生 Apple Silicon Mac）

| 维度 | 原生 Apple Silicon Mac | `yudi` (`v0.0.2`) 现状（**【证据】**） | 差距评级 |
| :--- | :--- | :--- | :---: |
| **显示输出与背光控制** | 120 Hz ProMotion 动态刷新、背光平滑调节、休眠秒唤醒 | `2880×1800` **真 120 Hz 零拷贝硬件直出**（无 VNC 拖拽 **`92.2 FPS`**、毛玻璃 **`86.7 FPS`**，`cp=0, fb=0, slow=0`）；**P0-2 已完成双 KTZ8866 (`QUP0 SE1/SE5`) 硬件背光接入 `AppleARMBacklight`**，`DisplayServicesSetBrightness` 双向验证 `0` 错误；仍需完成息屏唤醒联动验证 | **已完成核心 / 持续打磨** |
| **GPU / Metal / OpenGL 兼容** | Metal + AppleMetalGLRenderer 完整支持，Safari / Photos / 屏保稳定 | 纯 Metal 满血（**1,731.5 GFLOPS** / 合成 398 FPS / 毛玻璃 295 FPS）；**P0-1 已在 `NativeBridgeMetalFrontend.mm` 对 `AppleMetalOpenGLRenderer` 暴露 `MTLGPUFamilyApple5 (1005)`**，`CGLQueryRendererInfo err=0, nrend=2`，**Safari、Photos、WallpaperAerialsExtension、ScreensharingAgent (VNC)** 全部稳定运行 | **已修复（v0.0.2）** |
| **系统服务与后台噪音** | 原生 SEP / CoreBrightness / Spotlight 协同，无反复崩溃进程 | 无 Apple SEP，`seputil` 每 10 秒被拉起失败一次并在 `dmesg` 刷屏 `DYLD shared region unnest`；`CacheDeleteExtension`、`spotlightknowledged.updater` 偶发崩溃；`PMRD: power event 14` 由定时 `caffeinate` 循环每 90 秒触发 | **P0** |
| **引导可靠性** | 100% 冷启/重启稳定 | 已知可用 6 GiB 镜像 `fastboot boot` 成功率 **21 / 25 = 84.0%**（近期 `4.12j–4.12k2` 为 **6 / 7 = 85.7%**）；偶发早期启动停在 `warning: arc4random not implemented` 附近退回 fastboot（重启前执行 `sync` 后连续 3/3 一次成功） | **P1** |
| **音频（扬声器 / 麦克风）** | 多扬声器 + 阵列麦 + 空间音频 | `system_profiler SPAudioDataType` 显示 **0 个音频设备**（Qualcomm LPASS / WSA883x 功放 / ADSP 驱动未移植） | **P1** |
| **网络（Wi-Fi / 蓝牙）** | Wi-Fi 6E + 蓝牙 5.3 + 隔空投送/接力 | `Wi-Fi (en0): Status Off`、`Bluetooth: State Off (APPLE_VIRTUAL)`，当前仅靠 USB-C CDC 隧道与虚拟 `en0` 通信（Qualcomm WCN6855 PCIe 驱动未移植） | **P1** |
| **电源与电池管理** | 实时电量/充电状态/低电量模式/合盖真休眠 | `pmset -g batt` 仅显示 `AC Power`，无 `AppleSmartBattery`（PM8350B 电量计未接入）；无真正 S3/S0ix 深度休眠 | **P1** |
| **键盘 & 触控板交互** | <2 ms 低延迟 + Apple 原生多指手势（调度中心/捏合/惯性滚动） | 磁吸键盘 0 丢键（`in=1915 fail=0`），但有约 `8–13 ms` 轻微打字延迟（轮询 `IOSleep` 所致）；触控板以 `NATIVE_COVER_POINTER=1`（普通指针+滚轮）工作，**无 Apple 原生多指手势**（macOS 仅对 Apple `AppleMultitouchDevice` 提供手势识别） | **P2** |
| **触摸屏** | （Mac 无触摸屏） | `28800×18000` 1:1 映射精准，四角偏差 `3–6 mm`，插线/电池态一致，15 分钟静置 0 漂移；仅绝对点击，无多指系统手势 | **良好** |
| **可用内存** | 完整物理内存 | 平板物理内存 **12 GB**，当前 6 GiB 窗口仅启用 **`5.68 GiB`**（`hw.memsize=6098518016`），多开应用容易触发 VM 压缩器降速 | **P2** |
| **摄像头 / 传感器 / USB Host** | 摄像头 + 环境光 + 完整 USB-C Host/DP-Alt | `SPCameraDataType` / `SPUSBDataType` 为空；USB-C 当前固定为 Device 侧双口 CDC 调试模式，未支持 Host 外设与 DP-Alt 外接显示器 | **P3** |
| **安全与基础内核** | SIP + AMFI + CS + Secure Enclave | **SIP `enabled`**、AMFI/Code Signing 完整保留、SMMU 0 fault、8 核全在线、空闲 `kernel_task=6.1%` | **达标** |

---

## 二、按优先级排列的下一步优化方向（通往“准原生体验”）

### P0（直接决定“能不能像一台正常 Mac 一样用起来”）
1. **修复 OpenGL-on-Metal 断言崩溃（解锁 Safari / Photos / 动态壁纸）**
   - **【证据】**：`Safari` 与 `WallpaperLegacyExtension` 崩溃栈完全一致：`CGLQueryRendererInfo/CGLChoosePixelFormat → gldCreateDevice → GLDDeviceRec::init → MTLReleaseAssertionFailure`。
   - **【推测】**：`AppleMetalGLRenderer` 初始化时查询了某个 Adreno Turnip Metal 插件尚未实现或返回异常值的设备能力属性（如某项 pixel format / feature set / registry ID）。只要在 Metal 插件侧补齐该查询项，Safari、Photos、动态壁纸扩展将一并恢复可用。
2. **定位闲置黑屏根因 + 接入 KTZ8866 硬件背光控制**
   - **【证据】**：运行 1 小时 22 分钟后屏幕变黑，但 SSH 与 `dpu 120Hz` 仍完全存活（`CGDisplayIsAsleep=0`），说明不是内核崩死，而是背光/显示电源状态或每 90 秒 `caffeinate -t 60; sleep 30` 空档触发了息屏/黑帧。
   - **方向**：取消有 30 秒空档的轮询脚本改用常驻单进程 `caffeinate -d -i -s`（不每 90 秒反复触发 `PMRD`），并在内核暴露只读/可控的 KTZ8866 背光亮度接口给 macOS 亮度滑块与唤醒回调。
3. **清理 `seputil` 每 10 秒无效重试噪音**
   - **【证据】**：`dmesg` 显示 `seputil` 每 10 秒拉起一次并触发 `DYLD shared region unnest`。
   - **方向**：在只读评估确认无副作用后，处理无效 SEP 轮询源，降低后台唤醒与内存碎片。

### P1（补齐日常笔记本核心硬件能力）
4. **联网方案（USB-C 网络共享 / RNDIS-ECM 或 WCN6855 Wi-Fi）**
   - **近期最快落地方案**：利用现有 `ethernet=1` / USB-C CDC 通道或标准 USB-NCM 打通宿主机共享上网，让 Safari/终端直接联网；
   - **远期原生方案**：研究 SM8475 PCIe + WCN6855 Wi-Fi/BT 驱动移植（难度高，独立里程碑）。
5. **USB-C 音频 / 机身扬声器评估**
   - 短期可优先评估外接 USB-C DAC 音频（需 USB Host 模式），长期再评估 Qualcomm ADSP/LPASS 机身 8 扬声器。
6. **电池电量计（PM8350B）只读上报**
   - 将真实电池百分比、电压、电流、充放电状态上报给 `IOPMPowerSource`，使 macOS 状态栏显示真实电量并支持正确的电源策略。
7. **早期启动竞态（84% → 99%+）**
   - 持续通过 [BOOT_RELIABILITY_LOG.md](BOOT_RELIABILITY_LOG.md) 记录每次重启，排查 `warning: arc4random not implemented` 附近多核/中断初始化竞态。

### P2（体验打磨：更接近原生 MacBook 质感）
8. **磁吸键盘触控板原生手势（`AppleMultitouchDevice` 模拟层）**
   - **【证据】**：Nanosic 803 硬件本身已上报多指触控原始坐标（`tp_range=[478..2590, 0..1550]`），只是 macOS 端当前降级为 `NATIVE_COVER_POINTER=1`。
   - **方向**：参考开源 `VoodooI2C` / `AppleMultitouch` 架构，将多指触摸帧转换为 macOS 原生手势事件（双指平滑惯性滚动、捏合缩放、三指调度中心/切桌面）。
9. **磁吸键盘打字延迟优化（`8–13 ms` → `<2 ms`）**
   - 后续单独评估 SPI 358 中断驱动 I2C（当前按要求暂缓）。
10. **扩展内存窗口（6 GiB → 8–10 GiB）**
    - 在严格通过 E6 禁区校验与真机 `F1–F9` 内存账的前提下，释放更多物理内存（平板为 12 GB SKU），彻底消除多任务下的 VM 压缩抖动。
