# Xiaomi Pad 6 Max 14 (`yudi`) Fastboot RAM-Boot 可靠性记录 (`v0.0.2`)

## 统计汇总（已验证可用的 6 GiB 镜像，`Stage-4.12d` ～ `4.12l`）

| 统计口径 | 总次数 | 成功 | 退回 Fastboot | 成功率 |
| :--- | :---: | :---: | :---: | :---: |
| **已验证可用 6 GiB 镜像合计（`4.12d`～`4.12l`）** | 29 | 24 | 5 | **82.8%** |
| **近期基线系列（`4.12j`～`4.12l`）** | 11 | 9 | 2 | **81.8%** |
| **其中：先 `sync` 后经干净 Fastboot 启动（`4.12k2`～`4.12l`）** | 6 | 5 | 1 | **83.3%**（`4.12l` 连续 2/2 在 **`T+17s`** 一次成功） |

## 早期启动偶发退回 Fastboot 现象分析

- **【证据】**：历史上 5 次有屏幕照片的早期退回 Fastboot（含同镜像重试即成功的 `stage412d-6g-a730mesa`）全部在完成 8 核 `processor_init`、FIPS、AMFI、TrustCache 加载后，停在同一位置：
  `IOCPUInterruptController: not registry member at registerService()` → `warning: arc4random not implemented` → `rning: arc4rand█`，随即黑屏退回 Fastboot，未枚举 USB CDC，Data 卷无 panic 落盘。
- **【证据】**：`stage412k2` 首次引导失败时（重启前未执行 `sync`）同样未达 USB CDC、Data 卷无 panic 文件；同一镜像（SHA-256 `da20b2686c3a...`）后续 3 次连续一次成功（最新一次 `T+17s` 即上线 USB CDC）。
- **【推测】**：属于 XNU 早期中断/多核初始化阶段的偶发竞态，列为 `v0.0.1` 之后的 P1 稳定性排查项。

## 近期逐次记录（`4.12j` ～ `4.12k2`）

| 时间（+08:00） | 镜像 | SHA-256 前 12 位 | 结果 | 备注 |
| :--- | :--- | :--- | :---: | :--- |
| 2026-12-17 17:43:43 | `stage412j-6g-dpu-kbd`（回退基线） | `abd316d2a67d` | `OK` | 一次上线，DPU 120Hz + 磁吸键盘 |
| 2026-12-17 19:17:43 | `stage412k-6g-kbd-lowcpu` | — | `OK` | 一次上线，`kernel_task=15.9%` |
| 2026-12-17 19:36:29 | `stage412k2-6g-kbd-lowcpu` | `da20b2686c3a` | `FAIL_TO_FB` | 未达 USB CDC、无 panic、无屏拍；重启前未 `sync` |
| 2026-12-17 19:39:42 | `stage412k2-6g-kbd-lowcpu` | `da20b2686c3a` | `OK` | 同镜像重试一次成功，`kernel_task=6.1%`, `keyboard=0.55%` |
| 2026-12-17 19:43:54 | `stage412k2-6g-novsync`（对照组 B） | `21ea317a48c9` | `OK` | 一次成功，`maxFps=60` |
| 2026-12-17 19:49:53 | `stage412k2-6g-kbd-lowcpu` | `da20b2686c3a` | `OK` | 先 `sync` 后一次成功，稳定运行 1h22m |
| 2026-12-17 21:14:31 | `stage412k2-6g-kbd-lowcpu` | `da20b2686c3a` | `OK` | `yudi_safe_boot.sh` 先 `sync` 后 **`T+17s`** 上线 USB CDC |
| 2026-12-17 23:24:10 | `stage412k2-6g-p01-ogl`（P0-1 Metal/OpenGL 修复） | `07590293e0bb` | `FAIL_TO_FB` | 长时运行/黑屏重启后首次引导于 `T+51s` 退回 Fastboot |
| 2026-12-17 23:25:42 | `stage412k2-6g-p01-ogl`（同镜像重试） | `07590293e0bb` | `OK` | 干净 Fastboot 重试 **`T+17s`** 上线；`CGLQueryRendererInfo err=0`，VNC/Safari/Photos 全通 |
| 2026-12-17 23:51:30 | `stage412l-6g-p01-bl0`（P0-2 背光只读+手动验收） | `e0652be89e64` | `OK` | 一次 **`T+17s`** 上线；双 KTZ8866 7/7 寄存器一致，手动写回 0 错误 |
| 2026-12-17 23:55:20 | `stage412l-6g-p01-bl1`（P0-2 原生亮度控制+P0-1） | `683b71a9e302` | `OK` | 一次 **`T+17s`** 上线；`AppleARMBacklight` + `DisplayServicesSetBrightness` 0 错误 |
| 2026-12-18 08:35:45 | `stage412l-6g-p01-bl1`（滑块肉眼验证） | `683b71a9e302` | `OK` | 一次 **`T+17s`** 上线；1,421 次滑块调光无闪烁 0 错误 |
| 2026-12-18 08:45:15 | `stage412l-6g-p01-bl1`（回稳基线） | `683b71a9e302` | `OK` | 连续 3/3 一次 **`T+17s`** 上线 |
| 2026-12-18 09:14:40 | `stage412m-9g-p01-bl1`（32 页启动表，9 GiB 单窗） | `9210db4980d7` | `OK` | 一次 **`T+18s`** 上线；`hw.memsize=8.68 GiB (9.32 GB)`，空闲 2.53 GiB，压缩 0 B |
| 2026-12-18 09:16:20 | `stage412m-10g-p01-bl1`（10 GiB 高位全开，自动挖空 HYP） | `85f9d3939e98` | `OK` | 一次 **`T+18s`** 上线；`hw.memsize=9.43 GiB (10.13 GB)`，空闲 4.26 GiB，压缩 0 B，空闲 `kernel_task=5.9%` |
