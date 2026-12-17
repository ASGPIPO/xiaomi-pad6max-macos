# Xiaomi Pad 6 Max 14 (`yudi`) Fastboot RAM-Boot 可靠性记录 (`v0.0.1`)

## 统计汇总（已验证可用的 6 GiB 镜像，`Stage-4.12d` ～ `4.12k2`）

| 统计口径 | 总次数 | 成功 | 退回 Fastboot | 成功率 |
| :--- | :---: | :---: | :---: | :---: |
| **已验证可用 6 GiB 镜像合计（`4.12d`～`4.12k2`）** | 25 | 21 | 4 | **84.0%** |
| **近期基线系列（`4.12j`～`4.12k2`）** | 7 | 6 | 1 | **85.7%** |
| **其中：重启前先执行 `sudo -n sync` 后（`4.12k2`）** | 3 | 3 | 0 | **100%（样本较小，持续观察）** |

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
