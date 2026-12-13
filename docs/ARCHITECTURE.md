# yudi macOS 27.3 (`26C5035r`) 移植实验室架构与现状

## 1. 四仓关系

| 仓库 | 定位 | 与本仓关系 |
| --- | --- | --- |
| `yudi-port-lab`（本仓） | 公开验证工具链、合成/真机门禁、配置与就绪审计 | 承载所有可复现门禁、探针解析与解锁后收敛流水线 |
| `yudi-evidence` | 2026-12-11 纯文本证据归档（1166 文件） | 提供双源 36 固定保留区、E6、PrePi 硬门、11 门预检与 `VROOTB01` 依据 |
| `uefi-yudi` | SM8475 `yudiPkg` Stage-1 UEFI 候选分叉 | 提供 `MemoryMapLib`（36 保留区并集）与 `SimpleFbDxe` 基底框架 |
| `UniXNU-yudi` | `iPadOS 18.7.10 (22H374)` Stage-1 编译线参考 | 提供 `yudi.dts`、`yudi-memory-sm8475.json` 与 `check-yudi-kernel-probe.py` 参考 |

## 2. macOS 27.3 (`26C5035r`) 与 `owner-signed-root-policies` 技术路线

根据 `yudi-evidence` 盘点，macOS `26C5035r` (`Mac17,11`) profile 本身 `Sealed: No`，不含 `SystemVolume`、APFS 快照或 Apple `system-volume-auth-blob`。因此在 BL 解锁后选择明确的技术分支：

1. **认证模式**：采用上游 `UniXNU` 的 `owner-signed-root-policies`（`VROOTB01` 容器 + 544B 签名策略头 + 逐块哈希校验），**明文区分于 Apple 原生 ARV**。
2. **代码签名红线**：内核侧 `CONFIG_XNU_NATIVE_AES` 保持关闭（arm64e），且严格禁止 `cs_enforcement_disable`、`amfi_get_out_of_my_way`、`cs_library_val_enable=0`、`allow_unauthenticated_root` 等放宽参数（由 `yudi_lab/macos_preflight.py` 自动扫描拦截）。
3. **启动与内存交接链**：
   - `BootShim` -> `PrePi`（`firmware/entry-handoff/`）：取消无条件写入落入 `cdsp_secure_heap` no-map 的旧槽 `PcdDeviceTreeStore (0x83300000)`，改为 Sec 自有变量 `gYudiEntryArg0` 传参并在 `PlatformPeim` 后发布 `mUniXNUEntryArgHobGuid`（`DAEE82E6-8090-4E72-BFB9-78C13CD4E359`）。
   - `MemoryPeim`：界检解析 FDT 与 `/chosen` `linux,initrd-*`，4KiB 扩页确认全含于单条 `EfiConventionalMemory` 行后切出 `EfiReservedMemoryType`。
   - `YudiRuntimeEvidence.h` 编译硬门：真机 `F1–F9` 与 `E6` 未闭合前故意缺席，确保未审 SM8475 PCD（目前 `PcdUefiMemPoolBase` 与 `PcdPrePiStackBase` 在静态表下分别命中 `0x35C0000` 冲突与 `camera_region`）无法静默编出。
   - `SourceStorage`（`firmware/storage/`）：`IOBlockStorageDevice`（`TARGET_OS_OSX=1`）+ `NativeRamBlock` + `YudiStorageStart` 聚合归档。

## 3. 当前就绪账（诚实基线）

- **离线工具与门禁**：`check_memory.py`、`yudi_cli.py`（`e6` / `parse-probe` / `post-unlock` / `preflight` / `root-policies` / `audit`）及 `probe/yudi-probe-v21.c` 宿主测试全部就绪并通过。
- **待真机 `F1–F9` 回填项**：真机 `fastboot getvar all`、`anti` 数值、LUN0 `userdata` 实测 LBA、真机 UEFI 探针 `F1–F9` 转录（真实 DRAM 界、16 动态池落点、真实 GOP 几何与 FB 基址）。
- **待集成构建项**：11 项 `CONFIG_XNU_*` 硬门、`components.include` 组件闭包与 `VROOTB01` 实体策略束。
