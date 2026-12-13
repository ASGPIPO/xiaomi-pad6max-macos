# yudi 移植实验室

这个项目探索在小米平板 6 Max 14（`yudi` / Snapdragon 8+ Gen 1）上运行 macOS `27.3 (26C5035r)`。首版目标是显示可操作的桌面、支持至少一种输入，并能重启回原系统。本仓提供经过测试的离线/真机采集校验工具链、板级候选配置、只读 UEFI 探针源码与 BL 解锁后的收口流水线；**不提供刷机包、不含厂商闭源二进制与 Apple 系统卷**。

> 当前状态：**小米 Pad 6 Max 14 已完成 Bootloader 解锁**，已切入 `macOS 27.3 (26C5035r)` + `owner-signed-root-policies`（非 Apple 原生 ARV）路线，保持代码签名强制开启。真机 `F1–F9` 实采、11 门配置与 `VROOTB01` 策略束尚未最终闭合前，所有候选配置仍为 `DO NOT BOOT`。

## 仓库结构

- `check_memory.py`、`observed.json`、`expected.json`、`test_memory.py`：离线 JSON 内存窗口比较器与正反测试（含 Python `-O` 模式）。
- `yudi_lab/` & `yudi_cli.py`：零第三方依赖（Python 3.9+）的完整验证工具链：
  - `e6`：基于双源 36 固定 `no-map` + `entry40` + 16 动态区表的 E6 内存冲突与真机 `--runtime` `F1–F9` 校验。
  - `parse-probe`：`yudi-probe-v2/v2.1` 日志严格解析器、FNV-1a/32 逐行校验与 EFI 内存账/GOP 身份核对。
  - `post-unlock`：BL 已解锁后的 `fastboot getvar all` 校验（强制 `product == yudi`、`unlocked == yes`、严格数字 `anti <= 1`、自动脱敏序列号、6-LUN 分区尺寸核对、`userdata` LBA 推算与回退脚本红线审计）。
  - `preflight`：`macOS 27.3 (26C5035r)` 四层配置合并、11 项 `CONFIG_XNU_*` 硬门、`NATIVE_AES` 防呆与签名放宽红线扫描。
  - `root-policies`：`VROOTB01` owner-signed 策略束结构与有序窗口映射校验。
  - `audit`：端到端就绪审计汇总。
- `configs/`：`sm8475_yudi_forbidden.json`、`yudi_ufs_partition_template.json`、`board-macos-26C5035r.toml`、`yudi_macos_26C5035r_defconfig`。
- `probe/`：只读 UEFI 探针 `yudi-probe-v21.c` 与宿主构建 `Makefile`（`clang -DPROBE_HOST_TEST`）。
- `firmware/`：从 `yudi-evidence` 对齐的 PrePi 入口 HOB 与 `YudiRuntimeEvidence.h` 硬门参考（`entry-handoff/`）及 `build-yudi-source-storage.py`（`storage/`）。
- `docs/`：[BL 解锁后真机采集与收口清单](docs/POST_UNLOCK_CHECKLIST.md)、[系统架构与就绪说明](docs/ARCHITECTURE.md)。

## 已通过的进度

| 完成项 | 通过范围 |
| --- | --- |
| BootShim 普通版和双启动版 | 两种配置完成构建 |
| yudi 基础 UEFI | 固件完成重建并枚举 55 个卷内文件 |
| 独立 UniXNU EFI 启动管理器 | 产物完成构建，配置发现与默认回退两个模拟对照通过 |
| DarwinBoot 交接 | QEMU 对照中观察到预期的接口交接及缺件拒绝 |
| 实验 XNU 原生内核和集合 | 两件完成构建、预链接与宿主解析 |
| 实验 Data 副本 | 临时副本的 APFS 只读检查通过，前后摘要一致 |
| UFS 板级参数验证 | 宿主合成测试 17/17 |
| 离线内存窗口检查器 | `test_memory.py` 4/4 自动测试通过（含 `-O` 模式） |
| E6 / 探针 v2.1 / 解锁门禁 / macOS 预检 / VROOTB01 审计 | `tests/` 18/18 自动测试通过（含 `clang -Werror` 编译 `yudi-probe-v21.c` 并通过 FNV-1a/32 闭环） |

基础证据索引见 [yudi-evidence INDEX.md](https://github.com/a414339491-source/yudi-evidence/blob/713d49762b929a5763e55342010b3e57e79fdbab/INDEX.md)。

## 复现与运行

需要 Python 3.9 或更新版本（无第三方依赖），以及 `clang`（可选，用于编译运行 `probe/yudi-probe-v21.c` 宿主测试）：

```sh
python3 check_memory.py observed.json expected.json
python3 -m unittest -v test_memory
python3 -m unittest discover -s tests -t . -v

# 运行各离线门禁与审计
python3 yudi_cli.py e6
python3 yudi_cli.py preflight configs/board-macos-26C5035r.toml configs/yudi_macos_26C5035r_defconfig
python3 yudi_cli.py audit
```

BL 已解锁的真机只读采集与数据回填请按 [docs/POST_UNLOCK_CHECKLIST.md](docs/POST_UNLOCK_CHECKLIST.md) 逐步执行。

## 许可证

本仓原创工具、示例和测试采用 [MIT 许可证](LICENSE)。链接或衍生自其他项目的资料保留各自的许可证。
