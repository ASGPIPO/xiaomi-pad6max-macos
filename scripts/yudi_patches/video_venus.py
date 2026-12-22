"""SoC-level (SM8475 / yudi) Venus / Iris2 VPU clock controller & platform patches.

All register offsets verified verbatim against Linux mainline:
- drivers/clk/qcom/gcc-sm8450.c (GCC_VIDEO_AHB=0x42004, XO=0x42028, AXI0=0x42018)
- drivers/clk/qcom/videocc-sm8450.c (sm8475_video_cc_pll0_config / pll1_config = Lucid OLE;
  Mvs0cGdscr=0x804c, Mvs0cCbcr=0x8064, Mvs0cDiv=0x806c, Mvs0Gdscr=0x809c, Mvs0Cbcr=0x80b0,
  Mvs0Div=0x80b8, AhbCbcr=0x80e4, XoCbcr=0x8114, SleepCbcr=0x8130)
- Stock yudi capep.dts (qcom,msm-vidc-iris2 @ 0x0aa00000, video_cc @ 0x0aaf0000, SPI 174,
  PAS ID 9, vpu20_4v.mbn, CMD_DB 0x80860000, carveout 0x85700000/7 MiB, SMMU SID 0x2180/0x2580)
"""

VIDEO_CC_REPLS = [
    (
        '    GccVideoAhbCbcr = 0x32004, GccVideoXoCbcr = 0x32030, GccVideoAxi0Cbcr = 0x32018,',
        '    GccVideoAhbCbcr = 0x42004, GccVideoXoCbcr = 0x42028, GccVideoAxi0Cbcr = 0x42018,',
    ),
    (
        '    Mvs0cGdscr = 0x804c, Mvs0Gdscr = 0x80a4,\n'
        '    Mvs0cCbcr = 0x8064, Mvs0cDiv = 0x8070,\n'
        '    Mvs0Cbcr = 0x80b8, Mvs0Div = 0x80c4,\n'
        '    AhbCbcr = 0x80f4, XoCbcr = 0x8124, SleepCbcr = 0x8140,',
        '    Mvs0cGdscr = 0x804c, Mvs0Gdscr = 0x809c,\n'
        '    Mvs0cCbcr = 0x8064, Mvs0cDiv = 0x806c,\n'
        '    Mvs0Cbcr = 0x80b0, Mvs0Div = 0x80b8,\n'
        '    AhbCbcr = 0x80e4, XoCbcr = 0x8114, SleepCbcr = 0x8130,',
    ),
    (
        'static const uint32_t mvs0_rates[] = {720000000u, 1014000000u, 1098000000u, 1332000000u, 1600000000u};',
        'static const uint32_t mvs0_rates[] = {576000000u, 720000000u, 1014000000u, 1098000000u, 1332000000u};',
    ),
]

VIDEO_PROBE_REPLS = [
    (
        'constexpr uint64_t kVpu = QCOM_IRIS_BASE, kRsc = 0x17a20000, kCmdDb = 0x81c60000, kCarveout = 0x9bb00000;',
        'constexpr uint64_t kVpu = QCOM_IRIS_BASE, kRsc = 0x17a20000, kCmdDb = 0x80860000, kCarveout = 0x85700000;',
    ),
    (
        'constexpr uint16_t kSids[2] = {0x1940, 0x1947};',
        'constexpr uint16_t kSids[2] = {0x2180, 0x2580};',
    ),
    (
        'const char kFirmware[] = "/private/var/ngpu/firmware/qcom/sm8550/sheng/vpu30_4v.mbn";',
        'const char kFirmware[] = "/private/var/ngpu/firmware/qcom/sm8475/yudi/vpu20_4v.mbn";',
    ),
]
