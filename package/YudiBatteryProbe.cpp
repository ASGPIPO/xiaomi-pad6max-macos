// SPDX-License-Identifier: BSD-2-Clause-Patent
// Opt-in entry point for SM8475 (yudi) IOPMPowerSource battery driver.
// Boot-arg `battery=1` starts at boot; otherwise remains dormant until
// invoked interactively over Port 0 CDC (`batt start [0|1]`).
// Zero global C++ constructors/destructors in this translation unit.
#include <IOKit/IOService.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include <sys/systm.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" void native_battery_static_init(void) __asm__("__GLOBAL__sub_I_YudiBattery.cpp");
extern "C" int yudi_battery_start_impl(unsigned profile);
extern "C" void yudi_battery_refresh_now(void);

extern "C" {
volatile int32_t native_battery_stats[16];
extern volatile int32_t native_battery_raw[10];
extern volatile int32_t native_charger_stats[16];
}

namespace {
volatile uint32_t gBatteryClassesLoaded = 0;
}

extern "C" int yudi_battery_launch(unsigned profile) {
    if (native_battery_stats[0] > 0) {
        yudi_battery_refresh_now();
        return 0;
    }
    if (!__atomic_exchange_n(&gBatteryClassesLoaded, 1u, __ATOMIC_ACQ_REL)) {
        void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
        if (!handle) {
            __atomic_store_n(&gBatteryClassesLoaded, 0u, __ATOMIC_RELEASE);
            native_battery_stats[0] = -10;
            return -10;
        }
        native_battery_static_init();
        if (OSMetaClass::postModLoad(handle)) {
            native_battery_stats[0] = -11;
            return -11;
        }
    }
    return yudi_battery_start_impl(profile);
}

extern "C" int yudi_battery_status_text(char *out, size_t cap) {
    if (!out || !cap) return -22;
    snprintf(out, cap,
             "st=%d pct=%d%% mv=%d ma=%d temp=%d flags=0x%x cyc=%d resp=%d to=%d err=%d notif=%d usb=%d full=%d des=%d prof=%d valid=0x%x last_to=%d usb_on=%d vbus=%d",
             (int)native_battery_stats[0], (int)native_battery_stats[1],
             (int)native_battery_stats[2], (int)native_battery_stats[3],
             (int)native_battery_stats[4], (unsigned)native_battery_stats[5],
             (int)native_battery_stats[6], (int)native_battery_stats[7],
             (int)(native_battery_stats[8] & 0xffff), (int)((native_battery_stats[8] >> 16) & 0xffff),
             (int)native_battery_stats[9], (int)native_battery_stats[10],
             (int)native_battery_stats[11], (int)native_battery_stats[12],
             (int)native_battery_raw[9], (unsigned)native_battery_raw[7],
             (int)native_battery_raw[8], (int)native_charger_stats[0], (int)native_charger_stats[6]);
    return 0;
}

extern "C" void sheng_battery_probe(void) {
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("battery", &enabled, sizeof enabled) || enabled != 1) return;
    unsigned profile = 0;
    (void)PE_parse_boot_argn("batt-profile", &profile, sizeof profile);
    (void)yudi_battery_launch(profile);
}

extern "C" void sheng_battery_keyboard_attached(int attached) {
    (void)attached; // Strictly read-only on yudi: no BOARD_SET writes.
}
