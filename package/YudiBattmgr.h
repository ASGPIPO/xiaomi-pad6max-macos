/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* SM8475 (yudi) PMIC GLINK battery manager codec ("PMIC_RTR_ADSP_APPS").
 * Strictly read-only by default (zero charger/PMIC writes): supports both
 * Xiaomi Pad 6 shifted property IDs (profile 0, default) and standard QTI
 * qti_battery_charger IDs (profile 1) so live hardware can be verified cleanly.
 */
#ifndef YUDI_BATTMGR_H
#define YUDI_BATTMGR_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YUDI_BATTMGR_OWNER 32778u
#define YUDI_BATTMGR_TYPE_REQUEST 1u
#define YUDI_BATTMGR_TYPE_NOTIFY 2u

#define YUDI_BATTMGR_OP_REQUEST_NOTIFICATION 0x04u
#define YUDI_BATTMGR_OP_NOTIFICATION 0x07u
#define YUDI_BATTMGR_OP_BATTERY_GET 0x30u
#define YUDI_BATTMGR_OP_USB_GET 0x32u
#define YUDI_BATTMGR_OP_BOARD_GET 0x50u

#define YUDI_BATTMGR_REQUEST_BYTES 24u
#define YUDI_BATTMGR_ENABLE_BYTES 28u

enum {
    YudiBattProfileXiaomi = 0,
    YudiBattProfileQti = 1
};

enum {
    YBmStatus,
    YBmPresent,
    YBmCapacity,
    YBmVoltage,
    YBmCurrent,
    YBmTemperature,
    YBmCharge,
    YBmUsbOnline,
    YBmUsbType,
    YBmUsbVoltage,
    YBmUsbCurrent,
    YBmTimeToEmpty,
    YBmTimeToFull,
    YBmGauge1Remaining,
    YBmGauge1Full,
    YBmGauge2Remaining,
    YBmGauge2Full,
    YBmFull,
    YBmDesign,
    YBmCycles,
    YBmUsbAdapter,
    YBmUsbLimit,
    YBmUsbMax,
    YBmChargeType,
    YBmThermalLevel,
    YBmChargeCurrent,
    YBmRealType,
    YBmPowerMax,
    YBmFields
};

typedef struct {
    int32_t value[YBmFields];
    uint32_t valid;
    uint32_t fresh;
    uint32_t charge_known;
    uint8_t profile;
    uint8_t cursor;
    uint8_t in_flight;
    uint8_t enabled;
    uint8_t slow_due;
    uint32_t cycles_done;
    uint32_t responses;
    uint32_t notifications;
    uint32_t errors;
    uint32_t timeouts;
    uint32_t ignored;
    uint32_t refresh_wanted;
    int32_t last_timeout;
} YudiBattmgr;

typedef struct {
    int present;
    int external;
    int charging;
    int fully_charged;
    int critical;
    int percent;
    int charge_known;
    int external_known;
    int status_known;
    int voltage_mv;
    int current_ma;
    int temperature;
    int temperature_valid;
    int raw_mah;
    int full_mah;
    int design_mah;
    int cycles;
    int time_to_empty_min;
    int time_to_full_min;
    uint32_t adapter_family;
    int adapter_mv;
    int adapter_ma;
    int adapter_watts;
} YudiBatterySnapshot;

enum {
    YBmIgnored = 0,
    YBmAnswer = 1,
    YBmCycleDone = 2,
    YBmNotified = 3,
    YBmEnabled = 4
};

void yudi_battmgr_init(YudiBattmgr *b, uint8_t profile);
uint32_t yudi_battmgr_enable_request(uint8_t out[YUDI_BATTMGR_ENABLE_BYTES]);
void yudi_battmgr_refresh(YudiBattmgr *b, int slow);
uint32_t yudi_battmgr_next(YudiBattmgr *b, uint8_t out[YUDI_BATTMGR_REQUEST_BYTES]);
void yudi_battmgr_timeout(YudiBattmgr *b);
int yudi_battmgr_receive(YudiBattmgr *b, const uint8_t *data, uint32_t length);
void yudi_battmgr_snapshot(const YudiBattmgr *b, YudiBatterySnapshot *s);

#ifdef __cplusplus
}
#endif

#endif /* YUDI_BATTMGR_H */
