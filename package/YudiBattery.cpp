// SPDX-License-Identifier: BSD-2-Clause-Patent
// SM8475 (yudi) macOS IOPMPowerSource battery driver over PMIC GLINK
// ("PMIC_RTR_ADSP_APPS"). Strictly read-only: zero PMIC/charger writes.
// Compiled into YudiBattery.late.o with __DATA,__mod_init_func removed and
// initialized explicitly on demand via YudiBatteryProbe.cpp.
#include <IOKit/IOLib.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOInterruptEventSource.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#include <pexpert/pexpert.h>
#include <sys/systm.h>
#include <string.h>

extern "C" {
#include "ShengAdsp.h"
#include "YudiBattmgr.h"
}

extern "C" ShengAdspChannel *sheng_adsp_channel(const char *, uint32_t, uint32_t, int, const ShengAdspClient *, void *) __attribute__((weak_import));
extern "C" int sheng_adsp_send(ShengAdspChannel *, const void *, uint32_t) __attribute__((weak_import));

// [0] stage (1 class up, 2 channel registered, 3 channel up, 4 published; negative: failed step)
// [1] percent, [2] mV, [3] mA, [4] temperature (0.01 C), [5] flags (0 present, 1 ext, 2 chg, 3 full, 4 notif)
// [6] cycles_done, [7] responses, [8] timeouts | errors<<16, [9] notifications, [10] usb_type
// [11] full_mah, [12] design_mah, [13] cycles, [14] drops | ignored<<16, [15] send_refusals
extern "C" {
extern volatile int32_t native_battery_stats[16];
volatile int32_t native_battery_raw[10];
volatile int32_t native_charger_stats[16];
}

class YudiBattery;

namespace {
constexpr uint32_t kRequestMs = 2000;
constexpr uint32_t kRefreshMs = 15000;
constexpr uint32_t kSlowEvery = 20;
constexpr uint32_t kRing = 16;
constexpr uint32_t kMessage = 128;

YudiBattery *volatile gYudiBattery = nullptr;
} // namespace

class YudiBattery : public IOPMPowerSource {
    OSDeclareDefaultStructors(YudiBattery)
    IOWorkLoop *loop = nullptr;
    IOTimerEventSource *request = nullptr;
    IOTimerEventSource *refresh = nullptr;
    IOInterruptEventSource *inbox = nullptr;
    IOSimpleLock *ringLock = nullptr;
    struct {
        uint32_t length;
        uint8_t data[kMessage];
    } ring[kRing];
    uint32_t ringHead = 0;
    uint32_t ringCount = 0;
    volatile uint32_t channelUp = 0;
    volatile uint32_t channelChanged = 0;
    volatile uint32_t channelLost = 0;
    volatile uint32_t manualRefresh = 0;
    bool wasUp = false;
    bool published = false;
    bool lastExternal = false;
    bool lastCharging = false;
    bool lastFull = false;
    uint8_t profile = YudiBattProfileXiaomi;
    uint32_t refreshes = 0;
    YudiBattmgr bm;
    ShengAdspChannel *channel = nullptr;

    static void dspState(void *context, int up) {
        YudiBattery *self = static_cast<YudiBattery *>(context);
        if (!up) __atomic_store_n(&self->channelLost, 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&self->channelUp, up ? 1u : 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&self->channelChanged, 1u, __ATOMIC_RELEASE);
        self->inbox->interruptOccurred(nullptr, nullptr, 0);
    }

    static void dspReceive(void *context, const uint8_t *data, uint32_t length) {
        YudiBattery *self = static_cast<YudiBattery *>(context);
        IOSimpleLockLock(self->ringLock);
        if (self->ringCount < kRing && length <= kMessage) {
            auto &slot = self->ring[(self->ringHead + self->ringCount) % kRing];
            memcpy(slot.data, data, length);
            slot.length = length;
            self->ringCount++;
        } else {
            native_battery_stats[14] = native_battery_stats[14] + 1;
        }
        IOSimpleLockUnlock(self->ringLock);
        self->inbox->interruptOccurred(nullptr, nullptr, 0);
    }

    void pump() {
        if (!wasUp || !channel) return;
        uint8_t out[YUDI_BATTMGR_REQUEST_BYTES];
        const uint32_t n = yudi_battmgr_next(&bm, out);
        if (!n) return;
        if (sheng_adsp_send(channel, out, n)) {
            native_battery_stats[15] = native_battery_stats[15] + 1;
        }
        request->setTimeoutMS(kRequestMs);
    }

    void number(const char *key, int64_t value) {
        const OSSymbol *symbol = OSSymbol::withCString(key);
        OSNumber *n = OSNumber::withNumber((unsigned long long)value, 32);
        if (symbol && n) setPSProperty(symbol, n);
        OSSafeReleaseNULL(n);
        OSSafeReleaseNULL(symbol);
    }

    void flag(const char *key, bool value) {
        const OSSymbol *symbol = OSSymbol::withCString(key);
        if (symbol) setPSProperty(symbol, value ? kOSBooleanTrue : kOSBooleanFalse);
        OSSafeReleaseNULL(symbol);
    }

    void recordRaw() {
        static const int fields[7] = {
            YBmCapacity, YBmGauge1Remaining, YBmGauge1Full,
            YBmGauge2Remaining, YBmGauge2Full, YBmTemperature, YBmCurrent
        };
        for (unsigned i = 0; i < 7; ++i) {
            native_battery_raw[i] = ((bm.valid >> fields[i]) & 1u) ? bm.value[fields[i]] : -999999;
        }
        native_battery_raw[7] = (int32_t)bm.valid;
        native_battery_raw[8] = bm.last_timeout;
        native_battery_raw[9] = (int32_t)bm.profile;

        static const int charger[13] = {
            YBmUsbOnline, YBmUsbType, YBmUsbAdapter, YBmRealType,
            YBmUsbLimit, YBmUsbMax, YBmUsbVoltage, YBmUsbCurrent,
            YBmStatus, YBmChargeType, YBmThermalLevel, YBmChargeCurrent, YBmPowerMax
        };
        static const int milli[13] = {0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0};
        for (unsigned i = 0; i < 13; ++i) {
            native_charger_stats[i] = ((bm.valid >> charger[i]) & 1u)
                ? (milli[i] ? bm.value[charger[i]] / 1000 : bm.value[charger[i]])
                : -1;
        }
    }

    void publish() {
        YudiBatterySnapshot s;
        yudi_battmgr_snapshot(&bm, &s);

        if (published && !s.external_known) {
            s.external = lastExternal;
            s.charging = lastCharging;
            s.fully_charged = lastFull;
        }
        if (published && !s.status_known) {
            s.charging = lastCharging;
            s.fully_charged = lastFull;
        }
        if (s.external_known) lastExternal = (s.external != 0);
        if (s.status_known) {
            lastCharging = (s.charging != 0);
            lastFull = (s.fully_charged != 0);
        }

        setBatteryInstalled(s.present != 0);
        if (s.external_known || published) {
            setExternalConnected(s.external != 0);
            setExternalChargeCapable(s.external != 0);
            // macOS powerd requires AppleRawExternalConnected to update rising % while charging.
            flag("AppleRawExternalConnected", s.external != 0);
        }
        if (s.status_known || published) {
            setIsCharging(s.charging != 0);
            flag("FullyCharged", s.fully_charged != 0);
        }
        setAtCriticalLevel(s.critical != 0);
        setCurrentCapacity((unsigned)s.percent);
        setMaxCapacity(100);
        setVoltage((unsigned)(s.voltage_mv > 0 ? s.voltage_mv : 0));
        if ((bm.valid >> YBmCurrent) & 1u) {
            setAmperage(s.current_ma);
            number("InstantAmperage", s.current_ma);
        }
        if (s.cycles > 0) setCycleCount((unsigned)s.cycles);
        setTimeRemaining(s.external
            ? (s.fully_charged ? 0 : (s.time_to_full_min >= 0 ? s.time_to_full_min : 0xffff))
            : (s.time_to_empty_min >= 0 ? s.time_to_empty_min : 0xffff));
        if (s.temperature_valid) number("Temperature", s.temperature);
        if (s.raw_mah > 0) number("AppleRawCurrentCapacity", s.raw_mah);
        if (s.full_mah > 0) {
            number("AppleRawMaxCapacity", s.full_mah);
            number("NominalChargeCapacity", s.full_mah);
        }
        if (s.design_mah > 0) number("DesignCapacity", s.design_mah);

        OSDictionary *adapter = OSDictionary::withCapacity(5);
        if (adapter) {
            OSNumber *family = OSNumber::withNumber(s.adapter_family, 32);
            if (family) {
                adapter->setObject(kIOPMPSAdapterDetailsFamilyKey, family);
                family->release();
            }
            if (s.external) {
                OSNumber *w = OSNumber::withNumber((unsigned long long)s.adapter_watts, 32);
                OSNumber *mv = OSNumber::withNumber((unsigned long long)s.adapter_mv, 32);
                OSNumber *ma = OSNumber::withNumber((unsigned long long)s.adapter_ma, 32);
                if (w) { adapter->setObject(kIOPMPSAdapterDetailsWattsKey, w); w->release(); }
                if (mv) { adapter->setObject(kIOPMPSAdapterDetailsVoltage, mv); mv->release(); }
                if (ma) { adapter->setObject(kIOPMPSAdapterDetailsAmperageKey, ma); ma->release(); }
            }
            const OSSymbol *key = OSSymbol::withCString(kIOPMPSAdapterDetailsKey);
            if (key) setPSProperty(key, adapter);
            OSSafeReleaseNULL(key);
            adapter->release();
        }

        native_battery_stats[1] = s.percent;
        native_battery_stats[2] = s.voltage_mv;
        native_battery_stats[3] = s.current_ma;
        native_battery_stats[4] = s.temperature;
        native_battery_stats[5] = s.present | (s.external << 1) | (s.charging << 2) | (s.fully_charged << 3) | (bm.enabled << 4);
        native_battery_stats[10] = ((bm.valid >> YBmUsbType) & 1u) ? bm.value[YBmUsbType] : -1;
        native_battery_stats[11] = s.full_mah;
        native_battery_stats[12] = s.design_mah;
        native_battery_stats[13] = s.cycles;
        recordRaw();

        if (!published && !s.charge_known) return;
        if (!published) {
            published = true;
            registerService();
            native_battery_stats[0] = 4;
        }
        updateStatus();
    }

    void counters() {
        native_battery_stats[6] = (int32_t)bm.cycles_done;
        native_battery_stats[7] = (int32_t)bm.responses;
        native_battery_stats[8] = (int32_t)(bm.timeouts | (bm.errors << 16));
        native_battery_stats[9] = (int32_t)bm.notifications;
        native_battery_stats[14] = (native_battery_stats[14] & 0xffff) | (int32_t)(bm.ignored << 16);
    }

    void handle(int result) {
        if (result == YBmCycleDone) publish();
        pump();
        counters();
    }

    static void inboxAction(OSObject *owner, IOInterruptEventSource *, int) {
        YudiBattery *self = OSDynamicCast(YudiBattery, owner);
        if (!self || !self->channel) return;

        if (__atomic_exchange_n(&self->channelChanged, 0u, __ATOMIC_ACQ_REL)) {
            const bool up = __atomic_load_n(&self->channelUp, __ATOMIC_ACQUIRE) != 0;
            if (__atomic_exchange_n(&self->channelLost, 0u, __ATOMIC_ACQ_REL)) {
                self->request->cancelTimeout();
                yudi_battmgr_init(&self->bm, self->profile);
                self->wasUp = false;
            }
            const bool before = self->wasUp;
            self->wasUp = up;
            if (up && !before) {
                native_battery_stats[0] = self->published ? 4 : 3;
                uint8_t enable[YUDI_BATTMGR_ENABLE_BYTES];
                sheng_adsp_send(self->channel, enable, yudi_battmgr_enable_request(enable));
                yudi_battmgr_refresh(&self->bm, 1);
                self->pump();
                self->refresh->setTimeoutMS(kRefreshMs);
            } else if (!up && before) {
                self->request->cancelTimeout();
                yudi_battmgr_init(&self->bm, self->profile);
            }
        }

        if (__atomic_exchange_n(&self->manualRefresh, 0u, __ATOMIC_ACQ_REL) && self->wasUp) {
            yudi_battmgr_refresh(&self->bm, 1);
            self->pump();
        }

        for (;;) {
            uint8_t data[kMessage];
            uint32_t length = 0;
            IOSimpleLockLock(self->ringLock);
            if (self->ringCount) {
                auto &slot = self->ring[self->ringHead];
                length = slot.length;
                memcpy(data, slot.data, length);
                self->ringHead = (self->ringHead + 1) % kRing;
                self->ringCount--;
            }
            IOSimpleLockUnlock(self->ringLock);
            if (!length) break;

            const int result = yudi_battmgr_receive(&self->bm, data, length);
            if (result == YBmAnswer || result == YBmCycleDone) self->request->cancelTimeout();
            self->handle(result);
        }
    }

    static void requestAction(OSObject *owner, IOTimerEventSource *) {
        YudiBattery *self = OSDynamicCast(YudiBattery, owner);
        if (!self || !self->wasUp) return;
        const uint32_t before = self->bm.cycles_done;
        yudi_battmgr_timeout(&self->bm);
        self->handle(self->bm.cycles_done != before ? YBmCycleDone : YBmAnswer);
    }

    static void refreshAction(OSObject *owner, IOTimerEventSource *sender) {
        YudiBattery *self = OSDynamicCast(YudiBattery, owner);
        if (!self || !self->wasUp) return;
        yudi_battmgr_refresh(&self->bm, (++self->refreshes % kSlowEvery) == 0);
        self->handle(YBmAnswer);
        sender->setTimeoutMS(kRefreshMs);
    }

public:
    bool startBattery(unsigned prof) {
        profile = (prof == YudiBattProfileQti) ? YudiBattProfileQti : YudiBattProfileXiaomi;
        yudi_battmgr_init(&bm, profile);
        loop = IOWorkLoop::workLoop();
        ringLock = IOSimpleLockAlloc();
        inbox = IOInterruptEventSource::interruptEventSource(this, &YudiBattery::inboxAction);
        request = IOTimerEventSource::timerEventSource(this, &YudiBattery::requestAction);
        refresh = IOTimerEventSource::timerEventSource(this, &YudiBattery::refreshAction);
        if (!loop || !ringLock || !inbox || !request || !refresh ||
            loop->addEventSource(inbox) != kIOReturnSuccess ||
            loop->addEventSource(request) != kIOReturnSuccess ||
            loop->addEventSource(refresh) != kIOReturnSuccess) {
            return false;
        }
        native_battery_stats[0] = 1;
        const ShengAdspClient client = {&YudiBattery::dspState, &YudiBattery::dspReceive};
        channel = sheng_adsp_channel ? sheng_adsp_channel("PMIC_RTR_ADSP_APPS", 1024, 4, 0, &client, this) : nullptr;
        if (!channel) return false;
        native_battery_stats[0] = 2;
        __atomic_store_n(&gYudiBattery, this, __ATOMIC_RELEASE);
        return true;
    }

    void triggerRefresh() {
        __atomic_store_n(&manualRefresh, 1u, __ATOMIC_RELEASE);
        if (inbox) inbox->interruptOccurred(nullptr, nullptr, 0);
    }
};

OSDefineMetaClassAndStructors(YudiBattery, IOPMPowerSource)

extern "C" int yudi_battery_start_impl(unsigned profile) {
    if (__atomic_load_n(&gYudiBattery, __ATOMIC_ACQUIRE)) return 0;
    YudiBattery *battery = OSTypeAlloc(YudiBattery);
    if (!battery || !battery->init() || !battery->attach(IOService::getPlatform())) {
        if (battery) battery->release();
        native_battery_stats[0] = -1;
        return -1;
    }
    if (!battery->startBattery(profile)) {
        native_battery_stats[0] = native_battery_stats[0] > 0 ? -native_battery_stats[0] - 1 : -1;
        battery->detach(IOService::getPlatform());
        battery->release();
        return -2;
    }
    battery->release(); // platform attachment keeps it
    return 0;
}

extern "C" void yudi_battery_refresh_now(void) {
    YudiBattery *b = __atomic_load_n(&gYudiBattery, __ATOMIC_ACQUIRE);
    if (b) b->triggerRefresh();
}
