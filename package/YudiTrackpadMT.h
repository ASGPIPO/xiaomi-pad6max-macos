// SPDX-License-Identifier: GPL-2.0-only
// Native Apple Magic Trackpad 2 (USB MT2 Frame 0x31) protocol encoder & feature handler
// for Xiaomi Pad 6 Max 14 (yudi) Nanosic 803 magnetic keyboard cover touchpad.
//
// Protocol & descriptor origin:
// - acidanthera/VoodooInput (GPL-2.0-only, Copyright 2018 Alexandre Daoud & Kishor Prins)
// - Linux drivers/hid/hid-magicmouse.c (GPL-2.0-or-later)
// - yzddmr6/onepluspad-2pro-macos drivers/board/erhai/keyboard/TrackpadMT.h & TrackpadFeatures.h
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace yudimt {

constexpr unsigned kMaxSlots = 5u;

// Measured on yudi Nanosic 803 touchpad (WN8030_TOUCHPAD_X_MAX=3047, Y_MAX=2031, ~95.2 x 63.5 mm @ 32 counts/mm)
struct Surface {
    int maxX = 3047;
    int maxY = 2031;
    unsigned countsPerMm = 32;

    constexpr unsigned widthHundredthsMm() const {
        return (100u * static_cast<unsigned>(maxX) + countsPerMm / 2u) / countsPerMm;
    }
    constexpr unsigned heightHundredthsMm() const {
        return (100u * static_cast<unsigned>(maxY) + countsPerMm / 2u) / countsPerMm;
    }
    constexpr int left() const { return -2 * (maxX / 2); }
    constexpr int right() const { return 2 * (maxX - maxX / 2); }
    // Apple HSTFrameParser::unpackFrame31Contact maps signed Y to 2*Y + 5000.
    constexpr int bottom() const { return 5000 - 2 * (maxY - maxY / 2); }
    constexpr int top() const { return 5000 + 2 * (maxY / 2); }

    static inline int centered(unsigned raw, int maximum) {
        const unsigned clamped = raw > static_cast<unsigned>(maximum) ? static_cast<unsigned>(maximum) : raw;
        return static_cast<int>(clamped) - maximum / 2;
    }
};

constexpr Surface kYudiSurface{};
static_assert(kYudiSurface.maxX / 2 <= 4096 && kYudiSurface.maxY / 2 <= 4095, "yudi exceeds Frame 31 13-bit range");

// Apple Magic Trackpad 2 (VID 0x05ac, PID 0x0265) HID report descriptor
// Matched by AppleTopCaseDriverV2 -> AppleMultitouchDevice -> AppleMultitouchTrackpadHIDEventDriver
constexpr uint8_t kTrackpadDescriptor[] = {
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x85, 0x02,
    0x05, 0x09, 0x09, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x75, 0x07, 0x81, 0x01,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7f,
    0x75, 0x08, 0x95, 0x02, 0x81, 0x06, 0x95, 0x04, 0x81, 0x01, 0xc0,
    // Vendor feature reports consumed by AppleMultitouchDevice
    0x06, 0x00, 0xff, 0x15, 0x00, 0x26, 0xff, 0x00,
    0x85, 0x01, 0x09, 0x01, 0x95, 0x04, 0xb1, 0x02,
    0x85, 0x02, 0x09, 0x02, 0x95, 0x01, 0xb1, 0x02,
    0x85, 0xd1, 0x09, 0xd1, 0xb1, 0x02,
    0x85, 0xd3, 0x09, 0xd3, 0x95, 0x0c, 0xb1, 0x02,
    0x85, 0xd0, 0x09, 0xd0, 0x95, 0x0f, 0xb1, 0x02,
    0x85, 0xa1, 0x09, 0xa1, 0x95, 0x06, 0xb1, 0x02,
    0x85, 0xd9, 0x09, 0xd9, 0x95, 0x10, 0xb1, 0x02,
    0x85, 0xdb, 0x09, 0xdb, 0x95, 0x49, 0xb1, 0x02,
    0x85, 0x7f, 0x09, 0x7f, 0x95, 0x04, 0xb1, 0x02,
    0x85, 0xc8, 0x09, 0xc8, 0x95, 0x01, 0xb1, 0x02, 0xc0,
    0x05, 0x0d, 0x09, 0x05, 0xa1, 0x01, 0x06, 0x00, 0xff, 0x09, 0x0c, 0x85, 0x3f,
    0x15, 0x00, 0x26, 0xff, 0x00, 0x95, 0x10, 0x81, 0x22, 0xc0,
    0x06, 0x00, 0xff, 0x09, 0x0c, 0xa1, 0x01, 0x09, 0x0c, 0x85, 0x44,
    0x95, 0x38, 0x81, 0x00, 0xc0,
};

struct Slot {
    bool active = false;
    uint16_t x = 0;
    uint16_t y = 0;
};

struct ContactFrame {
    uint8_t buttons = 0;
    Slot slots[kMaxSlots];

    bool anyDown() const {
        for (unsigned i = 0; i < kMaxSlots; ++i)
            if (slots[i].active) return true;
        return false;
    }

    // Parse a Wn8030 touchpad report (21 bytes / 3 fingers, post-wn8030_touchpad_report: Y top-down, palms lifted).
    // Uses contact_id (p[1]) as stable slot index so lifting finger 0 while holding finger 1 keeps finger 1's identity.
    static ContactFrame fromWn8030(const uint8_t *report, size_t len) {
        ContactFrame f{};
        if (!report || len < 9u) return f;
        f.buttons = report[1] & 3u;
        unsigned count = static_cast<unsigned>((len - 3u) / 6u);
        if (count > kMaxSlots) count = kMaxSlots;
        for (unsigned i = 0; i < count; ++i) {
            const uint8_t *p = report + 2u + 6u * i;
            if (!(p[0] & 1u)) continue;
            unsigned slot = static_cast<unsigned>(p[1]) % kMaxSlots;
            if (f.slots[slot].active) {
                for (unsigned j = 0; j < kMaxSlots; ++j) {
                    if (!f.slots[j].active) { slot = j; break; }
                }
            }
            f.slots[slot].active = true;
            f.slots[slot].x = static_cast<uint16_t>(p[2] | (p[3] << 8));
            f.slots[slot].y = static_cast<uint16_t>(p[4] | (p[5] << 8));
        }
        return f;
    }
};

constexpr uint8_t kFingerId[kMaxSlots] = {2, 3, 4, 5, 1}; // index..little, thumb

struct InputReport {
    uint8_t bytes[12 + 9 * kMaxSlots];
    unsigned length = 0;

    void encode(const ContactFrame &prev, const ContactFrame &cur, Surface s, uint64_t elapsedMs) {
        bytes[0] = 0x02u;
        bytes[1] = (cur.buttons & 3u) ? 1u : 0u;
        for (unsigned i = 2; i < 7; ++i) bytes[i] = 0u;
        bytes[7] = cur.anyDown() ? 3u : 2u;
        bytes[8] = 0x31u; // MT2 Frame 0x31
        bytes[9] = static_cast<uint8_t>((elapsedMs << 3) | bytes[1]);
        bytes[10] = static_cast<uint8_t>(elapsedMs >> 5);
        bytes[11] = static_cast<uint8_t>(elapsedMs >> 13);
        length = 12u;
        for (unsigned i = 0; i < kMaxSlots; ++i) {
            const bool down = cur.slots[i].active;
            const bool wasDown = prev.slots[i].active;
            if (!down && !wasDown) continue;
            const uint16_t rawX = down ? cur.slots[i].x : prev.slots[i].x;
            const uint16_t rawY = down ? cur.slots[i].y : prev.slots[i].y;
            const unsigned x = static_cast<unsigned>(Surface::centered(rawX, s.maxX)) & 0x1fffu;
            const unsigned y = static_cast<unsigned>(-Surface::centered(rawY, s.maxY)) & 0x1fffu;
            const unsigned phase = down ? (wasDown ? 4u : 3u) : 7u;
            uint8_t *rec = bytes + length;
            rec[0] = static_cast<uint8_t>(x);
            rec[1] = static_cast<uint8_t>((x >> 8) | (y << 5));
            rec[2] = static_cast<uint8_t>(y >> 3);
            rec[3] = static_cast<uint8_t>((y >> 11) | (kFingerId[i] << 2) | (phase << 5));
            rec[4] = rec[5] = down ? 20u : 0u;
            rec[6] = down ? 10u : 0u;
            rec[7] = down ? 5u : 0u;
            rec[8] = static_cast<uint8_t>(0x80u | (i + 1u));
            length += 9u;
        }
    }
};

struct FeatureReport {
    uint8_t bytes[96];
    unsigned length = 0;
};

struct Features {
    uint8_t selector = 0;
    bool enabled = true;

    static inline void putLe16(uint8_t *o, uint16_t v) { o[0] = uint8_t(v); o[1] = uint8_t(v >> 8); }
    static inline void putLe32(uint8_t *o, uint32_t v) { putLe16(o, uint16_t(v)); putLe16(o + 2, uint16_t(v >> 16)); }

    unsigned buildBlock(uint8_t id, Surface s, FeatureReport &r) const {
        static constexpr uint8_t kFamily[] = {0xd1, 0x81};
        static constexpr uint8_t kSensor[] = {0xd3, 1, 22, 30, 3, 149, 0, 20, 30, 98, 5, 0, 0};
        static constexpr uint8_t kRegion[] = {0xd0, 2, 1, 0, 20, 1, 0, 30, 0, 2, 20, 2, 1, 14, 2, 0};
        static constexpr uint8_t kParams[] = {0xa1, 0, 0, 5, 0, 252, 1};
        static constexpr uint8_t kCalib[]  = {0x7f, 0, 0, 0, 0};

        uint8_t geom[17] = {0xd9};
        putLe32(geom + 1, s.widthHundredthsMm());
        putLe32(geom + 5, s.heightHundredthsMm());
        putLe16(geom + 9, static_cast<uint16_t>(s.left()));
        putLe16(geom + 11, static_cast<uint16_t>(s.bottom()));
        putLe16(geom + 13, static_cast<uint16_t>(s.right()));
        putLe16(geom + 15, static_cast<uint16_t>(s.top()));

        struct Part { const uint8_t *p; unsigned n; };
        const Part parts[] = {
            {kFamily, sizeof(kFamily)}, {kSensor, sizeof(kSensor)}, {kRegion, sizeof(kRegion)},
            {kParams, sizeof(kParams)}, {geom, sizeof(geom)}, {kCalib, sizeof(kCalib)},
        };

        r.bytes[0] = id;
        unsigned n = 1;
        if (id == 0 || id == 2 || id == 0xc8) {
            r.bytes[n++] = (id == 0xc8) ? 8u : uint8_t(enabled);
            return n;
        }
        if (id == 0xdb) r.bytes[n++] = 1;
        for (const auto &pt : parts) {
            if (id == 0xdb) {
                putLe16(r.bytes + n, static_cast<uint16_t>(pt.n));
                n += 2;
            } else if (id == pt.p[0]) {
                n = 0;
            } else {
                continue;
            }
            for (unsigned i = 0; i < pt.n; ++i) r.bytes[n++] = pt.p[i];
            if (id != 0xdb) return n;
        }
        return (id == 0xdb) ? n : 0;
    }

    // Returns 0 on success, -1 unknown report, -2 buffer too small
    int get(uint8_t id, Surface s, size_t cap, FeatureReport &r) const {
        if (id == 1) {
            if (!selector) return -1;
            const unsigned payload = buildBlock(selector, s, r);
            if (!payload) return -1;
            r.bytes[0] = 1;
            r.bytes[1] = selector;
            r.bytes[2] = 0;
            putLe16(r.bytes + 3, static_cast<uint16_t>(payload - 1));
            r.length = 5;
        } else {
            r.length = buildBlock(id, s, r);
            if (!r.length) return -1;
        }
        return (cap < r.length) ? -2 : 0;
    }

    bool set(uint8_t id, const uint8_t *data, size_t len, Surface s) {
        if (!data || len != 2 || data[0] != id) return false;
        if ((id == 0 || id == 2) && data[1] <= 1) {
            enabled = (data[1] != 0);
            return true;
        }
        FeatureReport tmp;
        if (id != 1 || !data[1] || !buildBlock(data[1], s, tmp)) return false;
        selector = data[1];
        return true;
    }
};

} // namespace yudimt
