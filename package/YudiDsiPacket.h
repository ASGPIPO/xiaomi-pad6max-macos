/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Qualcomm DSI 6G v2.x CMD-DMA packet encoder (host-testable pure C). */
#ifndef YUDI_DSI_PACKET_H
#define YUDI_DSI_PACKET_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Encode one MIPI DCS command into a 4-byte-aligned Qualcomm DSI 6G CMD-DMA buffer.
 * Returns total encoded bytes (multiple of 4), or 0 on invalid arguments. */
static inline size_t yudi_dsi_encode_cmd_dma(
    uint8_t *dst, size_t dst_cap,
    uint8_t dtype, const uint8_t *payload, size_t dlen)
{
    if (!dst || !payload || dlen == 0 || dlen > 512u)
        return 0;

    if (dtype == 0x05u || dtype == 0x15u) {
        if (dlen > 2u || dst_cap < 4u)
            return 0;
        dst[0] = payload[0];
        dst[1] = (dlen == 2u) ? payload[1] : 0u;
        dst[2] = dtype;
        dst[3] = 0x80u; /* LAST=1, VC=0, BTA=0 */
        return 4u;
    }

    /* DCS Long Write (0x39) or Generic Long Write (0x29):
     * Qualcomm DSI 6G embedded DMA requires BIT(6) (0x40) for long packets + BIT(7) (0x80) LAST,
     * and 0xff padding to 4-byte boundary (Linux drivers/gpu/drm/msm/dsi/dsi_host.c dsi_cmd_dma_add). */
    const size_t total = (4u + dlen + 3u) & ~3u;
    if (total > dst_cap)
        return 0;
    dst[0] = (uint8_t)(dlen & 0xffu);
    dst[1] = (uint8_t)((dlen >> 8) & 0xffu);
    dst[2] = dtype;
    dst[3] = 0xc0u; /* LAST=1 (BIT 7) | LONG_PKT=1 (BIT 6), VC=0, BTA=0 */
    memcpy(dst + 4u, payload, dlen);
    for (size_t i = 4u + dlen; i < total; ++i)
        dst[i] = 0xffu;
    return total;
}

#endif /* YUDI_DSI_PACKET_H */
